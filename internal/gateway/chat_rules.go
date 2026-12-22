package gateway

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const botAddedEvent = "im.chat.member.bot.added_v1"

var botOpenIDPattern = regexp.MustCompile(`^ou_[A-Za-z0-9_-]{1,128}$`)

type allowedChatRules []allowedChatRule

type allowedChatRule struct {
	Name       string              `json:"name"`
	Enabled    *bool               `json:"enabled"`
	Conditions []chatRuleCondition `json:"conditions"`
}

type chatRuleCondition struct {
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
}

func (rules *allowedChatRules) UnmarshalJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode((*[]allowedChatRule)(rules))
}

func (rules allowedChatRules) valid() bool {
	if rules == nil || len(rules) > 32 {
		return false
	}
	for _, rule := range rules {
		if strings.TrimSpace(rule.Name) == "" || utf8.RuneCountInString(rule.Name) > 128 ||
			rule.Enabled == nil || len(rule.Conditions) == 0 || len(rule.Conditions) > 16 {
			return false
		}
		for _, condition := range rule.Conditions {
			if condition.Field != "bot_member_open_ids" || condition.Operator != "contains" || !botOpenIDPattern.MatchString(condition.Value) {
				return false
			}
		}
	}
	return true
}

func (rule allowedChatRule) enabled() bool {
	return rule.Enabled != nil && *rule.Enabled
}

func (rules allowedChatRules) hasEnabledRule() bool {
	return slices.ContainsFunc(rules, allowedChatRule.enabled)
}

func (rules allowedChatRules) match(bots map[string]bool) string {
	for _, rule := range rules {
		if rule.enabled() && len(rule.Conditions) != 0 && !slices.ContainsFunc(rule.Conditions, func(c chatRuleCondition) bool {
			return c.Field != "bot_member_open_ids" || c.Operator != "contains" || !bots[c.Value]
		}) {
			return rule.Name
		}
	}
	return ""
}

func (c consumerView) canAddChatByRule(chatID string) bool {
	return c.Status == "enabled" && c.AppStatus == "enabled" && !c.AllowResponse &&
		c.AllowedChats != nil && !c.allowsChat(chatID) && c.AllowedChatRules.hasEnabledRule()
}

// Capture the policy used for the event. Persistence runs independently of delivery and ACKs.
func (s *Server) queueChatRuleJob(ev auditEvent, chatID string, consumers []consumerView) {
	candidates := make(map[string]string)
	for _, consumer := range consumers {
		if consumer.canAddChatByRule(chatID) {
			candidates[consumer.ID] = hex.EncodeToString(digest(jsonText(consumer.AllowedChatRules)))
		}
	}
	if len(candidates) == 0 {
		return
	}
	key := "event:" + ev.eventID
	if ev.eventID == "" || len(ev.eventID) > 256 {
		key = "transport:" + ev.messageID
	}
	job := chatRuleJob{appUUID: ev.app.ID, eventKey: key, chatID: chatID, consumers: jsonText(candidates), credentialVersion: ev.app.Version}
	select {
	case s.chatRuleQueue <- job:
	default:
		slog.Error("chat rule queue full", "app_uuid", job.appUUID, "event_key", job.eventKey, "chat_id", job.chatID)
	}
}

type chatRuleJob struct {
	appUUID, eventKey, chatID, consumers string
	credentialVersion, attempts          int
}

func (s *Server) persistChatRuleJobs() {
	for s.ctx.Err() == nil {
		select {
		case <-s.ctx.Done():
			return
		case job := <-s.chatRuleQueue:
			s.persistChatRuleJob(job)
		}
	}
}

func (s *Server) persistChatRuleJob(job chatRuleJob) {
	ctx, cancel := context.WithTimeout(s.ctx, 250*time.Millisecond)
	defer cancel()
	_, err := s.db.ExecContext(ctx, `INSERT INTO chat_rule_jobs(app_uuid,event_key,chat_id,credential_version,consumers,available_at)
	 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`,
		job.appUUID, job.eventKey, job.chatID, job.credentialVersion, job.consumers, time.Now().Unix())
	if err != nil {
		if s.ctx.Err() == nil {
			slog.Error("could not persist chat rule job", "app_uuid", job.appUUID, "event_key", job.eventKey, "chat_id", job.chatID, "error", err)
		}
		return
	}
	select {
	case s.chatRuleWake <- struct{}{}:
	default:
	}
}

func (s *Server) runChatRules() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for s.ctx.Err() == nil {
		var job chatRuleJob
		err := s.db.QueryRowContext(s.ctx, `SELECT app_uuid,event_key,chat_id,credential_version,consumers,attempts
		 FROM chat_rule_jobs WHERE completed_at IS NULL AND available_at<=$1
		 ORDER BY available_at,app_uuid,event_key LIMIT 1`, time.Now().Unix()).
			Scan(&job.appUUID, &job.eventKey, &job.chatID, &job.credentialVersion, &job.consumers, &job.attempts)
		if err == nil {
			ctx, cancel := context.WithTimeout(s.ctx, 12*time.Second)
			err = s.evaluateChatRuleJob(ctx, job)
			cancel()
			if err == nil {
				continue
			}
			if s.ctx.Err() != nil {
				return
			}
			if err = s.retryChatRuleJob(job, err); err == nil {
				continue
			}
		}
		if !errors.Is(err, sql.ErrNoRows) && s.ctx.Err() == nil {
			slog.Warn("could not read or reschedule chat rule job")
		}
		select {
		case <-s.ctx.Done():
			return
		case <-s.chatRuleWake:
		case <-tick.C:
		}
	}
}

func (s *Server) retryChatRuleJob(job chatRuleJob, failure error) error {
	attempt := job.attempts + 1
	var completed any
	if attempt >= 5 {
		completed = time.Now().Unix()
		slog.Warn("chat rule evaluation failed", "app_uuid", job.appUUID, "event_key", job.eventKey, "chat_id", job.chatID, "error", failure)
	}
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, `UPDATE chat_rule_jobs SET attempts=$3,available_at=$4,completed_at=$5
	 WHERE app_uuid=$1 AND event_key=$2`, job.appUUID, job.eventKey, attempt, time.Now().Unix()+(1<<attempt), completed)
	return err
}

func (s *Server) chatBotMembers(ctx context.Context, app appRow, chatID string) (map[string]bool, error) {
	token, err := s.upstream.accessToken(ctx, app)
	if err != nil {
		return nil, err
	}
	var result struct {
		Code *int
		Data struct {
			Items []struct {
				ID string `json:"bot_id"`
			}
			HasMore bool `json:"has_more"`
		}
	}
	err = s.feishuJSON(ctx, http.MethodGet, chatListPath+"/"+chatID+"/members/bots", nil, token, nil, &result)
	if err != nil || result.Code == nil || *result.Code != 0 || result.Data.Items == nil || result.Data.HasMore {
		return nil, errUnavailable
	}
	bots := make(map[string]bool, len(result.Data.Items))
	for _, item := range result.Data.Items {
		if !botOpenIDPattern.MatchString(item.ID) {
			return nil, errUnavailable
		}
		bots[item.ID] = true
	}
	return bots, nil
}

func (s *Server) evaluateChatRuleJob(ctx context.Context, job chatRuleJob) error {
	var candidates map[string]string
	if err := json.Unmarshal([]byte(job.consumers), &candidates); err != nil {
		return err
	}
	app, err := scanApp(s.db.QueryRowContext(ctx, `SELECT `+appColumns+` FROM apps a WHERE a.id=$1`, job.appUUID))
	if err != nil {
		return err
	}
	var bots map[string]bool
	if app.Status == "enabled" && app.Version == job.credentialVersion {
		bots, err = s.chatBotMembers(ctx, app, job.chatID)
		if err != nil {
			return err
		}
	}

	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := lookupApp(ctx, tx, app.AppID)
	if err != nil {
		return err
	}
	added := make(map[string]string)
	if len(bots) != 0 && current.Version == job.credentialVersion && current.Status == "enabled" {
		for consumerID, ruleVersion := range candidates {
			c, err := lookupConsumer(ctx, tx, app.AppID, consumerID)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if !c.canAddChatByRule(job.chatID) || hex.EncodeToString(digest(jsonText(c.AllowedChatRules))) != ruleVersion {
				continue
			}
			if name := c.AllowedChatRules.match(bots); name != "" {
				_, err := tx.ExecContext(ctx, "UPDATE consumers SET allowed_chat_ids=$2 WHERE id=$1", c.ID, jsonText(append(c.AllowedChats, job.chatID)))
				if err != nil {
					return err
				}
				added[c.ID] = name
			}
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE chat_rule_jobs SET completed_at=$3 WHERE app_uuid=$1 AND event_key=$2",
		job.appUUID, job.eventKey, time.Now().Unix()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// A pure addition does not invalidate events queued under the old policy.
	for id, rule := range added {
		slog.Info("chat added by consumer rule", "app_id", app.AppID, "consumer_id", id, "chat_id", job.chatID, "rule", rule, "event_key", job.eventKey)
	}
	return nil
}
