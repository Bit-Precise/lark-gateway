package gateway

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"
)

type consumerChanges struct {
	Name             optional[*string]          `json:"consumer_name"`
	Status           optional[*string]          `json:"status"`
	EventTypes       optional[[]string]         `json:"event_types"`
	Scopes           optional[[]string]         `json:"scopes"`
	AllowResponse    optional[*bool]            `json:"allow_websocket_response"`
	MockWrites       optional[*bool]            `json:"mock_writes"`
	AllowedChats     optional[[]string]         `json:"allowed_chat_ids" nullable:"true"`
	AllowedChatRules optional[allowedChatRules] `json:"allowed_chat_rules"`
}

func uniqueValid(list []string, accept func(string) bool) bool {
	seen := make(map[string]bool, len(list))
	for _, v := range list {
		if seen[v] || !accept(v) {
			return false
		}
		seen[v] = true
	}
	return true
}

func (in consumerChanges) apply(c *consumerView, create bool) error {
	if !in.Name.Set && !in.Status.Set && !in.EventTypes.Set && !in.Scopes.Set && !in.AllowResponse.Set && !in.MockWrites.Set && !in.AllowedChats.Set && !in.AllowedChatRules.Set {
		return errInvalid
	}
	if create && (!in.Name.Set || !in.EventTypes.Set || !in.Scopes.Set) {
		return errInvalid
	}
	if in.Name.Set {
		if in.Name.Value == nil || strings.TrimSpace(*in.Name.Value) == "" || utf8.RuneCountInString(*in.Name.Value) > 128 {
			return errInvalid
		}
		c.Name = *in.Name.Value
	}
	if in.Status.Set {
		if in.Status.Value == nil || !resourceStatus(*in.Status.Value) {
			return errInvalid
		}
		c.Status = *in.Status.Value
	}
	if in.EventTypes.Set {
		if in.EventTypes.Value == nil || !uniqueValid(in.EventTypes.Value, eventPattern.MatchString) {
			return errInvalid
		}
		c.EventTypes = in.EventTypes.Value
	}
	if in.Scopes.Set {
		if in.Scopes.Value == nil || !uniqueValid(in.Scopes.Value, func(string) bool { return true }) {
			return errInvalid
		}
		c.Scopes = in.Scopes.Value
	}
	if in.AllowResponse.Set {
		if in.AllowResponse.Value == nil {
			return errInvalid
		}
		c.AllowResponse = *in.AllowResponse.Value
	}
	if in.MockWrites.Set {
		if in.MockWrites.Value == nil {
			return errInvalid
		}
		c.MockWrites = *in.MockWrites.Value
	}
	if in.AllowedChats.Set {
		if !uniqueValid(in.AllowedChats.Value, chatIDPattern.MatchString) {
			return errInvalid
		}
		c.AllowedChats = in.AllowedChats.Value
	}
	if in.AllowedChatRules.Set {
		if !in.AllowedChatRules.Value.valid() {
			return errInvalid
		}
		c.AllowedChatRules = in.AllowedChatRules.Value
	}
	if c.AllowedChats == nil && c.AllowedChatRules.hasEnabledRule() {
		return problem(400, "chat_rule_requires_allowlist", "enabled chat rules require allowed_chat_ids to be an array")
	}
	if c.AllowedChats != nil && c.AllowResponse {
		return problem(400, "chat_scope_response_conflict", "a chat-restricted consumer cannot respond over WebSocket")
	}
	return nil
}

func (s *Server) listConsumers(w http.ResponseWriter, r *http.Request, u user) error {
	ctx := r.Context()
	p, err := pageParams(r)
	if err != nil {
		return err
	}
	a, err := lookupApp(ctx, s.db, r.PathValue("appId"))
	if err != nil {
		return err
	}
	if a.Status == "deleted" {
		return errNotFound
	}
	if err := requireApp(ctx, s.db, a, u, false); err != nil {
		return err
	}
	from := consumerJoin + " WHERE c.app_uuid=$1 AND c.status<>'deleted' AND a.status<>'deleted'"
	args := []any{a.ID}
	if !u.Admin {
		from += ` AND EXISTS(SELECT 1 FROM members WHERE consumer_id=c.id AND user_id=$2 AND deleted_at IS NULL)`
		args = append(args, u.ID)
	}
	out, err := queryPage(ctx, s.db, consumerColumns, from, "c.id", args, p, scanConsumer)
	if err != nil {
		return err
	}
	writeJSON(w, 200, out)
	return nil
}

func (s *Server) getConsumer(w http.ResponseWriter, r *http.Request, u user) error {
	c, err := authorizedConsumer(r, s.db, u, false, true)
	if err != nil {
		return err
	}
	writeJSON(w, 200, c)
	return nil
}

func authorizedConsumer(r *http.Request, db queryer, u user, maintainer, includeDeleted bool) (consumerView, error) {
	ctx := r.Context()
	c, err := lookupConsumer(ctx, db, r.PathValue("appId"), r.PathValue("consumerId"))
	if err != nil {
		return c, err
	}
	if !includeDeleted && (c.Status == "deleted" || c.AppStatus == "deleted") {
		return c, errNotFound
	}
	return c, requireConsumer(ctx, db, c, u, maintainer)
}

func (s *Server) createConsumer(w http.ResponseWriter, r *http.Request, u user) error {
	var input struct {
		consumerChanges
		Maintainers optional[[]string] `json:"maintainer_user_ids"`
	}
	if err := decode(w, r, &input); err != nil {
		return err
	}
	c := consumerView{consumerRow: consumerRow{ID: newID(), Status: "enabled", Version: 1, AllowedChatRules: allowedChatRules{}}}
	if err := input.apply(&c, true); err != nil {
		return err
	}
	maintainers := []string{u.ID}
	if input.Maintainers.Set {
		maintainers = input.Maintainers.Value
		for i, v := range maintainers {
			maintainers[i] = strings.ToLower(v)
		}
		if len(maintainers) == 0 || !uniqueValid(maintainers, validUUID) {
			return errInvalid
		}
	}
	ctx := r.Context()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	a, err := lookupApp(ctx, tx, r.PathValue("appId"))
	if err != nil {
		return err
	}
	if a.Status == "deleted" {
		return errNotFound
	}
	c.AppUUID, c.AppID, c.AppStatus = a.ID, a.AppID, a.Status
	secret := newSecret()
	_, err = tx.ExecContext(ctx, `INSERT INTO consumers(id,app_uuid,name,status,secret_hash,allow_response,mock_writes,event_types,scopes,allowed_chat_ids,allowed_chat_rules)
	VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, c.ID, a.ID, c.Name, c.Status, digest(secret), c.AllowResponse, c.MockWrites,
		jsonText(c.EventTypes), jsonText(c.Scopes), jsonText(c.AllowedChats), jsonText(c.AllowedChatRules))
	if isUnique(err) {
		return errUplink
	}
	if err != nil {
		return err
	}
	for _, id := range maintainers {
		if err := insertMember(ctx, tx, c.ID, id, "maintainer"); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	noCache(w)
	writeJSON(w, 201, map[string]any{"consumer": c, "app_secret": secret})
	return nil
}

func (s *Server) updateConsumer(w http.ResponseWriter, r *http.Request, u user) error {
	var input consumerChanges
	if err := decode(w, r, &input); err != nil {
		return err
	}
	c, err := s.saveConsumerUpdate(r, u, input)
	if err != nil {
		return err
	}
	writeJSON(w, 200, c)
	return nil
}

func (s *Server) saveConsumerUpdate(r *http.Request, u user, input consumerChanges) (consumerView, error) {
	ctx := r.Context()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return consumerView{}, err
	}
	defer tx.Rollback()
	c, err := authorizedConsumer(r, tx, u, false, false)
	if err != nil {
		return consumerView{}, err
	}
	previous := c
	if err := input.apply(&c, false); err != nil {
		return consumerView{}, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE consumers SET name=$1,status=$2,allow_response=$3,mock_writes=$4,event_types=$5,scopes=$6,allowed_chat_ids=$7,allowed_chat_rules=$8 WHERE id=$9`,
		c.Name, c.Status, c.AllowResponse, c.MockWrites, jsonText(c.EventTypes), jsonText(c.Scopes), jsonText(c.AllowedChats), jsonText(c.AllowedChatRules), c.ID)
	if isUnique(err) {
		return consumerView{}, errUplink
	}
	if err != nil {
		return consumerView{}, err
	}
	if c.Status == "disabled" && previous.Status != "disabled" {
		if err := revokeTokens(ctx, tx, c.ID); err != nil {
			return consumerView{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return consumerView{}, err
	}
	if previous.Status != c.Status || previous.AllowResponse != c.AllowResponse || !slices.Equal(previous.EventTypes, c.EventTypes) ||
		!slices.Equal(previous.Scopes, c.Scopes) || (previous.AllowedChats == nil) != (c.AllowedChats == nil) ||
		!slices.Equal(previous.AllowedChats, c.AllowedChats) {
		s.upstream.invalidateConsumer(c.AppUUID, c.ID, previous.Status != c.Status)
	}
	return c, nil
}

func revokeTokens(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM tenant_tokens WHERE consumer_id=$1", id)
	return err
}

func (s *Server) changeConsumerSecret(w http.ResponseWriter, r *http.Request, u user, remove bool) error {
	ctx := r.Context()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	c, err := authorizedConsumer(r, tx, u, false, remove)
	if err != nil {
		return err
	}
	if c.Status == "deleted" {
		writeJSON(w, 204, nil)
		return nil
	}
	secret := newSecret()
	if remove {
		_, err = tx.ExecContext(ctx, "UPDATE consumers SET status='deleted',deleted_at=$1,version=version+1 WHERE id=$2", timestamp(), c.ID)
	} else {
		_, err = tx.ExecContext(ctx, "UPDATE consumers SET secret_hash=$1,version=version+1 WHERE id=$2", digest(secret), c.ID)
	}
	if err != nil {
		return err
	}
	if err := revokeTokens(ctx, tx, c.ID); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.upstream.invalidateConsumer(c.AppUUID, c.ID, true)
	if remove {
		writeJSON(w, 204, nil)
	} else {
		noCache(w)
		writeJSON(w, 200, map[string]string{"app_secret": secret})
	}
	return nil
}

func (s *Server) rotateConsumer(w http.ResponseWriter, r *http.Request, u user) error {
	return s.changeConsumerSecret(w, r, u, false)
}
func (s *Server) deleteConsumer(w http.ResponseWriter, r *http.Request, u user) error {
	return s.changeConsumerSecret(w, r, u, true)
}

type member struct {
	ID       string `json:"user_id"`
	Nickname string `json:"nickname,omitempty"`
	Picture  string `json:"picture,omitempty"`
	Email    string `json:"email,omitempty"`
	Role     string `json:"role"`
}

func scanMember(row scanner) (member, error) {
	var m member
	err := row.Scan(&m.ID, &m.Nickname, &m.Picture, &m.Email, &m.Role)
	return m, err
}

func (s *Server) listMembers(w http.ResponseWriter, r *http.Request, u user) error {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	p, err := pageParams(r)
	if err != nil {
		return err
	}
	c, err := authorizedConsumer(r, s.db, u, false, false)
	if err != nil {
		return err
	}
	out, err := queryPage(r.Context(), s.db,
		"u.id,u.nickname,u.picture,u.email,m.role", "FROM members m JOIN users u ON u.id=m.user_id WHERE m.consumer_id=$1 AND m.deleted_at IS NULL",
		"u.id", []any{c.ID}, p, scanMember)
	if err != nil {
		return err
	}
	noCache(w)
	writeJSON(w, 200, out)
	return nil
}

func memberRole(role string) bool { return role == "maintainer" || role == "developer" }

func insertMember(ctx context.Context, tx *sql.Tx, consumer, id, role string) error {
	result, err := tx.ExecContext(ctx, "INSERT INTO members(id,consumer_id,user_id,role) SELECT $1,$2,id,$3 FROM users WHERE id=$4", newID(), consumer, role, id)
	if isUnique(err) {
		return problem(409, "member_already_exists", "this user is already a consumer member")
	}
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return errNotFound
	}
	return err
}

func (s *Server) addMember(w http.ResponseWriter, r *http.Request, u user) error {
	var in struct {
		ID   string `json:"user_id"`
		Role string `json:"role"`
	}
	if err := decode(w, r, &in); err != nil || !validUUID(in.ID) || !memberRole(in.Role) {
		return errInvalid
	}
	r.SetPathValue("userId", strings.ToLower(in.ID))
	return s.changeMember(w, r, u, in.Role, http.MethodPost)
}

func (s *Server) updateMember(w http.ResponseWriter, r *http.Request, u user) error {
	var in struct {
		Role string `json:"role"`
	}
	if err := decode(w, r, &in); err != nil || !memberRole(in.Role) {
		return errInvalid
	}
	return s.changeMember(w, r, u, in.Role, http.MethodPatch)
}

func (s *Server) deleteMember(w http.ResponseWriter, r *http.Request, u user) error {
	return s.changeMember(w, r, u, "", http.MethodDelete)
}

func (s *Server) changeMember(w http.ResponseWriter, r *http.Request, u user, role, mode string) error {
	ctx := r.Context()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	c, err := authorizedConsumer(r, tx, u, true, false)
	if err != nil {
		return err
	}
	id := r.PathValue("userId")
	switch mode {
	case http.MethodPost:
		if err := insertMember(ctx, tx, c.ID, id, role); err != nil {
			return err
		}
	case http.MethodPatch:
		result, err := tx.ExecContext(ctx, "UPDATE members SET role=$1 WHERE consumer_id=$2 AND user_id=$3 AND deleted_at IS NULL", role, c.ID, id)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return errNotFound
		}
	case http.MethodDelete:
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM members WHERE consumer_id=$1 AND user_id=$2)", c.ID, id).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return errNotFound
		}
		if _, err := tx.ExecContext(ctx, "UPDATE members SET deleted_at=$1 WHERE consumer_id=$2 AND user_id=$3 AND deleted_at IS NULL", timestamp(), c.ID, id); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		writeJSON(w, 204, nil)
		return nil
	}
	m, err := scanMember(tx.QueryRowContext(ctx, "SELECT id,nickname,picture,email,$1 FROM users WHERE id=$2", role, id))
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	noCache(w)
	status := 200
	if mode == http.MethodPost {
		status = 201
	}
	writeJSON(w, status, m)
	return nil
}
