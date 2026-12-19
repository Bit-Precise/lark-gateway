package gateway

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

func scanAudit(row scanner) (json.RawMessage, error) {
	var payload string
	err := row.Scan(&payload)
	return json.RawMessage(payload), err
}

func (s *Server) audit(admin, events bool) action {
	return func(w http.ResponseWriter, r *http.Request, u user) error {
		ctx := r.Context()
		p, err := pageParams(r)
		if err != nil {
			return err
		}
		query := r.URL.Query()
		table, filter := "request_audit", []string{"t.app_uuid IS NOT NULL"}
		if events {
			table, filter = "event_audit", nil
		}
		args := []any{}
		appID := r.PathValue("appId")
		if admin {
			appID = query.Get("app_id")
			if appID != "" && !appIDPattern.MatchString(appID) {
				return errInvalid
			}
			if appID != "" {
				filter = append(filter, "a.app_id=?")
				args = append(args, appID)
			}
		} else {
			s.policyMu.Lock()
			defer s.policyMu.Unlock()
			a, err := lookupApp(ctx, s.db, appID)
			if err != nil {
				return err
			}
			memberOnly := u
			memberOnly.Admin = false
			if err := requireApp(ctx, s.db, a, memberOnly, true); err != nil {
				return err
			}
			filter = append(filter, "t.app_uuid=?", `EXISTS(SELECT 1 FROM members m WHERE m.consumer_id=t.consumer_id AND m.user_id=? AND m.deleted_at IS NULL)`)
			args = append(args, a.ID, u.ID)
			if id := query.Get("consumer_id"); id != "" {
				if !validUUID(id) {
					return errInvalid
				}
				c, err := lookupConsumer(ctx, s.db, appID, strings.ToLower(id))
				if err != nil {
					return errForbidden
				}
				if err := requireConsumer(ctx, s.db, c, memberOnly, false); err != nil {
					return err
				}
			}
		}
		if id := query.Get("consumer_id"); id != "" {
			if !validUUID(id) {
				return errInvalid
			}
			filter = append(filter, "t.consumer_id=?")
			args = append(args, strings.ToLower(id))
		}
		var from, to time.Time
		for _, bound := range []struct {
			key, op string
			value   *time.Time
		}{{"from", ">=", &from}, {"to", "<", &to}} {
			if value := query.Get(bound.key); value != "" {
				when, err := time.Parse(time.RFC3339Nano, value)
				if err != nil || when.Year() < 1700 || when.Year() > 2250 {
					return errInvalid
				}
				*bound.value = when
				filter = append(filter, "t.ts "+bound.op+" ?")
				args = append(args, when.UnixNano())
			}
		}
		if !from.IsZero() && !to.IsZero() && !from.Before(to) {
			return errInvalid
		}
		fields := map[string]func(string) bool{
			"request_id": validUUID, "method": methodPattern.MatchString, "path_template": nil,
			"authorization": func(x string) bool { return amongst(x, "unauthenticated", "denied", "allowed") },
		}
		if events {
			fields = map[string]func(string) bool{
				"event_type": eventPattern.MatchString, "delivery_id": nil,
				"stage": func(x string) bool {
					return amongst(x, "received", "delivery", "consumer_reply", "upstream_ack", "reply_copy")
				},
			}
		}
		for field, validate := range fields {
			if v := query.Get(field); v != "" {
				if validate != nil && !validate(v) {
					return errInvalid
				}
				if field == "request_id" {
					v = strings.ToLower(v)
				}
				filter = append(filter, "json_extract(t.data,'$."+field+"')=?")
				args = append(args, v)
			}
		}
		source := "FROM " + table + " t JOIN apps a ON a.id=t.app_uuid"
		if len(filter) > 0 {
			source += " WHERE " + strings.Join(filter, " AND ")
		}
		out, err := queryPage(ctx, s.db, "t.data", source, "t.ts DESC,t.id DESC", args, p, scanAudit)
		if err != nil {
			return err
		}
		noCache(w)
		writeJSON(w, 200, out)
		return nil
	}
}

func amongst(s string, values ...string) bool {
	for _, value := range values {
		if value == s {
			return true
		}
	}
	return false
}

type auditEvent struct {
	app                                        appRow
	id, eventType, eventID, messageID, traceID string
}

type eventAuditEntry struct {
	event                                   auditEvent
	consumer, stage, result, reason, source string
	code                                    int
}

func (s *Server) queueEvent(ev auditEvent, consumer, stage, result, reason, source string, code int) {
	entry := eventAuditEntry{ev, consumer, stage, result, reason, source, code}
	select {
	case s.eventAudit <- entry:
	default:
		slog.Error("event audit queue full", "delivery_id", ev.id)
	}
}

func (s *Server) writeEventAudit() {
	for entry := range s.eventAudit {
		s.eventRecord(entry.event, entry.consumer, entry.stage, entry.result, entry.reason, entry.source, entry.code)
	}
}

func (s *Server) eventRecord(ev auditEvent, consumer, stage, result, reason, source string, code int) {
	recordID := newID()
	now := time.Now().UTC()
	data := map[string]any{"audit_id": recordID, "occurred_at": now, "app_id": ev.app.AppID, "stage": stage, "result": result}
	for key, value := range map[string]string{
		"consumer_id": consumer, "delivery_id": ev.id, "event_type": ev.eventType, "event_id": ev.eventID,
		"transport_message_id": ev.messageID, "trace_id": ev.traceID, "reason_code": reason, "ack_source": source,
	} {
		if value != "" {
			data[key] = value
		}
	}
	if code != 0 {
		data["ack_code"] = code
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := s.db.ExecContext(ctx, "INSERT INTO event_audit(id,ts,app_uuid,consumer_id,data) VALUES(?,?,?,?,?)", recordID, now.UnixNano(), ev.app.ID, nullString(consumer), jsonText(data)); err != nil {
		slog.Error("write event audit", "audit_id", recordID)
	}
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Server) maintenance() {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}
		limit := time.Now().Add(-s.config.AuditRetention).UnixNano()
		if s.config.AuditRetention == 0 {
			limit = time.Now().Add(-30 * 24 * time.Hour).UnixNano()
		}
		for _, table := range []string{"event_audit", "request_audit"} {
			if _, err := s.db.ExecContext(s.ctx, "DELETE FROM "+table+" WHERE ts<?", limit); err != nil && s.ctx.Err() == nil {
				slog.Error("prune audit", "table", table)
			}
		}
		s.db.ExecContext(s.ctx, "DELETE FROM tenant_tokens WHERE expires<=?", time.Now().Unix())
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
