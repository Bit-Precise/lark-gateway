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

// Older log payloads are projected to the current API shape without rewriting them.
const eventAuditData = `CASE WHEN t.data->>'id' IS NULL
	THEN (t.data - 'audit_id') || jsonb_build_object('id',t.id) ELSE t.data END`

const feishuRequestID = `CASE WHEN t.data->>'id' IS NULL
	THEN t.data->>'upstream_request_id' ELSE t.data->>'request_id' END`

const requestAuditData = `CASE WHEN t.data->>'id' IS NULL
	THEN (t.data - 'upstream_request_id' - 'request_id') || jsonb_strip_nulls(jsonb_build_object('id',t.id,'request_id',` + feishuRequestID + `))
	ELSE t.data END`

type auditSource struct {
	data, from, feishuField, feishuID string
}

var eventAudits = auditSource{
	data: eventAuditData, from: "FROM event_audit t JOIN apps a ON a.id=t.app_uuid",
	feishuField: "event_id", feishuID: "t.data->>'event_id'",
}
var requestAudits = auditSource{
	data: requestAuditData, from: "FROM request_audit t JOIN apps a ON a.id=t.app_uuid",
	feishuField: "request_id", feishuID: "(" + feishuRequestID + ")",
}

func (s *Server) audit(admin bool, audit auditSource, detail bool) action {
	return func(w http.ResponseWriter, r *http.Request, u user) error {
		ctx := r.Context()
		query := r.URL.Query()
		filter := []string{}
		var p pagination
		if !detail {
			var err error
			p, err = pageParams(r)
			if err != nil {
				return err
			}
		}
		feishuID := query.Get(audit.feishuField)
		recordID := query.Get("id")
		if detail && ((recordID == "" && feishuID == "") || (recordID != "" && !validUUID(recordID))) {
			return errInvalid
		}
		args := []any{}
		if !admin {
			s.policyMu.Lock()
			defer s.policyMu.Unlock()
			u.Admin = false
			consumer, err := authorizedConsumer(r, s.db, u, false, true)
			if err != nil {
				return err
			}
			filter = append(filter, "t.app_uuid=$1", "t.consumer_id=$2")
			args = append(args, consumer.AppUUID, consumer.ID)
		} else if !detail {
			appID := query.Get("app_id")
			if appID != "" && !appIDPattern.MatchString(appID) {
				return errInvalid
			}
			if appID != "" {
				filter = append(filter, "a.app_id="+bind(len(args)+1))
				args = append(args, appID)
			}
			if id := query.Get("consumer_id"); id != "" {
				if !validUUID(id) {
					return errInvalid
				}
				filter = append(filter, "t.consumer_id="+bind(len(args)+1))
				args = append(args, strings.ToLower(id))
			}
		}
		if feishuID != "" {
			filter = append(filter, audit.feishuID+"="+bind(len(args)+1))
			args = append(args, feishuID)
		}
		if detail {
			if recordID != "" {
				filter = append(filter, "t.id="+bind(len(args)+1))
				args = append(args, strings.ToLower(recordID))
			}
			rows, err := records(ctx, s.db, "SELECT "+audit.data+" "+audit.from+" WHERE "+strings.Join(filter, " AND ")+" LIMIT 2", args, scanAudit)
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				return errNotFound
			}
			if len(rows) > 1 {
				return problem(409, "ambiguous_audit_id", "multiple audit records match the Feishu ID; specify id")
			}
			noCache(w)
			writeJSON(w, 200, rows[0])
			return nil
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
				filter = append(filter, "t.ts "+bound.op+" "+bind(len(args)+1))
				args = append(args, when.UnixNano())
			}
		}
		if !from.IsZero() && !to.IsZero() && !from.Before(to) {
			return errInvalid
		}
		fields := map[string]func(string) bool{
			"method": methodPattern.MatchString, "path_template": nil,
			"authorization": func(x string) bool { return amongst(x, "unauthenticated", "denied", "allowed") },
		}
		if audit.feishuField == "event_id" {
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
				filter = append(filter, "t.data->>'"+field+"'="+bind(len(args)+1))
				args = append(args, v)
			}
		}
		source := audit.from
		if len(filter) > 0 {
			source += " WHERE " + strings.Join(filter, " AND ")
		}
		out, err := queryPage(ctx, s.db, audit.data, source, "t.ts DESC,t.id DESC", args, p, scanAudit)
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
	data := map[string]any{"id": recordID, "occurred_at": now, "app_id": ev.app.AppID, "stage": stage, "result": result}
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
	if _, err := s.db.ExecContext(ctx, "INSERT INTO event_audit(id,ts,app_uuid,consumer_id,data) VALUES($1,$2,$3,$4,$5)", recordID, now.UnixNano(), ev.app.ID, nullString(consumer), jsonText(data)); err != nil {
		slog.Error("write event audit", "id", recordID)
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
			if _, err := s.db.ExecContext(s.ctx, "DELETE FROM "+table+" WHERE ts<$1", limit); err != nil && s.ctx.Err() == nil {
				slog.Error("prune audit", "table", table)
			}
		}
		s.db.ExecContext(s.ctx, "DELETE FROM tenant_tokens WHERE expires<=$1", time.Now().Unix())
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
