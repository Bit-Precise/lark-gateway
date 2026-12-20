package gateway

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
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

type auditQuery struct {
	filters []string
	args    []any
}

func (q *auditQuery) match(condition string, value any) {
	q.args = append(q.args, value)
	q.filters = append(q.filters, condition+bind(len(q.args)))
}

func (q auditQuery) where() string {
	if len(q.filters) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(q.filters, " AND ")
}

func (q *auditQuery) filterTime(query url.Values) error {
	var from, to time.Time
	for _, bound := range []struct {
		key, condition string
		value          *time.Time
	}{{"from", "t.ts>=", &from}, {"to", "t.ts<", &to}} {
		if value := query.Get(bound.key); value != "" {
			when, err := time.Parse(time.RFC3339Nano, value)
			if err != nil || when.Year() < 1700 || when.Year() > 2250 {
				return errInvalid
			}
			*bound.value = when
			q.match(bound.condition, when.UnixNano())
		}
	}
	if !from.IsZero() && !to.IsZero() && !from.Before(to) {
		return errInvalid
	}
	return nil
}

func (q *auditQuery) filterAdmin(query url.Values) error {
	if appID := query.Get("app_id"); appID != "" {
		if !appIDPattern.MatchString(appID) {
			return errInvalid
		}
		q.match("a.app_id=", appID)
	}
	if id := query.Get("consumer_id"); id != "" {
		if !validUUID(id) {
			return errInvalid
		}
		q.match("t.consumer_id=", strings.ToLower(id))
	}
	return nil
}

func (s *Server) requestAudit(admin, detail bool) action {
	return func(w http.ResponseWriter, r *http.Request, u user) error {
		ctx := r.Context()
		query := r.URL.Query()
		var q auditQuery
		var p pagination
		if !detail {
			var err error
			p, err = pageParams(r)
			if err != nil {
				return err
			}
		}
		requestID := query.Get("request_id")
		recordID := query.Get("id")
		if detail && ((recordID == "" && requestID == "") || (recordID != "" && !validUUID(recordID))) {
			return errInvalid
		}
		if !admin {
			s.policyMu.Lock()
			defer s.policyMu.Unlock()
			u.Admin = false
			consumer, err := authorizedConsumer(r, s.db, u, false, true)
			if err != nil {
				return err
			}
			q.match("t.app_uuid=", consumer.AppUUID)
			q.match("t.consumer_id=", consumer.ID)
		} else if !detail {
			if err := q.filterAdmin(query); err != nil {
				return err
			}
		}
		if requestID != "" {
			q.match("("+feishuRequestID+")=", requestID)
		}
		const source = " FROM request_audit t JOIN apps a ON a.id=t.app_uuid"
		if detail {
			if recordID != "" {
				q.match("t.id=", strings.ToLower(recordID))
			}
			rows, err := records(ctx, s.db, "SELECT "+requestAuditData+source+q.where()+" LIMIT 2", q.args, scanAudit)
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
		if err := q.filterTime(query); err != nil {
			return err
		}
		fields := map[string]func(string) bool{
			"method": methodPattern.MatchString, "path_template": nil,
			"authorization": func(x string) bool { return amongst(x, "unauthenticated", "denied", "allowed") },
		}
		for field, validate := range fields {
			if value := query.Get(field); value != "" {
				if validate != nil && !validate(value) {
					return errInvalid
				}
				q.match("t.data->>'"+field+"'=", value)
			}
		}
		out, err := queryPage(ctx, s.db, requestAuditData, source+q.where(), "t.ts DESC,t.id DESC", q.args, p, scanAudit)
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
