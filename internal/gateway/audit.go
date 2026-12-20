package gateway

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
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

const requestAuditSource = " FROM request_audit t JOIN apps a ON a.id=t.app_uuid"

type auditQuery struct {
	filters []string
	args    []any
}

func (q *auditQuery) match(condition string, value any) {
	q.args = append(q.args, value)
	q.filters = append(q.filters, condition+bind(len(q.args)))
}

func (q *auditQuery) matchAuditResource(feishuID, value string) {
	q.match("COALESCE(NULLIF(("+feishuID+"),''),t.id)=", value)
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

func (s *Server) adminRequestAuditDetail(w http.ResponseWriter, r *http.Request, _ user) error {
	id := r.PathValue("requestId")
	if !validUUID(id) {
		return errInvalid
	}
	record, err := scanAudit(s.db.QueryRowContext(r.Context(),
		"SELECT "+requestAuditData+requestAuditSource+" WHERE t.id=$1", strings.ToLower(id)))
	if err != nil {
		return err
	}
	noCache(w)
	writeJSON(w, 200, record)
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
		} else {
			if err := q.filterAdmin(query); err != nil {
				return err
			}
		}
		if requestID != "" {
			q.match("("+feishuRequestID+")=", requestID)
		}
		if detail {
			if recordID != "" {
				q.match("t.id=", strings.ToLower(recordID))
			}
			rows, err := records(ctx, s.db, "SELECT "+requestAuditData+requestAuditSource+q.where()+" LIMIT 2", q.args, scanAudit)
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
		out, err := queryPage(ctx, s.db, requestAuditData, requestAuditSource+q.where(), "t.ts DESC,t.id DESC", q.args, p, scanAudit)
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

const (
	auditUpRX   = "up_rx"
	auditDownTX = "down_tx"
	auditDownRX = "down_rx"
	auditUpTX   = "up_tx"
)

const auditTransmitted = "transmitted"

type eventAuditEntry struct {
	event                                   auditEvent
	consumer, stage, result, reason, source string
	code                                    int
	raw                                     []byte
	botID                                   string
	redactedFields                          []string
}

// Use a byte budget so a burst of large events cannot fill the metadata queue
// with gigabytes of payloads or block WebSocket delivery and ACK processing.
const eventAuditRawByteBudget = 32 << 20

func (s *Server) queueEvent(ev auditEvent, consumer, stage, result, reason, source string, code int) {
	s.enqueueEventAudit(eventAuditEntry{event: ev, consumer: consumer, stage: stage, result: result, reason: reason, source: source, code: code})
}

func (s *Server) queueReceivedEvent(ev auditEvent, payload []byte, botID string) {
	entry := eventAuditEntry{event: ev, stage: auditUpRX, result: "received", botID: botID}
	if utf8.Valid(payload) {
		size := int64(len(payload))
		if s.eventRawBytes.Add(size) <= eventAuditRawByteBudget {
			entry.raw = payload
		} else {
			s.eventRawBytes.Add(-size)
			slog.Warn("event audit payload queue full", "delivery_id", ev.id)
		}
	}
	s.enqueueEventAudit(entry)
}

func (s *Server) enqueueEventAudit(entry eventAuditEntry) {
	select {
	case s.eventAudit <- entry:
	default:
		s.eventRawBytes.Add(-int64(len(entry.raw)))
		slog.Error("event audit queue full", "delivery_id", entry.event.id)
	}
}

func (s *Server) writeEventAudit() {
	for entry := range s.eventAudit {
		s.eventRecord(entry)
		s.eventRawBytes.Add(-int64(len(entry.raw)))
	}
}

func (s *Server) eventRecord(entry eventAuditEntry) {
	ev := entry.event
	recordID := newID()
	now := time.Now().UTC()
	data := map[string]any{"id": recordID, "occurred_at": now, "app_id": ev.app.AppID, "stage": entry.stage, "result": entry.result}
	for key, value := range map[string]string{
		"consumer_id": entry.consumer, "delivery_id": ev.id, "event_type": ev.eventType, "event_id": ev.eventID,
		"transport_message_id": ev.messageID, "trace_id": ev.traceID, "reason_code": entry.reason, "ack_source": entry.source,
	} {
		if value != "" {
			data[key] = value
		}
	}
	if entry.code != 0 {
		data["ack_code"] = entry.code
	}
	if len(entry.redactedFields) > 0 {
		data["redacted_fields"] = entry.redactedFields
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Older gateways return the event_audit JSON unchanged. Keep raw payloads
	// out of that object so a rollback cannot expose them through its API.
	if _, err := s.db.ExecContext(ctx, `WITH audit AS (
	 INSERT INTO event_audit(id,ts,app_uuid,consumer_id,data) VALUES($1,$2,$3,$4,$5) RETURNING id
	) INSERT INTO event_audit_payloads(audit_id,payload,bot_open_id)
	 SELECT id,$6,$7 FROM audit WHERE $6::text IS NOT NULL`,
		recordID, now.UnixNano(), ev.app.ID, nullString(entry.consumer), jsonText(data), nullString(string(entry.raw)), entry.botID); err != nil {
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
		s.db.ExecContext(s.ctx, "DELETE FROM browser_sessions WHERE expires<=$1", time.Now().Unix())
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
