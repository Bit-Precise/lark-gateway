package gateway

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

const eventAuditSource = " FROM event_audit t JOIN apps a ON a.id=t.app_uuid"

// Feishu can retry an event. Keep those deliveries in one group. Older
// records without a Feishu ID are grouped by delivery when available.
const eventAuditKey = `COALESCE('event:' || NULLIF(t.data->>'event_id',''),
 'delivery:' || NULLIF(t.data->>'delivery_id',''), 'record:' || t.id)`

const eventAuditStage = `(CASE t.data->>'stage'
 WHEN 'received' THEN '` + auditUpRX + `'
 WHEN 'delivery' THEN '` + auditDownTX + `'
 WHEN 'consumer_reply' THEN '` + auditDownRX + `'
 WHEN 'upstream_ack' THEN '` + auditUpTX + `'
 WHEN 'reply_copy' THEN '` + auditDownTX + `'
 ELSE t.data->>'stage' END)`

const eventAuditResult = `(CASE t.data->>'result' WHEN 'written' THEN '` + auditTransmitted + `'
 ELSE t.data->>'result' END)`

// Member access to the original payload requires a successful unredacted event write.
const eventAuditOriginalDelivered = `COALESCE((t.data->>'stage' IN ('delivery','` + auditDownTX + `'))
 AND NOT (t.data ? 'ack_code') AND ` + eventAuditResult + `='` + auditTransmitted + `'
 AND COALESCE(t.data->>'reason_code','') <> '` + reasonFieldsRedacted + `',false)`

type eventAuditSummary struct {
	ID            string    `json:"id"`
	AppID         string    `json:"app_id"`
	EventID       string    `json:"event_id,omitempty"`
	EventType     string    `json:"event_type,omitempty"`
	LastSeenAt    time.Time `json:"last_seen_at"`
	DeliveryCount int       `json:"delivery_count"`
}

func scanEventAuditSummary(row scanner) (eventAuditSummary, error) {
	var summary eventAuditSummary
	var ts int64
	err := row.Scan(&summary.ID, &summary.AppID, &summary.EventID, &summary.EventType, &ts, &summary.DeliveryCount)
	summary.LastSeenAt = time.Unix(0, ts).UTC()
	return summary, err
}

func (s *Server) eventAuditHandler(admin, detail bool) action {
	return func(w http.ResponseWriter, r *http.Request, u user) error {
		var q auditQuery
		var consumer *consumerView
		if admin {
			if err := q.filterAdmin(r.URL.Query()); err != nil {
				return err
			}
		} else {
			s.policyMu.Lock()
			defer s.policyMu.Unlock()
			u.Admin = false
			current, err := authorizedConsumer(r, s.db, u, false, true)
			if err != nil {
				return err
			}
			q.match("t.app_uuid=", current.AppUUID)
			q.match("t.consumer_id=", current.ID)
			consumer = &current
		}
		eventID := r.URL.Query().Get("event_id")
		if admin && detail {
			eventID = r.PathValue("eventId")
			q.matchAuditResource("t.data->>'event_id'", eventID)
		} else if eventID != "" {
			q.match("t.data->>'event_id'=", eventID)
		}
		if detail {
			return s.eventAuditDetail(w, r, q, consumer, eventID)
		}
		return s.listEventAudit(w, r, q)
	}
}

func (s *Server) listEventAudit(w http.ResponseWriter, r *http.Request, q auditQuery) error {
	p, err := pageParams(r)
	if err != nil {
		return err
	}
	query := r.URL.Query()
	if err := q.filterTime(query); err != nil {
		return err
	}
	if kind := query.Get("event_type"); kind != "" {
		if !eventPattern.MatchString(kind) {
			return errInvalid
		}
		q.match("t.data->>'event_type'=", kind)
	}
	if delivery := query.Get("delivery_id"); delivery != "" {
		q.match("t.data->>'delivery_id'=", delivery)
	}
	if stage := query.Get("stage"); stage != "" {
		if !amongst(stage, auditUpRX, auditDownTX, auditDownRX, auditUpTX) {
			return errInvalid
		}
		q.match(eventAuditStage+"=", stage)
	}
	const fields = `id,app_id,event_id,event_type,last_seen,delivery_count`
	source := `FROM (SELECT min(t.id) AS id, a.app_id,
 COALESCE(max(t.data->>'event_id'),'') AS event_id,
 COALESCE(max(t.data->>'event_type'),'') AS event_type,
 max(t.ts) AS last_seen,
 count(DISTINCT COALESCE('delivery:' || NULLIF(t.data->>'delivery_id',''), 'record:' || t.id)) AS delivery_count` +
		eventAuditSource + q.where() + " GROUP BY t.app_uuid,a.app_id," + eventAuditKey + ") grouped"
	out, err := queryPage(r.Context(), s.db, fields, source, "last_seen DESC,id DESC", q.args, p, scanEventAuditSummary)
	if err != nil {
		return err
	}
	noCache(w)
	writeJSON(w, 200, out)
	return nil
}

type eventAuditGroup struct {
	appUUID, key string
}

type eventAuditStep struct {
	json.RawMessage
	ID, DeliveryID, AppID, EventID, EventType string
	BotID, RawEvent                           string
	OriginalDelivered                         bool
}

type eventAuditDelivery struct {
	DeliveryID string            `json:"delivery_id,omitempty"`
	RawEvent   string            `json:"raw_event,omitempty"`
	Steps      []json.RawMessage `json:"steps"`
}

func (s *Server) eventAuditDetail(w http.ResponseWriter, r *http.Request, q auditQuery, consumer *consumerView, eventID string) error {
	ctx := r.Context()
	query := r.URL.Query()
	id := query.Get("id")
	if (id == "" && eventID == "") || (id != "" && !validUUID(id)) {
		return errInvalid
	}
	if id != "" {
		q.match("t.id=", strings.ToLower(id))
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	groups, err := records(ctx, tx, "SELECT DISTINCT t.app_uuid,"+eventAuditKey+eventAuditSource+q.where()+" LIMIT 2", q.args,
		func(row scanner) (eventAuditGroup, error) {
			var group eventAuditGroup
			err := row.Scan(&group.appUUID, &group.key)
			return group, err
		})
	if err != nil {
		return err
	}
	if len(groups) == 0 {
		return errNotFound
	}
	if len(groups) > 1 {
		return problem(409, "ambiguous_audit_id", "multiple applications match the Feishu event ID; specify app_id or id")
	}
	group := groups[0]
	args := []any{group.appUUID, group.key}
	filter := " WHERE t.app_uuid=$1 AND " + eventAuditKey + "=$2"
	if consumer != nil {
		// App-level records are visible only for a delivery already visible
		// to this consumer. Other consumers' rows stay outside its scope.
		filter += ` AND (t.consumer_id=$3 OR (t.consumer_id IS NULL
 AND ` + eventAuditStage + ` IN ('` + auditUpRX + `','` + auditUpTX + `')
 AND EXISTS (SELECT 1 FROM event_audit visible WHERE visible.app_uuid=t.app_uuid
  AND visible.consumer_id=$3 AND visible.data->>'delivery_id'=NULLIF(t.data->>'delivery_id',''))))`
		args = append(args, consumer.ID)
	}
	fields := "((" + eventAuditData + `) - ARRAY['app_id','delivery_id','event_id','event_type','trimmed_keys','redacted_fields']) ||
 jsonb_strip_nulls(jsonb_build_object(
  'consumer_name',c.name,'stage',` + eventAuditStage + `,'result',` + eventAuditResult + `,
  'redacted_fields',COALESCE(NULLIF(t.data->'redacted_fields','null'::jsonb),t.data->'trimmed_keys')
 )),
 t.id,COALESCE(t.data->>'delivery_id',''),a.app_id,COALESCE(t.data->>'event_id',''),COALESCE(t.data->>'event_type',''),
 COALESCE(p.bot_open_id,''),COALESCE(p.payload,''),
 ` + eventAuditOriginalDelivered
	const joins = " LEFT JOIN consumers c ON c.id=t.consumer_id AND c.app_uuid=t.app_uuid" +
		" LEFT JOIN event_audit_payloads p ON p.audit_id=t.id AND t.consumer_id IS NULL AND " + eventAuditStage + "='" + auditUpRX + "'"
	steps, err := records(ctx, tx, "SELECT "+fields+eventAuditSource+joins+filter+" ORDER BY t.ts,t.id", args,
		func(row scanner) (eventAuditStep, error) {
			var step eventAuditStep
			err := row.Scan(&step.RawMessage, &step.ID, &step.DeliveryID, &step.AppID, &step.EventID, &step.EventType,
				&step.BotID, &step.RawEvent, &step.OriginalDelivered)
			return step, err
		})
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if len(steps) == 0 {
		return errNotFound
	}
	deliveries := []eventAuditDelivery{}
	positions := map[string]int{}
	delivered := map[string]bool{}
	if consumer != nil {
		for _, step := range steps {
			if step.OriginalDelivered && step.DeliveryID != "" {
				delivered[step.DeliveryID] = true
			}
		}
	}
	for _, step := range steps {
		key := "delivery:" + step.DeliveryID
		if step.DeliveryID == "" {
			key = "record:" + step.ID
		}
		position, exists := positions[key]
		if !exists {
			position = len(deliveries)
			positions[key] = position
			deliveries = append(deliveries, eventAuditDelivery{DeliveryID: step.DeliveryID})
		}
		delivery := &deliveries[position]
		delivery.Steps = append(delivery.Steps, step.RawMessage)
		if step.RawEvent != "" && (consumer == nil || (delivered[step.DeliveryID] && auditPayloadAllowed(*consumer, step))) {
			delivery.RawEvent = step.RawEvent
		}
	}
	first := steps[0]
	noCache(w)
	writeJSON(w, 200, struct {
		AppID      string               `json:"app_id"`
		EventID    string               `json:"event_id,omitempty"`
		EventType  string               `json:"event_type,omitempty"`
		Deliveries []eventAuditDelivery `json:"deliveries"`
	}{first.AppID, first.EventID, first.EventType, deliveries})
	return nil
}

func auditPayloadAllowed(consumer consumerView, step eventAuditStep) bool {
	rule, supported := eventScopeRules[step.EventType]
	if !supported || !subscribed(consumer, step.EventType) {
		return false
	}
	envelope, err := decodeEventEnvelope([]byte(step.RawEvent))
	return err == nil && eventAllowed(consumer, rule, objectField(envelope, "event"), step.BotID) &&
		allowFields(consumer.Scopes, envelope, rule, "$", 0)
}
