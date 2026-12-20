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
		var consumerID string
		if admin {
			if err := q.filterAdmin(r.URL.Query()); err != nil {
				return err
			}
		} else {
			s.policyMu.Lock()
			defer s.policyMu.Unlock()
			u.Admin = false
			consumer, err := authorizedConsumer(r, s.db, u, false, true)
			if err != nil {
				return err
			}
			q.match("t.app_uuid=", consumer.AppUUID)
			q.match("t.consumer_id=", consumer.ID)
			consumerID = consumer.ID
		}
		if eventID := r.URL.Query().Get("event_id"); eventID != "" {
			q.match("t.data->>'event_id'=", eventID)
		}
		if detail {
			return s.eventAuditDetail(w, r, q, consumerID)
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
		if !amongst(stage, "received", "delivery", "consumer_reply", "upstream_ack", "reply_copy") {
			return errInvalid
		}
		q.match("t.data->>'stage'=", stage)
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
	ID         string
	DeliveryID string
	AppID      string
	EventID    string
	EventType  string
}

type eventAuditDelivery struct {
	DeliveryID string            `json:"delivery_id,omitempty"`
	Steps      []json.RawMessage `json:"steps"`
}

func (s *Server) eventAuditDetail(w http.ResponseWriter, r *http.Request, q auditQuery, consumerID string) error {
	ctx := r.Context()
	query := r.URL.Query()
	id := query.Get("id")
	if (id == "" && query.Get("event_id") == "") || (id != "" && !validUUID(id)) {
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
	if consumerID != "" {
		// App-level records are visible only for a delivery already visible
		// to this consumer. Other consumers' rows stay outside its scope.
		filter += ` AND (t.consumer_id=$3 OR (t.consumer_id IS NULL
 AND t.data->>'stage' IN ('received','upstream_ack')
 AND EXISTS (SELECT 1 FROM event_audit visible WHERE visible.app_uuid=t.app_uuid
  AND visible.consumer_id=$3 AND visible.data->>'delivery_id'=NULLIF(t.data->>'delivery_id',''))))`
		args = append(args, consumerID)
	}
	fields := "(" + eventAuditData + `) || jsonb_strip_nulls(jsonb_build_object('consumer_name',c.name)),
 t.id,COALESCE(t.data->>'delivery_id',''),a.app_id,COALESCE(t.data->>'event_id',''),COALESCE(t.data->>'event_type','')`
	steps, err := records(ctx, tx, "SELECT "+fields+eventAuditSource+" LEFT JOIN consumers c ON c.id=t.consumer_id AND c.app_uuid=t.app_uuid"+filter+" ORDER BY t.ts,t.id", args,
		func(row scanner) (eventAuditStep, error) {
			var step eventAuditStep
			err := row.Scan(&step.RawMessage, &step.ID, &step.DeliveryID, &step.AppID, &step.EventID, &step.EventType)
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
		deliveries[position].Steps = append(deliveries[position].Steps, step.RawMessage)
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
