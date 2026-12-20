package gateway

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestEventAuditGroupsAndScopesTimeline(t *testing.T) {
	g := startTest(t, http.NotFoundHandler())
	register(t, g, "disabled")
	maintainer := call(t, g, "GET", api+"/me", "maintainer", "", 200)["user_id"].(string)
	first, _ := addConsumer(t, g, `{"consumer_name":"first","event_types":[],"scopes":[],"maintainer_user_ids":["`+maintainer+`"]}`, 201)
	second, _ := addConsumer(t, g, `{"consumer_name":"second","event_types":[],"scopes":[]}`, 201)
	const otherApp = "cli_fedcba9876543210"
	call(t, g, "POST", api+"/admin/apps", "admin", `{"app_id":"`+otherApp+`","upstream_app_secret":"test-secret","status":"disabled"}`, 201)
	findApp := func(appID string) appRow {
		t.Helper()
		a, err := lookupApp(t.Context(), g.db, appID)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a, other := findApp(testApp), findApp(otherApp)
	stamp := time.Now().UTC()
	add := func(app appRow, event, delivery, consumer, stage, result string) string {
		t.Helper()
		id := newID()
		stamp = stamp.Add(time.Millisecond)
		data := map[string]any{"id": id, "app_id": app.AppID, "occurred_at": stamp, "event_type": "im.message.receive_v1", "stage": stage, "result": result}
		if stage == "reply_copy" {
			data["ack_code"] = 200
		}
		for key, value := range map[string]string{"event_id": event, "delivery_id": delivery, "consumer_id": consumer} {
			if value != "" {
				data[key] = value
			}
		}
		if _, err := g.db.ExecContext(t.Context(), "INSERT INTO event_audit(id,ts,app_uuid,consumer_id,data) VALUES($1,$2,$3,$4,$5)",
			id, stamp.UnixNano(), app.ID, nullString(consumer), jsonText(data)); err != nil {
			t.Fatal(err)
		}
		return id
	}
	const eventID = "Feishu.Mixed/123+456"
	delivery := newID()
	add(a, eventID, delivery, "", "received", "received")
	firstRow := add(a, eventID, delivery, first, "delivery", "written")
	const legacyFields = `["$.event.message.user_agent","$.event.sender.sender_id.user_id"]`
	if _, err := g.db.ExecContext(t.Context(), `UPDATE event_audit SET data = data || jsonb_build_object('trimmed_keys',$1::jsonb) WHERE id=$2`, legacyFields, firstRow); err != nil {
		t.Fatal(err)
	}
	add(a, eventID, delivery, second, "delivery", "written")
	add(a, eventID, delivery, first, "consumer_reply", "accepted")
	add(a, eventID, delivery, first, "upstream_ack", "written")
	copyID := add(a, eventID, delivery, second, "reply_copy", "written")
	copyTime := stamp.Format(time.RFC3339Nano)
	retry := newID()
	add(a, eventID, retry, "", "received", "received")
	add(a, eventID, retry, first, "delivery", "skipped")
	add(a, eventID, retry, "", "upstream_ack", "written")
	privateRetry := newID()
	add(a, eventID, privateRetry, "", "received", "received")
	add(a, eventID, privateRetry, second, "delivery", "written")
	const privateEventID = "private-event"
	add(a, privateEventID, newID(), second, "delivery", "written")
	unnamed := newID()
	add(a, "", unnamed, "", "received", "received")
	unnamedRow := add(a, "", unnamed, first, "delivery", "written")

	path := api + "/apps/" + testApp + "/consumers/" + first + "/events"
	filter := "event_id=" + url.QueryEscape(eventID)
	page := call(t, g, "GET", path+"?page_size=1", "maintainer", "", 200)
	if page["total"] != float64(2) || len(page["data"].([]any)) != 1 {
		t.Fatal("pagination must count event groups", page)
	}
	page = call(t, g, "GET", path+"?page=2&page_size=1", "maintainer", "", 200)
	row := page["data"].([]any)[0].(map[string]any)
	if row["event_id"] != eventID || row["delivery_count"] != float64(2) {
		t.Fatal("retries should share one list row", row)
	}
	page = call(t, g, "GET", path+"?"+filter+"&delivery_id="+delivery+"&stage=down_rx", "maintainer", "", 200)
	if page["total"] != float64(1) || page["data"].([]any)[0].(map[string]any)["delivery_count"] != float64(1) {
		t.Fatal("filters must apply before grouping", page)
	}

	steps := func(result map[string]any, index int) []any {
		return result["deliveries"].([]any)[index].(map[string]any)["steps"].([]any)
	}
	assertStages := func(rows []any, stages ...string) {
		t.Helper()
		if len(rows) != len(stages) {
			t.Fatalf("expected %v, got %v", stages, rows)
		}
		for i, row := range rows {
			step := row.(map[string]any)
			if step["stage"] != stages[i] {
				t.Fatalf("steps out of order: %v", rows)
			}
			for _, field := range []string{"app_id", "delivery_id", "event_id", "event_type"} {
				if _, exists := step[field]; exists {
					t.Errorf("step repeats parent field %s: %v", field, step)
				}
			}
		}
	}
	userResource := path + "/" + url.PathEscape(eventID)
	userDetail := call(t, g, "GET", userResource, "maintainer", "", 200)
	if userDetail["app_id"] != testApp || userDetail["event_id"] != eventID || userDetail["event_type"] != "im.message.receive_v1" {
		t.Fatal("missing event metadata", userDetail)
	}
	userDeliveries := userDetail["deliveries"].([]any)
	if len(userDeliveries) != 2 {
		t.Fatal("a consumer received another consumer's retry", userDetail)
	}
	if userDeliveries[0].(map[string]any)["delivery_id"] != delivery || userDeliveries[1].(map[string]any)["delivery_id"] != retry {
		t.Fatal("missing delivery metadata", userDeliveries)
	}
	assertStages(steps(userDetail, 0), "up_rx", "down_tx", "down_rx", "up_tx")
	firstDelivery := steps(userDetail, 0)[1].(map[string]any)
	if firstDelivery["id"] != firstRow {
		t.Fatal("consumer timeline has a different consumer's audit", userDetail)
	}
	if firstDelivery["result"] != "transmitted" {
		t.Fatal("consumer timeline did not normalize the legacy write result", firstDelivery)
	}
	if _, exists := firstDelivery["trimmed_keys"]; exists || jsonText(firstDelivery["redacted_fields"]) != legacyFields {
		t.Fatal("consumer timeline did not normalize the legacy redaction field", firstDelivery)
	}
	assertStages(steps(userDetail, 1), "up_rx", "down_tx", "up_tx")
	withUserQuery := call(t, g, "GET", userResource+"?id="+unnamedRow+"&event_id="+privateEventID, "maintainer", "", 200)
	if jsonText(withUserQuery) != jsonText(userDetail) {
		t.Fatal("query parameters changed the consumer event detail", withUserQuery)
	}
	call(t, g, "GET", path+"/"+unnamedRow, "maintainer", "", 404)
	call(t, g, "GET", path+"/"+privateEventID, "maintainer", "", 404)
	call(t, g, "GET", path+"/detail?"+filter, "maintainer", "", 404)
	call(t, g, "GET", userResource, "admin", "", 403)

	adminPath := api + "/admin/events"
	adminResource := adminPath + "/" + url.PathEscape(eventID)
	call(t, g, "GET", adminResource, "maintainer", "", 403)
	call(t, g, "GET", adminPath+"/"+unnamedRow+"?"+filter, "admin", "", 404)
	adminDetail := call(t, g, "GET", adminResource, "admin", "", 200)
	if len(adminDetail["deliveries"].([]any)) != 3 {
		t.Fatal("admin timeline should expand all deliveries", adminDetail)
	}
	withQuery := call(t, g, "GET", adminResource+"?app_id="+otherApp+"&consumer_id="+second+"&id="+unnamedRow+"&event_id=unknown", "admin", "", 200)
	if jsonText(withQuery) != jsonText(adminDetail) {
		t.Fatal("query parameters changed the administrator event detail", withQuery)
	}
	rows := steps(adminDetail, 0)
	assertStages(rows, "up_rx", "down_tx", "down_tx", "down_rx", "up_tx", "down_tx")
	if rows[1].(map[string]any)["consumer_name"] != "first" || rows[2].(map[string]any)["consumer_name"] != "second" {
		t.Fatal("admin timeline should identify consumers", adminDetail)
	}
	adminDelivery := rows[1].(map[string]any)
	if _, exists := adminDelivery["trimmed_keys"]; exists || jsonText(adminDelivery["redacted_fields"]) != legacyFields {
		t.Fatal("admin timeline did not normalize the legacy redaction field", adminDelivery)
	}
	otherDelivery := rows[2].(map[string]any)
	if _, exists := otherDelivery["redacted_fields"]; exists {
		t.Fatal("unredacted delivery disclosed redaction metadata", otherDelivery)
	}
	ackCopy := rows[5].(map[string]any)
	if ackCopy["ack_code"] != float64(200) || ackCopy["result"] != "transmitted" {
		t.Fatal("legacy ACK copy should keep the code and expose the current result", ackCopy)
	}
	page = call(t, g, "GET", adminPath+"?delivery_id="+delivery+"&stage=down_tx&from="+url.QueryEscape(copyTime), "admin", "", 200)
	if page["total"] != float64(1) || page["data"].([]any)[0].(map[string]any)["id"] != copyID {
		t.Fatal("down_tx filter must include legacy ACK copies", page)
	}
	add(other, eventID, newID(), "", "received", "received")
	page = call(t, g, "GET", adminPath+"?"+filter, "admin", "", 200)
	if page["total"] != float64(2) {
		t.Fatal("different apps must not be merged", page)
	}
	call(t, g, "GET", adminResource, "admin", "", 409)
	call(t, g, "GET", adminResource+"?app_id="+testApp+"&id="+firstRow, "admin", "", 409)
	call(t, g, "GET", userResource, "maintainer", "", 200)
}

func TestEventAuditRawEventAccess(t *testing.T) {
	g := startTest(t, http.NotFoundHandler())
	register(t, g, "disabled")
	maintainer := call(t, g, "GET", api+"/me", "maintainer", "", 200)["user_id"].(string)
	consumer, _ := addConsumer(t, g, `{"consumer_name":"observer","event_types":["im.message.receive_v1"],"scopes":["im:message.group_at_msg:readonly","contact:user.employee_id:readonly"],"maintainer_user_ids":["`+maintainer+`"]}`, 201)
	app, err := lookupApp(t.Context(), g.db, testApp)
	if err != nil {
		t.Fatal(err)
	}
	const (
		eventID = "audit-raw-event"
		botID   = "ou_gateway_bot"
		payload = `{"event": {"sender":{"sender_type":"user","sender_id":{"user_id":"u_test"}},
 "message":{"chat_type":"group","mentions":[{"id":{"open_id":"ou_gateway_bot"}}]},"large_integer":9007199254740993}}`
	)
	sent := auditEvent{app: app, id: newID(), eventID: eventID, eventType: messageReceiveEvent}
	legacySent := auditEvent{app: app, id: newID(), eventID: eventID, eventType: messageReceiveEvent}
	failed := auditEvent{app: app, id: newID(), eventID: eventID, eventType: messageReceiveEvent}
	redacted := auditEvent{app: app, id: newID(), eventID: eventID, eventType: messageReceiveEvent}
	for _, event := range []auditEvent{sent, legacySent, failed, redacted} {
		g.eventRecord(eventAuditEntry{event: event, stage: auditUpRX, result: "received", raw: []byte(payload), botID: botID})
	}
	g.eventRecord(eventAuditEntry{event: sent, consumer: consumer, stage: auditDownTX, result: "transmitted"})
	g.eventRecord(eventAuditEntry{event: legacySent, consumer: consumer, stage: auditDownTX, result: "written"})
	g.eventRecord(eventAuditEntry{event: failed, consumer: consumer, stage: auditDownTX, result: "failed", reason: "downstream_write"})
	g.eventRecord(eventAuditEntry{event: failed, consumer: consumer, stage: auditDownTX, result: "transmitted", code: 200})
	g.eventRecord(eventAuditEntry{event: redacted, consumer: consumer, stage: auditDownTX, result: "transmitted", reason: reasonFieldsRedacted})
	var stored string
	var hasInlinePayload bool
	if err := g.db.QueryRowContext(t.Context(), `SELECT p.payload,t.data ? 'raw_event' FROM event_audit t
	 JOIN event_audit_payloads p ON p.audit_id=t.id WHERE t.data->>'delivery_id'=$1`, sent.id).Scan(&stored, &hasInlinePayload); err != nil || stored != payload || hasInlinePayload {
		t.Fatalf("raw payload was not persisted verbatim: %v", err)
	}
	assertRaw := func(detail map[string]any, wantByDelivery map[string]string) {
		t.Helper()
		rows := detail["deliveries"].([]any)
		if len(rows) != 4 {
			t.Fatal("expected four deliveries", rows)
		}
		for _, record := range rows {
			delivery := record.(map[string]any)
			want, wantVisible := wantByDelivery[delivery["delivery_id"].(string)]
			if got, exists := delivery["raw_event"]; exists != wantVisible || (exists && got != want) {
				t.Fatalf("unexpected raw payload for delivery %v", delivery["delivery_id"])
			}
			for _, row := range delivery["steps"].([]any) {
				step := row.(map[string]any)
				if step["raw_event"] != nil || step["bot_open_id"] != nil {
					t.Fatal("internal data leaked into an audit step", step)
				}
			}
		}
	}
	userPath := api + "/apps/" + testApp + "/consumers/" + consumer + "/events/" + url.PathEscape(eventID)
	adminPath := api + "/admin/events/" + url.PathEscape(eventID)
	adminRaw := map[string]string{sent.id: payload, legacySent.id: payload, failed.id: payload, redacted.id: payload}
	assertRaw(call(t, g, "GET", adminPath, "admin", "", 200), adminRaw)
	assertRaw(call(t, g, "GET", userPath, "maintainer", "", 200), map[string]string{sent.id: payload, legacySent.id: payload})
	call(t, g, "GET", userPath, "other", "", 403)
	call(t, g, "PATCH", api+"/admin/apps/"+testApp+"/consumers/"+consumer, "admin", `{"scopes":["im:message.group_at_msg:readonly"]}`, 200)
	assertRaw(call(t, g, "GET", userPath, "maintainer", "", 200), nil)
	assertRaw(call(t, g, "GET", adminPath, "admin", "", 200), adminRaw)
	if _, err := g.db.ExecContext(t.Context(), `DELETE FROM event_audit WHERE data->>'event_id'=$1`, eventID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := g.db.QueryRowContext(t.Context(), "SELECT count(*) FROM event_audit_payloads").Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired audits must also remove payloads: count=%d, err=%v", count, err)
	}
}
