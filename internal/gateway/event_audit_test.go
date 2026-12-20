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
	privateRow := add(a, eventID, delivery, second, "delivery", "written")
	add(a, eventID, delivery, first, "consumer_reply", "accepted")
	add(a, eventID, delivery, first, "upstream_ack", "written")
	retry := newID()
	add(a, eventID, retry, "", "received", "received")
	add(a, eventID, retry, first, "delivery", "skipped")
	add(a, eventID, retry, "", "upstream_ack", "written")
	privateRetry := newID()
	add(a, eventID, privateRetry, "", "received", "received")
	add(a, eventID, privateRetry, second, "delivery", "written")
	add(other, eventID, newID(), "", "received", "received")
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
	page = call(t, g, "GET", path+"?"+filter+"&delivery_id="+delivery+"&stage=consumer_reply", "maintainer", "", 200)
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
			if row.(map[string]any)["stage"] != stages[i] {
				t.Fatalf("steps out of order: %v", rows)
			}
		}
	}
	userDetail := call(t, g, "GET", path+"/detail?"+filter, "maintainer", "", 200)
	if len(userDetail["deliveries"].([]any)) != 2 {
		t.Fatal("a consumer received another consumer's retry", userDetail)
	}
	assertStages(steps(userDetail, 0), "received", "delivery", "consumer_reply", "upstream_ack")
	if steps(userDetail, 0)[1].(map[string]any)["id"] != firstRow {
		t.Fatal("consumer timeline has a different consumer's audit", userDetail)
	}
	assertStages(steps(userDetail, 1), "received", "delivery", "upstream_ack")
	assertStages(steps(call(t, g, "GET", path+"/detail?id="+unnamedRow, "maintainer", "", 200), 0), "received", "delivery")
	call(t, g, "GET", path+"/detail?id="+privateRow, "maintainer", "", 404)
	call(t, g, "GET", path+"/detail?"+filter, "admin", "", 403)

	adminPath := api + "/admin/events"
	page = call(t, g, "GET", adminPath+"?"+filter, "admin", "", 200)
	if page["total"] != float64(2) {
		t.Fatal("different apps must not be merged", page)
	}
	call(t, g, "GET", adminPath+"/detail?"+filter, "admin", "", 409)
	adminDetail := call(t, g, "GET", adminPath+"/detail?"+filter+"&app_id="+testApp+"&consumer_id="+first, "admin", "", 200)
	if len(adminDetail["deliveries"].([]any)) != 3 {
		t.Fatal("admin timeline should expand all deliveries", adminDetail)
	}
	rows := steps(adminDetail, 0)
	assertStages(rows, "received", "delivery", "delivery", "consumer_reply", "upstream_ack")
	if rows[1].(map[string]any)["consumer_name"] != "first" || rows[2].(map[string]any)["consumer_name"] != "second" {
		t.Fatal("admin timeline should identify consumers", adminDetail)
	}
}
