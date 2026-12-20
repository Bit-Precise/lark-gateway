package gateway

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestConsumerRequestAuditPath(t *testing.T) {
	g := startTest(t, http.NotFoundHandler())
	register(t, g, "disabled")
	maintainer := call(t, g, "GET", api+"/me", "maintainer", "", 200)["user_id"].(string)
	developer := call(t, g, "GET", api+"/me", "developer", "", 200)["user_id"].(string)
	first, _ := addConsumer(t, g, `{"consumer_name":"first","event_types":[],"scopes":[],"maintainer_user_ids":["`+maintainer+`"]}`, 201)
	second, _ := addConsumer(t, g, `{"consumer_name":"second","event_types":[],"scopes":[],"maintainer_user_ids":["`+maintainer+`"]}`, 201)
	appPath := api + "/apps/" + testApp
	consumerPath := appPath + "/consumers/" + first
	adminApp := api + "/admin/apps/" + testApp
	call(t, g, "POST", adminApp+"/consumers/"+first+"/members", "admin", `{"user_id":"`+developer+`","role":"developer"}`, 201)
	const otherApp = "cli_fedcba9876543210"
	call(t, g, "POST", api+"/admin/apps", "admin", `{"app_id":"`+otherApp+`","upstream_app_secret":"test-secret","status":"disabled"}`, 201)
	a, err := lookupApp(t.Context(), g.db, testApp)
	if err != nil {
		t.Fatal(err)
	}
	records := map[string]string{}
	const feishuID = "Feishu.Mixed/123+456"
	byFeishuID := "request_id=" + url.QueryEscape(feishuID)
	for _, id := range []string{first, second, ""} {
		recordID := newID()
		records[id] = recordID
		_, err := g.db.ExecContext(t.Context(), "INSERT INTO request_audit(id,ts,app_uuid,consumer_id,data) VALUES($1,$2,$3,$4,$5)",
			recordID, time.Now().UnixNano(), a.ID, nullString(id), jsonText(map[string]any{
				"id": recordID, "request_id": feishuID, "consumer_id": id, "authorization": "allowed", "duration_ms": 46,
			}))
		if err != nil {
			t.Fatal(err)
		}
	}
	legacyID := newID()
	if _, err := g.db.ExecContext(t.Context(), "INSERT INTO request_audit(id,ts,app_uuid,consumer_id,data) VALUES($1,$2,$3,$4,$5)",
		legacyID, time.Now().UnixNano(), a.ID, first, jsonText(map[string]string{"id": legacyID, "status": "rejected", "authorization": "unauthenticated", "reason_code": "token_inactive"})); err != nil {
		t.Fatal(err)
	}

	path := consumerPath + "/requests"
	assertOnlyFirst := func(path, token string) {
		t.Helper()
		result := call(t, g, "GET", path, token, "", 200)
		rows := result["data"].([]any)
		if result["total"] != float64(1) || len(rows) != 1 {
			t.Fatalf("expected one record for %s, got %v", first, result)
		}
		row := rows[0].(map[string]any)
		if row["id"] != records[first] || row["consumer_id"] != first || row["authorization"] != nil {
			t.Fatalf("unexpected request audit row: %v", row)
		}
		if row["duration"] != float64(46) || row["duration_ms"] != nil {
			t.Fatalf("unexpected request audit duration: %v", row)
		}
	}
	assertOnlyFirst(path+"?page=1&page_size=1", "maintainer")
	assertOnlyFirst(path+"?"+byFeishuID, "maintainer")
	assertOnlyFirst(path+"?from=1699-12-31t23:59:59z&to=9999-12-31t23:59:59z", "maintainer")
	for _, filter := range []string{"to=1600-01-01T00:00:00Z", "from=3000-01-01T00:00:00Z"} {
		if got := call(t, g, "GET", path+"?"+filter, "maintainer", "", 200); got["total"] != float64(0) {
			t.Fatal("out-of-range filter matched stored rows", got)
		}
	}
	call(t, g, "GET", path+"?from=", "maintainer", "", 400)
	call(t, g, "GET", path+"?from=2026-01-01T00:00:00Z&to=0001-01-01T00:00:00Z", "maintainer", "", 400)
	assertOnlyFirst(path+"?consumer_id="+second, "developer")
	assertOnlyFirst(appPath+"/consumers/"+strings.ToUpper(first)+"/requests", "developer")
	call(t, g, "GET", path, "", "", 401)
	call(t, g, "GET", path, "admin", "", 403)
	call(t, g, "GET", appPath+"/consumers/"+second+"/requests", "developer", "", 403)
	call(t, g, "GET", api+"/apps/"+otherApp+"/consumers/"+first+"/requests", "maintainer", "", 404)
	call(t, g, "GET", appPath+"/consumers/invalid/requests", "maintainer", "", 400)
	call(t, g, "GET", appPath+"/requests", "maintainer", "", 404)
	assertOnlyFirst(api+"/admin/requests?app_id="+testApp+"&consumer_id="+first, "admin")

	detail := path + "/" + records[first]
	got := call(t, g, "GET", detail, "developer", "", 200)
	if got["id"] != records[first] || got["request_id"] != feishuID || got["consumer_id"] != first || got["authorization"] != nil {
		t.Fatal("unexpected detail", got)
	}
	withQuery := call(t, g, "GET", detail+"?id="+records[second]+"&request_id=different&page=invalid", "developer", "", 200)
	if withQuery["id"] != records[first] {
		t.Fatal("query parameters changed the consumer request detail", withQuery)
	}
	call(t, g, "GET", detail, "", "", 401)
	call(t, g, "GET", detail, "admin", "", 403)
	call(t, g, "GET", path+"/detail?id="+records[first], "maintainer", "", 400)
	call(t, g, "GET", path+"/"+url.PathEscape(feishuID), "maintainer", "", 400)
	call(t, g, "GET", path+"/"+records[second], "maintainer", "", 404)
	call(t, g, "GET", path+"/"+records[""], "maintainer", "", 404)
	call(t, g, "GET", path+"/"+legacyID, "maintainer", "", 404)
	adminDetail := api + "/admin/requests/"
	call(t, g, "GET", adminDetail+records[first], "maintainer", "", 403)
	call(t, g, "GET", adminDetail+url.PathEscape(feishuID), "admin", "", 400)
	call(t, g, "GET", adminDetail+newID(), "admin", "", 404)
	call(t, g, "GET", adminDetail+legacyID, "admin", "", 404)
	for consumer, id := range records {
		got = call(t, g, "GET", adminDetail+strings.ToUpper(id), "admin", "", 200)
		if got["id"] != id || got["request_id"] != feishuID || got["consumer_id"] != consumer || got["authorization"] != nil {
			t.Fatal("administrator detail did not use the audit primary key", got)
		}
		if got["duration"] != float64(46) || got["duration_ms"] != nil {
			t.Fatal("administrator detail did not expose the historical duration", got)
		}
	}
	got = call(t, g, "GET", adminDetail+records[first]+"?id="+records[second]+"&request_id=different", "admin", "", 200)
	if got["id"] != records[first] {
		t.Fatal("query parameters changed the administrator detail", got)
	}
	call(t, g, "DELETE", adminApp+"/consumers/"+first+"/members/"+developer, "admin", "", 204)
	call(t, g, "DELETE", adminApp+"/consumers/"+second, "admin", "", 204)
	call(t, g, "DELETE", adminApp+"/consumers/"+first, "admin", "", 204)
	call(t, g, "DELETE", adminApp, "admin", "", 204)
	result := call(t, g, "GET", path, "maintainer", "", 200)
	if result["total"] != float64(1) {
		t.Fatal("soft deletion changed historical audit visibility", result)
	}
	call(t, g, "GET", path, "developer", "", 403)
	call(t, g, "GET", detail, "maintainer", "", 200)
	call(t, g, "GET", detail, "developer", "", 403)
}

func TestAuditReadsExistingRecordsWithoutRewriting(t *testing.T) {
	g := startTest(t, http.NotFoundHandler())
	register(t, g, "disabled")
	a, err := lookupApp(t.Context(), g.db, testApp)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, table, legacyID, upstreamField, field, upstreamID string }{
		{"/events", "event_audit", "audit_id", "event_id", "event_id", "Feishu-Event"},
		{"/requests", "request_audit", "request_id", "upstream_request_id", "request_id", "Feishu-Request"},
		{"/requests", "request_audit", "request_id", "upstream_request_id", "request_id", ""},
	} {
		id := newID()
		payload := map[string]string{tc.legacyID: id}
		if tc.upstreamID != "" {
			payload[tc.upstreamField] = tc.upstreamID
		}
		if tc.path == "/requests" {
			payload["authorization"] = "allowed"
			payload["status"] = "completed"
			if tc.upstreamID == "" {
				payload["authorization"] = "denied"
				payload["status"] = "rejected"
				payload["reason_code"] = "scope_denied"
			}
		}
		if _, err := g.db.ExecContext(t.Context(), "INSERT INTO "+tc.table+"(id,ts,app_uuid,data) VALUES($1,$2,$3,$4)",
			id, time.Now().UnixNano(), a.ID, jsonText(payload)); err != nil {
			t.Fatal(err)
		}
		auditID := id
		if tc.path == "/events" && tc.upstreamID != "" {
			auditID = tc.upstreamID
		}
		detail := call(t, g, "GET", api+"/admin"+tc.path+"/"+url.PathEscape(auditID), "admin", "", 200)
		got := detail
		if tc.path == "/events" {
			got = got["deliveries"].([]any)[0].(map[string]any)["steps"].([]any)[0].(map[string]any)
		}
		if got["id"] != id || got["audit_id"] != nil || got["upstream_request_id"] != nil || got["authorization"] != nil {
			t.Fatal(got)
		}
		if tc.upstreamID == "" && detail[tc.field] != nil || tc.upstreamID != "" && detail[tc.field] != tc.upstreamID {
			t.Fatal("unexpected Feishu identifier", detail)
		}
		if tc.path == "/requests" && tc.upstreamID == "" && (got["status"] != "rejected" || got["reason_code"] != "scope_denied") {
			t.Fatal("historical authorization denial lost its outcome", got)
		}
		var unchanged bool
		if err := g.db.QueryRowContext(t.Context(), "SELECT data=$1 FROM "+tc.table+" WHERE id=$2", jsonText(payload), id).Scan(&unchanged); err != nil || !unchanged {
			t.Fatal("stored audit changed", err)
		}
	}
}
