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
			recordID, time.Now().UnixNano(), a.ID, nullString(id), jsonText(map[string]string{"id": recordID, "request_id": feishuID, "consumer_id": id}))
		if err != nil {
			t.Fatal(err)
		}
	}

	path := consumerPath + "/requests"
	assertOnlyFirst := func(path, token string) {
		t.Helper()
		result := call(t, g, "GET", path, token, "", 200)
		rows := result["data"].([]any)
		if result["total"] != float64(1) || len(rows) != 1 || rows[0].(map[string]any)["consumer_id"] != first {
			t.Fatalf("expected one record for %s, got %v", first, result)
		}
	}
	assertOnlyFirst(path+"?page=1&page_size=1", "maintainer")
	assertOnlyFirst(path+"?"+byFeishuID, "maintainer")
	assertOnlyFirst(path+"?consumer_id="+second, "developer")
	assertOnlyFirst(appPath+"/consumers/"+strings.ToUpper(first)+"/requests", "developer")
	call(t, g, "GET", path, "", "", 401)
	call(t, g, "GET", path, "admin", "", 403)
	call(t, g, "GET", appPath+"/consumers/"+second+"/requests", "developer", "", 403)
	call(t, g, "GET", api+"/apps/"+otherApp+"/consumers/"+first+"/requests", "maintainer", "", 404)
	call(t, g, "GET", appPath+"/consumers/invalid/requests", "maintainer", "", 400)
	call(t, g, "GET", appPath+"/requests", "maintainer", "", 404)
	assertOnlyFirst(api+"/admin/requests?app_id="+testApp+"&consumer_id="+first, "admin")

	detail := path + "/detail?" + byFeishuID + "&id=" + records[first]
	got := call(t, g, "GET", detail, "developer", "", 200)
	if got["id"] != records[first] || got["request_id"] != feishuID || got["consumer_id"] != first {
		t.Fatal("unexpected detail", got)
	}
	call(t, g, "GET", path+"/detail?"+byFeishuID, "developer", "", 200)
	call(t, g, "GET", detail+"&page=invalid", "developer", "", 200)
	call(t, g, "GET", path+"/detail?id="+records[first]+"&request_id=different", "developer", "", 404)
	call(t, g, "GET", detail, "", "", 401)
	call(t, g, "GET", detail, "admin", "", 403)
	call(t, g, "GET", path+"/detail", "maintainer", "", 400)
	call(t, g, "GET", path+"/detail?id=invalid", "maintainer", "", 400)
	call(t, g, "GET", path+"/detail?id="+records[second], "maintainer", "", 404)
	call(t, g, "GET", path+"/detail?id="+records[""], "maintainer", "", 404)
	adminDetail := api + "/admin/requests/"
	call(t, g, "GET", adminDetail+records[first], "maintainer", "", 403)
	call(t, g, "GET", adminDetail+url.PathEscape(feishuID), "admin", "", 400)
	call(t, g, "GET", adminDetail+newID(), "admin", "", 404)
	for consumer, id := range records {
		got = call(t, g, "GET", adminDetail+strings.ToUpper(id), "admin", "", 200)
		if got["id"] != id || got["request_id"] != feishuID || got["consumer_id"] != consumer {
			t.Fatal("administrator detail did not use the audit primary key", got)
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
		if got["id"] != id || got["audit_id"] != nil || got["upstream_request_id"] != nil {
			t.Fatal(got)
		}
		if tc.upstreamID == "" && detail[tc.field] != nil || tc.upstreamID != "" && detail[tc.field] != tc.upstreamID {
			t.Fatal("unexpected Feishu identifier", detail)
		}
		var unchanged bool
		if err := g.db.QueryRowContext(t.Context(), "SELECT data=$1 FROM "+tc.table+" WHERE id=$2", jsonText(payload), id).Scan(&unchanged); err != nil || !unchanged {
			t.Fatal("stored audit changed", err)
		}
	}
}
