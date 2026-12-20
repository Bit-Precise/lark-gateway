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
	for _, id := range []string{first, second} {
		recordID := newID()
		records[id] = recordID
		_, err := g.db.ExecContext(t.Context(), "INSERT INTO request_audit(id,ts,app_uuid,consumer_id,data) VALUES($1,$2,$3,$4,$5)",
			recordID, time.Now().UnixNano(), a.ID, id, jsonText(map[string]any{
				"id": recordID, "request_id": feishuID, "consumer_id": id, "duration": 46,
			}))
		if err != nil {
			t.Fatal(err)
		}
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
		if row["id"] != records[first] || row["consumer_id"] != first {
			t.Fatalf("unexpected request audit row: %v", row)
		}
		if row["duration"] != float64(46) {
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
	if got["id"] != records[first] || got["request_id"] != feishuID || got["consumer_id"] != first {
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
	adminDetail := api + "/admin/requests/"
	call(t, g, "GET", adminDetail+records[first], "maintainer", "", 403)
	call(t, g, "GET", adminDetail+url.PathEscape(feishuID), "admin", "", 400)
	call(t, g, "GET", adminDetail+newID(), "admin", "", 404)
	for consumer, id := range records {
		got = call(t, g, "GET", adminDetail+strings.ToUpper(id), "admin", "", 200)
		if got["id"] != id || got["request_id"] != feishuID || got["consumer_id"] != consumer {
			t.Fatal("administrator detail did not use the audit primary key", got)
		}
		if got["duration"] != float64(46) {
			t.Fatal("administrator detail omitted the recorded duration", got)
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
