package gateway

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestConsumerAuditPath(t *testing.T) {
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
	details := []string{}
	for _, tc := range []struct{ suffix, table, idField string }{
		{"/events", "event_audit", "event_id"},
		{"/requests", "request_audit", "request_id"},
	} {
		t.Run(tc.table, func(t *testing.T) {
			records := map[string]string{}
			const feishuID = "Feishu.Mixed/123+456"
			byFeishuID := tc.idField + "=" + url.QueryEscape(feishuID)
			for _, id := range []string{first, second, ""} {
				recordID := newID()
				records[id] = recordID
				_, err := g.db.ExecContext(t.Context(), "INSERT INTO "+tc.table+"(id,ts,app_uuid,consumer_id,data) VALUES($1,$2,$3,$4,$5)",
					recordID, time.Now().UnixNano(), a.ID, nullString(id), jsonText(map[string]string{"id": recordID, tc.idField: feishuID, "consumer_id": id}))
				if err != nil {
					t.Fatal(err)
				}
			}

			path := consumerPath + tc.suffix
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
			assertOnlyFirst(appPath+"/consumers/"+strings.ToUpper(first)+tc.suffix, "developer")
			call(t, g, "GET", path, "", "", 401)
			call(t, g, "GET", path, "admin", "", 403)
			call(t, g, "GET", appPath+"/consumers/"+second+tc.suffix, "developer", "", 403)
			call(t, g, "GET", api+"/apps/"+otherApp+"/consumers/"+first+tc.suffix, "maintainer", "", 404)
			call(t, g, "GET", appPath+"/consumers/invalid"+tc.suffix, "maintainer", "", 400)
			call(t, g, "GET", appPath+tc.suffix, "maintainer", "", 404)
			assertOnlyFirst(api+"/admin"+tc.suffix+"?app_id="+testApp+"&consumer_id="+first, "admin")

			detail := path + "/detail?" + byFeishuID + "&id=" + records[first]
			details = append(details, detail)
			got := call(t, g, "GET", detail, "developer", "", 200)
			if got["id"] != records[first] || got[tc.idField] != feishuID || got["consumer_id"] != first {
				t.Fatal("unexpected detail", got)
			}
			call(t, g, "GET", path+"/detail?"+byFeishuID, "developer", "", 200)
			call(t, g, "GET", detail+"&page=invalid", "developer", "", 200)
			call(t, g, "GET", path+"/detail?id="+records[first]+"&"+tc.idField+"=different", "developer", "", 404)
			call(t, g, "GET", detail, "", "", 401)
			call(t, g, "GET", detail, "admin", "", 403)
			call(t, g, "GET", path+"/detail", "maintainer", "", 400)
			call(t, g, "GET", path+"/detail?id=invalid", "maintainer", "", 400)
			call(t, g, "GET", path+"/detail?id="+records[second], "maintainer", "", 404)
			call(t, g, "GET", path+"/detail?id="+records[""], "maintainer", "", 404)
			adminDetail := api + "/admin" + tc.suffix + "/detail?"
			call(t, g, "GET", adminDetail+"id="+records[first], "maintainer", "", 403)
			call(t, g, "GET", adminDetail+byFeishuID, "admin", "", 409)
			got = call(t, g, "GET", adminDetail+"id="+records[""], "admin", "", 200)
			if got["id"] != records[""] || got[tc.idField] != feishuID {
				t.Fatal("administrator detail lost unassigned record", got)
			}
		})
	}

	call(t, g, "DELETE", adminApp+"/consumers/"+first+"/members/"+developer, "admin", "", 204)
	call(t, g, "DELETE", adminApp+"/consumers/"+second, "admin", "", 204)
	call(t, g, "DELETE", adminApp+"/consumers/"+first, "admin", "", 204)
	call(t, g, "DELETE", adminApp, "admin", "", 204)
	for _, suffix := range []string{"/events", "/requests"} {
		result := call(t, g, "GET", consumerPath+suffix, "maintainer", "", 200)
		if result["total"] != float64(1) {
			t.Fatal("soft deletion changed historical audit visibility", result)
		}
		call(t, g, "GET", consumerPath+suffix, "developer", "", 403)
	}
	for _, path := range details {
		call(t, g, "GET", path, "maintainer", "", 200)
		call(t, g, "GET", path, "developer", "", 403)
	}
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
		path := api + "/admin" + tc.path + "/detail?"
		query := "id=" + id
		if tc.upstreamID != "" {
			query = tc.field + "=" + tc.upstreamID
		}
		got := call(t, g, "GET", path+query, "admin", "", 200)
		if got["id"] != id || got["audit_id"] != nil || got["upstream_request_id"] != nil {
			t.Fatal(got)
		}
		if tc.upstreamID == "" && got[tc.field] != nil || tc.upstreamID != "" && got[tc.field] != tc.upstreamID {
			t.Fatal("unexpected Feishu identifier", got)
		}
		var unchanged bool
		if err := g.db.QueryRowContext(t.Context(), "SELECT data=$1 FROM "+tc.table+" WHERE id=$2", jsonText(payload), id).Scan(&unchanged); err != nil || !unchanged {
			t.Fatal("stored audit changed", err)
		}
	}
}
