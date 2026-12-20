package gateway

import (
	"net/http"
	"reflect"
	"testing"
)

func TestGetConsumerOptions(t *testing.T) {
	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			w.Write([]byte(`{"code":0,"tenant_access_token":"upstream-token","expire":7200}`))
		case "/open-apis/application/v6/applications/" + testApp:
			if r.Header.Get("Authorization") != "Bearer upstream-token" || r.URL.Query().Get("lang") != "zh_cn" {
				t.Errorf("unexpected app request: %s", r.URL)
			}
			w.Write([]byte(`{"code":0,"data":{"app":{
				"app_id":"` + testApp + `","online_version_id":"oav_1","secret":"must-not-be-exposed",
				"scopes":[{"scope":"docx:document:readonly","description":"查看文档","token_types":["tenant","user"]},{"scope":"user:only","token_types":["user"]}],
				"callback_info":{"subscribed_callbacks":["card.action.trigger","unrelated.callback"]}
			}}}`))
		case "/open-apis/application/v6/applications/" + testApp + "/app_versions/oav_1":
			w.Write([]byte(`{"code":0,"data":{"app_version":{
				"app_id":"` + testApp + `","version_id":"oav_1",
				"events":["im.message.receive_v1","calendar.calendar.changed_v4","drive.file.edit_v1","approval_instance"],
				"event_infos":[{"event_type":"im.message.receive_v1","event_name":"接收消息"},{"event_type":"drive.file.edit_v1","event_name":"文档编辑"}]
			}}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	register(t, g, "disabled")
	maintainer := call(t, g, "GET", api+"/me", "maintainer", "", 200)["user_id"].(string)
	addConsumer(t, g, `{"consumer_name":"bot","event_types":[],"scopes":[],"maintainer_user_ids":["`+maintainer+`"]}`, 201)
	userPath := api + "/apps/" + testApp + "/options"
	adminPath := api + "/admin/apps/" + testApp + "/options"
	call(t, g, "GET", userPath, "", "", 401)
	call(t, g, "GET", userPath, "other", "", 403)
	call(t, g, "GET", adminPath, "maintainer", "", 403)
	want := map[string]any{
		"scopes": []any{map[string]any{"value": "docx:document:readonly", "label": "查看文档"}},
		"event_types": []any{
			map[string]any{"value": "approval_instance", "label": "审批实例状态变更"},
			map[string]any{"value": "card.action.trigger", "label": "卡片回传交互回调"},
			map[string]any{"value": "drive.file.edit_v1", "label": "文档编辑"},
			map[string]any{"value": "im.message.receive_v1", "label": "接收消息"},
			map[string]any{"value": "unrelated.callback"},
		},
	}
	for path, token := range map[string]string{userPath: "maintainer", adminPath: "admin"} {
		if got := call(t, g, "GET", path, token, "", 200); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: got %#v", path, got)
		}
	}
}

func TestConsumerOptionsFallback(t *testing.T) {
	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			w.Write([]byte(`{"code":0,"tenant_access_token":"upstream-token","expire":7200}`))
		case "/open-apis/application/v6/scopes":
			w.Write([]byte(`{"code":0,"data":{"scopes":[
				{"scope_name":"docx:document:readonly","grant_status":1},
				{"scope_name":"calendar:calendar","grant_status":2},
				{"scope_name":"user:only","grant_status":1,"scope_type":"user"}]}}`))
		default:
			http.Error(w, "permission denied", 403)
		}
	}))
	register(t, g, "disabled")
	got := call(t, g, "GET", api+"/admin/apps/"+testApp+"/options", "admin", "", 200)
	wantScopes := []any{map[string]any{"value": "docx:document:readonly"}}
	if len(got) != 2 || !reflect.DeepEqual(got["scopes"], wantScopes) || len(got["event_types"].([]any)) == 0 {
		t.Fatal(got)
	}
}
