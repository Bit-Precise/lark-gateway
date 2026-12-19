package gateway

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestCatalogRoutesThroughProxy(t *testing.T) {
	appPath := "/open-apis/application/v6/applications/" + testApp
	documentPath := "/open-apis/docx/v1/documents/example"
	calendarPath := "/open-apis/calendar/v4/calendars/example@group.calendar.feishu.cn"
	batchPath := "/open-apis/message/v4/batch_send/"
	payload := []byte{0, 1, 0xff}
	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "upstream-token", "expire": 7200})
		case "/callback/ws/endpoint", "/open-apis/bot/v3/info/":
			http.NotFound(w, r)
		case appPath:
			w.Write([]byte(`{"code":0,"data":{"app":{"app_id":"` + testApp + `","app_name":"示例应用","secret":"private-secret","encryption":{"verification_token":"private-token"},"scopes":[{"scope":"contact:user.employee_id:readonly","token_types":["tenant"]}]}}}`))
		case documentPath, calendarPath:
			if r.Header.Get("Authorization") != "Bearer upstream-token" || r.URL.RawQuery != "x=%2B" {
				t.Errorf("unexpected upstream request: %s", r.URL)
			}
			writeJSON(w, 200, map[string]any{"code": 0})
		case batchPath:
			got, err := io.ReadAll(r.Body)
			if err != nil || !bytes.Equal(got, payload) || r.URL.RawQuery != "x=%2B" || r.Header.Get("Authorization") != "Bearer upstream-token" {
				t.Errorf("unexpected upstream request: %s %x %v", r.URL, got, err)
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusPartialContent)
			w.Write(payload)
		default:
			t.Errorf("unexpected upstream method/path: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}), "")
	register(t, g, "enabled")
	newToken := func(name string, scopes ...string) string {
		t.Helper()
		_, secret := addConsumer(t, g, jsonText(map[string]any{"consumer_name": name, "event_types": []string{}, "scopes": scopes}), 201)
		credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
		return call(t, g, "POST", "/open-apis/auth/v3/tenant_access_token/internal", "", credentials, 200)["tenant_access_token"].(string)
	}
	reader := newToken("reader", "calendar:calendar:read", "docx:document:readonly", "space:document:retrieve", "application:application:self_manage")
	call(t, g, "GET", documentPath+"?x=%2B", reader, "", 200)
	call(t, g, "GET", calendarPath+"?x=%2B", reader, "", 200)
	call(t, g, "PATCH", calendarPath, reader, "{}", 403)
	call(t, g, "GET", "/open-apis/drive/v1/files", reader, "", 403)
	appReader := newToken("app details", "application:application:self_manage", employeeID)
	details := call(t, g, "GET", appPath, appReader, "", 200)["data"].(map[string]any)["app"].(map[string]any)
	if details["app_name"] != "示例应用" || details["secret"] != nil || details["encryption"] != nil {
		t.Fatal(details)
	}
	call(t, g, "GET", "/open-apis/application/v6/applications/cli_aaaaaaaaaaaaaaaa/app_versions", reader, "", 403)
	call(t, g, "POST", "/open-apis/application/v6/scopes/apply", reader, "{}", 403)
	call(t, g, "GET", "/open-apis/calendar/v4/calendars/%2F", reader, "", 400)
	batchSender := newToken("batch", "im:message", "im:message:send_multi_users")
	call(t, g, "POST", batchPath, batchSender, "{}", 403)
	allTargets := newToken("batch all targets", "im:message", "im:message:send_multi_users", "im:message:send_multi_depts", employeeID)
	request, err := http.NewRequest(http.MethodPost, g.http.URL+batchPath+"?x=%2B", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+allTargets)
	response, err := g.http.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusPartialContent || !bytes.Equal(body, payload) {
		t.Fatalf("proxy response: %d %x %v", response.StatusCode, body, err)
	}
}

func TestCatalogRoutesRespectLiteralSegments(t *testing.T) {
	for _, tc := range []struct{ method, path, template string }{
		{"GET", "/open-apis/contact/v3/users/batch", "/open-apis/contact/v3/users/batch"},
		{"GET", "/open-apis/contact/v3/users/ou_123", "/open-apis/contact/v3/users/{user_id}"},
		{"POST", "/open-apis/calendar/v4/calendars/subscription", ""},
		{"GET", "/open-apis/calendar/v4/calendars//", ""},
		{"GET", "/open-apis/app/v1/ambiguous", ""},
	} {
		t.Run(strings.Join([]string{tc.method, tc.path}, " "), func(t *testing.T) {
			rule := openAPIRule(tc.method, tc.path)
			if rule == nil && tc.template == "" {
				return
			}
			if rule == nil || rule.template != tc.template {
				t.Fatalf("got %+v, want %q", rule, tc.template)
			}
		})
	}
}
