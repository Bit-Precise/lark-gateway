package gateway

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCatalogRoutesThroughProxy(t *testing.T) {
	appPath := "/open-apis/application/v6/applications/" + testApp
	otherAppPath := "/open-apis/application/v6/applications/cli_aaaaaaaaaaaaaaaa"
	documentPath := "/open-apis/docx/v1/documents/example"
	calendarPath := "/open-apis/calendar/v4/calendars/example@group.calendar.feishu.cn"
	driveList := "/open-apis/drive/v1/files"
	chatBotsPath := "/open-apis/im/v1/chats/oc_example/members/bots"
	const chatBotsResponse = `{"code":0,"data":{"items":[{"bot_id":"ou_example","bot_name":"Example"}]}}`
	batchPath := "/open-apis/message/v4/batch_send/"
	unlistedPath := "/open-apis/example/v1/unlisted"
	unknownScopePath := "/open-apis/helpdesk/v1/categories"
	payload := []byte{0, 1, 0xff}
	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "upstream-token", "expire": 7200})
		case "/callback/ws/endpoint", "/open-apis/bot/v3/info/":
			http.NotFound(w, r)
		case appPath:
			w.Write([]byte(`{"code":0,"data":{"app":{"app_id":"` + testApp + `","app_name":"示例应用","secret":"private-secret","encryption":{"verification_token":"private-token"},"scopes":[{"scope":"contact:user.employee_id:readonly","token_types":["tenant"]}]}}}`))
		case otherAppPath:
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"app": map[string]any{
				"app_id": "cli_aaaaaaaaaaaaaaaa", "secret": "private-secret",
			}}})
		case documentPath, calendarPath:
			if r.Header.Get("Authorization") != "Bearer upstream-token" || r.URL.RawQuery != "x=%2B" {
				t.Errorf("unexpected upstream request: %s", r.URL)
			}
			writeJSON(w, 200, map[string]any{"code": 0})
		case unlistedPath, unknownScopePath, "/open-apis/application/v6/scopes", "/open-apis/im/v1/files/file_example",
			"/open-apis/im/v1/messages", "/open-apis/im/v1/messages/om_example/resources/file_example", driveList:
			writeJSON(w, 200, map[string]any{"code": 0, "forwarded": true})
		case "/open-apis/application/v6/app_badge/set":
			writeJSON(w, 200, map[string]any{"code": 0, "forwarded": true})
		case chatBotsPath:
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer upstream-token" {
				t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL)
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, chatBotsResponse)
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
	}))
	register(t, g, "enabled")
	newToken := func(name string, scopes ...string) string {
		t.Helper()
		_, secret := addConsumer(t, g, jsonText(map[string]any{"consumer_name": name, "event_types": []string{}, "scopes": append([]string{}, scopes...)}), 201)
		credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
		return call(t, g, "POST", "/open-apis/auth/v3/tenant_access_token/internal", "", credentials, 200)["tenant_access_token"].(string)
	}
	reader := newToken("reader", "calendar:calendar:read", "docx:document:readonly", "space:document:retrieve", "application:application:self_manage")
	call(t, g, "GET", documentPath+"?x=%2B", reader, "", 200)
	call(t, g, "GET", calendarPath+"?x=%2B", reader, "", 200)
	call(t, g, "PATCH", calendarPath, reader, "{}", 403)
	noScopes := newToken("no scopes")
	for _, path := range []string{unlistedPath, unknownScopePath, "/open-apis/application/v6/scopes", "/open-apis/im/v1/files/file_example"} {
		if got := call(t, g, "GET", path, noScopes, "", 200); got["forwarded"] != true {
			t.Fatal(got)
		}
	}
	call(t, g, "GET", unlistedPath, "", "", 401)
	call(t, g, "POST", "/open-apis/auth/v999/token", noScopes, "{}", 403)
	appConfig := "/open-apis/application/v7/applications/" + testApp
	call(t, g, "PATCH", appConfig+"/config", noScopes, "{}", 403)
	call(t, g, "POST", appConfig+"/publish", noScopes, "{}", 403)
	call(t, g, "POST", "/open-apis/application/v6/app_badge/set", newToken("badge", employeeID), "{}", 200)
	messageReader := newToken("message reader", "im:message:readonly")
	call(t, g, "GET", "/open-apis/im/v1/messages", messageReader, "", 200)
	call(t, g, "GET", "/open-apis/im/v1/messages/om_example/resources/file_example", messageReader, "", 200)
	call(t, g, "GET", driveList, reader, "", 200)
	call(t, g, "GET", driveList+"?user_id_type=user_id", reader, "", 403)
	appReader := newToken("app details", "application:application:self_manage", employeeID)
	details := call(t, g, "GET", appPath, appReader, "", 200)["data"].(map[string]any)["app"].(map[string]any)
	if details["app_name"] != "示例应用" || details["secret"] != nil || details["encryption"] != nil {
		t.Fatal(details)
	}
	call(t, g, "GET", otherAppPath, appReader, "", 403)
	tenantAppReader := newToken("app info", "admin:app.info:readonly", employeeID)
	if app := call(t, g, "GET", otherAppPath, tenantAppReader, "", 200)["data"].(map[string]any)["app"].(map[string]any); app["app_id"] != "cli_aaaaaaaaaaaaaaaa" || app["secret"] != nil {
		t.Fatal(app)
	}
	call(t, g, "GET", "/open-apis/application/v6/applications/cli_aaaaaaaaaaaaaaaa/app_versions", reader, "", 403)
	call(t, g, "POST", "/open-apis/application/v6/scopes/apply", reader, "{}", 403)
	call(t, g, "GET", "/open-apis/calendar/v4/calendars/%2F", reader, "", 400)
	call(t, g, "GET", chatBotsPath, reader, "", 403)
	for _, scope := range []string{"im:chat.members:read", "im:chat:readonly", "im:chat", "im:chat.group_info:readonly"} {
		chatReader := newToken("chat bots "+scope, scope)
		got := call(t, g, "GET", chatBotsPath, chatReader, "", 200)
		if jsonText(got) != chatBotsResponse {
			t.Fatalf("group bot list for %s: %v", scope, got)
		}
	}
	call(t, g, "POST", batchPath, newToken("missing batch scope", "im:message"), "{}", 403)
	batchSender := newToken("batch", "im:message", "im:message:send_multi_users")
	request, err := http.NewRequest(http.MethodPost, g.http.URL+batchPath+"?x=%2B", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+batchSender)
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

func TestCatalogRequestAndResponseFieldScopes(t *testing.T) {
	const probation = "/open-apis/corehr/v2/probation/search"
	const gradeScope = "corehr:probation.grade.search:read"
	const assessmentScope = "corehr:probation.assessment:read"
	const contact = "/open-apis/contact/v3/users/ou_example"
	const viewRecords = "/open-apis/drive/v1/files/file_example/view_records"
	var calls atomic.Int32
	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testTenantPath:
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "upstream-token", "expire": 7200})
		case "/open-apis/application/v6/applications/" + testApp:
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"app": map[string]any{
				"app_id": testApp, "scopes": []feishuScope{
					{Name: employeeID, Types: []string{"tenant"}},
					{Name: assessmentScope, Types: []string{"tenant"}},
					{Name: gradeScope, Types: []string{"tenant"}},
				},
			}}})
		case probation, chatListPath, contact, viewRecords:
			calls.Add(1)
			if r.URL.Path == probation {
				raw, err := io.ReadAll(r.Body)
				if err != nil || !strings.HasPrefix(string(raw), "{") {
					t.Errorf("probation request body not forwarded: %q, %v", raw, err)
				}
			}
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"items": []any{}, "has_more": false}})
		default:
			http.NotFound(w, r)
		}
	}))
	register(t, g, "enabled")
	newToken := func(name string, scopes ...string) string {
		t.Helper()
		_, secret := addConsumer(t, g, jsonText(map[string]any{"consumer_name": name, "event_types": []string{}, "scopes": scopes}), 201)
		credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
		return call(t, g, "POST", testTenantPath, "", credentials, 200)["tenant_access_token"].(string)
	}
	reader := newToken("reader", "corehr:probation:read", assessmentScope, "im:chat:read", "im:chat:create", "contact:contact.base:readonly", "drive:file:view_record:readonly")
	searcher := newToken("searcher", "corehr:probation:read", assessmentScope, gradeScope)
	noAssessment := newToken("no assessment", "corehr:probation:read", gradeScope)
	employeeReader := newToken("employee reader", "im:chat:create", employeeID, "contact:contact.base:readonly")
	for _, tt := range []struct {
		name, method, path, token, body string
		want                            int
	}{
		{"ordinary probation search", "POST", probation, reader, `{"page_size":10}`, 200},
		{"grade filter requires scope", "POST", probation, reader, `{"final_assessment_grade":"grade_a"}`, 403},
		{"grade filter present as null", "POST", probation, reader, `{"final_assessment_grade":null}`, 403},
		{"grade filter with alternate case", "POST", probation, reader, `{"Final_Assessment_Grade":"grade_a"}`, 403},
		{"grade filter with scope", "POST", probation, searcher, `{"final_assessment_grade":"grade_a"}`, 200},
		{"duplicate JSON key", "POST", probation, searcher, `{"final_assessment_grade":"grade_a","final_assessment_grade":"grade_b"}`, 400},
		{"ambiguous JSON key casing", "POST", probation, searcher, `{"final_assessment_grade":"grade_a","Final_Assessment_Grade":"grade_b"}`, 400},
		{"assessment response still protected", "POST", probation, noAssessment, `{}`, 403},
		{"default group list", "GET", chatListPath, reader, "", 200},
		{"create group with open ID", "POST", chatListPath + "?user_id_type=open_id", reader, "{}", 200},
		{"create group with employee ID needs scope", "POST", chatListPath + "?user_id_type=user_id", reader, "{}", 403},
		{"create group with employee ID and scope", "POST", chatListPath + "?user_id_type=user_id", employeeReader, "{}", 200},
		{"unknown ID type without field scope", "POST", chatListPath + "?user_id_type=future_type", reader, "{}", 403},
		{"unknown ID type with field scope", "POST", chatListPath + "?user_id_type=future_type", employeeReader, "{}", 200},
		{"contact response still protected for open ID", "GET", contact + "?user_id_type=open_id", reader, "", 403},
		{"contact response scope present", "GET", contact + "?user_id_type=open_id", employeeReader, "", 200},
		{"default viewer ID", "GET", viewRecords, reader, "", 200},
		{"explicit employee viewer ID", "GET", viewRecords + "?viewer_id_type=user_id", reader, "", 403},
		{"duplicate encoded viewer ID", "GET", viewRecords + "?viewer_id_type=open_id&viewer%5fid_type=user_id", reader, "", 400},
	} {
		t.Run(tt.name, func(t *testing.T) {
			before := calls.Load()
			call(t, g, tt.method, tt.path, tt.token, tt.body, tt.want)
			if (calls.Load() > before) != (tt.want == 200) {
				t.Fatal("unexpected forwarding result")
			}
		})
	}
}

func TestCLICatalogProxyScopes(t *testing.T) {
	const calendarList = "/open-apis/calendar/v4/calendars"
	const messageFolder = "/open-apis/im/v1/files/file_example/folder"
	const commentReaction = "/open-apis/drive/v2/files/file_example/comments/reaction"
	const subscriptionStatus = "/open-apis/drive/v1/user/subscription_status"
	const mail = "/open-apis/mail/v1/user_mailboxes/mailbox_example"
	const mailRead = "mail:user_mailbox.message:readonly"
	mailFields := []string{"mail:user_mailbox.message.subject:read", "mail:user_mailbox.message.address:read", "mail:user_mailbox.message.body:read"}
	mailAll := append([]string{mailRead}, mailFields...)
	// Leave the body scope out of the upstream grants so the mail get tests
	// exercise requiredScopes independently of the field-permission check.
	mailWithoutBody := mailAll[:len(mailAll)-1]

	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "upstream-token", "expire": 7200})
		case "/callback/ws/endpoint", "/open-apis/bot/v3/info/":
			http.NotFound(w, r)
		case "/open-apis/application/v6/applications/" + testApp:
			scopes := make([]feishuScope, 0, len(mailWithoutBody))
			for _, scope := range mailWithoutBody {
				scopes = append(scopes, feishuScope{Name: scope, Types: []string{"tenant"}})
			}
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"app": feishuApp{ID: testApp, Scopes: scopes}}})
		case calendarList, messageFolder, commentReaction, subscriptionStatus, "/open-apis/task/v2/tasks",
			mail + "/messages/message_example", mail + "/messages/batch_get", mail + "/threads/thread_example":
			if r.Header.Get("Authorization") != "Bearer upstream-token" {
				t.Errorf("unexpected upstream credential for %s %s", r.Method, r.URL)
			}
			writeJSON(w, 200, map[string]any{"code": 0, "forwarded": true})
		default:
			t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	}))
	register(t, g, "enabled")

	for _, tc := range []struct {
		name, method, path string
		scopes             []string
		want               int
	}{
		{"calendar narrow scope", "GET", calendarList, []string{"calendar:calendar.calendar:readonly"}, 200},
		{"message folder", "GET", messageFolder, []string{"im:message.history:readonly"}, 200},
		{"message folder requires message scope", "GET", messageFolder, []string{"im:resource"}, 403},
		{"comment reaction", "POST", commentReaction, []string{"docs:document.comment:write_only"}, 200},
		{"subscription uses CLI scope", "GET", subscriptionStatus, []string{"docs:document.comment:read"}, 200},
		{"subscription rejects old scope", "GET", subscriptionStatus, []string{"docs:event:subscribe"}, 403},
		{"task list accepts tenant", "GET", "/open-apis/task/v2/tasks", []string{"task:task:read"}, 200},
		{"mail get requires all scopes", "GET", mail + "/messages/message_example", mailWithoutBody, 403},
		{"mail get with all scopes", "GET", mail + "/messages/message_example", mailAll, 200},
		{"mail batch get requires all scopes", "POST", mail + "/messages/batch_get", mailWithoutBody, 403},
		{"mail batch get with all scopes", "POST", mail + "/messages/batch_get", mailAll, 200},
		{"mail thread checks exposed fields", "GET", mail + "/threads/thread_example", []string{mailRead}, 403},
		{"mail thread with field scopes", "GET", mail + "/threads/thread_example", mailAll, 200},
		{"user-only chat nickname", "GET", "/open-apis/im/v1/chats/oc_example/nickname", []string{"im:chat"}, 403},
		{"user-only scope on mixed identity route", "POST", "/open-apis/im/v1/chats", []string{"im:chat:create_by_user"}, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, secret := addConsumer(t, g, jsonText(map[string]any{
				"consumer_name": tc.name, "event_types": []string{}, "scopes": tc.scopes,
			}), 201)
			credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
			token := call(t, g, "POST", "/open-apis/auth/v3/tenant_access_token/internal", "", credentials, 200)["tenant_access_token"].(string)
			result := call(t, g, tc.method, tc.path, token, "", tc.want)
			if tc.want == 200 && result["forwarded"] != true {
				t.Fatal(result)
			}
		})
	}
}

func TestCatalogRoutesRespectLiteralSegments(t *testing.T) {
	for _, tc := range []struct{ method, path, template string }{
		{"GET", "/open-apis/contact/v3/users/batch", "/open-apis/contact/v3/users/batch"},
		{"GET", "/open-apis/contact/v3/users/ou_123", "/open-apis/contact/v3/users/{user_id}"},
		{"GET", messageBatchPath, messageBatchPath},
		{"GET", messageListPath + "/om_123", messageGetPath},
		{"GET", "/open-apis/approval/v4/instances/detail", "/open-apis/approval/v4/instances/detail"},
		{"POST", "/open-apis/calendar/v4/calendars/subscription", "/open-apis/calendar/v4/calendars/subscription"},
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
