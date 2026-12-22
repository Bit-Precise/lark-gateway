package gateway

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Bit-Precise/lark-gateway/internal/workqueue"
	"github.com/coder/websocket"
)

const testTenantPath = "/open-apis/auth/v3/tenant_access_token/internal"
const testChatTimeout = 8 * time.Second

func TestStaticChatAccess(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var listCalls, searchCalls atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := func(data map[string]any) { writeJSON(w, 200, map[string]any{"code": 0, "data": data}) }
		switch r.URL.Path {
		case testTenantPath:
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "mock-token", "expire": 7200})
		case chatListPath, chatSearchPath:
			if r.URL.Path == chatListPath {
				listCalls.Add(1)
			} else {
				searchCalls.Add(1)
			}
			if r.URL.Query().Get("page_token") == "" {
				ok(map[string]any{"items": []map[string]string{{"chat_id": "oc_beta", "name": "Other Group"}}, "has_more": true, "page_token": "upstream-chats"})
				return
			}
			ok(map[string]any{"items": []map[string]string{
				{"chat_id": "oc_alpha", "name": "Runtime Oncall", "avatar": "https://images.example.com/runtime.png", "description": "网关告警和值班交接"},
				{"chat_id": "oc_omega", "name": "Runtime Test", "avatar": "https://images.example.com/test.png", "description": ""},
			}, "has_more": false})
		case chatListPath + "/oc_alpha":
			if r.URL.Query().Get("user_id_type") == "union_id" {
				close(started)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			ok(map[string]any{"name": "Runtime Oncall", "chat_mode": "group"})
		case chatListPath + "/oc_direct":
			ok(map[string]any{"name": "Direct", "chat_mode": "p2p"})
		case chatListPath + "/oc_missing":
			writeJSON(w, 200, map[string]any{"code": 232002, "msg": "bot not in chat"})
		case messageListPath:
			if r.Method == http.MethodPost {
				ok(map[string]any{"message_id": "om_sent"})
				return
			}
			if r.URL.Query().Get("sort_type") == "invalid" {
				writeJSON(w, 200, map[string]any{"code": 230001, "msg": "invalid parameter"})
				return
			}
			chat := r.URL.Query().Get("container_id")
			if r.URL.Query().Get("container_id_type") == "thread" {
				if chat == "omt_alpha" {
					chat = "oc_alpha"
				} else {
					chat = "oc_beta"
				}
			}
			if r.URL.Query().Has("start_time") || r.URL.Query().Get("page_token") == "other-chat-page" {
				chat = "oc_beta"
			}
			ok(map[string]any{"items": []map[string]string{{"chat_id": chat, "message_id": "om_first"}},
				"has_more": r.URL.Query().Get("page_token") == "", "page_token": "upstream-messages"})
		case messageListPath + "/om_first":
			ok(map[string]any{"items": []map[string]string{{"chat_id": "oc_alpha", "message_id": "om_first"}}})
		case messageListPath + "/om_first/resources/file_alpha":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write([]byte("media-bytes"))
		case messageListPath + "/om_other":
			ok(map[string]any{"items": []map[string]string{{"chat_id": "oc_beta", "message_id": "om_other"}}})
		case messageListPath + "/om_direct":
			ok(map[string]any{"items": []map[string]string{{"chat_id": "oc_direct", "message_id": "om_direct"}}})
		case "/open-apis/docx/v1/documents/doc_alpha":
			ok(map[string]any{"document": map[string]string{"document_id": "doc_alpha"}})
		default:
			http.NotFound(w, r)
		}
	})
	g := startTest(t, upstream)
	register(t, g, "enabled")
	maintainer := call(t, g, "GET", api+"/me", "maintainer", "", 200)["user_id"].(string)
	scopes := []string{"im:chat:read", "im:message:readonly", "im:message:send_as_bot", "docx:document:readonly", "im:chat.members:read"}
	add := func(name string, ids []string, scopes []string) (string, string) {
		t.Helper()
		id, secret := addConsumer(t, g, jsonText(map[string]any{"consumer_name": name, "event_types": []string{},
			"scopes": scopes, "allowed_chat_ids": ids, "maintainer_user_ids": []string{maintainer}}), 201)
		credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
		token := call(t, g, "POST", testTenantPath, "", credentials, 200)["tenant_access_token"].(string)
		return id, token
	}
	first, token := add("first", []string{"oc_alpha", "oc_omega"}, scopes)
	_, other := add("other", []string{"oc_beta"}, []string{"im:chat:read"})
	_, legacy := add("legacy", nil, []string{"im:chat:read"})
	appAdmin := api + "/admin/apps/" + testApp
	admin := appAdmin + "/consumers/" + first
	member := api + "/apps/" + testApp + "/consumers/" + first

	selected := func(data map[string]any, want string) {
		t.Helper()
		items := data["items"].([]any)
		if len(items) != 1 || items[0].(map[string]any)["chat_id"] != want {
			t.Fatalf("wanted %s only, got %v", want, items)
		}
	}
	page := call(t, g, "GET", chatListPath+"?page_size=1", token, "", 200)["data"].(map[string]any)
	selected(page, "oc_alpha")
	chatCursor := page["page_token"].(string)
	if page["has_more"] != true || chatCursor != "1" {
		t.Fatal(page)
	}
	next := chatListPath + "?page_size=1&page_token=" + url.QueryEscape(chatCursor)
	page = call(t, g, "GET", next, token, "", 200)["data"].(map[string]any)
	selected(page, "oc_omega")
	if page["has_more"] != false {
		t.Fatal(page)
	}
	selected(call(t, g, "GET", chatListPath, other, "", 200)["data"].(map[string]any), "oc_beta")
	otherPage := call(t, g, "GET", next, other, "", 200)["data"].(map[string]any)
	if len(otherPage["items"].([]any)) != 0 || otherPage["has_more"] != false {
		t.Fatal(otherPage)
	}
	if got := listCalls.Load(); got != 2 {
		t.Fatalf("group list pagination and the other consumer should reuse two upstream pages, got %d calls", got)
	}
	call(t, g, "GET", chatListPath+"?page_token=upstream-chats", token, "", 400)
	call(t, g, "GET", chatListPath+"?page_token=-1", token, "", 400)
	selected(call(t, g, "GET", chatListPath, legacy, "", 200)["data"].(map[string]any), "oc_beta")

	options := appAdmin + "/chats?query=RUNTIME&page_size=1"
	adminPage := call(t, g, "GET", options, "admin", "", 200)
	if adminPage["total"] != float64(2) || adminPage["page"] != float64(1) || adminPage["page_size"] != float64(1) {
		t.Fatal(adminPage)
	}
	chat := adminPage["data"].([]any)[0].(map[string]any)
	if chat["name"] != "Runtime Oncall" || chat["avatar_url"] != "https://images.example.com/runtime.png" || chat["description"] != "网关告警和值班交接" {
		t.Fatal(chat)
	}
	secondPage := call(t, g, "GET", options+"&page=2", "admin", "", 200)
	if secondPage["total"] != float64(2) || secondPage["page"] != float64(2) || secondPage["data"].([]any)[0].(map[string]any)["chat_id"] != "oc_omega" {
		t.Fatal(secondPage)
	}
	if _, ok := secondPage["data"].([]any)[0].(map[string]any)["description"]; ok {
		t.Fatal("empty chat description should be omitted", secondPage)
	}
	outside := call(t, g, "GET", options+"&page=3", "admin", "", 200)
	if outside["total"] != float64(2) || len(outside["data"].([]any)) != 0 {
		t.Fatal(outside)
	}
	unfiltered := call(t, g, "GET", appAdmin+"/chats", "admin", "", 200)
	if unfiltered["total"] != float64(3) || unfiltered["page_size"] != float64(50) {
		t.Fatal(unfiltered)
	}
	byID := call(t, g, "GET", appAdmin+"/chats?query=OC_OMEGA", "admin", "", 200)
	if byID["total"] != float64(1) || byID["data"].([]any)[0].(map[string]any)["chat_id"] != "oc_omega" {
		t.Fatal(byID)
	}
	call(t, g, "GET", options+"&page=0", "admin", "", 400)
	call(t, g, "GET", options+"&page_token=obsolete", "admin", "", 400)
	call(t, g, "GET", options, "maintainer", "", 403)
	call(t, g, "GET", options, token, "", 401)
	userMode := httptest.NewRequest("GET", options, nil)
	userMode.Header.Set("Authorization", "Bearer admin")
	userMode.Header.Set("X-Lark-Gateway-Mode", "user")
	userResponse := httptest.NewRecorder()
	g.ServeHTTP(userResponse, userMode)
	if userResponse.Code != 403 {
		t.Fatalf("admin in user mode received status %d", userResponse.Code)
	}

	call(t, g, "GET", chatListPath+"/oc_alpha", token, "", 200)
	call(t, g, "GET", chatListPath+"/oc_alpha", other, "", 403)
	searched := call(t, g, "GET", chatSearchPath+"?query=Runtime&page_size=1", token, "", 200)["data"].(map[string]any)
	selected(searched, "oc_alpha")
	if searched["has_more"] != true || searched["page_token"] != "1" {
		t.Fatal(searched)
	}
	searchedNext := call(t, g, "GET", chatSearchPath+"?query=Runtime&page_size=1&page_token=1", token, "", 200)["data"].(map[string]any)
	selected(searchedNext, "oc_omega")
	if searchedNext["has_more"] != false {
		t.Fatal(searchedNext)
	}
	if got := searchCalls.Load(); got != 2 {
		t.Fatalf("v1 search pagination should reuse the upstream pages, got %d calls", got)
	}
	selected(call(t, g, "GET", chatSearchPath+"?query=Group", other, "", 200)["data"].(map[string]any), "oc_beta")
	if got := searchCalls.Load(); got != 3 {
		t.Fatalf("a different v1 search query should fetch its own page, got %d calls", got)
	}
	call(t, g, "GET", chatListPath+"/oc_alpha?user_id_type=user_id", token, "", 403)
	call(t, g, "GET", chatListPath+"/oc_alpha?user_id_type=open_id", legacy, "", 200)
	for _, reader := range []string{other, legacy} {
		call(t, g, "GET", chatListPath+"?user_id_type=user_id", reader, "", 403)
		call(t, g, "GET", chatSearchPath+"?query=Group&user_id_type=union_id", reader, "", 200)
	}
	call(t, g, "POST", messageListPath+"?receive_id_type=chat_id", token, `{"receive_id":"oc_alpha","msg_type":"text","content":"{}"}`, 200)
	call(t, g, "POST", messageListPath+"?receive_id_type=chat_id", token, `{"receive_id":"oc_beta","msg_type":"text","content":"{}"}`, 403)
	call(t, g, "POST", messageListPath+"?receive_id_type=open_id", token, `{"receive_id":"ou_user","msg_type":"text","content":"{}"}`, 200)
	call(t, g, "POST", messageListPath+"?receive_id_type=user_id", token, `{"receive_id":"employee","msg_type":"text","content":"{}"}`, 403)
	call(t, g, "GET", "/open-apis/docx/v1/documents/doc_alpha", token, "", 200)
	call(t, g, "GET", messageListPath+"/om_first?card_msg_content_type=user_card_content&with_sender_name=true", token, "", 200)
	resReq := httptest.NewRequest("GET", messageListPath+"/om_first/resources/file_alpha?type=file", nil)
	resReq.Header.Set("Authorization", "Bearer "+token)
	resRec := httptest.NewRecorder()
	g.ServeHTTP(resRec, resReq)
	if resRec.Code != 200 || resRec.Body.String() != "media-bytes" {
		t.Fatalf("expected allowed message resource download, got %d %q", resRec.Code, resRec.Body.String())
	}
	resDenied := httptest.NewRequest("GET", messageListPath+"/om_other/resources/file_beta?type=file", nil)
	resDenied.Header.Set("Authorization", "Bearer "+token)
	resDeniedRec := httptest.NewRecorder()
	g.ServeHTTP(resDeniedRec, resDenied)
	if resDeniedRec.Code != 403 {
		t.Fatalf("expected denied message resource download, got %d", resDeniedRec.Code)
	}
	call(t, g, "GET", messageListPath+"/om_other", token, "", 403)
	history := messageListPath + "?container_id_type=chat&container_id=oc_alpha"
	page = call(t, g, "GET", history+"&card_msg_content_type=user_card_content&only_thread_root_messages=true&with_sender_name=false", token, "", 200)["data"].(map[string]any)
	if page["page_token"] != "upstream-messages" {
		t.Fatal(page)
	}
	call(t, g, "GET", history+"&page_token=upstream-messages", token, "", 200)
	call(t, g, "GET", history+"&page_size=51", token, "", 400)
	call(t, g, "GET", history+"&sort_type=invalid", token, "", 400)
	call(t, g, "GET", history+"&page_token=other-chat-page", token, "", 403)
	call(t, g, "GET", history+"&container_id=oc_beta", token, "", 400)
	call(t, g, "GET", history+"&start_time=123", token, "", 403)
	call(t, g, "GET", messageListPath+"?container_id_type=thread&container_id=omt_alpha", token, "", 200)
	call(t, g, "GET", messageListPath+"?container_id_type=thread&container_id=omt_test", token, "", 403)
	_, missing := add("missing", []string{"oc_missing"}, scopes)
	call(t, g, "GET", chatListPath+"/oc_missing", missing, "", 403)
	call(t, g, "GET", messageListPath+"?container_id_type=chat&container_id=oc_missing", missing, "", 403)
	_, direct := add("direct", []string{"oc_direct"}, scopes)
	call(t, g, "GET", chatListPath+"/oc_direct", direct, "", 403)
	call(t, g, "GET", messageListPath+"/om_direct", direct, "", 200)
	call(t, g, "GET", messageListPath+"?container_id_type=chat&container_id=oc_direct", direct, "", 403)
	page = call(t, g, "GET", member+"/requests?path_template="+url.QueryEscape(chatDetailPath), "maintainer", "", 200)
	auditID := page["data"].([]any)[0].(map[string]any)["id"].(string)
	call(t, g, "GET", member+"/requests/"+auditID, "maintainer", "", 200)
	docAuditPage := call(t, g, "GET", member+"/requests?path_template="+url.QueryEscape("/open-apis/docx/v1/documents/{document_id}"), "maintainer", "", 200)
	docAuditID := docAuditPage["data"].([]any)[0].(map[string]any)["id"].(string)
	call(t, g, "GET", member+"/requests/"+docAuditID, "maintainer", "", 200)

	call(t, g, "PATCH", admin, "admin", `{"allowed_chat_ids":["oc_alpha","oc_alpha"]}`, 400)
	call(t, g, "PATCH", admin, "admin", `{"allowed_chat_ids":["*"]}`, 400)
	call(t, g, "PATCH", admin, "admin", `{"allow_websocket_response":true}`, 400)
	call(t, g, "PATCH", member, "maintainer", `{"allowed_chat_ids":null}`, 403)
	call(t, g, "PATCH", admin, "admin", `{"consumer_name":"renamed"}`, 200)
	call(t, g, "GET", chatListPath+"/oc_alpha", token, "", 200)

	ctx, cancel := context.WithTimeout(t.Context(), testChatTimeout)
	defer cancel()
	response := httptest.NewRecorder()
	finished := make(chan struct{})
	request := httptest.NewRequestWithContext(ctx, "GET", chatListPath+"/oc_alpha?user_id_type=union_id", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	go func() {
		g.ServeHTTP(response, request)
		close(finished)
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("request did not reach upstream")
	}
	call(t, g, "PATCH", admin, "admin", `{"allowed_chat_ids":[]}`, 200)
	close(release)
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("request did not finish")
	}
	if response.Code != 403 || strings.Contains(response.Body.String(), "Runtime Oncall") {
		t.Fatalf("revoked request returned chat data: %d %s", response.Code, response.Body)
	}
	page = call(t, g, "GET", next, token, "", 200)["data"].(map[string]any)
	if len(page["items"].([]any)) != 0 || page["has_more"] != false {
		t.Fatal(page)
	}
	call(t, g, "GET", history+"&page_token=upstream-messages", token, "", 403)
	page = call(t, g, "GET", chatListPath, token, "", 200)["data"].(map[string]any)
	if len(page["items"].([]any)) != 0 {
		t.Fatal(page)
	}
	call(t, g, "GET", messageListPath+"/om_first", token, "", 403)
	call(t, g, "GET", "/open-apis/docx/v1/documents/doc_alpha", token, "", 200)
	call(t, g, "GET", member+"/requests/"+auditID, "maintainer", "", 404)
	call(t, g, "GET", member+"/requests/"+docAuditID, "maintainer", "", 200)
	call(t, g, "PATCH", admin, "admin", `{"allowed_chat_ids":null}`, 200)
	call(t, g, "GET", chatListPath+"/oc_alpha", token, "", 200)
}

func TestChatSearchV2ScopesAndAllowlist(t *testing.T) {
	const path = "/open-apis/im/v2/chats/search"
	const search = `{"query":"Runtime","filter":{"chat_modes":["default","thread"]}}`
	const otherSearch = `{"query":"Runtime","filter":{"chat_modes":["thread"]}}`
	result := func(id, chatID, mode string) map[string]any {
		return map[string]any{"id": id, "display_info": "Runtime " + chatID,
			"meta_data": map[string]string{"chat_id": chatID, "chat_mode": mode}}
	}
	var searchCalls atomic.Int32
	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testTenantPath:
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "mock-token", "expire": 7200})
		case path:
			searchCalls.Add(1)
			body, err := io.ReadAll(r.Body)
			if err != nil || !amongst(string(body), search, otherSearch) || r.Method != http.MethodPost || r.URL.Query().Get("user_id_type") != "open_id" ||
				r.Header.Get("Authorization") != "Bearer mock-token" || r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("unexpected v2 search request: %s %s, body %q, error %v", r.Method, r.URL, body, err)
			}
			data := map[string]any{"total": 87, "notice": "upstream notice", "has_more": false}
			switch r.URL.Query().Get("page_token") {
			case "":
				data["items"] = []map[string]any{
					result("internal-1", "oc_denied", "group"),
					result("oc_denied", "oc_alpha", "group"),
					result("internal-2", "oc_alpha", "group"),
					result("oc_alpha", "", "group"),
				}
				data["has_more"], data["page_token"] = true, "feishu-cursor"
			case "feishu-cursor":
				data["items"] = []map[string]any{
					result("internal-2", "oc_alpha", "group"),
					result("internal-3", "oc_omega", "topic"),
				}
			default:
				t.Errorf("unexpected upstream cursor: %s", r.URL.RawQuery)
			}
			writeJSON(w, 200, map[string]any{"code": 0, "data": data})
		default:
			http.NotFound(w, r)
		}
	}))
	register(t, g, "enabled")
	add := func(name string, ids, scopes []string) string {
		t.Helper()
		_, secret := addConsumer(t, g, jsonText(map[string]any{"consumer_name": name, "event_types": []string{},
			"scopes": scopes, "allowed_chat_ids": ids}), 201)
		credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
		return call(t, g, "POST", testTenantPath, "", credentials, 200)["tenant_access_token"].(string)
	}
	scope := []string{"im:chat:read"}
	restricted := add("restricted", []string{"oc_alpha", "oc_omega", "oc_absent"}, scope)
	other := add("other filter", []string{"oc_omega"}, scope)
	legacy := add("legacy", nil, scope)
	noScope := add("missing search scope", []string{"oc_alpha"}, []string{"contact:user.employee_id:readonly"})
	empty := add("empty allowlist", []string{}, scope)
	target := path + "?user_id_type=open_id&page_size=1"
	call(t, g, "POST", target, noScope, search, 403)
	call(t, g, "GET", target, restricted, "", 403)
	call(t, g, "POST", target+"&page_token=feishu-cursor", restricted, search, 400)
	for _, reader := range []string{restricted, legacy} {
		call(t, g, "POST", path+"?user_id_type=user_id", reader, search, 403)
		call(t, g, "POST", target+"&user_id_type=user_id", reader, search, 400)
		call(t, g, "POST", path+"?user_id_type=", reader, search, 400)
	}
	if searchCalls.Load() != 0 {
		t.Fatal("denied searches reached Feishu")
	}
	checkPage := func(token, pageToken, expectedID string, total int, hasMore bool) {
		t.Helper()
		url := target
		if pageToken != "" {
			url += "&page_token=" + pageToken
		}
		data := call(t, g, "POST", url, token, search, 200)["data"].(map[string]any)
		items := data["items"].([]any)
		if data["total"] != float64(total) || data["has_more"] != hasMore || data["notice"] != nil ||
			(hasMore && data["page_token"] != "1") || (!hasMore && data["page_token"] != nil) {
			t.Fatalf("unexpected v2 metadata: %v", data)
		}
		if expectedID == "" {
			if len(items) != 0 {
				t.Fatalf("expected no search results, got %v", items)
			}
		} else if len(items) != 1 || items[0].(map[string]any)["id"] != expectedID {
			t.Fatalf("expected only %s, got %v", expectedID, items)
		}
	}
	checkPage(restricted, "", "internal-2", 2, true)
	checkPage(restricted, "1", "internal-3", 2, false)
	checkPage(other, "", "internal-3", 1, false)
	if got := searchCalls.Load(); got != 2 {
		t.Fatalf("v2 search pagination and different allowlists should reuse two upstream pages, got %d calls", got)
	}
	call(t, g, "POST", target, restricted, otherSearch, 200)
	if got := searchCalls.Load(); got != 4 {
		t.Fatalf("a different v2 filter should fetch its own pages, got %d calls", got)
	}
	beforeEmpty := searchCalls.Load()
	checkPage(empty, "", "", 0, false)
	if searchCalls.Load() != beforeEmpty {
		t.Fatal("empty allowlist queried Feishu")
	}
	data := call(t, g, "POST", target, legacy, search, 200)["data"].(map[string]any)
	if data["total"] != float64(87) || data["page_token"] != "feishu-cursor" || len(data["items"].([]any)) != 4 {
		t.Fatalf("expected the original v2 response for unrestricted consumers, got %v", data)
	}
}

func TestBatchMessageRead(t *testing.T) {
	message := func(id, chatID string) map[string]any {
		return map[string]any{"message_id": id, "chat_id": chatID}
	}
	fixtures := map[string]map[string]any{
		"om_first":      message("om_first", "oc_alpha"),
		"om_second":     message("om_second", "oc_omega"),
		"om_other":      message("om_other", "oc_beta"),
		"om_direct":     message("om_direct", "oc_direct"),
		"om_unexpected": message("om_unrequested", "oc_alpha"),
		"om_unknown":    message("om_unknown", ""),
	}
	var batchCalls atomic.Int32
	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := func(data map[string]any) { writeJSON(w, 200, map[string]any{"code": 0, "data": data}) }
		switch r.URL.Path {
		case testTenantPath:
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "mock-token", "expire": 7200})
		case chatListPath + "/oc_alpha", chatListPath + "/oc_beta":
			ok(map[string]any{"chat_mode": "group"})
		case chatListPath + "/oc_omega":
			ok(map[string]any{"chat_mode": "topic"})
		case chatListPath + "/oc_direct":
			ok(map[string]any{"chat_mode": "p2p"})
		case messageBatchPath:
			batchCalls.Add(1)
			query := r.URL.Query()
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer mock-token" ||
				query.Get("card_msg_content_type") != "raw_card_content" || query.Get("with_sender_name") != "true" {
				t.Errorf("unexpected batch request: %s %s", r.Method, r.URL)
			}
			items := []map[string]any{}
			for _, id := range query["message_ids"] {
				if item := fixtures[id]; item != nil {
					items = append(items, item)
				}
			}
			ok(map[string]any{"items": items})
		default:
			http.NotFound(w, r)
		}
	}))
	register(t, g, "enabled")
	add := func(name string, chats, scopes []string) string {
		t.Helper()
		_, secret := addConsumer(t, g, jsonText(map[string]any{
			"consumer_name": name, "event_types": []string{}, "scopes": scopes, "allowed_chat_ids": chats,
		}), 201)
		credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
		return call(t, g, "POST", testTenantPath, "", credentials, 200)["tenant_access_token"].(string)
	}
	restricted := add("batch reader", []string{"oc_alpha", "oc_omega"}, []string{"im:message:readonly", "im:message.group_msg"})
	unrestricted := add("unrestricted reader", nil, []string{"im:message"})
	noScope := add("missing batch scope", []string{"oc_alpha"}, []string{"im:chat:read"})
	base := messageBatchPath + "?card_msg_content_type=raw_card_content&with_sender_name=true"
	batch := func(ids ...string) string {
		return base + "&" + url.Values{"message_ids": ids}.Encode()
	}
	call(t, g, "GET", batch("om_first"), noScope, "", 403)
	call(t, g, "GET", base, restricted, "", 400)
	call(t, g, "GET", batch("om_first,om_second"), restricted, "", 400)
	call(t, g, "GET", batch("om_first")+strings.Repeat("&message_ids=om_first", maxMessageBatch), restricted, "", 400)
	call(t, g, "GET", batch("om_first")+"&user_id_type=user_id", restricted, "", 403)
	if batchCalls.Load() != 0 {
		t.Fatal("invalid or unauthorized requests reached Feishu")
	}

	checkItems := func(token string, ids ...string) {
		t.Helper()
		data := call(t, g, "GET", batch(ids...), token, "", 200)["data"].(map[string]any)
		var got []string
		for _, value := range data["items"].([]any) {
			got = append(got, value.(map[string]any)["message_id"].(string))
		}
		if !slices.Equal(got, ids) {
			t.Fatalf("message IDs: got %v, want %v", got, ids)
		}
	}
	checkItems(restricted, "om_first", "om_second", "om_direct")
	checkItems(unrestricted, "om_first", "om_other")
	for _, denied := range []string{"om_other", "om_missing", "om_unexpected", "om_unknown"} {
		res := call(t, g, "GET", batch("om_first", denied), restricted, "", 403)
		if stringField(objectField(res, "error"), "code") != chatScopeDenied || res["data"] != nil {
			t.Fatalf("%s: batch should be fully denied, got %v", denied, res)
		}
	}
}

func TestStaticChatEventsAndAudit(t *testing.T) {
	const reactionAdded = "im.message.reaction.created_v1"
	const reactionRemoved = "im.message.reaction.deleted_v1"
	directChatEvents := []string{
		"im.chat.updated_v1", "im.chat.disbanded_v1",
		botAddedEvent, "im.chat.member.bot.deleted_v1",
		"im.chat.member.user.added_v1", "im.chat.member.user.deleted_v1", "im.chat.member.user.withdrawn_v1",
		"im.message.recalled_v1",
	}
	peer := make(chan *websocket.Conn, 1)
	var messageLookups, chatLookups atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testTenantPath:
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "mock-token", "expire": 7200})
		case messageListPath + "/om_old", messageListPath + "/om_private":
			messageLookups.Add(1)
			id := strings.TrimPrefix(r.URL.Path, messageListPath+"/")
			chatID := "oc_beta"
			if id == "om_private" {
				chatID = "oc_direct"
			}
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
				"items": []map[string]string{{"message_id": id, "chat_id": chatID}},
			}})
		case messageListPath + "/om_missing":
			messageLookups.Add(1)
			writeJSON(w, 200, map[string]any{"code": 230002})
		case chatListPath + "/oc_direct":
			chatLookups.Add(1)
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]string{"chat_mode": "p2p"}})
		case "/callback/ws/endpoint":
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
				"URL": "ws://" + r.Host + "/socket?device_id=upstream&service_id=1001", "ClientConfig": clientConfig{30, -1, 5, 3},
			}})
		case "/socket":
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			peer <- conn
			for {
				if _, _, err := conn.Read(t.Context()); err != nil {
					return
				}
			}
		default:
			http.NotFound(w, r)
		}
	})
	g := startTest(t, upstream)
	register(t, g, "enabled")
	ctx, cancel := context.WithTimeout(t.Context(), testChatTimeout)
	defer cancel()
	var upstreamWS *websocket.Conn
	select {
	case upstreamWS = <-peer:
	case <-ctx.Done():
		t.Fatal("upstream not connected")
	}
	maintainer := call(t, g, "GET", api+"/me", "maintainer", "", 200)["user_id"].(string)
	add := func(chat string) (string, *websocket.Conn) {
		t.Helper()
		id, secret := addConsumer(t, g, jsonText(map[string]any{"consumer_name": chat,
			"event_types":      append([]string{messageReceiveEvent, "example.event", reactionAdded, reactionRemoved}, directChatEvents...),
			"scopes":           []string{"im:message.group_msg", "im:message.p2p_msg", "im:message:readonly", "im:chat"},
			"allowed_chat_ids": []string{chat}, "maintainer_user_ids": []string{maintainer}}), 201)
		for {
			info := call(t, g, "POST", "/callback/ws/endpoint", "", jsonText(map[string]string{"AppID": testApp, "AppSecret": secret}), 200)
			if info["code"] == float64(0) {
				endpoint := info["data"].(map[string]any)["URL"].(string)
				conn, _, err := websocket.Dial(ctx, endpoint, nil)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.CloseNow() })
				return id, conn
			}
			select {
			case <-ctx.Done():
				t.Fatal("gateway could not issue WebSocket ticket")
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	first, firstWS := add("oc_alpha")
	_, otherWS := add("oc_beta")
	send := func(id, kind, chat, chatType string) {
		t.Helper()
		event := map[string]any{"chat_id": chat, "message_id": "om_recalled"}
		if kind == messageReceiveEvent {
			event = map[string]any{"sender": map[string]string{"sender_type": "user"},
				"message": map[string]string{"chat_id": chat, "chat_type": chatType,
					"message_id": "om_" + id, "thread_id": "omt_" + id}}
		} else if isMessageReactionEvent(kind) {
			event = map[string]any{"message_id": chat}
		}
		payload := jsonText(map[string]any{
			"header": map[string]string{"event_type": kind, "event_id": id},
			"event":  event,
		})
		msg := frame{service: 1001, method: 1, headers: []header{{"type", "event"}, {"message_id", id}}, payload: []byte(payload)}
		if err := upstreamWS.Write(ctx, websocket.MessageBinary, msg.bytes()); err != nil {
			t.Fatal(err)
		}
	}
	read := func(conn *websocket.Conn, want string) {
		t.Helper()
		_, wire, err := conn.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		frame, err := decodeFrame(wire)
		if err != nil || frame.get("message_id") != want {
			t.Fatalf("expected %s, got %s: %v", want, frame.get("message_id"), err)
		}
	}
	send("p2p", messageReceiveEvent, "oc_alpha", "p2p")
	send("unknown", "example.event", "oc_alpha", "group")
	send("alpha", messageReceiveEvent, "oc_alpha", "group")
	send("beta", messageReceiveEvent, "oc_beta", "group")
	read(firstWS, "p2p")
	read(otherWS, "p2p")
	read(firstWS, "unknown")
	read(otherWS, "unknown")
	read(firstWS, "alpha")
	read(otherWS, "beta")
	for _, kind := range directChatEvents {
		send("alpha-"+kind, kind, "oc_alpha", "")
		send("beta-"+kind, kind, "oc_beta", "")
		read(firstWS, "alpha-"+kind)
		read(otherWS, "beta-"+kind)
	}
	send("reaction-cached", reactionAdded, "om_alpha", "")
	read(firstWS, "reaction-cached")
	if messageLookups.Load() != 0 || chatLookups.Load() != 0 {
		t.Fatal("reaction with cached message and chat type queried Feishu")
	}
	send("reaction-cold", reactionRemoved, "om_old", "")
	read(otherWS, "reaction-cold")
	send("reaction-reused", reactionAdded, "om_old", "")
	read(otherWS, "reaction-reused")
	if messageLookups.Load() != 1 || chatLookups.Load() != 0 {
		t.Fatal("old message should be resolved once and reuse the cached group type")
	}
	send("reaction-private", reactionRemoved, "om_private", "")
	read(firstWS, "reaction-private")
	read(otherWS, "reaction-private")
	if messageLookups.Load() != 2 || chatLookups.Load() != 1 {
		t.Fatal("a cold direct-message reaction should look up the message and its chat type")
	}
	send("reaction-unresolved", reactionAdded, "om_missing", "")
	send("reaction-invalid", reactionRemoved, "invalid", "")
	send("missing-chat", "im.chat.updated_v1", "", "")
	send("marker", "example.event", "", "")
	read(firstWS, "marker")
	read(otherWS, "marker")
	for {
		var skipped bool
		err := g.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM event_audit
 WHERE consumer_id=$1 AND data->>'event_id'='reaction-unresolved' AND data->>'reason_code'=$2)`, first, chatScopeDenied).Scan(&skipped)
		if err != nil {
			t.Fatal(err)
		}
		if skipped {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("unresolved reaction was not skipped")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if messageLookups.Load() != 3 || chatLookups.Load() != 1 {
		t.Fatal("failed lookup should skip the reaction and malformed IDs should not reach Feishu")
	}
	app, err := lookupApp(ctx, g.db, testApp)
	if err != nil {
		t.Fatal(err)
	}
	if chatID, ok := g.chats.messages.Get(app.resourceKey("om_alpha")); !ok || chatID != "oc_alpha" {
		t.Fatalf("message cache not primed by WebSocket: %q", chatID)
	}
	if chatID, ok := g.chats.threads.Get(app.resourceKey("omt_alpha")); !ok || chatID != "oc_alpha" {
		t.Fatalf("thread cache not primed by WebSocket: %q", chatID)
	}
	path := api + "/apps/" + testApp + "/consumers/" + first
	for {
		list := call(t, g, "GET", path+"/events?event_id=marker", "maintainer", "", 200)
		if list["total"] == float64(1) {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("event audit did not arrive")
		case <-time.After(20 * time.Millisecond):
		}
	}
	detail := call(t, g, "GET", path+"/events/alpha", "maintainer", "", 200)
	if raw := detail["deliveries"].([]any)[0].(map[string]any)["raw_event"]; !strings.Contains(raw.(string), "oc_alpha") {
		t.Fatal(detail)
	}
	call(t, g, "GET", path+"/events/p2p", "maintainer", "", 200)
	call(t, g, "GET", path+"/events/unknown", "maintainer", "", 200)
	call(t, g, "GET", path+"/events/beta", "maintainer", "", 404)
	call(t, g, "GET", path+"/events/alpha-im.message.recalled_v1", "maintainer", "", 200)
	call(t, g, "GET", path+"/events/beta-im.message.recalled_v1", "maintainer", "", 404)
	for _, id := range []string{"reaction-cached", "reaction-private"} {
		detail := call(t, g, "GET", path+"/events/"+id, "maintainer", "", 200)
		if raw := detail["deliveries"].([]any)[0].(map[string]any)["raw_event"]; raw == nil {
			t.Fatalf("%s: expected the delivered reaction payload", id)
		}
	}
	call(t, g, "GET", path+"/events/reaction-cold", "maintainer", "", 404)
	admin := api + "/admin/apps/" + testApp + "/consumers/" + first
	call(t, g, "PATCH", admin, "admin", `{"allowed_chat_ids":[]}`, 200)
	send("revoked-group", messageReceiveEvent, "oc_alpha", "group")
	send("after-update", "example.event", "", "")
	read(firstWS, "after-update")
	call(t, g, "GET", path+"/events/alpha", "maintainer", "", 404)
	call(t, g, "GET", path+"/events/alpha-im.message.recalled_v1", "maintainer", "", 404)
	call(t, g, "GET", path+"/events/reaction-cached", "maintainer", "", 404)
	call(t, g, "GET", path+"/events/reaction-private", "maintainer", "", 200)
	call(t, g, "GET", path+"/events/p2p", "maintainer", "", 200)
	call(t, g, "GET", path+"/events/unknown", "maintainer", "", 200)
	call(t, g, "GET", api+"/admin/events/alpha", "admin", "", 200)
}

func TestReactionLookupKeepsReadingAndUsesCurrentAllowlist(t *testing.T) {
	const reactionAdded = "im.message.reaction.created_v1"
	started, release := make(chan struct{}), make(chan struct{})
	g, upstream, ctx := startChatRuleTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != messageListPath+"/om_slow" {
			http.NotFound(w, r)
			return
		}
		close(started)
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
			"items": []map[string]string{{"message_id": "om_slow", "chat_id": "oc_alpha"}},
		}})
	})
	newSubscriber := func(name string) (string, string) {
		t.Helper()
		return addConsumer(t, g, jsonText(map[string]any{
			"consumer_name": name, "allowed_chat_ids": []string{"oc_alpha"},
			"event_types": []string{messageReceiveEvent, reactionAdded},
			"scopes":      []string{"im:message.group_msg", "im:message.reactions:read"},
		}), 201)
	}
	currentID, currentSecret := newSubscriber("current")
	_, otherSecret := newSubscriber("other")
	current := connectChatRuleSubscriber(t, g, ctx, currentSecret)
	other := connectChatRuleSubscriber(t, g, ctx, otherSecret)
	read := func(ws *websocket.Conn, want string) frame {
		t.Helper()
		_, wire, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		f, err := decodeFrame(wire)
		if err != nil || f.get("message_id") != want {
			t.Fatalf("expected %s, got %s: %v", want, f.get("message_id"), err)
		}
		return f
	}
	readACK := func(want string) {
		t.Helper()
		f := read(upstream, want)
		if f.get("biz_rt") == "" || string(f.payload) != `{"code":200}` {
			t.Fatalf("invalid ACK for %s: %s", want, f.payload)
		}
	}
	sendMessage := func(id, chat string) {
		t.Helper()
		sendChatRuleEvent(t, ctx, upstream, id, id, messageReceiveEvent, map[string]any{
			"sender":  map[string]string{"sender_type": "user"},
			"message": map[string]string{"chat_type": "group", "chat_id": chat, "message_id": "om_" + id},
		})
	}
	sendChatRuleEvent(t, ctx, upstream, "slow", "slow", reactionAdded, map[string]any{"message_id": "om_slow"})
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("Feishu lookup did not start")
	}
	sendMessage("ordinary", "oc_alpha")
	readACK("ordinary")
	read(current, "ordinary")
	read(other, "ordinary")

	admin := api + "/admin/apps/" + testApp + "/consumers/" + currentID
	call(t, g, "PATCH", admin, "admin", `{"allowed_chat_ids":["oc_beta"]}`, 200)
	close(release)
	readACK("slow")
	read(other, "slow")
	sendMessage("marker", "oc_beta")
	read(current, "marker")
}

func TestReactionQueueFullSkipsRestrictedConsumers(t *testing.T) {
	const reactionAdded = "im.message.reaction.created_v1"
	g, upstream, ctx := startChatRuleTest(t, http.NotFound)
	// Fill the reaction queue without relying on HTTP request timing.
	g.reactionQueue.Close()
	started := make(chan struct{})
	g.reactionQueue = workqueue.New(g.ctx, 1, 1, func(ctx context.Context, _ reactionJob) {
		close(started)
		<-ctx.Done()
	})
	if !g.reactionQueue.TrySubmit(ctx, reactionJob{}) {
		t.Fatal("could not occupy the reaction worker")
	}
	<-started
	if !g.reactionQueue.TrySubmit(ctx, reactionJob{}) {
		t.Fatal("could not fill the reaction queue")
	}
	newSubscriber := func(name string, chats []string) *websocket.Conn {
		t.Helper()
		_, secret := addConsumer(t, g, jsonText(map[string]any{
			"consumer_name": name, "allowed_chat_ids": chats,
			"event_types": []string{reactionAdded, "example.event"},
			"scopes":      []string{"im:message.reactions:read"},
		}), 201)
		return connectChatRuleSubscriber(t, g, ctx, secret)
	}
	restricted := newSubscriber("restricted", []string{"oc_alpha"})
	unrestricted := newSubscriber("unrestricted", nil)
	sendChatRuleEvent(t, ctx, upstream, "overflow", "overflow", reactionAdded, map[string]any{"message_id": "om_overflow"})
	sendChatRuleEvent(t, ctx, upstream, "marker", "marker", "example.event", nil)
	read := func(ws *websocket.Conn, want string) frame {
		t.Helper()
		_, wire, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		f, err := decodeFrame(wire)
		if err != nil || f.get("message_id") != want {
			t.Fatalf("expected %s, got %s: %v", want, f.get("message_id"), err)
		}
		return f
	}
	if ack := read(upstream, "overflow"); string(ack.payload) != `{"code":200}` {
		t.Fatalf("invalid overflow ACK: %s", ack.payload)
	}
	read(unrestricted, "overflow")
	read(unrestricted, "marker")
	read(restricted, "marker")
}

func TestChatReadUnitValidationAndUpstreamMapping(t *testing.T) {
	consumer := consumerView{consumerRow: consumerRow{
		ID:           "consumer-1",
		AppUUID:      "app-uuid-1",
		AllowedChats: []string{"oc_alpha", "oc_missing"},
	}}
	checkRead := func(rawURL string, wantErr *apiError) chatRead {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, rawURL, nil)
		p, err := canonicalPath(req)
		if err != nil {
			t.Fatalf("canonicalPath(%s): %v", rawURL, err)
		}
		read, gotErr := restrictedChatRead(req, p, openAPIRule(http.MethodGet, p), consumer)
		if gotErr != wantErr {
			t.Fatalf("%s: got error %v, want %v", rawURL, gotErr, wantErr)
		}
		return read
	}

	checkRead(messageListPath+"?container_id_type=chat&container_id=oc_alpha&page_size=50&card_msg_content_type=user_card_content&only_thread_root_messages=true&with_sender_name=false", nil)
	checkRead(messageListPath+"?container_id_type=chat&container_id=oc_alpha&page_size=51", errInvalid)
	checkRead(messageListPath+"?container_id_type=chat&container_id=oc_alpha&page_size=0", errInvalid)
	checkRead(messageGetPath[:len(messageListPath)]+"/om_first?user_id_type=open_id&card_msg_content_type=user_card_content&with_sender_name=true", nil)
	checkRead(chatListPath+"?page_size=100&types=group", nil)
	checkRead(chatListPath+"?page_size=101", errInvalid)
	checkRead(chatSearchPath+"?query=oncall&page_size=20&user_id_type=open_id", nil)
	checkRead(chatSearchPath+"?page_size=101", errInvalid)
	checkRead(chatSearchPath+"?types=group", errInvalid)

	var detailCalls, messageCalls, threadCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case chatListPath:
			if r.URL.Query().Get("sort_type") == "bad" {
				writeJSON(w, 200, map[string]any{"code": 232001, "msg": "invalid parameter"})
				return
			}
			writeJSON(w, 200, map[string]any{"code": 99991400, "msg": "rate limited"})
		case chatListPath + "/oc_alpha":
			detailCalls.Add(1)
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"chat_mode": "group"}})
		case chatSearchPath:
			if r.URL.Query().Get("types") != "" {
				t.Error("search endpoint must not receive chat-list types parameter")
			}
			if r.URL.Query().Get("page_token") == "" {
				writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
					"items":      []map[string]string{{"chat_id": "oc_public_unallowed", "name": "Public Group"}},
					"has_more":   true,
					"page_token": "search-page-2",
				}})
				return
			}
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
				"items":    []map[string]string{{"chat_id": "oc_alpha", "name": "Allowed Group"}, {"chat_id": "oc_missing", "name": "Second Allowed"}},
				"has_more": false,
			}})
		case chatListPath + "/oc_beta":
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"chat_mode": "group"}})
		case chatListPath + "/oc_missing":
			writeJSON(w, 200, map[string]any{"code": 232002, "msg": "bot is not in chat"})
		case messageListPath:
			if r.URL.Query().Get("sort_type") == "bad" {
				writeJSON(w, 200, map[string]any{"code": 230001, "msg": "invalid parameter"})
				return
			}
			chat := r.URL.Query().Get("container_id")
			if r.URL.Query().Get("container_id_type") == "thread" {
				threadCalls.Add(1)
				switch chat {
				case "omt_alpha":
					chat = "oc_alpha"
				case "omt_beta":
					chat = "oc_beta"
				default:
					writeJSON(w, 200, map[string]any{"code": 230001, "msg": "invalid thread"})
					return
				}
			}
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
				"items":    []map[string]string{{"chat_id": chat, "message_id": "om_1"}},
				"has_more": false,
			}})
		case messageListPath + "/om_1":
			messageCalls.Add(1)
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
				"items": []map[string]string{{"chat_id": "oc_alpha", "message_id": "om_1"}},
			}})
		case messageListPath + "/om_merged":
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
				"items": []map[string]string{
					{"chat_id": "oc_alpha", "message_id": "om_merged"},
					{"chat_id": "oc_external_source", "message_id": "om_child_1", "upper_message_id": "om_merged"},
				},
			}})
		case messageListPath + "/om_child_1":
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
				"items": []map[string]string{{"chat_id": "oc_alpha", "message_id": "om_child_1", "upper_message_id": "om_merged"}},
			}})
		case messageListPath + "/om_deleted":
			writeJSON(w, 200, map[string]any{"code": 230002, "msg": "message not found"})
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer upstream.Close()
	origin, _ := url.Parse(upstream.URL)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	srv := &Server{config: Config{FeishuURL: origin}, transport: transport, chats: newChatCache()}
	app := appRow{ID: consumer.AppUUID, Version: 1}

	run := func(rawURL string, wantErr *apiError) {
		t.Helper()
		read := checkRead(rawURL, nil)
		_, err := srv.executeChatRead(t.Context(), app, read, consumer, "token")
		if err != wantErr {
			t.Fatalf("executeChatRead(%s): got %v, want %v", rawURL, err, wantErr)
		}
	}

	// Parameter and scope errors returned as HTTP 200 + Feishu non-zero code must not become 503.
	run(chatListPath+"?sort_type=bad", errInvalid)
	run(chatListPath, errUnavailable)
	run(chatListPath+"/oc_missing", errChatScope)
	run(messageListPath+"?container_id_type=chat&container_id=oc_alpha&sort_type=bad", errInvalid)
	run(messageListPath+"?container_id_type=chat&container_id=oc_missing", errChatScope)
	run(messageListPath+"/om_deleted", errChatScope)

	// Search filters out unallowed public/joined groups and paginates over allowed matches only.
	searchPage1, searchErr := srv.executeChatRead(t.Context(), app, checkRead(chatSearchPath+"?query=Group&page_size=1", nil), consumer, "token")
	if searchErr != nil {
		t.Fatalf("chat search page 1 failed: %v", searchErr)
	}
	searchData1 := objectField(searchPage1.body, "data")
	searchItems1 := searchData1["items"].([]map[string]any)
	if len(searchItems1) != 1 || stringField(searchItems1[0], "chat_id") != "oc_alpha" ||
		searchData1["has_more"] != true || searchData1["page_token"] != "1" {
		t.Fatalf("unexpected filtered search page 1: %+v", searchData1)
	}
	searchPage2, searchErr := srv.executeChatRead(t.Context(), app, checkRead(chatSearchPath+"?query=Group&page_size=1&page_token=1", nil), consumer, "token")
	if searchErr != nil {
		t.Fatalf("chat search page 2 failed: %v", searchErr)
	}
	searchData2 := objectField(searchPage2.body, "data")
	searchItems2 := searchData2["items"].([]map[string]any)
	if len(searchItems2) != 1 || stringField(searchItems2[0], "chat_id") != "oc_missing" || searchData2["has_more"] != false {
		t.Fatalf("unexpected filtered search page 2: %+v", searchData2)
	}

	// Repeated reads share the chat mode for an app's current credential version.
	run(messageListPath+"?container_id_type=chat&container_id=oc_alpha", nil)
	run(messageListPath+"?container_id_type=thread&container_id=omt_alpha", nil)
	run(messageListPath+"?container_id_type=thread&container_id=omt_beta", errChatScope)
	run(messageListPath+"/om_1?card_msg_content_type=user_card_content&with_sender_name=true", nil)
	run(messageListPath+"/om_merged", nil)
	if _, ok := srv.chats.messages.Get(app.resourceKey("om_child_1")); ok {
		t.Fatal("a forwarded child must be resolved independently")
	}
	if got := detailCalls.Load(); got != 1 {
		t.Fatalf("expected 1 upstream chat detail call with cache, got %d", got)
	}
	app.Version++
	run(messageListPath+"/om_1", nil)
	if got := detailCalls.Load(); got != 2 {
		t.Fatalf("expected cache invalidation to re-verify chat mode, got %d calls", got)
	}

	// Repeated ownership checks must reuse the mappings. A warmed mapping does
	// not authorize a different consumer or survive an app credential change.
	checkOwnership := func(owner appRow, c consumerView, plan chatAccessPlan, wantErr *apiError) {
		t.Helper()
		_, err := srv.verifyChatForwardPlan(t.Context(), owner, plan, c, "token")
		if err != wantErr {
			t.Fatalf("verifyChatForwardPlan(%+v): got %v, want %v", plan, err, wantErr)
		}
	}
	messagePlan := chatAccessPlan{messageIDs: []string{"om_1"}}
	threadPlan := chatAccessPlan{threadIDs: []string{"omt_alpha"}}
	msgBefore, threadBefore := messageCalls.Load(), threadCalls.Load()
	checkOwnership(app, consumer, messagePlan, nil)
	checkOwnership(app, consumer, messagePlan, nil)
	checkOwnership(app, consumer, threadPlan, nil)
	checkOwnership(app, consumer, threadPlan, nil)
	revoked := consumer
	revoked.AllowedChats = []string{}
	checkOwnership(app, revoked, messagePlan, errChatScope)
	checkOwnership(app, revoked, threadPlan, errChatScope)
	if messageCalls.Load() != msgBefore || threadCalls.Load() != threadBefore+1 {
		t.Fatalf("unexpected ownership reads: message=%d, thread=%d", messageCalls.Load()-msgBefore, threadCalls.Load()-threadBefore)
	}
	otherApp := appRow{ID: "app-uuid-2", Version: app.Version}
	checkOwnership(otherApp, consumer, messagePlan, nil)
	checkOwnership(otherApp, consumer, threadPlan, nil)
	if messageCalls.Load() != msgBefore+1 || threadCalls.Load() != threadBefore+2 {
		t.Fatal("another app reused cached ownership")
	}
	rotatedApp := app
	rotatedApp.Version++
	checkOwnership(rotatedApp, consumer, messagePlan, nil)
	checkOwnership(rotatedApp, consumer, threadPlan, nil)
	if messageCalls.Load() != msgBefore+2 || threadCalls.Load() != threadBefore+3 {
		t.Fatal("rotated credentials reused cached ownership")
	}

	// Verify route classification and forward-plan validation across non-IM, P2P, and IM routes.
	classify := func(method, rawURL, body string) (chatAccessPlan, *apiError) {
		t.Helper()
		req := httptest.NewRequest(method, rawURL, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		p, err := canonicalPath(req)
		if err != nil {
			t.Fatalf("canonicalPath(%s): %v", rawURL, err)
		}
		return classifyChatAccess(req, p, openAPIRule(method, p), consumer)
	}

	// Non-group endpoints bypass chat allowlist and rely on standard scopes.
	for _, tc := range []struct{ method, url, body string }{
		{"GET", "/open-apis/docx/v1/documents/doc_1", ""},
		{"GET", "/open-apis/calendar/v4/calendars", ""},
		{"GET", "/open-apis/unlisted/v1/custom", ""},
		{"GET", "/open-apis/im/v1/unlisted_chat_route", ""},
		{"POST", chatListPath, `{}`},
		{"POST", "/open-apis/message/v4/batch_send", `{}`},
		{"GET", "/open-apis/im/v1/batch_messages/bm_1/get_progress", ""},
		{"POST", "/open-apis/im/v1/images", ""},
		{"GET", "/open-apis/im/v1/files/file_1", ""},
		{"POST", "/open-apis/interactive/v1/card/update", `{"token":"c-1"}`},
		{"POST", messageListPath + "?receive_id_type=open_id", `{"receive_id":"ou_1","msg_type":"text","content":"{}"}`},
	} {
		plan, err := classify(tc.method, tc.url, tc.body)
		if err != nil || plan.mode != chatAccessBypass {
			t.Fatalf("%s %s: got (%+v, %v), want bypass", tc.method, tc.url, plan, err)
		}
	}

	// Unallowed target chats or unsupported source types are denied with chat_scope_denied.
	for _, tc := range []struct{ method, url, body string }{
		{"GET", "/open-apis/im/v1/files/folder_1/folder?srctype=messagelink&srcid=tok_1", ""},
		{"GET", chatListPath + "/oc_beta/members", ""},
		{"DELETE", chatListPath + "/oc_beta", ""},
		{"PATCH", chatListPath + "/oc_beta/members/me_join", ""},
		{"POST", messageListPath + "?receive_id_type=chat_id", `{"receive_id":"oc_beta","msg_type":"text","content":"{}"}`},
	} {
		if _, err := classify(tc.method, tc.url, tc.body); err != errChatScope {
			t.Fatalf("%s %s: got %v, want errChatScope", tc.method, tc.url, err)
		}
	}

	// Allowed group sub-resources, threads, folders, and message-scoped endpoints verify chat ownership.
	for _, tc := range []struct {
		method, url, body string
		wantChat          string
		wantErr           *apiError
	}{
		{"GET", chatListPath + "/oc_alpha/members", "", "oc_alpha", nil},
		{"DELETE", chatListPath + "/oc_alpha", "", "oc_alpha", nil},
		{"PATCH", chatListPath + "/oc_alpha/members/me_join", "", "oc_alpha", nil},
		{"GET", "/open-apis/docx/v1/chats/oc_alpha/announcement", "", "oc_alpha", nil},
		{"POST", messageListPath + "?receive_id_type=chat_id", `{"receive_id":"oc_alpha","msg_type":"text","content":"{}"}`, "oc_alpha", nil},
		{"POST", messageListPath + "?receive_id_type=thread_id", `{"receive_id":"omt_alpha","msg_type":"text","content":"{}"}`, "oc_alpha", nil},
		{"POST", messageListPath + "?receive_id_type=thread_id", `{"receive_id":"omt_beta","msg_type":"text","content":"{}"}`, "", errChatScope},
		{"POST", "/open-apis/im/v1/threads/omt_alpha/forward?receive_id_type=chat_id", `{"receive_id":"oc_alpha"}`, "oc_alpha", nil},
		{"POST", "/open-apis/im/v1/threads/omt_beta/forward?receive_id_type=open_id", `{"receive_id":"ou_1"}`, "", errChatScope},
		{"GET", messageListPath + "/om_1/resources/file_1?type=image", "", "oc_alpha", nil},
		{"GET", messageListPath + "/om_child_1/resources/file_1?type=file", "", "oc_alpha", nil},
		{"GET", "/open-apis/im/v1/files/folder_1/folder?srctype=message&srcid=om_1&recursive=true", "", "oc_alpha", nil},
		{"POST", messageListPath + "/om_1/reply", `{"msg_type":"text","content":"{}"}`, "oc_alpha", nil},
		{"GET", messageListPath + "/om_deleted/resources/file_1?type=file", "", "", errChatScope},
		{"POST", "/open-apis/ephemeral/v1/send", `{"chat_id":"oc_alpha","open_id":"ou_1"}`, "oc_alpha", nil},
		{"GET", "/open-apis/im/v1/pins?chat_id=oc_alpha", "", "oc_alpha", nil},
		{"POST", "/open-apis/im/v1/pins", `{"message_id":"om_1"}`, "oc_alpha", nil},
	} {
		req := httptest.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
		if tc.body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		p, _ := canonicalPath(req)
		plan, err := classifyChatAccess(req, p, openAPIRule(tc.method, p), consumer)
		if err != nil || plan.mode != chatAccessForward {
			t.Fatalf("%s %s: unexpected classify (%+v, %v)", tc.method, tc.url, plan, err)
		}
		if tc.body != "" {
			gotBody, _ := io.ReadAll(req.Body)
			if string(gotBody) != tc.body {
				t.Fatalf("%s %s: request body was not preserved for upstream proxy", tc.method, tc.url)
			}
		}
		chatID, verifyErr := srv.verifyChatForwardPlan(t.Context(), app, plan, consumer, "token")
		if verifyErr != tc.wantErr || chatID != tc.wantChat {
			t.Fatalf("%s %s: verify=(%q, %v), want (%q, %v)", tc.method, tc.url, chatID, verifyErr, tc.wantChat, tc.wantErr)
		}
	}

	// Group message IDs are nested, while the selected lifecycle and recall events carry a chat ID directly.
	for _, tc := range []struct {
		name, kind string
		event      map[string]any
		allowed    bool
		wantChat   string
	}{
		{"non-IM event", "drive.file.edit_v1", map[string]any{"file_token": "doc_1"}, true, ""},
		{"p2p message", messageReceiveEvent, map[string]any{"message": map[string]any{"chat_id": "oc_p2p", "chat_type": "p2p"}}, true, ""},
		{"allowed group message", messageReceiveEvent, map[string]any{"message": map[string]any{"chat_id": "oc_alpha", "chat_type": "group"}}, true, "oc_alpha"},
		{"denied group message", messageReceiveEvent, map[string]any{"message": map[string]any{"chat_id": "oc_beta", "chat_type": "group"}}, false, "oc_beta"},
		{"allowed group update", "im.chat.updated_v1", map[string]any{"chat_id": "oc_alpha"}, true, "oc_alpha"},
		{"denied recall", "im.message.recalled_v1", map[string]any{"chat_id": "oc_beta", "message_id": "om_other"}, false, "oc_beta"},
		{"invalid group event chat", "im.chat.disbanded_v1", map[string]any{"chat_id": "invalid"}, false, ""},
		{"missing group event chat", botAddedEvent, map[string]any{}, false, ""},
		{"card callback ignored", "card.action.trigger", map[string]any{"host": "im_message", "context": map[string]any{"open_chat_id": "oc_beta"}}, true, ""},
	} {
		sc := resolveEventChatScope(tc.kind, tc.event)
		if sc.allowedFor(consumer) != tc.allowed || sc.chatID != tc.wantChat {
			t.Fatalf("%s: scope=%+v allowed=%v, want allowed=%v chat=%q", tc.name, sc, sc.allowedFor(consumer), tc.allowed, tc.wantChat)
		}
	}
}
