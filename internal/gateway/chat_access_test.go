package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const testTenantPath = "/open-apis/auth/v3/tenant_access_token/internal"
const testChatTimeout = 8 * time.Second

func TestStaticChatAccess(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := func(data map[string]any) { writeJSON(w, 200, map[string]any{"code": 0, "data": data}) }
		switch r.URL.Path {
		case testTenantPath:
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "mock-token", "expire": 7200})
		case chatListPath:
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
		case messageListPath:
			chat := r.URL.Query().Get("container_id")
			if r.URL.Query().Has("start_time") || r.URL.Query().Get("page_token") == "other-chat-page" {
				chat = "oc_beta"
			}
			ok(map[string]any{"items": []map[string]string{{"chat_id": chat, "message_id": "om_first"}},
				"has_more": r.URL.Query().Get("page_token") == "", "page_token": "upstream-messages"})
		case messageListPath + "/om_first":
			ok(map[string]any{"items": []map[string]string{{"chat_id": "oc_alpha", "message_id": "om_first"}}})
		case messageListPath + "/om_other":
			ok(map[string]any{"items": []map[string]string{{"chat_id": "oc_beta", "message_id": "om_other"}}})
		case messageListPath + "/om_direct":
			ok(map[string]any{"items": []map[string]string{{"chat_id": "oc_direct", "message_id": "om_direct"}}})
		default:
			http.NotFound(w, r)
		}
	})
	g := startTest(t, upstream)
	register(t, g, "enabled")
	maintainer := call(t, g, "GET", api+"/me", "maintainer", "", 200)["user_id"].(string)
	scopes := []string{"im:chat:read", "im:message:readonly", "im:message:send_as_bot", "contact:user.employee_id:readonly"}
	add := func(name string, ids []string) (string, string) {
		t.Helper()
		id, secret := addConsumer(t, g, jsonText(map[string]any{"consumer_name": name, "event_types": []string{},
			"scopes": scopes, "allowed_chat_ids": ids, "maintainer_user_ids": []string{maintainer}}), 201)
		credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
		token := call(t, g, "POST", testTenantPath, "", credentials, 200)["tenant_access_token"].(string)
		return id, token
	}
	first, token := add("first", []string{"oc_alpha", "oc_omega"})
	_, other := add("other", []string{"oc_beta"})
	_, legacy := add("legacy", nil)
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
	call(t, g, "GET", chatListPath+"/search", token, "", 403)
	call(t, g, "POST", messageListPath, token, `{}`, 403)
	call(t, g, "GET", messageListPath+"/om_first", token, "", 200)
	call(t, g, "GET", messageListPath+"/om_other", token, "", 403)
	history := messageListPath + "?container_id_type=chat&container_id=oc_alpha"
	page = call(t, g, "GET", history, token, "", 200)["data"].(map[string]any)
	if page["page_token"] != "upstream-messages" {
		t.Fatal(page)
	}
	call(t, g, "GET", history+"&page_token=upstream-messages", token, "", 200)
	call(t, g, "GET", history+"&page_token=other-chat-page", token, "", 403)
	call(t, g, "GET", history+"&container_id=oc_beta", token, "", 400)
	call(t, g, "GET", history+"&start_time=123", token, "", 403)
	call(t, g, "GET", messageListPath+"?container_id_type=thread&container_id=omt_test", token, "", 403)
	_, direct := add("direct", []string{"oc_direct"})
	call(t, g, "GET", chatListPath+"/oc_direct", direct, "", 403)
	call(t, g, "GET", messageListPath+"/om_direct", direct, "", 403)
	call(t, g, "GET", messageListPath+"?container_id_type=chat&container_id=oc_direct", direct, "", 403)
	page = call(t, g, "GET", member+"/requests?path_template="+url.QueryEscape(chatDetailPath), "maintainer", "", 200)
	auditID := page["data"].([]any)[0].(map[string]any)["id"].(string)
	call(t, g, "GET", member+"/requests/"+auditID, "maintainer", "", 200)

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
	call(t, g, "GET", member+"/requests/"+auditID, "maintainer", "", 404)
	call(t, g, "PATCH", admin, "admin", `{"allowed_chat_ids":null}`, 200)
	call(t, g, "GET", chatListPath+"/oc_alpha", token, "", 200)
}

func TestStaticChatEventsAndAudit(t *testing.T) {
	peer := make(chan *websocket.Conn, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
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
			"event_types": []string{messageReceiveEvent, "example.event"}, "scopes": []string{"im:message.group_msg", "im:message.p2p_msg"},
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
		payload := jsonText(map[string]any{
			"header": map[string]string{"event_type": kind, "event_id": id},
			"event": map[string]any{"sender": map[string]string{"sender_type": "user"},
				"message": map[string]string{"chat_id": chat, "chat_type": chatType}},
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
	read(firstWS, "alpha")
	read(otherWS, "beta")
	path := api + "/apps/" + testApp + "/consumers/" + first
	for {
		list := call(t, g, "GET", path+"/events?event_id=alpha", "maintainer", "", 200)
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
	call(t, g, "GET", path+"/events/beta", "maintainer", "", 404)
	admin := api + "/admin/apps/" + testApp + "/consumers/" + first
	call(t, g, "PATCH", admin, "admin", `{"allowed_chat_ids":[]}`, 200)
	if _, _, err := firstWS.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatal("revoked WebSocket was not disconnected")
	}
	call(t, g, "GET", path+"/events/alpha", "maintainer", "", 404)
	call(t, g, "GET", api+"/admin/events/alpha", "admin", "", 200)
}
