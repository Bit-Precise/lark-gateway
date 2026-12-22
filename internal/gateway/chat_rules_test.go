package gateway

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestChatRulesFromBotAddedEvent(t *testing.T) {
	const rosterPath = "/open-apis/im/v1/chats/oc_joined/members/bots"
	const rule = `{"name":"ByteOncall in group","enabled":true,"conditions":[{"field":"bot_member_open_ids","operator":"contains","value":"ou_byteoncall"}]}`
	var rosterCalls atomic.Int32
	peer := make(chan *websocket.Conn, 1)
	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testTenantPath:
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "upstream-token", "expire": 7200})
		case "/callback/ws/endpoint":
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
				"URL": "ws://" + r.Host + "/socket?device_id=upstream&service_id=1001", "ClientConfig": downstreamConfig,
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
		case rosterPath:
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer upstream-token" {
				t.Error("roster request did not use the upstream app identity")
			}
			if rosterCalls.Add(1) == 1 {
				// The new membership may not be visible immediately.
				writeJSON(w, 200, map[string]any{"code": 232011})
				return
			}
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
				"items": []map[string]string{{"bot_id": "ou_byteoncall"}},
			}})
		default:
			http.NotFound(w, r)
		}
	}))
	register(t, g, "enabled")
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	var upstream *websocket.Conn
	select {
	case upstream = <-peer:
	case <-ctx.Done():
		t.Fatal("upstream did not connect")
	}
	create := func(name, rules string, want int) (string, string) {
		t.Helper()
		return addConsumer(t, g, `{"consumer_name":"`+name+`","event_types":["im.message.receive_v1"],"scopes":["im:message.group_msg"],"allowed_chat_ids":["oc_existing"],"allowed_chat_rules":`+rules+`}`, want)
	}
	id, secret := create("match", "["+rule+"]", 201)
	and := strings.Replace(rule, `"ou_byteoncall"}]`, `"ou_byteoncall"},{"field":"bot_member_open_ids","operator":"contains","value":"ou_missing"}]`, 1)
	orID, _ := create("or", "["+and+","+rule+"]", 201)
	noID, _ := create("no match", "["+and+"]", 201)
	disabledID, _ := create("disabled rule", "["+strings.Replace(rule, "true", "false", 1)+"]", 201)
	create("empty conditions", `[{"name":"invalid","enabled":true,"conditions":[]}]`, 400)
	create("unknown field", "["+strings.Replace(rule, "bot_member_open_ids", "unknown", 1)+"]", 400)
	create("null rules", "null", 400)
	admin := api + "/admin/apps/" + testApp + "/consumers/"
	call(t, g, "PATCH", admin+id, "admin", `{"allowed_chat_ids":null}`, 400)
	call(t, g, "PATCH", admin+id, "maintainer", `{"allowed_chat_rules":[]}`, 403)

	var downstream *websocket.Conn
	for downstream == nil {
		info := call(t, g, "POST", "/callback/ws/endpoint", "", jsonText(map[string]string{"AppID": testApp, "AppSecret": secret}), 200)
		if info["code"] == float64(0) {
			var err error
			downstream, _, err = websocket.Dial(ctx, info["data"].(map[string]any)["URL"].(string), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer downstream.CloseNow()
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("could not get a downstream ticket")
		case <-time.After(15 * time.Millisecond):
		}
	}
	send := func(eventID, wireID, kind string, event map[string]any) {
		t.Helper()
		payload := jsonText(map[string]any{"header": map[string]string{
			"app_id": testApp, "event_id": eventID, "event_type": kind,
		}, "event": event})
		f := frame{service: 1001, method: 1, headers: []header{{"type", "event"}, {"message_id", wireID}}, payload: []byte(payload)}
		if err := upstream.Write(ctx, websocket.MessageBinary, f.bytes()); err != nil {
			t.Fatal(err)
		}
	}
	send("unrelated", "unrelated", "im.chat.updated_v1", map[string]any{"chat_id": "oc_joined"})
	send("join", "join", botAddedEvent, map[string]any{"chat_id": "oc_joined"})
	readChats := func(id string) string {
		t.Helper()
		return jsonText(call(t, g, "GET", admin+id, "admin", "", 200)["allowed_chat_ids"])
	}
	for readChats(id) != `["oc_existing","oc_joined"]` {
		select {
		case <-ctx.Done():
			t.Fatal("chat rule did not add the matching group")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if readChats(orID) != `["oc_existing","oc_joined"]` || readChats(noID) != `["oc_existing"]` || readChats(disabledID) != `["oc_existing"]` {
		t.Fatal("unexpected AND, OR, or disabled rule behavior")
	}
	if rosterCalls.Load() != 2 {
		t.Fatalf("expected a shared roster lookup and one retry, got %d", rosterCalls.Load())
	}
	send("message", "message", messageReceiveEvent, map[string]any{
		"sender":  map[string]string{"sender_type": "user"},
		"message": map[string]string{"chat_type": "group", "chat_id": "oc_joined", "message_id": "om_message"},
	})
	_, wire, err := downstream.Read(ctx)
	if err != nil {
		t.Fatalf("existing WebSocket did not receive a message for the added group: %v", err)
	}
	got, err := decodeFrame(wire)
	if err != nil || got.get("message_id") != "message" {
		t.Fatalf("unexpected downstream message: %v", err)
	}
	call(t, g, "PATCH", admin+id, "admin", `{"allowed_chat_ids":["oc_existing"]}`, 200)
	send("join", "replayed-join", botAddedEvent, map[string]any{"chat_id": "oc_joined"})
	// Wait until the receive loop processes the replay before inspecting state.
	for {
		var seen bool
		if err := g.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM event_audit WHERE data->>'transport_message_id'='replayed-join')`).Scan(&seen); err != nil {
			t.Fatal(err)
		}
		if seen {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if readChats(id) != `["oc_existing"]` || rosterCalls.Load() != 2 {
		t.Fatal("a replay of the same Feishu event re-evaluated the allowlist")
	}
	cleared := call(t, g, "PATCH", admin+id, "admin", `{"allowed_chat_rules":[]}`, 200)
	if jsonText(cleared["allowed_chat_rules"]) != "[]" || jsonText(cleared["allowed_chat_ids"]) != `["oc_existing"]` {
		t.Fatal("clearing rules should preserve the allowlist")
	}
}
