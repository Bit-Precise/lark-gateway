package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const testChatRule = `{"name":"ByteOncall in group","enabled":true,"conditions":[{"field":"bot_member_open_ids","operator":"contains","value":"ou_byteoncall"}]}`

func startChatRuleTest(t *testing.T, handler http.HandlerFunc) (*testGateway, *websocket.Conn, context.Context) {
	t.Helper()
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
			<-t.Context().Done()
		default:
			handler(w, r)
		}
	}))
	register(t, g, "enabled")
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	t.Cleanup(cancel)
	select {
	case upstream := <-peer:
		return g, upstream, ctx
	case <-ctx.Done():
		t.Fatal("upstream did not connect")
		return nil, nil, nil
	}
}

func connectChatRuleSubscriber(t *testing.T, g *testGateway, ctx context.Context, secret string) *websocket.Conn {
	t.Helper()
	for {
		info := call(t, g, "POST", "/callback/ws/endpoint", "", jsonText(map[string]string{"AppID": testApp, "AppSecret": secret}), 200)
		if info["code"] == float64(0) {
			downstream, _, err := websocket.Dial(ctx, info["data"].(map[string]any)["URL"].(string), nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { downstream.CloseNow() })
			return downstream
		}
		select {
		case <-ctx.Done():
			t.Fatal("could not get a downstream ticket")
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func sendChatRuleEvent(t *testing.T, ctx context.Context, upstream *websocket.Conn, eventID, wireID, kind string, event map[string]any) {
	t.Helper()
	payload := jsonText(map[string]any{"header": map[string]string{
		"app_id": testApp, "event_id": eventID, "event_type": kind,
	}, "event": event})
	f := frame{service: 1001, method: 1, headers: []header{{"type", "event"}, {"message_id", wireID}}, payload: []byte(payload)}
	if err := upstream.Write(ctx, websocket.MessageBinary, f.bytes()); err != nil {
		t.Fatal(err)
	}
}

func TestChatRulesFromBotAddedEvent(t *testing.T) {
	const rosterPath = "/open-apis/im/v1/chats/oc_joined/members/bots"
	var rosterCalls atomic.Int32
	sendStarted, releaseSend := make(chan struct{}), make(chan struct{})
	g, upstream, ctx := startChatRuleTest(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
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
		case chatListPath + "/oc_unmatched/members/bots":
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"items": []any{}}})
		case chatListPath + "/oc_existing":
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]string{"chat_mode": "group"}})
		case messageListPath:
			close(sendStarted)
			select {
			case <-releaseSend:
				writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]string{"message_id": "om_sent"}})
			case <-r.Context().Done():
			}
		default:
			http.NotFound(w, r)
		}
	})
	create := func(name, rules string, want int) (string, string) {
		t.Helper()
		return addConsumer(t, g, `{"consumer_name":"`+name+`","event_types":["im.message.receive_v1","im.chat.member.bot.added_v1"],"scopes":["im:message.group_msg","im:message:send_as_bot","im:chat.members:bot_access"],"allowed_chat_ids":["oc_existing"],"allowed_chat_rules":`+rules+`}`, want)
	}
	id, secret := create("match", "["+testChatRule+"]", 201)
	and := strings.Replace(testChatRule, `"ou_byteoncall"}]`, `"ou_byteoncall"},{"field":"bot_member_open_ids","operator":"contains","value":"ou_missing"}]`, 1)
	orID, _ := create("or", "["+and+","+testChatRule+"]", 201)
	noID, _ := create("no match", "["+and+"]", 201)
	disabledID, _ := create("disabled rule", "["+strings.Replace(testChatRule, "true", "false", 1)+"]", 201)
	create("empty conditions", `[{"name":"invalid","enabled":true,"conditions":[]}]`, 400)
	create("unknown field", "["+strings.Replace(testChatRule, "bot_member_open_ids", "unknown", 1)+"]", 400)
	create("null rules", "null", 400)
	admin := api + "/admin/apps/" + testApp + "/consumers/"
	call(t, g, "PATCH", admin+id, "admin", `{"allowed_chat_ids":null}`, 400)
	call(t, g, "PATCH", admin+id, "maintainer", `{"allowed_chat_rules":[]}`, 403)

	downstream := connectChatRuleSubscriber(t, g, ctx, secret)
	credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
	token := call(t, g, "POST", testTenantPath, "", credentials, 200)["tenant_access_token"].(string)
	req := httptest.NewRequestWithContext(ctx, "POST", messageListPath+"?receive_id_type=chat_id", strings.NewReader(`{"receive_id":"oc_existing","msg_type":"text","content":"{}"}`))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	sendFinished := make(chan struct{})
	go func() {
		g.ServeHTTP(response, req)
		close(sendFinished)
	}()
	select {
	case <-sendStarted:
	case <-sendFinished:
		t.Fatalf("send did not reach Feishu: %d %s", response.Code, response.Body)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	send := func(eventID, wireID, kind string, event map[string]any) {
		t.Helper()
		sendChatRuleEvent(t, ctx, upstream, eventID, wireID, kind, event)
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
	close(releaseSend)
	select {
	case <-sendFinished:
		if response.Code != 200 || !strings.Contains(response.Body.String(), "om_sent") {
			t.Fatalf("send to existing chat failed after automatic grant: %d %s", response.Code, response.Body)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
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
	send("unmatched", "unmatched", botAddedEvent, map[string]any{"chat_id": "oc_unmatched"})
	// Wait for the subsequent job to finish so the replay has reached the rule queue.
	for {
		var complete bool
		if err := g.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM chat_rule_jobs WHERE event_key='event:unmatched' AND completed_at IS NOT NULL)`).Scan(&complete); err != nil {
			t.Fatal(err)
		}
		if complete {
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

func TestChatRulePersistenceFailureKeepsEventDelivery(t *testing.T) {
	g, upstream, ctx := startChatRuleTest(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != chatListPath+"/oc_followup/members/bots" {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{
			"items": []map[string]string{{"bot_id": "ou_byteoncall"}},
		}})
	})
	_, secret := addConsumer(t, g, `{"consumer_name":"existing subscriber","event_types":["im.chat.member.bot.added_v1"],"scopes":["im:chat.members:bot_access"]}`, 201)
	ruleConsumer, _ := addConsumer(t, g, `{"consumer_name":"rule subscriber","event_types":[],"scopes":[],"allowed_chat_ids":[],"allowed_chat_rules":[`+testChatRule+`]}`, 201)
	downstream := connectChatRuleSubscriber(t, g, ctx, secret)
	if _, err := g.db.ExecContext(ctx, `CREATE SEQUENCE chat_rule_insert_attempts;
 CREATE FUNCTION fail_chat_rule_insert() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN
   PERFORM nextval('chat_rule_insert_attempts');
   RAISE EXCEPTION 'injected chat rule queue failure';
 END;
 $$;
 CREATE TRIGGER fail_chat_rule_insert BEFORE INSERT ON chat_rule_jobs
 FOR EACH ROW WHEN (NEW.chat_id = 'oc_failed') EXECUTE FUNCTION fail_chat_rule_insert()`); err != nil {
		t.Fatal(err)
	}

	for _, chatID := range []string{"oc_failed", "oc_followup"} {
		sendChatRuleEvent(t, ctx, upstream, chatID, chatID, botAddedEvent, map[string]any{"chat_id": chatID})
		_, wire, err := upstream.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		ack, err := decodeFrame(wire)
		if err != nil || ack.get("message_id") != chatID || string(ack.payload) != `{"code":200}` {
			t.Fatalf("expected ACK 200 for %s, got %q: %v", chatID, ack.payload, err)
		}
		_, wire, err = downstream.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		event, err := decodeFrame(wire)
		if err != nil || event.get("message_id") != chatID {
			t.Fatalf("existing subscriber did not receive event for %s: %v", chatID, err)
		}
	}

	admin := api + "/admin/apps/" + testApp + "/consumers/" + ruleConsumer
	for jsonText(call(t, g, "GET", admin, "admin", "", 200)["allowed_chat_ids"]) != `["oc_followup"]` {
		select {
		case <-ctx.Done():
			t.Fatal("automatic grant did not process the follow-up event")
		case <-time.After(20 * time.Millisecond):
		}
	}
	var attempts int
	if err := g.db.QueryRowContext(ctx, `SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM chat_rule_insert_attempts`).Scan(&attempts); err != nil {
		t.Fatal(err)
	}
	if attempts != 1 {
		t.Fatalf("expected one write attempt for the failing job, got %d", attempts)
	}
}
