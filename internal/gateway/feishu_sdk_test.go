package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	larkcore "github.com/larksuite/oapi-sdk-go/v3/core"
	larkevent "github.com/larksuite/oapi-sdk-go/v3/event"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher"
	"github.com/larksuite/oapi-sdk-go/v3/event/dispatcher/callback"
	larkauth "github.com/larksuite/oapi-sdk-go/v3/service/auth/v3"
	larkdrive "github.com/larksuite/oapi-sdk-go/v3/service/drive/v1"
	larkim "github.com/larksuite/oapi-sdk-go/v3/service/im/v1"
	larkws "github.com/larksuite/oapi-sdk-go/v3/ws"
)

func TestFeishuGoSDKCompatibility(t *testing.T) {
	const (
		upstreamToken = "synthetic-upstream-token"
		upstreamID    = "Feishu-Request-From-SDK"
		serviceID     = 1001
		messageID     = "om_sdk_test"
	)
	upstreamSockets := make(chan *websocket.Conn, 1)
	upstreamFrames := make(chan larkws.Frame, 8)
	var businessCalls atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /open-apis/auth/v3/tenant_access_token/internal":
			var credentials larkcore.SelfBuiltTenantAccessTokenReq
			if json.NewDecoder(r.Body).Decode(&credentials) != nil ||
				credentials.AppID != testApp || credentials.AppSecret != "real-feishu-secret" {
				t.Error("Feishu upstream did not receive the registered app credentials")
				writeJSON(w, 200, map[string]int{"code": 99991663})
				return
			}
			writeJSON(w, 200, larkcore.TenantAccessTokenResp{TenantAccessToken: upstreamToken, Expire: 7200})
		case "POST /open-apis/im/v1/messages":
			businessCalls.Add(1)
			var message struct {
				ReceiveID string `json:"receive_id"`
				Content   string `json:"content"`
			}
			if bearer(r) != upstreamToken || r.URL.Query().Get("receive_id_type") != "chat_id" ||
				json.NewDecoder(r.Body).Decode(&message) != nil || message.ReceiveID != "oc_sdk_test" ||
				message.Content != `{"text":"SDK compatibility"}` {
				t.Error("the SDK's business request did not reach Feishu with the expected upstream token and payload")
				writeJSON(w, 400, map[string]int{"code": 1})
				return
			}
			w.Header().Set(larkcore.HttpHeaderKeyRequestId, upstreamID)
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]string{"message_id": messageID}})
		case "POST /callback/ws/endpoint":
			var credentials larkws.BootstrapRequest
			if json.NewDecoder(r.Body).Decode(&credentials) != nil ||
				credentials.AppID != testApp || credentials.AppSecret != "real-feishu-secret" {
				t.Error("Feishu upstream did not receive the registered WebSocket credentials")
				writeJSON(w, 200, larkws.EndpointResp{Code: larkws.AuthFailed})
				return
			}
			endpoint := url.URL{Scheme: "ws", Host: r.Host, Path: "/mock-ws", RawQuery: "device_id=upstream&service_id=1001"}
			writeJSON(w, 200, larkws.EndpointResp{Data: &larkws.Endpoint{
				Url: endpoint.String(), ClientConfig: &larkws.ClientConfig{PingInterval: 30},
			}})
		case "GET /mock-ws":
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				t.Error("could not establish the mock Feishu WebSocket:", err)
				return
			}
			defer conn.CloseNow()
			select {
			case upstreamSockets <- conn:
			case <-t.Context().Done():
				return
			}
			for {
				kind, raw, err := conn.Read(t.Context())
				if err != nil {
					return
				}
				var received larkws.Frame
				if kind != websocket.MessageBinary || received.Unmarshal(raw) != nil {
					t.Error("Feishu upstream received an invalid SDK binary frame")
					continue
				}
				select {
				case upstreamFrames <- received:
				case <-t.Context().Done():
					return
				}
			}
		default:
			http.NotFound(w, r)
		}
	})

	g := startTest(t, upstream)
	register(t, g, "enabled")
	id, secret := addConsumer(t, g, `{
		"consumer_name":"official SDK",
		"event_types":["im.message.receive_v1","card.action.trigger","drive.file.edit_v1","approval_instance"],
		"scopes":["im:message.p2p_msg:readonly","im:message:send_as_bot","contact:user.employee_id:readonly","docs:event.document_edited:read","approval:approval:readonly"],
		"allow_websocket_response":true
	}`, 201)

	newConfig := func(secret string) *larkcore.Config {
		config := &larkcore.Config{
			BaseUrl: g.http.URL, AppId: testApp, AppSecret: secret, AppType: larkcore.AppTypeSelfBuilt,
			EnableTokenCache: true, HttpClient: g.http.Client(), LogLevel: larkcore.LogLevelError,
		}
		larkcore.NewLogger(config)
		larkcore.NewSerialization(config)
		return config
	}

	t.Run("tenant token", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		getToken := func(secret string) *larkauth.InternalTenantAccessTokenResp {
			t.Helper()
			req := larkauth.NewInternalTenantAccessTokenReqBuilder().
				Body(larkauth.NewInternalTenantAccessTokenReqBodyBuilder().AppId(testApp).AppSecret(secret).Build()).
				Build()
			response, err := larkauth.New(newConfig(secret)).TenantAccessToken.Internal(ctx, req)
			if err != nil {
				t.Fatalf("SDK auth endpoint: %v", err)
			}
			if response.StatusCode != http.StatusOK {
				t.Fatalf("SDK auth endpoint returned HTTP %d", response.StatusCode)
			}
			return response
		}
		if denied := getToken(strings.Repeat("x", 32)); denied.Success() || denied.Code != 99991663 {
			t.Fatalf("invalid consumer secret returned SDK code %d", denied.Code)
		}
		response := getToken(secret)
		// The generated auth model puts these fields in Data, but Feishu's
		// documented v3 endpoint and the SDK's automatic token flow use top-level fields.
		var token larkcore.TenantAccessTokenResp
		if !response.Success() || json.Unmarshal(response.RawBody, &token) != nil ||
			!token.Success() || !strings.HasPrefix(token.TenantAccessToken, "t-gw-") || token.Expire != 7200 {
			t.Fatal("SDK auth endpoint did not return a Feishu-compatible tenant token")
		}

		// No explicit token: the SDK must obtain its own token using the normal self-built flow.
		im := larkim.New(newConfig(secret))
		req := larkim.NewCreateMessageReqBuilder().ReceiveIdType("chat_id").
			Body(larkim.NewCreateMessageReqBodyBuilder().ReceiveId("oc_sdk_test").MsgType("text").
				Content(`{"text":"SDK compatibility"}`).Build()).Build()
		sent, err := im.Message.Create(ctx, req)
		if err != nil {
			t.Fatalf("SDK automatic tenant token flow: %v", err)
		}
		if !sent.Success() || sent.Data == nil || larkcore.StringValue(sent.Data.MessageId) != messageID || sent.RequestId() != upstreamID {
			t.Fatalf("SDK message response: HTTP %d, Feishu code %d", sent.StatusCode, sent.Code)
		}
		if businessCalls.Load() != 1 {
			t.Fatal("SDK did not complete exactly one business request with its gateway token")
		}
		var result map[string]any
		for {
			page := call(t, g, "GET", api+"/admin/requests?request_id="+upstreamID, "admin", "", 200)
			if rows := page["data"].([]any); len(rows) == 1 {
				result = rows[0].(map[string]any)
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("request audit did not complete")
			case <-time.After(10 * time.Millisecond):
			}
		}
		if id, _ := result["id"].(string); !validUUID(id) || result["request_id"] != upstreamID {
			t.Fatal("request audit did not retain the SDK request ID", result)
		}
	})

	t.Run("discovery and WebSocket", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		invalid := larkws.NewClient(testApp, strings.Repeat("x", 32), larkws.WithDomain(g.http.URL),
			larkws.WithAutoReconnect(false), larkws.WithLogLevel(larkcore.LogLevelError))
		var rejected *larkws.ClientError
		if err := invalid.Start(ctx); !errors.As(err, &rejected) || rejected.Code != larkws.AuthFailed {
			t.Fatalf("SDK did not recognize the invalid discovery credentials: %v", err)
		}

		var peer *websocket.Conn
		select {
		case peer = <-upstreamSockets:
		case <-ctx.Done():
			t.Fatal("gateway did not establish an upstream WebSocket")
		}
		appPath := api + "/admin/apps/" + testApp
		for call(t, g, "GET", appPath, "admin", "", 200)["upstream_state"] != "connected" {
			select {
			case <-ctx.Done():
				t.Fatal("gateway did not activate its upstream WebSocket")
			case <-time.After(15 * time.Millisecond):
			}
		}

		ready := make(chan struct{})
		messages := make(chan string, 1)
		files := make(chan string, 1)
		approvals := make(chan string, 1)
		handler := dispatcher.NewEventDispatcher("", "").
			OnP2MessageReceiveV1(func(_ context.Context, event *larkim.P2MessageReceiveV1) error {
				if event.Event.Message.UserAgent != nil {
					t.Error("SDK received the protected user_agent without its scope")
				}
				select {
				case messages <- larkcore.StringValue(event.Event.Message.MessageId):
				default:
				}
				return nil
			}).
			OnP2FileEditV1(func(_ context.Context, event *larkdrive.P2FileEditV1) error {
				files <- larkcore.StringValue(event.Event.FileToken)
				return nil
			}).
			OnCustomizedEvent("approval_instance", func(_ context.Context, event *larkevent.EventReq) error {
				approvals <- string(event.Body)
				return nil
			}).
			OnP2CardActionTrigger(func(_ context.Context, _ *callback.CardActionTriggerEvent) (*callback.CardActionTriggerResponse, error) {
				return &callback.CardActionTriggerResponse{Toast: &callback.Toast{Type: "success", Content: "SDK callback"}}, nil
			})
		client := larkws.NewClient(testApp, secret, larkws.WithDomain(g.http.URL), larkws.WithEventHandler(handler),
			larkws.WithOnReady(func() { close(ready) }), larkws.WithAutoReconnect(false), larkws.WithLogLevel(larkcore.LogLevelError))
		exited := make(chan struct{})
		var startErr error
		go func() {
			defer close(exited)
			startErr = client.Start(ctx)
		}()
		defer func() {
			client.Close()
			select {
			case <-exited:
			case <-time.After(3 * time.Second):
				t.Error("official WebSocket client did not stop")
			}
		}()

		select {
		case <-ready:
		case <-exited:
			t.Fatalf("official WebSocket client exited during bootstrap: %v", startErr)
		case <-ctx.Done():
			t.Fatal("official WebSocket client did not connect")
		}
		statusPath := api + "/apps/" + testApp + "/consumers/" + id + "/websockets"
		for {
			status := call(t, g, "GET", statusPath, "admin", "", 200)
			if meta, ok := status["connection"].(map[string]any); ok && meta["last_ping_at"] != nil {
				break
			}
			select {
			case <-exited:
				t.Fatalf("official WebSocket client exited before sending a heartbeat: %v", startErr)
			case <-ctx.Done():
				t.Fatal("gateway did not receive the SDK heartbeat")
			case <-time.After(15 * time.Millisecond):
			}
		}

		exchange := func(eventType, payload string, sequence uint64) larkws.Response {
			t.Helper()
			wireID := "sdk_" + strconv.FormatUint(sequence, 10)
			event := larkws.Frame{SeqID: sequence, LogID: 42, Service: serviceID, Method: int32(larkws.FrameTypeData),
				Headers: []larkws.Header{
					{Key: larkws.HeaderType, Value: string(larkws.MessageTypeEvent)},
					{Key: larkws.HeaderMessageID, Value: wireID},
					{Key: larkws.HeaderSum, Value: "1"},
					{Key: larkws.HeaderSeq, Value: "0"},
				},
				Payload: []byte(payload),
			}
			raw, err := event.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if err := peer.Write(ctx, websocket.MessageBinary, raw); err != nil {
				t.Fatal(err)
			}
			select {
			case ack := <-upstreamFrames:
				headers := larkws.Headers(ack.Headers)
				var response larkws.Response
				if ack.Method != event.Method || ack.Service != serviceID || ack.SeqID != sequence ||
					headers.GetString(larkws.HeaderMessageID) != wireID || headers.GetString(larkws.HeaderBizRt) == "" ||
					json.Unmarshal(ack.Payload, &response) != nil || response.StatusCode != http.StatusOK {
					t.Fatalf("unexpected SDK response for %s", eventType)
				}
				return response
			case <-exited:
				t.Fatalf("official WebSocket client exited awaiting %s: %v", eventType, startErr)
			case <-ctx.Done():
				t.Fatalf("no SDK response for %s", eventType)
			}
			return larkws.Response{}
		}

		version2 := func(kind, body string) string {
			return `{"schema":"2.0","header":{"app_id":"` + testApp +
				`","event_type":"` + kind + `","event_id":"evt_` + kind + `"},"event":` + body + `}`
		}

		messageBody := `{"sender":{"sender_type":"user"},"message":{"message_id":"` + messageID +
			`","chat_id":"oc_sdk_test","chat_type":"p2p","message_type":"text","content":"{}","user_agent":"restricted"}}`
		if response := exchange("im.message.receive_v1", version2("im.message.receive_v1", messageBody), 1); len(response.Data) != 0 {
			t.Fatal("ordinary SDK acknowledgement unexpectedly contains callback data")
		}
		select {
		case got := <-messages:
			if got != messageID {
				t.Fatalf("SDK dispatched message %q, expected %q", got, messageID)
			}
		default:
			t.Fatal("SDK did not dispatch the incoming message")
		}

		response := exchange("card.action.trigger", version2("card.action.trigger", `{"context":{"open_chat_id":"oc_sdk_test"},"action":{"tag":"button"}}`), 2)
		var card callback.CardActionTriggerResponse
		if json.Unmarshal(response.Data, &card) != nil || card.Toast == nil ||
			card.Toast.Type != "success" || card.Toast.Content != "SDK callback" {
			t.Fatal("SDK callback result was not returned to the upstream WebSocket")
		}

		exchange("drive.file.edit_v1", version2("drive.file.edit_v1", `{"file_type":"docx","file_token":"doc_fixture"}`), 3)
		select {
		case got := <-files:
			if got != "doc_fixture" {
				t.Fatalf("SDK decoded file token %q", got)
			}
		default:
			t.Fatal("SDK did not dispatch the file editing event")
		}

		rawApproval := `{"type":"event_callback","uuid":"approval_fixture","event":{"app_id":"` + testApp + `","type":"approval_instance","status":"APPROVED"}}`
		exchange("approval_instance", rawApproval, 4)
		select {
		case got := <-approvals:
			if got != rawApproval {
				t.Fatalf("SDK received a modified approval event: %s", got)
			}
		default:
			t.Fatal("SDK did not dispatch the v1 approval event")
		}
		for _, eventID := range []string{"evt_im.message.receive_v1", "approval_fixture"} {
			var row map[string]any
			for {
				result := call(t, g, "GET", api+"/admin/events?event_id="+eventID+"&stage=up_rx", "admin", "", 200)
				if rows := result["data"].([]any); len(rows) == 1 {
					row = rows[0].(map[string]any)
					break
				}
				select {
				case <-ctx.Done():
					t.Fatalf("missing received event audit for %s", eventID)
				case <-time.After(10 * time.Millisecond):
				}
			}
			if id, _ := row["id"].(string); !validUUID(id) || row["event_id"] != eventID || row["audit_id"] != nil {
				t.Fatal("event audit did not retain the Feishu event ID", row)
			}
			var stage string
			if err := g.db.QueryRowContext(ctx, "SELECT data->>'stage' FROM event_audit WHERE id=$1", row["id"]).Scan(&stage); err != nil || stage != "up_rx" {
				t.Fatalf("new receives must be stored as up_rx: %q, %v", stage, err)
			}
		}
		detail := call(t, g, "GET", api+"/admin/events/detail?event_id=approval_fixture", "admin", "", 200)
		delivery := detail["deliveries"].([]any)[0].(map[string]any)
		if delivery["raw_event"] != rawApproval {
			t.Fatal("event audit did not retain the original Feishu payload", delivery)
		}
	})
}
