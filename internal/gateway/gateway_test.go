package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protowire"
)

const testApp = "cli_0123456789abcdef"
const testIssuer = "https://idp.example.com"

type testGateway struct {
	*Server
	http *httptest.Server
}

func testDatabase(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("LARK_GATEWAY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set LARK_GATEWAY_TEST_DATABASE_URL to run PostgreSQL integration tests")
	}
	url, err := url.Parse(dsn)
	if err != nil || (url.Scheme != "postgres" && url.Scheme != "postgresql") {
		t.Fatal("LARK_GATEWAY_TEST_DATABASE_URL must be a PostgreSQL URL")
	}
	conn, err := pgx.Connect(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := "test_" + strings.ReplaceAll(newID(), "-", "")
	schema := pgx.Identifier{name}.Sanitize()
	if _, err := conn.Exec(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		conn.Close(context.Background())
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		defer conn.Close(ctx)
		if _, err := conn.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	query := url.Query()
	query.Set("search_path", name)
	url.RawQuery = query.Encode()
	return url.String()
}

func startTest(t *testing.T, upstream http.Handler) *testGateway {
	t.Helper()
	database := testDatabase(t)
	remote := httptest.NewServer(upstream)
	t.Cleanup(remote.Close)
	origin, _ := url.Parse(remote.URL)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableCompression = true
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c := Config{Database: database, EncryptionKey: make([]byte, 32), FeishuURL: origin, Admins: []AdminIdentity{{testIssuer, "admin"}},
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("10.0.0.0/8")},
	}
	s, err := newServer(context.Background(), c, client, transport)
	if err != nil {
		t.Fatal(err)
	}
	s.verify = func(r *http.Request, _ bool) (identity, error) {
		subject := bearer(r)
		if !amongst(subject, "admin", "maintainer", "developer", "other") {
			return identity{}, errUnauthenticated
		}
		return identity{Issuer: testIssuer, Subject: subject, Nickname: subject, Picture: "https://idp.example.com/avatar.png", Email: subject + "@example.com"}, nil
	}
	httpServer := httptest.NewServer(s)
	c.PublicURL, _ = url.Parse(httpServer.URL)
	s.config.PublicURL = c.PublicURL
	t.Cleanup(func() { httpServer.Close(); s.Close() })
	return &testGateway{s, httpServer}
}

func call(t *testing.T, g *testGateway, method, path, token, body string, want int) map[string]any {
	t.Helper()
	r, err := http.NewRequest(method, g.http.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	response, err := g.http.Client().Do(r)
	if err != nil {
		t.Fatal(method, path, err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != want {
		t.Fatalf("%s %s: want %d, got %d %s", method, path, want, response.StatusCode, payload)
	}
	if want == 204 {
		return nil
	}
	var result map[string]any
	if err := json.Unmarshal(payload, &result); err != nil {
		t.Fatalf("%s: %v (%s)", path, err, payload)
	}
	return result
}

func register(t *testing.T, g *testGateway, enabled string) {
	t.Helper()
	call(t, g, "POST", api+"/admin/apps", "admin", jsonText(map[string]string{
		"app_id": testApp, "upstream_app_secret": "real-feishu-secret", "status": enabled,
	}), 201)
}
func addConsumer(t *testing.T, g *testGateway, body string, want int) (string, string) {
	t.Helper()
	res := call(t, g, "POST", api+"/admin/apps/"+testApp+"/consumers", "admin", body, want)
	if want != 201 {
		return "", ""
	}
	return res["consumer"].(map[string]any)["consumer_id"].(string), res["app_secret"].(string)
}

func TestManagementLifecycle(t *testing.T) {
	g := startTest(t, http.NotFoundHandler())
	register(t, g, "disabled")
	a, err := lookupApp(t.Context(), g.db, testApp)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(a.Encrypted, []byte("real-feishu-secret")) {
		t.Fatal("upstream secret persisted in plaintext")
	}
	maintainer := call(t, g, "GET", api+"/me", "maintainer", "", 200)["user_id"].(string)
	developer := call(t, g, "GET", api+"/me", "developer", "", 200)["user_id"].(string)
	before := call(t, g, "GET", api+"/apps", "other", "", 200)
	if before["total"] != float64(0) {
		t.Fatal(before)
	}
	addConsumer(t, g, `{"consumer_name":"rollback","event_types":[],"scopes":[],"maintainer_user_ids":["`+newID()+`"]}`, 404)
	addConsumer(t, g, `{"consumer_name":"invalid","event_types":[],"scopes":[],"allow_websocket_response":null}`, 400)
	addConsumer(t, g, `{"consumer_name":"invalid","event_types":[],"scopes":[],"chat_ids":["oc_legacy"]}`, 400)
	id, _ := addConsumer(t, g, `{"consumer_name":"responder","event_types":[],"scopes":[],"allow_websocket_response":true,"maintainer_user_ids":["`+maintainer+`"]}`, 201)
	addConsumer(t, g, `{"consumer_name":"second","status":"disabled","event_types":[],"scopes":[],"allow_websocket_response":true}`, 409)
	ordinary := api + "/apps/" + testApp + "/consumers/" + id
	admin := api + "/admin/apps/" + testApp + "/consumers/" + id
	call(t, g, "GET", admin, "maintainer", "", 403)
	members := call(t, g, "GET", ordinary+"/members", "maintainer", "", 200)
	if members["data"].([]any)[0].(map[string]any)["email"] != "maintainer@example.com" {
		t.Fatal(members)
	}
	call(t, g, "POST", admin+"/members", "admin", `{"user_id":"`+developer+`","role":"developer"}`, 201)
	call(t, g, "POST", ordinary+"/members", "developer", `{"user_id":"`+developer+`","role":"maintainer"}`, 403)
	call(t, g, "GET", ordinary+"/websockets", "developer", "", 200)
	call(t, g, "GET", admin+"/websockets", "developer", "", 403)
	const changes = `{"consumer_name":"new name","event_types":["im.message.receive_v1"],"scopes":["im:message.group_msg"]}`
	checkWrite := func(method, path, role, mode, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+role)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-Lark-Gateway-Mode", mode)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s %s as %s in %q mode: got %d, want %d", method, path, role, mode, w.Code, want)
		}
	}
	for _, operation := range []struct{ method, body string }{
		{http.MethodPatch, changes},
		{http.MethodDelete, ""},
	} {
		for _, path := range []string{ordinary, admin} {
			call(t, g, operation.method, path, "", operation.body, http.StatusUnauthorized)
			for _, role := range []string{"maintainer", "developer"} {
				checkWrite(operation.method, path, role, "admin", operation.body, http.StatusForbidden)
			}
			checkWrite(operation.method, path, "admin", "user", operation.body, http.StatusForbidden)
		}
	}
	unchanged := call(t, g, "GET", ordinary, "developer", "", 200)
	if unchanged["status"] != "enabled" || unchanged["consumer_name"] != "responder" ||
		jsonText(unchanged["event_types"]) != "[]" || jsonText(unchanged["scopes"]) != "[]" {
		t.Fatal("rejected writes changed the consumer", unchanged)
	}
	call(t, g, "PATCH", admin, "admin", `{"consumer_name":"new name","chat_ids":null}`, 400)
	updated := call(t, g, "PATCH", admin, "admin", changes, 200)
	if updated["consumer_name"] != "new name" || jsonText(updated["event_types"]) != `["im.message.receive_v1"]` ||
		jsonText(updated["scopes"]) != `["im:message.group_msg"]` {
		t.Fatal("admin did not update consumer configuration", updated)
	}
	call(t, g, "PATCH", ordinary, "admin", changes, 200)
	call(t, g, "POST", ordinary+"/rotate-secret", "developer", "", 200)
	secret := call(t, g, "POST", admin+"/rotate-secret", "admin", "", 200)
	if len(secret) != 1 || len(secret["app_secret"].(string)) < 32 {
		t.Fatal("rotation response did not contain exactly one secret")
	}
	call(t, g, "DELETE", api+"/admin/apps/"+testApp, "admin", "", 409)
	call(t, g, "DELETE", admin+"/members/"+developer, "admin", "", 204)
	call(t, g, "DELETE", admin+"/members/"+developer, "admin", "", 204)
	call(t, g, "GET", ordinary, "developer", "", 403)
	call(t, g, "DELETE", admin, "admin", "", 204)
	call(t, g, "DELETE", ordinary, "admin", "", 204)
	call(t, g, "GET", admin+"/websockets", "admin", "", 404)
	call(t, g, "DELETE", api+"/admin/apps/"+testApp, "admin", "", 204)
	call(t, g, "DELETE", api+"/admin/apps/"+testApp, "admin", "", 204)
	deleted := call(t, g, "GET", ordinary, "maintainer", "", 200)
	if deleted["status"] != "deleted" || deleted["deleted_at"] == nil {
		t.Fatal(deleted)
	}
	call(t, g, "POST", admin+"/rotate-secret", "admin", "", 404)
	call(t, g, "POST", api+"/admin/apps", "admin", `{"app_id":"`+testApp+`","upstream_app_secret":"different"}`, 409)
}

func TestConsumerEventSubscriptionWritesRequireExplicitIDs(t *testing.T) {
	g := startTest(t, http.NotFoundHandler())
	register(t, g, "disabled")
	addConsumer(t, g, `{"consumer_name":"wildcard","event_types":["*"],"scopes":[]}`, 400)
	id, _ := addConsumer(t, g, `{"consumer_name":"observer","event_types":[],"scopes":[]}`, 201)
	path := api + "/admin/apps/" + testApp + "/consumers/" + id
	call(t, g, "PATCH", path, "admin", `{"event_types":["*"]}`, 400)

	updated := call(t, g, "PATCH", path, "admin", `{"event_types":["im.message.receive_v1"]}`, 200)
	if jsonText(updated["event_types"]) != `["im.message.receive_v1"]` {
		t.Fatal(updated)
	}
}

func TestUserModeUsesMembershipPermissions(t *testing.T) {
	g := startTest(t, http.NotFoundHandler())
	register(t, g, "disabled")
	admin := call(t, g, "GET", api+"/me", "admin", "", 200)["user_id"].(string)
	_, _ = addConsumer(t, g, `{"consumer_name":"member","event_types":[],"scopes":[]}`, 201)
	other := call(t, g, "GET", api+"/me", "maintainer", "", 200)["user_id"].(string)
	private, _ := addConsumer(t, g, `{"consumer_name":"other","event_types":[],"scopes":[],"maintainer_user_ids":["`+other+`"]}`, 201)

	check := func(path string, token string, mode string, status int) map[string]any {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, api+path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Lark-Gateway-Mode", mode)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s in %q mode: got %d, want %d", path, mode, w.Code, status)
		}
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}

	ordinary := "/apps/" + testApp + "/consumers"
	if profile := check("/me", "admin", "user", 200); profile["is_global_admin"] != true || profile["user_id"] != admin {
		t.Fatal("ordinary mode must retain the user's ability to switch roles")
	}
	if result := check(ordinary, "admin", "user", 200); result["total"] != float64(1) {
		t.Fatal("ordinary mode returned consumers outside the caller's membership")
	}
	check(ordinary+"/"+private, "admin", "user", 403)
	check("/admin/apps", "admin", "user", 403)
	check("/admin/apps", "maintainer", "admin", 403)
	if result := check("/admin"+ordinary, "admin", "", 200); result["total"] != float64(2) {
		t.Fatal("global console did not return all consumers")
	}
}

func TestProxyPreservesWireAndAudits(t *testing.T) {
	payload := []byte{0, 1, 2, 0xff}
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "upstream-token", "expire": 7200})
		case "/open-apis/application/v6/applications/" + testApp:
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"app": map[string]any{"app_id": testApp, "scopes": []string{}}}})
		case "/open-apis/im/v1/messages":
			data, _ := io.ReadAll(r.Body)
			if !bytes.Equal(data, payload) || r.Header.Get("Authorization") != "Bearer upstream-token" || r.URL.RawQuery != "receive_id_type=chat_id&x=%2B" {
				t.Errorf("proxy changed request: %s, %x", r.URL, data)
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("X-Tt-Logid", "Feishu-Log")
			w.Header().Set("X-Request-Id", "Feishu-Request-Header")
			w.Header().Set(gatewayIDHeader, "not-the-gateway-id")
			w.WriteHeader(206)
			w.Write(payload)
		default:
			http.NotFound(w, r)
		}
	})
	g := startTest(t, upstream)
	register(t, g, "enabled")
	id, secret := addConsumer(t, g, `{"consumer_name":"bot","event_types":[],"scopes":["im:message:send_as_bot"]}`, 201)
	credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
	issued := call(t, g, "POST", "/open-apis/auth/v3/tenant_access_token/internal", "", credentials, 200)
	token := issued["tenant_access_token"].(string)
	r, _ := http.NewRequest("POST", g.http.URL+"/open-apis/im/v1/messages?receive_id_type=chat_id&x=%2B", bytes.NewReader(payload))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("X-Forwarded-For", "203.0.113.80, 10.0.0.2")
	r.Header.Set("User-Agent", "test consumer")
	response, err := g.http.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	recordID := response.Header.Get(gatewayIDHeader)
	if response.StatusCode != 206 || !bytes.Equal(body, payload) || !validUUID(recordID) || response.Header.Get("X-Request-Id") != "Feishu-Request-Header" {
		t.Fatalf("response: %d %x", response.StatusCode, body)
	}
	call(t, g, "GET", "/open-apis/im/v1/messages", token, "", 403)
	call(t, g, "GET", "/open-apis/im/v1/chats", token, "", 403)
	call(t, g, "POST", "/open-apis/im/v1/foo/../messages", token, "{}", 400)
	call(t, g, "POST", "/open-apis/auth/v3/app_access_token/internal", token, "{}", 403)
	deadline := time.Now().Add(2 * time.Second)
	for {
		result := call(t, g, "GET", api+"/admin/requests?request_id=Feishu-Log", "admin", "", 200)
		if result["total"] == float64(1) {
			row := result["data"].([]any)[0].(map[string]any)
			if row["status"] == "completed" {
				if row["client_ip"] != "203.0.113.80" || row["user_agent"] != "test consumer" || row["request_id"] != "Feishu-Log" || row["id"] != recordID || row["upstream_request_id"] != nil {
					t.Fatal(row)
				}
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("audit did not complete")
		}
		time.Sleep(10 * time.Millisecond)
	}
	adminDetail := api + "/admin/requests/"
	consumerDetail := api + "/apps/" + testApp + "/consumers/" + id + "/requests/"
	if got := call(t, g, "GET", adminDetail+recordID, "admin", "", 200); got["id"] != recordID || got["request_id"] != "Feishu-Log" || got["authorization"] != nil {
		t.Fatal("forwarded request audit detail did not preserve both identifiers", got)
	}
	var duration int64
	if err := g.db.QueryRowContext(t.Context(), `SELECT (data->>'duration')::bigint FROM request_audit WHERE id=$1`, recordID).Scan(&duration); err != nil || duration < 0 {
		t.Fatalf("unexpected stored duration: %d, error: %v", duration, err)
	}
	rejected := map[string]int{}
	for _, row := range call(t, g, "GET", api+"/admin/requests?app_id="+testApp, "admin", "", 200)["data"].([]any) {
		entry := row.(map[string]any)
		if entry["status"] != "rejected" {
			continue
		}
		rejected[entry["reason_code"].(string)]++
		id, _ := entry["id"].(string)
		if entry["request_id"] != nil || entry["authorization"] != nil || !validUUID(id) {
			t.Fatal("rejected request has unexpected identifiers", entry)
		}
		if got := call(t, g, "GET", adminDetail+id, "admin", "", 200); got["id"] != id || got["request_id"] != nil || got["status"] != "rejected" || got["reason_code"] != entry["reason_code"] || got["authorization"] != nil {
			t.Fatal("rejected request audit detail did not resolve by gateway ID", got)
		}
		if got := call(t, g, "GET", consumerDetail+id, "admin", "", 200); got["id"] != id || got["request_id"] != nil || got["status"] != "rejected" {
			t.Fatal("consumer member could not look up a rejected request without a Feishu ID", got)
		}
	}
	if rejected["route_denied"] != 1 || rejected["scope_denied"] != 2 || rejected["ambiguous_path"] != 1 || len(rejected) != 3 {
		t.Fatalf("unexpected rejected audit records: %v", rejected)
	}
	expiredToken := call(t, g, "POST", "/open-apis/auth/v3/tenant_access_token/internal", "", credentials, 200)["tenant_access_token"].(string)
	if _, err := g.db.ExecContext(t.Context(), "UPDATE tenant_tokens SET expires=0 WHERE hash=$1", digest(expiredToken)); err != nil {
		t.Fatal(err)
	}
	assertNotLogged := func(credential string) {
		t.Helper()
		denied := call(t, g, "POST", "/open-apis/im/v1/messages", credential, "{}", 401)
		requestID := denied["error"].(map[string]any)["id"].(string)
		var logged bool
		if err := g.db.QueryRowContext(t.Context(), `SELECT EXISTS(SELECT 1 FROM request_audit WHERE id=$1)`, requestID).Scan(&logged); err != nil || logged {
			t.Fatalf("unauthenticated request was logged: %t, %v", logged, err)
		}
	}
	assertNotLogged("")
	assertNotLogged("t-gw-" + newSecret())
	assertNotLogged(expiredToken)
	call(t, g, "POST", api+"/admin/apps/"+testApp+"/consumers/"+id+"/rotate-secret", "admin", "", 200)
	assertNotLogged(token)
	if got := call(t, g, "POST", "/open-apis/auth/v3/tenant_access_token/internal", "", credentials, 200)["code"]; got == float64(0) {
		t.Fatal("old secret still works")
	}
}

func TestWebSocketFramesAndRevocation(t *testing.T) {
	upstreamClients := make(chan *websocket.Conn, 2)
	upstreamFrames := make(chan []byte, 16)
	done := make(chan struct{})
	var origin string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/callback/ws/endpoint":
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"URL": strings.Replace(origin, "http", "ws", 1) + "/mock-ws?device_id=upstream&service_id=1001", "ClientConfig": clientConfig{30, -1, 5, 3}}})
		case "/mock-ws":
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			upstreamClients <- conn
			for {
				_, frame, err := conn.Read(t.Context())
				if err != nil {
					return
				}
				select {
				case upstreamFrames <- frame:
				case <-done:
					return
				}
			}
		default:
			http.NotFound(w, r)
		}
	})
	g := startTest(t, upstream)
	defer close(done)
	origin = g.config.FeishuURL.String()
	register(t, g, "enabled")
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var peer *websocket.Conn
	select {
	case peer = <-upstreamClients:
	case <-ctx.Done():
		t.Fatal("upstream not connected")
	}
	config := `{"consumer_name":"target","event_types":["im.message.receive_v1","card.action.trigger","example.undocumented_v1"],"scopes":["im:message.p2p_msg:readonly","im:message.group_msg"],"allow_websocket_response":true}`
	id, secret := addConsumer(t, g, config, 201)
	_, observerSecret := addConsumer(t, g, `{"consumer_name":"observer","event_types":["im.message.receive_v1","card.action.trigger","example.undocumented_v1"],"scopes":["im:message.p2p_msg:readonly","im:message.group_msg","contact:user.employee_id:readonly","im:user_agent:read"]}`, 201)
	ticketURL := func(secret string) string {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			info := call(t, g, "POST", "/callback/ws/endpoint", "", jsonText(map[string]string{"AppID": testApp, "AppSecret": secret}), 200)
			if info["code"] == float64(0) {
				return info["data"].(map[string]any)["URL"].(string)
			}
			if time.Now().After(deadline) {
				t.Fatal(info)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	connect := func(endpoint string) *websocket.Conn {
		t.Helper()
		headers := http.Header{"User-Agent": {"botmux-test"}, "X-Forwarded-For": {"2001:db8::11, 10.0.0.1"}}
		conn, _, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{HTTPHeader: headers})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.CloseNow() })
		return conn
	}
	ticket := ticketURL(secret)
	httpTicket := strings.Replace(ticket, "ws://", "http://", 1)
	for _, handshake := range []struct {
		header http.Header
		status int
	}{
		{nil, http.StatusBadRequest},
		{http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {"invalid"}}, http.StatusBadRequest},
		{http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {base64.StdEncoding.EncodeToString(make([]byte, 16))}, "Origin": {"https://other.example"}}, http.StatusForbidden},
	} {
		request := httptest.NewRequest(http.MethodGet, httpTicket, nil)
		request.Header = handshake.header
		response := httptest.NewRecorder()
		g.ServeHTTP(response, request)
		var envelope struct {
			Error struct{ Code, Message, ID string }
		}
		if response.Code != handshake.status || !strings.HasPrefix(response.Header().Get("Content-Type"), "application/json") ||
			json.Unmarshal(response.Body.Bytes(), &envelope) != nil || envelope.Error.Code == "" || !validUUID(envelope.Error.ID) {
			t.Fatalf("unexpected handshake failure: %d %s", response.Code, response.Body)
		}
	}
	responder := connect(ticket)
	if _, resp, err := websocket.Dial(ctx, ticket, nil); err == nil || resp == nil || resp.StatusCode != 401 {
		t.Fatal("ticket could be reused")
	}
	observer := connect(ticketURL(observerSecret))
	read := func(conn *websocket.Conn) []byte {
		t.Helper()
		_, body, err := conn.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	write := func(conn *websocket.Conn, body []byte) {
		t.Helper()
		if err := conn.Write(ctx, websocket.MessageBinary, body); err != nil {
			t.Fatal(err)
		}
	}
	ping := frame{service: 1001, headers: []header{{"type", "ping"}}}
	write(observer, ping.bytes())
	pong, err := decodeFrame(read(observer))
	if err != nil || pong.get("type") != "pong" {
		t.Fatal(pong, err)
	}
	select {
	case <-upstreamFrames:
		t.Fatal("downstream ping forwarded")
	default:
	}
	frameWire, err := base64.StdEncoding.DecodeString("CCkQZRjpByABKg0KBHR5cGUSBWV2ZW50KhYKCm1lc3NhZ2VfaWQSCHdpcmVfMDAxKhUKCHRyYWNlX2lkEgl0cmFjZV8wMDEqCAoDc3VtEgExKggKA3NlcRIBMA==")
	if err != nil {
		t.Fatal(err)
	}
	event, err := decodeFrame(frameWire)
	if err != nil {
		t.Fatal(err)
	}
	event.payload = []byte(`{"schema":"2.0","header":{"app_id":"` + testApp + `","event_type":"im.message.receive_v1","event_id":"evt"},"event":{"sender":{"sender_type":"user"},"message":{"chat_type":"p2p","chat_id":"oc_test"}}}`)
	raw := event.bytes()
	write(peer, raw)
	if !bytes.Equal(read(responder), raw) || !bytes.Equal(read(observer), raw) {
		t.Fatal("event frames were changed")
	}
	ack := event
	ack.payload = []byte(`{"code":200}`)
	ack.headers = append(ack.headers, header{"biz_rt", "-1"})
	write(observer, ack.bytes())
	select {
	case <-upstreamFrames:
		t.Fatal("standby ACK was forwarded")
	case <-time.After(40 * time.Millisecond):
	}
	write(responder, ack.bytes())
	select {
	case wire := <-upstreamFrames:
		if !bytes.Equal(wire, ack.bytes()) {
			t.Fatal("ACK changed")
		}
	case <-ctx.Done():
		t.Fatal("ACK did not reach upstream")
	}
	// Feishu can deliver fragments out of order. The limited responder still
	// needs to ACK using the transport metadata of the completing fragment.
	group := event
	group.payload = []byte(`{"schema":"2.0","header":{"event_type":"im.message.receive_v1","event_id":"evt_filtered"},"event":{"sender":{"sender_type":"user","sender_id":{"user_id":"private-sender","open_id":"ou_sender"}},"message":{"chat_type":"group","user_agent":"private-client","mentions":[{"id":{"user_id":"private-mention","open_id":"ou_person"}},{"id":{"user_id":"another-private-mention","open_id":"ou_other"}}],"content":"test","counter":18446744073709551615}}}`)
	var fragments [2]frame
	midpoint := len(group.payload) / 2
	wireExtension := protowire.AppendBytes(protowire.AppendTag(nil, 10, protowire.BytesType), []byte("opaque"))
	for seq := range fragments {
		part := group
		part.seq += uint64(seq)
		part.headers = []header{{"type", "event"}, {"message_id", "wire_filtered"}, {"sum", "2"}, {"seq", fmt.Sprint(seq)}}
		part.payload = group.payload[seq*midpoint:]
		if seq == 0 {
			part.payload = part.payload[:midpoint]
		}
		fragments[seq] = part
	}
	for _, seq := range []int{1, 0} {
		write(peer, append(fragments[seq].bytes(), wireExtension...))
	}
	var filtered [2][]byte
	for _, seq := range []int{1, 0} {
		part := fragments[seq]
		downlink := read(responder)
		decoded, err := decodeFrame(downlink)
		if err != nil || decoded.seq != part.seq || decoded.log != part.log || !slices.Equal(decoded.headers, part.headers) ||
			!bytes.HasSuffix(downlink, wireExtension) {
			t.Fatalf("filtered fragment %d changed transport metadata: %v", seq, err)
		}
		filtered[seq] = decoded.payload
		if want := append(part.bytes(), wireExtension...); !bytes.Equal(read(observer), want) {
			t.Fatalf("observer did not get the expected fragment %d after the previous upstream ACK", seq)
		}
	}
	wantPayload := `{"event":{"message":{"chat_type":"group","content":"test","counter":18446744073709551615,"mentions":[{"id":{"open_id":"ou_person"}},{"id":{"open_id":"ou_other"}}]},"sender":{"sender_id":{"open_id":"ou_sender"},"sender_type":"user"}},"header":{"event_id":"evt_filtered","event_type":"im.message.receive_v1"},"schema":"2.0"}`
	if got := string(bytes.Join(filtered[:], nil)); got != wantPayload {
		t.Fatalf("filtered payload = %s", got)
	}
	filteredACK := fragments[0]
	filteredACK.payload = []byte(`{"code":200}`)
	filteredACK.headers = append(filteredACK.headers, header{"biz_rt", "1"})
	write(responder, filteredACK.bytes())
	select {
	case wire := <-upstreamFrames:
		if !bytes.Equal(wire, filteredACK.bytes()) {
			t.Fatal("filtered delivery changed the upstream ACK")
		}
	case <-ctx.Done():
		t.Fatal("filtered delivery was not acknowledged upstream")
	}
	// WebSocket writes complete before the audit writer persists their records.
	for {
		var count int
		if err := g.db.QueryRowContext(ctx, "SELECT count(*) FROM event_audit WHERE data->>'event_id'=$1", "evt_filtered").Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count >= 5 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("missing completed audit for filtered event")
		case <-time.After(10 * time.Millisecond):
		}
	}
	filteredAudit := call(t, g, "GET", api+"/admin/events/evt_filtered", "admin", "", 200)
	steps := filteredAudit["deliveries"].([]any)[0].(map[string]any)["steps"].([]any)
	if len(steps) != 5 {
		t.Fatalf("expected five audit steps for the event, got %v", steps)
	}
	var found, acceptedACK, upstreamACK bool
	for _, row := range steps {
		step := row.(map[string]any)
		if step["consumer_id"] == id && step["ack_code"] == float64(200) {
			acceptedACK = acceptedACK || step["stage"] == "down_rx" && step["result"] == "accepted"
			upstreamACK = upstreamACK || step["stage"] == "up_tx" && step["result"] == "transmitted"
		}
		redactedFields, present := step["redacted_fields"]
		if step["stage"] == "down_tx" && step["consumer_id"] == id {
			found = true
			want := `["$.event.message.mentions[].id.user_id","$.event.message.user_agent","$.event.sender.sender_id.user_id"]`
			if !present || jsonText(redactedFields) != want || step["reason_code"] != "fields_redacted" || step["result"] != "transmitted" {
				t.Fatalf("unexpected redacted field audit: %v", step)
			}
		} else if present {
			t.Fatalf("redacted field paths leaked into an unrelated audit step: %v", step)
		}
	}
	if !found {
		t.Fatal("missing filtered delivery audit")
	}
	if !acceptedACK || !upstreamACK {
		t.Fatal("missing consumer ACK or upstream response audit", steps)
	}
	var storedFields string
	if err := g.db.QueryRowContext(ctx, `SELECT (data->'redacted_fields')::text FROM event_audit
		WHERE data->>'event_id'=$1 AND consumer_id=$2 AND data->>'stage'='down_tx'`, "evt_filtered", id).Scan(&storedFields); err != nil || storedFields == "" {
		t.Fatalf("expected redacted_fields in the stored delivery: %s, %v", storedFields, err)
	}
	var sentSteps int
	if err := g.db.QueryRowContext(ctx, `SELECT count(*) FROM event_audit
		WHERE data->>'event_id'=$1 AND data->>'stage' IN ('down_tx','up_tx') AND data->>'result'='transmitted'`, "evt_filtered").Scan(&sentSteps); err != nil || sentSteps != 3 {
		t.Fatalf("expected two event transmissions and one upstream ACK in storage, got %d: %v", sentSteps, err)
	}

	for _, tc := range []struct {
		name                 string
		seq, log             uint64
		echoedSeq, echoedLog uint64
	}{
		{"node_sdk_precision", 1<<53 + 3, 1<<53 + 1, 1<<53 + 4, 1 << 53},
		{"node_sdk_uint64_boundary", 42, math.MaxUint64, 42, 0},
	} {
		large := event
		large.headers = append([]header(nil), event.headers...)
		large.headers[1].value = tc.name
		large.seq, large.log = tc.seq, tc.log
		write(peer, large.bytes())
		if !bytes.Equal(read(responder), large.bytes()) || !bytes.Equal(read(observer), large.bytes()) {
			t.Fatalf("%s: downlink changed", tc.name)
		}

		response := large
		response.headers = append(response.headers, header{"biz_rt", "-1"})
		response.payload = []byte(`{"code":200}`)
		echo := response
		echo.seq, echo.log = tc.echoedSeq, tc.echoedLog
		invalid := echo
		invalid.log = echo.log + 7
		invalid.payload = []byte(`{"code":400}`)
		write(responder, invalid.bytes())

		// The gateway can preserve protocol extensions it does not interpret.
		extension := protowire.AppendBytes(protowire.AppendTag(nil, 10, protowire.BytesType), []byte("extra"))
		clientWire := append(echo.bytes(), extension...)
		write(responder, clientWire)
		select {
		case wire := <-upstreamFrames:
			if want := append(response.bytes(), extension...); !bytes.Equal(wire, want) {
				f, err := decodeFrame(wire)
				t.Fatalf("%s: expected restored ACK, got seq=%d log=%d payload=%s (%v)", tc.name, f.seq, f.log, f.payload, err)
			}
		case <-ctx.Done():
			t.Fatalf("%s: rounded ACK did not reach upstream", tc.name)
		}
	}

	unknown := event
	unknown.headers = append([]header(nil), event.headers...)
	unknown.headers[1].value = "wire_undocumented"
	unknown.payload = []byte(`{"schema":"2.0","header":{"event_type":"example.undocumented_v1"},"event":{"email":"event@example.test","user_id":"u_example"}}`)
	write(peer, unknown.bytes())
	if !bytes.Equal(read(responder), unknown.bytes()) || !bytes.Equal(read(observer), unknown.bytes()) {
		t.Fatal("an event without policy metadata did not pass through")
	}
	unknown.headers = append(unknown.headers, header{"biz_rt", "5"})
	unknown.payload = []byte(jsonText(responsePayload{
		Code: 200, Headers: map[string]string{"X-Example": "value"}, Data: []byte(`{"email":"reply@example.test"}`),
	}))
	write(responder, unknown.bytes())
	select {
	case wire := <-upstreamFrames:
		if !bytes.Equal(wire, unknown.bytes()) {
			t.Fatal("response for an undocumented event changed")
		}
	case <-ctx.Done():
		t.Fatal("response for an undocumented event did not reach upstream")
	}
	callback := event
	callback.headers = append([]header(nil), event.headers...)
	callback.headers[1].value = "wire_callback"
	callback.payload = []byte(`{"schema":"2.0","header":{"app_id":"` + testApp + `","event_type":"card.action.trigger"},"event":{"context":{"open_chat_id":"oc_test"}}}`)
	write(peer, callback.bytes())
	if !bytes.Equal(read(responder), callback.bytes()) || !bytes.Equal(read(observer), callback.bytes()) {
		t.Fatal("the next downstream frame should be the callback event")
	}
	callback.headers = append(callback.headers, header{"biz_rt", "5"})
	callback.payload = []byte(jsonText(responsePayload{Code: 200, Data: []byte(`{"toast":{"type":"success","content":"ok"}}`)}))
	write(responder, callback.bytes())
	select {
	case wire := <-upstreamFrames:
		if !bytes.Equal(wire, callback.bytes()) {
			t.Fatal("callback response changed")
		}
	case <-ctx.Done():
		t.Fatal("callback response did not reach upstream")
	}
	path := "/apps/" + testApp + "/consumers/" + id + "/websockets"
	detail := call(t, g, "GET", api+"/admin"+path, "admin", "", 200)
	meta := detail["connection"].(map[string]any)
	if meta["client_ip"] != "2001:db8::11" || meta["user_agent"] != "botmux-test" {
		t.Fatal(meta)
	}
	ordinaryDetail := call(t, g, "GET", api+path, "admin", "", 200)
	if ordinaryDetail["state"] != "connected" || ordinaryDetail["connection"].(map[string]any)["connection_id"] != meta["connection_id"] {
		t.Fatal("consumer and administrator queries returned different connections", ordinaryDetail, detail)
	}
	call(t, g, "GET", api+path, "other", "", 403)
	event.headers[1].value = "wire_late"
	write(peer, event.bytes())
	if !bytes.Equal(read(responder), event.bytes()) || !bytes.Equal(read(observer), event.bytes()) {
		t.Fatal("the next downstream frame should be the event after the callback response")
	}
	call(t, g, "PATCH", api+"/admin/apps/"+testApp, "admin", `{"status":"disabled"}`, 200)
	if _, _, err := responder.Read(ctx); err == nil {
		t.Fatal("socket survived app disable")
	}
	if disabled := call(t, g, "GET", api+"/admin"+path, "admin", "", 200); disabled["state"] != "disabled" || disabled["connection"] != nil {
		t.Fatal("disabled consumer still has an active connection", disabled)
	}
}

func TestConsumerUpdateKeepsSocketAndQueuedEvents(t *testing.T) {
	g, upstream, ctx := startChatRuleTest(t, http.NotFound)
	id, secret := addConsumer(t, g, `{"consumer_name":"live policy","event_types":["example.before","im.message.receive_v1"],"scopes":["im:message.group_msg"],"allow_websocket_response":true}`, 201)
	client := connectChatRuleSubscriber(t, g, ctx, secret)
	read := func(ws *websocket.Conn, id string) frame {
		t.Helper()
		_, wire, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		f, err := decodeFrame(wire)
		if err != nil || f.get("message_id") != id {
			t.Fatalf("expected %s, got %s: %v", id, f.get("message_id"), err)
		}
		return f
	}
	wait := func(ready func() bool) {
		t.Helper()
		for !ready() {
			select {
			case <-ctx.Done():
				t.Fatal("condition did not become true")
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	audited := func(id, stage, reason string) bool {
		t.Helper()
		var exists bool
		err := g.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM event_audit
 WHERE data->>'event_id'=$1 AND data->>'stage'=$2 AND COALESCE(data->>'reason_code','')=$3)`, id, stage, reason).Scan(&exists)
		if err != nil {
			t.Fatal(err)
		}
		return exists
	}
	sendChatRuleEvent(t, ctx, upstream, "pending-response", "pending-response", "example.before", nil)
	staleACK := read(client, "pending-response")
	staleACK.payload = []byte(`{"code":200}`)
	staleACK.headers = append(staleACK.headers, header{"biz_rt", "1"})

	app, err := lookupApp(ctx, g.db, testApp)
	if err != nil {
		t.Fatal(err)
	}
	g.upstream.mu.Lock()
	down := g.upstream.apps[app.ID].clients[id]
	g.upstream.mu.Unlock()
	// Occupy the socket writer until after the policy update has completed.
	writer, err := down.ws.Writer(ctx, websocket.MessageBinary)
	if err != nil {
		t.Fatal(err)
	}
	resume := sync.OnceValue(writer.Close)
	defer resume()
	sendChatRuleEvent(t, ctx, upstream, "queued-event", "queued-event", "example.before", nil)
	wait(func() bool { return audited("queued-event", auditUpRX, "") })

	path := api + "/admin/apps/" + testApp + "/consumers/" + id
	call(t, g, "PATCH", path, "admin", `{
		"event_types":["example.after","im.message.receive_v1"],
		"scopes":["im:message.p2p_msg:readonly"],
		"allow_websocket_response":false
	}`, 200)
	if err := resume(); err != nil {
		t.Fatal(err)
	}
	// Closing the manually acquired writer emits an empty binary message.
	if _, wire, err := client.Read(ctx); err != nil || len(wire) != 0 {
		t.Fatalf("expected empty message from test writer, got %x: %v", wire, err)
	}
	read(client, "queued-event")
	if err := client.Write(ctx, websocket.MessageBinary, staleACK.bytes()); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return audited("pending-response", auditDownRX, reasonConsumerPolicyChanged) })

	sendChatRuleEvent(t, ctx, upstream, "old-subscription", "old-subscription", "example.before", nil)
	sendChatRuleEvent(t, ctx, upstream, "old-scope", "old-scope", messageReceiveEvent, map[string]any{
		"sender":  map[string]string{"sender_type": "user"},
		"message": map[string]string{"chat_type": "group", "chat_id": "oc_alpha"},
	})
	sendChatRuleEvent(t, ctx, upstream, "new-subscription", "new-subscription", "example.after", nil)
	read(client, "new-subscription")
	for _, id := range []string{"old-subscription", "old-scope", "new-subscription"} {
		if ack := read(upstream, id); ack.get("biz_rt") == "" || string(ack.payload) != `{"code":200}` {
			t.Fatalf("expected local ACK for %s, got %s", id, ack.payload)
		}
	}
	call(t, g, "PATCH", path, "admin", `{"allow_websocket_response":true}`, 200)
	sendChatRuleEvent(t, ctx, upstream, "new-response", "new-response", "example.after", nil)
	currentACK := read(client, "new-response")
	currentACK.payload = []byte(`{"code":200}`)
	currentACK.headers = append(currentACK.headers, header{"biz_rt", "5"})
	if err := client.Write(ctx, websocket.MessageBinary, currentACK.bytes()); err != nil {
		t.Fatal(err)
	}
	if ack := read(upstream, "new-response"); !bytes.Equal(ack.bytes(), currentACK.bytes()) {
		t.Fatalf("response was not forwarded after the policy update: %s", ack.payload)
	}
	call(t, g, "PATCH", path, "admin", `{"status":"disabled"}`, 200)
	if _, _, err := client.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatal("disabled consumer still has an active WebSocket")
	}
}

func TestRestartMarksUnfinishedAuditsUnknown(t *testing.T) {
	database := testDatabase(t)
	s, err := openStore(t.Context(), database, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if second, err := openStore(t.Context(), database, make([]byte, 32)); !errors.Is(err, errStoreLocked) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("expected a database ownership conflict, got %v", err)
	}
	id := newID()
	if _, err := s.Exec("INSERT INTO request_audit(id,ts,data) VALUES($1,$2,$3)", id, time.Now().UnixNano(), `{"status":"pending"}`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	reopened, err := openStore(t.Context(), database, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var state string
	if err := reopened.QueryRow("SELECT data->>'status' FROM request_audit WHERE id=$1", id).Scan(&state); err != nil || state != "unknown" {
		t.Fatal(fmt.Sprint(state, err))
	}
}

func TestFieldPermissionAndConcurrentRevocation(t *testing.T) {
	const contactPath = "/open-apis/contact/v3/users/ou_example?user_id_type=open_id"
	var exposeEmployeeID atomic.Bool
	var blockScopeRead atomic.Bool
	var businessRequests atomic.Int64
	scopeRead := make(chan struct{}, 1)
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/open-apis/auth/v3/tenant_access_token/internal":
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "upstream-token", "expire": 7200})
		case "/open-apis/application/v6/applications/" + testApp:
			// The profile refresh does not need to enter this test barrier.
			if blockScopeRead.Load() {
				select {
				case scopeRead <- struct{}{}:
				default:
				}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
			}
			scopes := []map[string]any{}
			if exposeEmployeeID.Load() {
				scopes = append(scopes, map[string]any{"scope": employeeID, "token_types": []string{"tenant"}})
			}
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"app": map[string]any{"app_id": testApp, "scopes": scopes}}})
		case "/open-apis/contact/v3/users/ou_example":
			businessRequests.Add(1)
			writeJSON(w, 200, map[string]int{"code": 0})
		default:
			http.NotFound(w, r)
		}
	})
	g := startTest(t, upstream)
	register(t, g, "enabled")
	id, secret := addConsumer(t, g, `{"consumer_name":"bot","event_types":[],"scopes":["contact:contact.base:readonly"]}`, 201)
	token := call(t, g, "POST", "/open-apis/auth/v3/tenant_access_token/internal", "", jsonText(map[string]string{"app_id": testApp, "app_secret": secret}), 200)["tenant_access_token"].(string)

	exposeEmployeeID.Store(true)
	call(t, g, "GET", contactPath, token, "", 403)
	if businessRequests.Load() != 0 {
		t.Fatal("request exposed upstream-only field permissions")
	}
	exposeEmployeeID.Store(false)
	blockScopeRead.Store(true)
	request, err := http.NewRequestWithContext(t.Context(), "GET", g.http.URL+contactPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	result := make(chan int, 1)
	go func() {
		response, err := g.http.Client().Do(request)
		if err != nil {
			result <- 0
			return
		}
		defer response.Body.Close()
		result <- response.StatusCode
	}()
	select {
	case <-scopeRead:
	case <-time.After(2 * time.Second):
		t.Fatal("permission read did not start")
	}
	call(t, g, "PATCH", api+"/admin/apps/"+testApp+"/consumers/"+id, "admin", `{"scopes":[]}`, 200)
	close(release)
	select {
	case status := <-result:
		if status != 403 || businessRequests.Load() != 0 {
			t.Fatalf("revoked request forwarded: %d", status)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("request did not complete")
	}
}
