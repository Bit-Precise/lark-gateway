package gateway

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMockMessageWrites(t *testing.T) {
	var upstreamWrites atomic.Int32
	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testTenantPath:
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "upstream-token", "expire": 7200})
		case messageListPath:
			upstreamWrites.Add(1)
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]string{"message_id": "om_real"}})
		case "/open-apis/im/v1/messages/om_source/reply", "/open-apis/im/v1/messages/om_source":
			upstreamWrites.Add(1)
			t.Error("mocked request reached Feishu")
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	register(t, g, "enabled")
	mockID, mockSecret := addConsumer(t, g, `{"consumer_name":"mock","event_types":[],"scopes":[],"allowed_chat_ids":[],"mock_writes":true}`, 201)
	realID, realSecret := addConsumer(t, g, `{"consumer_name":"real","event_types":[],"scopes":["im:message:send_as_bot"]}`, 201)
	admin := api + "/admin/apps/" + testApp + "/consumers/"
	if got := call(t, g, "GET", admin+mockID, "admin", "", 200); got["mock_writes"] != true {
		t.Fatalf("mock setting missing: %v", got)
	}
	if got := call(t, g, "GET", admin+realID, "admin", "", 200); got["mock_writes"] != false {
		t.Fatalf("mock setting should default off: %v", got)
	}
	getToken := func(secret string) string {
		return call(t, g, "POST", testTenantPath, "", jsonText(map[string]string{"app_id": testApp, "app_secret": secret}), 200)["tenant_access_token"].(string)
	}
	mockToken, realToken := getToken(mockSecret), getToken(realSecret)
	const sendPath = messageListPath + "?receive_id_type=chat_id"
	const sendBody = `{"receive_id":"oc_example","msg_type":"text","content":"{\"text\":\"hello\"}","uuid":"send-request"}`
	const sourcePath = messageListPath + "/om_source"
	var sentID string
	for _, action := range []struct {
		method, path, body, responseMsg string
	}{
		{"POST", sendPath, sendBody, "success"},
		{"POST", sourcePath + "/reply", `{"msg_type":"text","content":"{\"text\":\"hello\"}","reply_in_thread":true}`, "success"},
		{"PATCH", sourcePath, `{"content":"{\"schema\":\"2.0\"}"}`, "ok"},
	} {
		t.Run(action.method+" "+action.path, func(t *testing.T) {
			r := httptest.NewRequest(action.method, action.path, strings.NewReader(action.body))
			r.Header.Set("Authorization", "Bearer "+mockToken)
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			var reply map[string]any
			if err := decodeJSON(w.Body.Bytes(), &reply); err != nil || w.Code != 200 || len(reply) != 3 || reply["code"] != float64(0) ||
				reply["msg"] != action.responseMsg || objectField(reply, "data") == nil || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("unexpected mock response: %d %s (%v)", w.Code, w.Body, err)
			}
			data := objectField(reply, "data")
			if action.method == http.MethodPatch {
				if len(data) != 0 {
					t.Fatalf("unexpected card update data: %v", data)
				}
			} else {
				id := stringField(data, "message_id")
				if !strings.HasPrefix(id, "om_mock_") || data["msg_type"] != "text" || stringField(objectField(data, "body"), "content") != `{"text":"hello"}` {
					t.Fatalf("unexpected mock message: %v", data)
				}
				if action.path == sendPath {
					sentID = id
					if data["chat_id"] != "oc_example" {
						t.Fatalf("missing destination chat: %v", data)
					}
				} else if data["parent_id"] != "om_source" {
					t.Fatalf("missing reply target: %v", data)
				}
			}
			audit := call(t, g, "GET", api+"/admin/requests/"+w.Header().Get(gatewayIDHeader), "admin", "", 200)
			if audit["status"] != "mocked" || audit["http_status"] != float64(200) || audit["upstream_http_status"] != nil {
				t.Fatalf("incorrect request audit: %v", audit)
			}
		})
	}
	if again := call(t, g, "POST", sendPath, mockToken, sendBody, 200); again["data"].(map[string]any)["message_id"] != sentID {
		t.Fatalf("repeat request returned a different mock ID: %v", again)
	}
	call(t, g, "POST", sendPath, "", sendBody, 401)
	call(t, g, "POST", sendPath, mockToken, `{"content":false}`, 400)
	call(t, g, "GET", sourcePath, mockToken, "", 403)
	call(t, g, "PUT", sourcePath, mockToken, `{"content":"{}"}`, 403)
	call(t, g, "POST", sourcePath+"/forward", mockToken, `{}`, 403)
	if count := upstreamWrites.Load(); count != 0 {
		t.Fatalf("unexpected upstream writes before testing real sends: %d", count)
	}

	if got := call(t, g, "POST", sendPath, realToken, sendBody, 200); got["data"].(map[string]any)["message_id"] != "om_real" || len(got) != 2 {
		t.Fatalf("real send was not passed through: %v", got)
	}
	call(t, g, "PATCH", admin+realID, "admin", `{"mock_writes":true}`, 200)
	if got := call(t, g, "POST", sendPath, realToken, sendBody, 200); !strings.HasPrefix(stringField(objectField(got, "data"), "message_id"), "om_mock_") {
		t.Fatalf("a consumer with write permissions should also get mock responses: %v", got)
	}
	call(t, g, "PATCH", admin+mockID, "admin", `{"mock_writes":null}`, 400)
	call(t, g, "PATCH", admin+mockID, "admin", `{"mock_writes":false}`, 200)
	call(t, g, "POST", sendPath, mockToken, sendBody, 403)
	call(t, g, "PATCH", admin+realID, "admin", `{"mock_writes":false}`, 200)
	call(t, g, "PATCH", messageListPath+"/"+sentID, realToken, `{"content":"{}"}`, 400)
	call(t, g, "GET", messageListPath+"/"+sentID, mockToken, "", 400)
	if count := upstreamWrites.Load(); count != 1 {
		t.Fatalf("expected one real upstream write, got %d", count)
	}
}

func TestMockCOTWrites(t *testing.T) {
	var upstreamCalls atomic.Int32
	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/open-apis/im/v1/") {
			http.NotFound(w, r)
			return
		}
		upstreamCalls.Add(1)
		http.NotFound(w, r)
	}))
	register(t, g, "enabled")
	newConsumer := func(name string, scopes []string) (string, string) {
		t.Helper()
		id, secret := addConsumer(t, g, jsonText(map[string]any{
			"consumer_name": name, "event_types": []string{}, "scopes": scopes,
			"allowed_chat_ids": []string{}, "mock_writes": true,
		}), 201)
		credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
		token := call(t, g, "POST", testTenantPath, "", credentials, 200)["tenant_access_token"].(string)
		return id, token
	}
	id, token := newConsumer("mock without send scope", []string{})
	writerID, writerToken := newConsumer("mock with send scope", []string{"im:message:send_as_bot"})
	const base = "/open-apis/im/v1/message_cot"
	const create = base + "?receive_id_type=chat_id"
	const createBody = `{"receive_id":"oc_example","origin_message_id":"om_example","reply_in_thread":true}`
	adminPath := api + "/admin/apps/" + testApp + "/consumers/"
	type request struct{ method, path, body string }
	mock := func(req request, token string) map[string]any {
		t.Helper()
		r := httptest.NewRequest(req.method, req.path, strings.NewReader(req.body))
		r.Header.Set("Authorization", "Bearer "+token)
		if req.body != "" {
			r.Header.Set("Content-Type", "application/json; charset=utf-8")
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		var result map[string]any
		if err := decodeJSON(w.Body.Bytes(), &result); err != nil || w.Code != 200 ||
			result["code"] != float64(0) || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected mock success for %s: %d %s (%v)", req.path, w.Code, w.Body, err)
		}
		audit := call(t, g, "GET", api+"/admin/requests/"+w.Header().Get(gatewayIDHeader), "admin", "", 200)
		if audit["status"] != "mocked" || audit["upstream_http_status"] != nil {
			t.Fatalf("unexpected mock audit: %v", audit)
		}
		return objectField(result, "data")
	}
	update := func(cotID, messageID, event string) request {
		return request{"PUT", base, jsonText(map[string]any{
			"cot_id": cotID, "message_id": messageID,
			"events": []map[string]string{{"event_type": event, "content": "{}", "timestamp": "1777279818000"}},
		})}
	}
	complete := func(cotID, messageID string) request {
		return request{"POST", base + "/complete/" + cotID + "?message_id=" + messageID + "&reason=error", ""}
	}
	start := request{"POST", create, createBody}
	call(t, g, start.method, start.path, "", start.body, 401)
	first := mock(start, token)
	cotID, messageID := stringField(first, "cot_id"), stringField(first, "message_id")
	second := mock(start, writerToken)
	secondCOT, secondMessage := stringField(second, "cot_id"), stringField(second, "message_id")
	if !strings.HasPrefix(cotID, "cot_mock_") || !strings.HasPrefix(messageID, "om_mock_") ||
		cotID == secondCOT || messageID == secondMessage {
		t.Fatalf("expected distinct synthetic pairs: %v, %v", first, second)
	}
	for _, req := range []request{update(cotID, messageID, "RUN_STARTED"), update(cotID, messageID, "RUN_FINISHED")} {
		if data := mock(req, token); data == nil || len(data) != 0 {
			t.Fatalf("expected empty data after %s: %v", req.path, data)
		}
	}
	if data := mock(complete(secondCOT, secondMessage), writerToken); data == nil || len(data) != 0 {
		t.Fatalf("expected empty data after explicit completion: %v", data)
	}
	for _, req := range []request{update(cotID, secondMessage, "RUN_STARTED"), complete(cotID, secondMessage), complete("123", "om_real")} {
		call(t, g, req.method, req.path, token, req.body, 400)
	}
	req := update(cotID, messageID, "RUN_STARTED")
	call(t, g, req.method, req.path, writerToken, req.body, 400)
	call(t, g, "PUT", base, token, jsonText(map[string]any{
		"cot_id": cotID, "message_id": messageID, "events": []any{},
	}), 400)

	call(t, g, "PATCH", adminPath+id, "admin", `{"mock_writes":false}`, 200)
	call(t, g, start.method, start.path, token, start.body, 403)
	call(t, g, "PATCH", adminPath+writerID, "admin", `{"mock_writes":false,"allowed_chat_ids":null}`, 200)
	for _, req := range []request{
		update(secondCOT, secondMessage, "RUN_STARTED"),
		update("123", secondMessage, "RUN_STARTED"),
		complete(secondCOT, "om_real"),
		complete("123", secondMessage),
		{"POST", create, jsonText(map[string]string{"receive_id": "oc_example", "origin_message_id": secondMessage})},
		{"GET", "/open-apis/im/v1/messages/" + secondMessage, ""},
	} {
		call(t, g, req.method, req.path, writerToken, req.body, 400)
	}
	if got := upstreamCalls.Load(); got != 0 {
		t.Fatalf("%d mock or rejected requests reached Feishu", got)
	}
}
