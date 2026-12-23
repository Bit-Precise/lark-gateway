package gateway

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMessageCOTWriteAuthorization(t *testing.T) {
	const cotPath = "/open-apis/im/v1/message_cot"
	const createPath = cotPath + "?receive_id_type=chat_id"
	const completePath = cotPath + "/complete/123456"
	const writeAllowed = `{"cot_id":"123456","message_id":"om_allowed","events":[{"event_type":"RUN_FINISHED","content":"{}","timestamp":"1777279818000"}]}`
	var upstreamWrites atomic.Int32
	g := startTest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testTenantPath:
			writeJSON(w, 200, map[string]any{"code": 0, "tenant_access_token": "upstream-token", "expire": 7200})
		case cotPath, completePath:
			upstreamWrites.Add(1)
			if r.Method == http.MethodPut {
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != writeAllowed {
					t.Errorf("expected the original COT event body, got %q (%v)", body, err)
				}
			}
			if r.URL.Path == completePath && r.URL.Query().Get("message_id") != "om_allowed" {
				t.Errorf("expected the original COT completion query, got %q", r.URL.RawQuery)
			}
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"forwarded": true}})
		case chatListPath + "/oc_allowed", chatListPath + "/oc_other":
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"chat_mode": "group"}})
		case chatListPath + "/oc_direct":
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"chat_mode": "p2p"}})
		case messageListPath + "/om_allowed", messageListPath + "/om_other":
			messageID := strings.TrimPrefix(r.URL.Path, messageListPath+"/")
			chatID := "oc_" + strings.TrimPrefix(messageID, "om_")
			writeJSON(w, 200, map[string]any{"code": 0, "data": map[string]any{"items": []map[string]string{
				{"message_id": messageID, "chat_id": chatID},
			}}})
		default:
			http.NotFound(w, r)
		}
	}))
	register(t, g, "enabled")

	newToken := func(name string, scopes, chats []string) (string, string) {
		t.Helper()
		id, secret := addConsumer(t, g, jsonText(map[string]any{
			"consumer_name": name, "event_types": []string{}, "scopes": scopes,
			"allowed_chat_ids": chats,
		}), 201)
		credentials := jsonText(map[string]string{"app_id": testApp, "app_secret": secret})
		token := call(t, g, "POST", testTenantPath, "", credentials, 200)["tenant_access_token"].(string)
		return id, token
	}
	actions := []struct{ method, path, body string }{
		{"POST", createPath, `{"receive_id":"oc_allowed","origin_message_id":"om_allowed","reply_in_thread":true}`},
		{"PUT", cotPath, writeAllowed},
		{"POST", completePath + "?message_id=om_allowed", ""},
	}
	for _, consumer := range []struct {
		name          string
		scopes, chats []string
		want          int
	}{
		{"read-only", []string{"im:message:readonly"}, nil, 403},
		{"send scope only", []string{"im:message:send"}, nil, 403},
		{"application send scope", []string{"im:message:send_as_bot"}, nil, 200},
		{"full IM scope in allowed group", []string{"im:message"}, []string{"oc_allowed"}, 200},
	} {
		t.Run(consumer.name, func(t *testing.T) {
			_, token := newToken(consumer.name, consumer.scopes, consumer.chats)
			before := upstreamWrites.Load()
			for _, action := range actions {
				got := call(t, g, action.method, action.path, token, action.body, consumer.want)
				if consumer.want == 200 && objectField(got, "data")["forwarded"] != true {
					t.Fatalf("expected upstream response for %s %s: %v", action.method, action.path, got)
				}
			}
			wantWrites := int32(0)
			if consumer.want == 200 {
				wantWrites = int32(len(actions))
			}
			if got := upstreamWrites.Load() - before; got != wantWrites {
				t.Fatalf("want %d upstream writes, got %d", wantWrites, got)
			}
		})
	}

	id, token := newToken("restricted writer", []string{"im:message:send_as_bot"}, []string{"oc_allowed"})
	for _, action := range actions {
		call(t, g, action.method, action.path, token, action.body, 200)
	}
	call(t, g, "POST", cotPath+"?receive_id_type=open_id", token, `{"receive_id":"ou_user"}`, 200)
	call(t, g, "POST", createPath, token, `{"receive_id":"oc_direct"}`, 200)
	before := upstreamWrites.Load()
	for _, action := range []struct{ method, path, body string }{
		{"POST", createPath, `{"receive_id":"oc_other"}`},
		{"POST", createPath, `{"receive_id":"oc_allowed","origin_message_id":"om_other"}`},
		{"POST", cotPath + "?receive_id_type=open_id", `{"receive_id":"ou_user","origin_message_id":"om_other"}`},
		{"PUT", cotPath, strings.Replace(writeAllowed, "om_allowed", "om_other", 1)},
		{"POST", completePath + "?message_id=om_other", ""},
	} {
		call(t, g, action.method, action.path, token, action.body, 403)
	}
	call(t, g, "PUT", cotPath, token, `{"cot_id":"123456","message_id":"om_allowed","Message_ID":"om_other"}`, 400)
	call(t, g, "POST", completePath+"?message_id=om_allowed&message_id=om_other", token, "", 400)
	admin := api + "/admin/apps/" + testApp + "/consumers/" + id
	call(t, g, "PATCH", admin, "admin", `{"allowed_chat_ids":[]}`, 200)
	for _, action := range actions {
		got := call(t, g, action.method, action.path, token, action.body, 403)
		if stringField(objectField(got, "error"), "code") != chatScopeDenied {
			t.Fatalf("expected chat_scope_denied after removing the group: %v", got)
		}
	}
	if upstreamWrites.Load() != before {
		t.Fatal("a COT write without an authorized destination reached Feishu")
	}
}
