package gateway

import (
	"slices"
	"testing"
)

func TestEventPermissionsCheckScopesAndFields(t *testing.T) {
	for _, tc := range []struct {
		name, kind, payload string
		scopes              []string
		want                bool
	}{
		{"scope missing", "drive.file.edit_v1", `{"event":{"file_token":"doc_example"}}`, nil, false},
		{"document scope", "drive.file.edit_v1", `{"event":{"file_token":"doc_example"}}`, []string{"docs:event.document_edited:read"}, true},
		{"document subscription with a restricted field", "drive.file.edit_v1", `{"event":{"operator_id_list":[{"user_id":"u1"}]}}`, []string{"docs:event.document_edited:read"}, true},
		{"document fields authorized", "drive.file.edit_v1", `{"event":{"operator_id_list":[{"user_id":"u1"}]}}`, []string{"docs:event.document_edited:read", employeeID}, true},
		{"directory subscription with a restricted field", "contact.user.updated_v3", `{"event":{"object":{"name":"Example"}}}`, []string{"contact:contact.base:readonly"}, true},
		{"directory field alternative", "contact.user.updated_v3", `{"event":{"object":{"name":"Example"}}}`, []string{"contact:contact:readonly_as_app"}, true},
		{"menu subscription with a restricted field", "application.bot.menu_v6", `{"event":{"operator_name":"Example"}}`, nil, true},
		{"menu operator name allowed", "application.bot.menu_v6", `{"event":{"operator_name":"Example"}}`, []string{"application:application.bot.operator_name:readonly"}, true},
		{"reaction admits documented narrow scope", "im.message.reaction.created_v1", `{"event":{"message_id":"om_example"}}`, []string{"im:message.reactions:read"}, true},
		{"whiteboard requires subscription scope", "board.whiteboard.updated_v1", `{"event":{"whiteboard_id":"example"}}`, nil, false},
		{"whiteboard scope", "board.whiteboard.updated_v1", `{"event":{"whiteboard_id":"example"}}`, []string{"board:whiteboard:node:read"}, true},
		{"task update scope", "task.task.update_user_access_v2", `{"event":{"task_guid":"example"}}`, []string{"task:task:read"}, true},
		{"bot-only group scope", "im.message.receive_v1", `{"event":{"sender":{"sender_type":"app"},"message":{"chat_type":"group"}}}`, []string{"im:message.group_bot_msg:readonly"}, true},
		{"bot-only group scope does not cover users", "im.message.receive_v1", `{"event":{"sender":{"sender_type":"user"},"message":{"chat_type":"group"}}}`, []string{"im:message.group_bot_msg:readonly"}, false},
		{"message subscription with a restricted user agent", "im.message.receive_v1", `{"event":{"sender":{"sender_type":"user"},"message":{"chat_type":"p2p","user_agent":"Example"}}}`, []string{"im:message.p2p_msg:readonly"}, true},
		{"group permission does not cover private chats", "im.message.receive_v1", `{"event":{"sender":{"sender_type":"user"},"message":{"chat_type":"p2p"}}}`, []string{"im:message.group_msg"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			envelope, err := decodeEventEnvelope([]byte(tc.payload))
			if err != nil {
				t.Fatal(err)
			}
			rule, ok := eventScopeRules[tc.kind]
			if !ok {
				t.Fatalf("missing policy for %s", tc.kind)
			}
			got := eventAllowed(consumerView{consumerRow: consumerRow{Scopes: tc.scopes}}, rule, objectField(envelope, "event"), "ou_bot")
			if got != tc.want {
				t.Fatalf("event allowed = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestConsumerEventPayloadOmitsRestrictedFields(t *testing.T) {
	for _, tc := range []struct {
		kind, payload, want string
		scopes              []string
		redactedFields      []string
	}{
		{
			kind:    messageReceiveEvent,
			payload: `{"event":{"sender":{"sender_id":{"user_id":"hidden","open_id":"ou_sender"}},"message":{"user_agent":"hidden","mentions":[{"id":{"User_ID":"hidden","open_id":"ou_person"}}],"opaque":18446744073709551615,"content":"{\"text\":\"Hi & hello\"}"}}}`,
			want:    `{"event":{"message":{"content":"{\"text\":\"Hi & hello\"}","mentions":[{"id":{"open_id":"ou_person"}}],"opaque":18446744073709551615},"sender":{"sender_id":{"open_id":"ou_sender"}}}}`,
			scopes:  []string{"im:message.group_msg"},
			redactedFields: []string{
				"$.event.message.mentions[].id.User_ID",
				"$.event.message.user_agent",
				"$.event.sender.sender_id.user_id",
			},
		},
		{
			kind:           "drive.file.edit_v1",
			payload:        `{"event":{"operator_id_list":[{"user_id":"hidden","open_id":"ou_editor"}],"file_token":"file"}}`,
			want:           `{"event":{"file_token":"file","operator_id_list":[{"open_id":"ou_editor"}]}}`,
			scopes:         []string{"docs:event.document_edited:read"},
			redactedFields: []string{"$.event.operator_id_list[].user_id"},
		},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			envelope, err := decodeEventEnvelope([]byte(tc.payload))
			if err != nil {
				t.Fatal(err)
			}
			rule := eventScopeRules[tc.kind]
			got, redactedFields, err := filterEventPayload(tc.scopes, rule, envelope)
			if err != nil || string(got) != tc.want {
				t.Fatalf("filtered event = %s, err = %v", got, err)
			}
			if !slices.Equal(redactedFields, tc.redactedFields) {
				t.Fatalf("redacted fields = %v, want %v", redactedFields, tc.redactedFields)
			}
			fullScopes := append(tc.scopes, employeeID, "im:user_agent:read")
			if got, redactedFields, err := filterEventPayload(fullScopes, rule, envelope); err != nil || got != nil || len(redactedFields) != 0 {
				t.Fatalf("full-scope event should pass through: %s, %v", got, err)
			}
			if !allowFields(fullScopes, envelope, rule, "$", 0) || allowFields(tc.scopes, envelope, rule, "$", 0) {
				t.Fatal("filtering must leave the original envelope available for authorization and audit")
			}
		})
	}
}

func TestDecodeEventRejectsAmbiguousFields(t *testing.T) {
	for _, payload := range []string{
		`{"event":{"user_id":null,"user_id":"ambiguous"}}`,
		`{"event":{"sender":null,"\u0073ender":{}}}`,
		`{"event":{}} {"event":{}}`,
	} {
		if _, err := decodeEventEnvelope([]byte(payload)); err == nil {
			t.Fatalf("accepted ambiguous event: %s", payload)
		}
	}
}

func TestFieldPolicyPrefersExactPaths(t *testing.T) {
	rule := eventRule{
		Fields: map[string][][]string{"name": {{"event:read"}}},
		fieldPaths: map[string][][]string{
			"$.event.members[].name": {{"member:read"}},
		},
	}
	envelope, err := decodeEventEnvelope([]byte(`{"event":{
		"name":"group name",
		"members":[{"name":"Alice","email":"private@example.test"}],
		"members[]":{"name":"literal key"}
	}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		scope, want string
	}{
		{"event:read", `{"event":{"members":[{}],"members[]":{"name":"literal key"},"name":"group name"}}`},
		{"member:read", `{"event":{"members":[{"name":"Alice"}],"members[]":{}}}`},
	} {
		payload, _, err := filterEventPayload([]string{tc.scope}, rule, envelope)
		if err != nil || string(payload) != tc.want {
			t.Fatalf("filtered event for %s = %s, err = %v", tc.scope, payload, err)
		}
	}
	if !allowFields([]string{"event:read", "member:read", "contact:user.email:readonly"}, envelope, rule, "$", 0) {
		t.Fatal("audit and delivery should apply the same field rules")
	}
}
