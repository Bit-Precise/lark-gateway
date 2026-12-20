package gateway

import "testing"

func TestEventPermissionsCheckScopesAndFields(t *testing.T) {
	for _, tc := range []struct {
		name, kind, payload string
		scopes              []string
		want                bool
	}{
		{"scope missing", "drive.file.edit_v1", `{"event":{"file_token":"doc_example"}}`, nil, false},
		{"document scope", "drive.file.edit_v1", `{"event":{"file_token":"doc_example"}}`, []string{"docs:event.document_edited:read"}, true},
		{"sensitive document field", "drive.file.edit_v1", `{"event":{"operator_id_list":[{"user_id":"u1"}]}}`, []string{"docs:event.document_edited:read"}, false},
		{"document fields authorized", "drive.file.edit_v1", `{"event":{"operator_id_list":[{"user_id":"u1"}]}}`, []string{"docs:event.document_edited:read", employeeID}, true},
		{"directory scope only", "contact.user.updated_v3", `{"event":{"object":{"name":"Example"}}}`, []string{"contact:contact.base:readonly"}, false},
		{"directory field alternative", "contact.user.updated_v3", `{"event":{"object":{"name":"Example"}}}`, []string{"contact:contact:readonly_as_app"}, true},
		{"menu operator name denied", "application.bot.menu_v6", `{"event":{"operator_name":"Example"}}`, nil, false},
		{"menu operator name allowed", "application.bot.menu_v6", `{"event":{"operator_name":"Example"}}`, []string{"application:application.bot.operator_name:readonly"}, true},
		{"reaction admits documented narrow scope", "im.message.reaction.created_v1", `{"event":{"message_id":"om_example"}}`, []string{"im:message.reactions:read"}, true},
		{"whiteboard requires subscription scope", "board.whiteboard.updated_v1", `{"event":{"whiteboard_id":"example"}}`, nil, false},
		{"whiteboard scope", "board.whiteboard.updated_v1", `{"event":{"whiteboard_id":"example"}}`, []string{"board:whiteboard:node:read"}, true},
		{"task update scope", "task.task.update_user_access_v2", `{"event":{"task_guid":"example"}}`, []string{"task:task:read"}, true},
		{"bot-only group scope", "im.message.receive_v1", `{"event":{"sender":{"sender_type":"app"},"message":{"chat_type":"group"}}}`, []string{"im:message.group_bot_msg:readonly"}, true},
		{"bot-only group scope does not cover users", "im.message.receive_v1", `{"event":{"sender":{"sender_type":"user"},"message":{"chat_type":"group"}}}`, []string{"im:message.group_bot_msg:readonly"}, false},
		{"message user agent denied", "im.message.receive_v1", `{"event":{"sender":{"sender_type":"user"},"message":{"chat_type":"p2p","user_agent":"Example"}}}`, []string{"im:message.p2p_msg:readonly"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var envelope map[string]any
			if err := decodeJSON([]byte(tc.payload), &envelope); err != nil {
				t.Fatal(err)
			}
			rule, ok := eventScopeRules[tc.kind]
			if !ok {
				t.Fatalf("missing policy for %s", tc.kind)
			}
			got := eventAllowed(consumerView{consumerRow: consumerRow{Scopes: tc.scopes}}, rule, envelope, objectField(envelope, "event"), "ou_bot")
			if got != tc.want {
				t.Fatalf("event allowed = %v, want %v", got, tc.want)
			}
		})
	}
}
