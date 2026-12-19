package gateway

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
)

const (
	messageReceiveEvent = "im.message.receive_v1"
	cardActionCallback  = "card.action.trigger"
	urlPreviewCallback  = "url.preview.get"
)

type eventRule struct {
	Type         string
	Label        string
	Scopes       [][]string
	Fields       map[string][][]string // Each field may require several groups of alternative scopes.
	Required     []string              `json:"required_fields"`
	Callback     bool
	RequiresChat bool `json:"-"`
}

//go:embed feishu_events.json
var feishuEventsJSON []byte

var eventScopeRules = loadEventScopeRules()

func loadEventScopeRules() map[string]eventRule {
	var entries []eventRule
	if err := json.Unmarshal(feishuEventsJSON, &entries); err != nil {
		panic("load Feishu event policy: " + err.Error())
	}

	rules := make(map[string]eventRule, len(entries))
	for _, rule := range entries {
		if !eventPattern.MatchString(rule.Type) {
			panic("invalid Feishu event type: " + rule.Type)
		}
		if len(rule.Scopes) != 0 {
			rules[rule.Type] = rule
		}
	}
	// The message rules also enforce the consumer's access to the conversation
	// instead of borrowing a broader scope from the real application.
	for _, kind := range []string{"im.message.updated_v1", "im.message.recalled_v1"} {
		rule := rules[kind]
		rule.Type = kind
		rule.Scopes = [][]string{{"im:message", "im:message.group_msg"}, {"im:message:readonly", "im:message.group_msg"}}
		rule.RequiresChat = true
		rules[kind] = rule
	}
	return rules
}

func eventAllowed(c consumerView, rule eventRule, envelope, event map[string]any, botID string) bool {
	chat := eventChatID(event)
	if (c.ChatIDs != nil && (chat == "" || !slices.Contains(*c.ChatIDs, chat))) || (rule.RequiresChat && chat == "") {
		return false
	}
	if !hasFieldScopes(rule.Required, c.Scopes) || !allowFields(c.Scopes, envelope, rule.Fields, 0) {
		return false
	}
	if rule.Type == messageReceiveEvent {
		return messageAllowed(c.Scopes, event, botID)
	}
	return hasScopes(c.Scopes, rule.Scopes)
}

func eventChatID(event map[string]any) string {
	for _, chat := range []string{
		stringField(objectField(event, "message"), "chat_id"),
		stringField(objectField(event, "context"), "open_chat_id"),
		stringField(event, "chat_id"),
		stringField(event, "open_chat_id"),
	} {
		if chat != "" {
			return chat
		}
	}
	return ""
}

func messageAllowed(scopes []string, event map[string]any, botID string) bool {
	has := func(scope string) bool { return slices.Contains(scopes, scope) }
	sender := stringField(objectField(event, "sender"), "sender_type")
	message := objectField(event, "message")
	switch stringField(message, "chat_type") {
	case "p2p":
		return sender == "user" && (has("im:message.p2p_msg:readonly") || has("im:message.p2p_msg"))
	case "group":
		if !amongst(sender, "user", "app", "bot") {
			return false
		}
		isBot := sender != "user"
		if has("im:message.group_msg.include_bot:read") ||
			isBot && has("im:message.group_bot_msg:readonly") ||
			!isBot && (has("im:message.group_msg") || has("im:message.group_msg:readonly")) {
			return true
		}
		mentions, _ := message["mentions"].([]any)
		if botID == "" || !slices.ContainsFunc(mentions, func(mention any) bool {
			entry, _ := mention.(map[string]any)
			return stringField(objectField(entry, "id"), "open_id") == botID
		}) {
			return false
		}
		return has("im:message.group_at_msg.include_bot:readonly") ||
			!isBot && (has("im:message.group_at_msg:readonly") || has("im:message.group_at_msg"))
	}
	return false
}

func objectField(object map[string]any, key string) map[string]any {
	value, _ := object[key].(map[string]any)
	return value
}

func stringField(object map[string]any, key string) string {
	value, _ := object[key].(string)
	return value
}

func fieldsAllowed(scopes []string, raw []byte) bool {
	var data any
	if decodeJSON(raw, &data) != nil {
		return false
	}
	return allowFields(scopes, data, nil, 0)
}

func allowFields(scopes []string, value any, rules map[string][][]string, depth int) bool {
	if depth > 48 {
		return false
	}
	switch x := value.(type) {
	case map[string]any:
		for key, field := range x {
			if field == nil || field == "" {
				continue
			}
			if !fieldAllowed(scopes, strings.ToLower(key), rules) || !allowFields(scopes, field, rules, depth+1) {
				return false
			}
		}
	case []any:
		for _, field := range x {
			if !allowFields(scopes, field, rules, depth+1) {
				return false
			}
		}
	}
	return true
}

func fieldAllowed(scopes []string, key string, rules map[string][][]string) bool {
	if requirements, ok := rules[key]; ok {
		for _, alternatives := range requirements {
			if !slices.ContainsFunc(alternatives, func(scope string) bool { return slices.Contains(scopes, scope) }) {
				return false
			}
		}
		return true
	}
	var scope string
	switch key {
	case "user_id", "operator_user_id", "sender_user_id", "employee_id":
		scope = employeeID
	case "email", "enterprise_email":
		scope = "contact:user.email:readonly"
	case "mobile", "phone", "mobile_phone":
		scope = "contact:user.phone:readonly"
	}
	return scope == "" || slices.Contains(scopes, scope)
}
