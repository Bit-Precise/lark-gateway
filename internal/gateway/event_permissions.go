package gateway

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	messageReceiveEvent = "im.message.receive_v1"
	cardActionCallback  = "card.action.trigger"
	urlPreviewCallback  = "url.preview.get"
	eventJSONMaxDepth   = 48
)

type eventRule struct {
	Type         string
	Label        string
	Scopes       [][]string
	Fields       map[string][][]string // Each field may require several groups of alternative scopes.
	Required     []string              `json:"required_fields"`
	Callback     bool
	RequiresChat bool              `json:"-"`
	FieldPaths   map[string]string `json:"field_paths"`
	fieldPaths   map[string][][]string
}

//go:embed feishu_events.json
var feishuEventsJSON []byte

//go:embed feishu_event_fields.json
var feishuEventFieldsJSON []byte

type eventFieldPolicy struct {
	FallbackFields map[string][][]string `json:"fallback_fields"`
}

var eventFieldPathPattern = regexp.MustCompile(`^\$(?:\.[a-z_][a-z0-9_]*(?:\[\])?)*\.[a-z_][a-z0-9_]*$`)
var eventFieldNamePattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
var eventFields = loadEventFieldPolicy()
var eventScopeRules = loadEventScopeRules()

func loadEventFieldPolicy() eventFieldPolicy {
	var policy eventFieldPolicy
	decoder := json.NewDecoder(bytes.NewReader(feishuEventFieldsJSON))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&policy); err != nil {
		panic("load Feishu event field policy: " + err.Error())
	}
	for name, groups := range policy.FallbackFields {
		if !eventFieldPathPattern.MatchString("$."+name) || strings.Contains(name, ".") || !validFieldScopes(groups) {
			panic("invalid Feishu event field fallback: " + name)
		}
	}
	return policy
}

func validFieldScopes(groups [][]string) bool {
	return len(groups) > 0 && !slices.ContainsFunc(groups, func(group []string) bool {
		return len(group) == 0 || slices.Contains(group, "")
	})
}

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
			rule.fieldPaths = make(map[string][][]string, len(rule.FieldPaths))
			for path, field := range rule.FieldPaths {
				groups := rule.Fields[field]
				if !eventFieldPathPattern.MatchString(path) || !validFieldScopes(groups) {
					panic("invalid Feishu event field path or scope reference: " + rule.Type + " " + path)
				}
				rule.fieldPaths[path] = groups
			}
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

func eventAllowed(c consumerView, rule eventRule, event map[string]any, botID string) bool {
	chat := eventChatID(event)
	if (c.ChatIDs != nil && (chat == "" || !slices.Contains(*c.ChatIDs, chat))) || (rule.RequiresChat && chat == "") {
		return false
	}
	if !hasFieldScopes(rule.Required, c.Scopes) {
		return false
	}
	if rule.Type == messageReceiveEvent {
		return messageAllowed(c.Scopes, event, botID)
	}
	return hasScopes(c.Scopes, rule.Scopes)
}

// Decode policy inputs without discarding duplicate keys or rounding numbers.
// Otherwise the authorization view and the consumer's view could differ.
func decodeEventEnvelope(payload []byte) (map[string]any, error) {
	if !utf8.Valid(payload) {
		return nil, errFrame
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	value, err := readEventValue(decoder, 0)
	if err != nil {
		return nil, err
	}
	envelope, ok := value.(map[string]any)
	if !ok {
		return nil, errFrame
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errFrame
	}
	return envelope, nil
}

func readEventValue(decoder *json.Decoder, depth int) (any, error) {
	if depth > eventJSONMaxDepth {
		return nil, errFrame
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		object := make(map[string]any)
		for decoder.More() {
			key, err := decoder.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return nil, errFrame
			}
			if _, duplicate := object[name]; duplicate {
				return nil, errFrame
			}
			value, err := readEventValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			object[name] = value
		}
		_, err := decoder.Token()
		return object, err
	case json.Delim('['):
		items := []any{}
		for decoder.More() {
			value, err := readEventValue(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		}
		_, err := decoder.Token()
		return items, err
	default:
		return token, nil
	}
}

// A nil replacement means the original wire frames can be forwarded.
func filterEventPayload(scopes []string, rule eventRule, envelope map[string]any) ([]byte, []string, error) {
	redactedFields := make(map[string]struct{})
	filtered, changed := omitEventFields(scopes, rule, envelope, "$", redactedFields)
	if !changed {
		return nil, nil, nil
	}
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(filtered); err != nil {
		return nil, nil, err
	}
	return bytes.TrimSuffix(body.Bytes(), []byte("\n")), slices.Sorted(maps.Keys(redactedFields)), nil
}

// Clone only the branches that change so one consumer's projection cannot
// affect the event used for another consumer.
func omitEventFields(scopes []string, rule eventRule, value any, path string, redactedFields map[string]struct{}) (any, bool) {
	switch node := value.(type) {
	case map[string]any:
		var filtered map[string]any
		for key, child := range node {
			name := strings.ToLower(key)
			childPath := eventFieldPath(path, key)
			if !rule.fieldAllowed(scopes, name, childPath) {
				if filtered == nil {
					filtered = maps.Clone(node)
				}
				delete(filtered, key)
				redactedFields[childPath] = struct{}{}
				continue
			}
			if next, changed := omitEventFields(scopes, rule, child, childPath, redactedFields); changed {
				if filtered == nil {
					filtered = maps.Clone(node)
				}
				filtered[key] = next
			}
		}
		if filtered != nil {
			return filtered, true
		}
	case []any:
		if path != "" {
			path += "[]"
		}
		var filtered []any
		for i, child := range node {
			if next, changed := omitEventFields(scopes, rule, child, path, redactedFields); changed {
				if filtered == nil {
					filtered = slices.Clone(node)
				}
				filtered[i] = next
			}
		}
		if filtered != nil {
			return filtered, true
		}
	}
	return value, false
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
	return allowFields(scopes, data, eventRule{}, "", 0)
}

func allowFields(scopes []string, value any, rule eventRule, path string, depth int) bool {
	if depth > eventJSONMaxDepth {
		return false
	}
	switch x := value.(type) {
	case map[string]any:
		for key, field := range x {
			if field == nil || field == "" {
				continue
			}
			name := strings.ToLower(key)
			childPath := eventFieldPath(path, key)
			if !rule.fieldAllowed(scopes, name, childPath) || !allowFields(scopes, field, rule, childPath, depth+1) {
				return false
			}
		}
	case []any:
		if path != "" {
			path += "[]"
		}
		for _, field := range x {
			if !allowFields(scopes, field, rule, path, depth+1) {
				return false
			}
		}
	}
	return true
}

func eventFieldPath(parent, key string) string {
	if parent == "" {
		return ""
	}
	if eventFieldNamePattern.MatchString(key) {
		return parent + "." + key
	}
	// Quote literal keys with dots or brackets to keep them distinct from selectors.
	return parent + "[" + strconv.Quote(key) + "]"
}

func (r eventRule) fieldAllowed(scopes []string, name, path string) bool {
	var requirements [][]string
	var exists bool
	if len(r.fieldPaths) != 0 {
		requirements, exists = r.fieldPaths[strings.ToLower(path)]
	}
	if !exists {
		requirements, exists = r.Fields[name]
		if !exists {
			requirements = eventFields.FallbackFields[name]
		}
	}
	return !slices.ContainsFunc(requirements, func(alternatives []string) bool {
		return !slices.ContainsFunc(alternatives, func(scope string) bool { return slices.Contains(scopes, scope) })
	})
}
