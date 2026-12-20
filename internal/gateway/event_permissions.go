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
	"unicode/utf8"
)

const (
	messageReceiveEvent = "im.message.receive_v1"
	eventJSONMaxDepth   = 48
)

type eventRule struct {
	Type       string
	Label      string
	Scopes     [][]string
	Excluded   string
	Callback   bool
	FieldPaths map[string][][]string `json:"field_paths"`
}

//go:embed feishu_events.json
var feishuEventsJSON []byte

var eventFieldPathPattern = regexp.MustCompile(`^\$(?:\.[a-z_][a-z0-9_]*(?:\[\])?)*\.[a-z_][a-z0-9_]*$`)
var eventFieldNamePattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
var eventScopeRules, supportedEventTypeCount = loadEventScopeRules()

func validFieldScopes(groups [][]string) bool {
	return len(groups) > 0 && !slices.ContainsFunc(groups, func(group []string) bool {
		return len(group) == 0 || slices.Contains(group, "")
	})
}

func loadEventScopeRules() (map[string]eventRule, int) {
	var entries []eventRule
	if err := json.Unmarshal(feishuEventsJSON, &entries); err != nil {
		panic("load Feishu event policy: " + err.Error())
	}

	rules := make(map[string]eventRule, len(entries))
	supported := 0
	for _, rule := range entries {
		if !eventPattern.MatchString(rule.Type) {
			panic("invalid Feishu event type: " + rule.Type)
		}
		for path, groups := range rule.FieldPaths {
			if !eventFieldPathPattern.MatchString(path) || !validFieldScopes(groups) {
				panic("invalid Feishu event field path or scopes: " + rule.Type + " " + path)
			}
		}
		rules[rule.Type] = rule
		if rule.Excluded == "" {
			supported++
		}
	}
	return rules, supported
}

func eventAllowed(c consumerView, rule eventRule, event map[string]any, botID string) bool {
	if rule.Excluded != "" {
		return false
	}
	if rule.Type == messageReceiveEvent {
		return messageAllowed(c.Scopes, event, botID)
	}
	return len(rule.Scopes) == 0 || hasScopes(c.Scopes, rule.Scopes)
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
	if len(rule.FieldPaths) == 0 {
		return nil, nil, nil
	}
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
			childPath := eventFieldPath(path, key)
			if !rule.fieldAllowed(scopes, childPath) {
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

// The receive-event document distinguishes direct messages, group messages,
// and @ mentions, and gives the applicable scopes for each sender type.
// https://open.feishu.cn/document/server-docs/im-v1/message/events/receive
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
			childPath := eventFieldPath(path, key)
			if !rule.fieldAllowed(scopes, childPath) || !allowFields(scopes, field, rule, childPath, depth+1) {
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
	if eventFieldNamePattern.MatchString(key) {
		return parent + "." + key
	}
	// Quote literal keys with dots or brackets to keep them distinct from selectors.
	return parent + "[" + strconv.Quote(key) + "]"
}

func (r eventRule) fieldAllowed(scopes []string, path string) bool {
	return !slices.ContainsFunc(r.FieldPaths[path], func(alternatives []string) bool {
		return !slices.ContainsFunc(alternatives, func(scope string) bool { return slices.Contains(scopes, scope) })
	})
}
