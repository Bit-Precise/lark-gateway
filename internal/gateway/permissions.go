package gateway

import (
	"context"
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

const employeeID = "contact:user.employee_id:readonly"
const permissionSetVersion = "feishu-docs-2026-12-19"

type routeRule struct {
	method, template string
	groups           [][]string
	fields           []string
	ownApp           bool
	trailingSlash    bool
	segments         []string
	specificity      string
}

func rule(method, template string, scopes ...string) routeRule {
	groups := make([][]string, 0, len(scopes))
	for _, scope := range scopes {
		groups = append(groups, []string{scope})
	}
	return routeRule{method: method, template: template, groups: groups}
}

func fields(rule routeRule, scopes ...string) routeRule {
	rule.fields = scopes
	return rule
}

// API contracts: https://open.feishu.cn/llms.txt
// Preserve local security rules and SDK compatibility where the general policy
// from the public docs is insufficient.
var openAPIOverrides = []routeRule{
	fields(rule("POST", "/open-apis/im/v1/messages", "im:message:send_as_bot", "im:message", "im:message:send"), employeeID),
	{method: "GET", template: "/open-apis/im/v1/messages", groups: [][]string{
		{"im:message", "im:message.group_msg"}, {"im:message:readonly", "im:message.group_msg"}, {"im:message.history:readonly", "im:message.group_msg"},
	}, fields: []string{employeeID}},
	rule("POST", "/open-apis/im/v1/messages/{message_id}/reply", "im:message:send_as_bot", "im:message", "im:message:send"),
	rule("PATCH", "/open-apis/im/v1/messages/{message_id}", "im:message", "im:message:send_as_bot", "im:message:update"),
	rule("PUT", "/open-apis/im/v1/messages/{message_id}", "im:message", "im:message:send_as_bot", "im:message:update"),
	rule("DELETE", "/open-apis/im/v1/messages/{message_id}", "im:message", "im:message:recall", "im:message:send_as_bot"),
	{method: "GET", template: "/open-apis/im/v1/messages/{message_id}", groups: [][]string{
		{"im:message", "im:message.group_msg"}, {"im:message:readonly", "im:message.group_msg"},
	}, fields: []string{employeeID}},
	rule("POST", "/open-apis/im/v1/messages/{message_id}/forward", "im:message:send_as_bot", "im:message"),
	{method: "GET", template: "/open-apis/im/v1/messages/{message_id}/resources/{file_key}", groups: [][]string{
		{"im:resource"}, {"im:message", "im:message.group_msg"}, {"im:message:readonly", "im:message.group_msg"}, {"im:message.history:readonly", "im:message.group_msg"},
	}},
	rule("POST", "/open-apis/im/v1/images", "im:resource", "im:resource:upload"),
	rule("GET", "/open-apis/im/v1/images/{image_key}", "im:resource"),
	rule("POST", "/open-apis/im/v1/files", "im:resource", "im:resource:upload"),
	rule("GET", "/open-apis/im/v1/files/{file_key}", "im:resource"),
	fields(rule("GET", "/open-apis/im/v1/chats", "im:chat:read", "im:chat:readonly", "im:chat", "im:chat.group_info:readonly"), employeeID),
	fields(rule("POST", "/open-apis/im/v1/chats", "im:chat", "im:chat:create"), employeeID),
	fields(rule("GET", "/open-apis/im/v1/chats/{chat_id}", "im:chat:read", "im:chat:readonly", "im:chat"), employeeID),
	fields(rule("PUT", "/open-apis/im/v1/chats/{chat_id}", "im:chat", "im:chat:update"), employeeID),
	fields(rule("GET", "/open-apis/im/v1/chats/{chat_id}/members", "im:chat.members:read", "im:chat:readonly", "im:chat", "im:chat.group_info:readonly"), employeeID),
	rule("GET", "/open-apis/im/v1/chats/{chat_id}/members/is_in_chat", "im:chat.members:read", "im:chat:readonly", "im:chat", "im:chat.group_info:readonly"),
	fields(rule("POST", "/open-apis/im/v1/chats/{chat_id}/members", "im:chat.members:write_only", "im:chat"), employeeID),
	fields(rule("DELETE", "/open-apis/im/v1/chats/{chat_id}/members", "im:chat.members:write_only", "im:chat"), employeeID),
	rule("GET", "/open-apis/im/v1/chats/{chat_id}/chat_tabs/list_tabs", "im:chat.tabs:read", "im:chat:readonly", "im:chat"),
	rule("POST", "/open-apis/im/v1/chats/{chat_id}/chat_tabs", "im:chat.tabs:write_only", "im:chat"),
	rule("DELETE", "/open-apis/im/v1/chats/{chat_id}/chat_tabs/delete_tabs", "im:chat.tabs:write_only", "im:chat"),
	rule("POST", "/open-apis/im/v1/messages/{message_id}/reactions", "im:message.reactions:write_only", "im:message"),
	fields(rule("GET", "/open-apis/im/v1/messages/{message_id}/reactions", "im:message.reactions:read", "im:message:readonly"), employeeID),
	rule("DELETE", "/open-apis/im/v1/messages/{message_id}/reactions/{reaction_id}", "im:message.reactions:write_only", "im:message"),
	fields(rule("PATCH", "/open-apis/im/v1/messages/{message_id}/urgent_app", "im:message.urgent", "im:message.urgent:app_send"), employeeID),
	fields(rule("PATCH", "/open-apis/im/v1/messages/{message_id}/urgent_sms", "im:message.urgent:sms", "im:message.urgent:sms_send"), employeeID),
	fields(rule("PATCH", "/open-apis/im/v1/messages/{message_id}/urgent_phone", "im:message.urgent:phone", "im:message.urgent:phone_send"), employeeID),
	rule("POST", "/open-apis/ephemeral/v1/send", "im:message:send_as_bot", "im:message", "im:message:update"),
	rule("POST", "/open-apis/ephemeral/v1/delete", "im:message:send_as_bot", "im:message", "im:message:update"),
	rule("POST", "/open-apis/interactive/v1/card/update", "im:message:send_as_bot", "im:message", "im:message:update"),
	{method: "GET", template: "/open-apis/bot/v3/info", groups: [][]string{{}}},
	rule("GET", "/open-apis/application/v6/scopes", "application:application:self_manage"),
	fields(rule("POST", "/open-apis/application/v6/app_badge/set", "application:application:self_manage"), employeeID),
	{method: "GET", template: "/open-apis/application/v6/applications/{app_id}", ownApp: true,
		groups: [][]string{{"application:application:self_manage"}, {"admin:app.info:readonly"}},
		fields: []string{employeeID}},
	rule("POST", "/open-apis/im/v2/url_previews/batch_update", "im:url_preview.update"),
	fields(rule("GET", "/open-apis/contact/v3/users/{user_id}", "contact:contact.base:readonly", "contact:contact:access_as_app", "contact:contact:readonly", "contact:contact:readonly_as_app"),
		"directory:employee.base.email:read", "contact:user.assign_info:read", "contact:user.base:readonly", "contact:user.department:readonly",
		"contact:user.department_path:readonly", "contact:user.dotted_line_leader_info.read", "contact:user.employee:readonly", "contact:user.employee_number:read",
		"contact:user.gender:readonly", "contact:user.phone:readonly", employeeID, "contact:user.user_geo", "contact:user.email:readonly",
		"contact:user.job_family:readonly", "contact:user.job_level:readonly", "contact:contact:access_as_app", "contact:contact:readonly", "contact:contact:readonly_as_app"),
}

func hasFieldScopes(fields, consumer []string) bool {
	return !slices.ContainsFunc(fields, func(field string) bool { return !slices.Contains(consumer, field) })
}

func exposesDeniedFields(fields, granted, consumer []string) bool {
	for _, field := range fields {
		if slices.Contains(granted, field) && !slices.Contains(consumer, field) {
			return true
		}
	}
	return false
}

// Read the application's effective scope catalog only when the consumer has
// fewer field permissions. The business request and response stay opaque.
func (u *upstreams) grantedScopes(ctx context.Context, a appRow, token string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	app, err := u.s.readFeishuApp(ctx, a.AppID, token)
	if err != nil || app.Scopes == nil {
		return nil, errUnavailable
	}
	scopes := []string{}
	for _, item := range app.Scopes {
		if item.tenant() {
			scopes = append(scopes, item.Name)
		}
	}
	return scopes, nil
}

//go:embed feishu_permissions.json
var feishuPermissionJSON []byte

type routeBucket struct {
	method, family string
	count          int
}

var openAPIRoutes, openAPIRouteCount = buildOpenAPIRoutes()

func buildOpenAPIRoutes() (map[routeBucket][]routeRule, int) {
	var catalog []struct {
		Method        string
		Path          string
		Scopes        [][]string
		Fields        []string
		TrailingSlash bool `json:"trailing_slash"`
	}
	if err := json.Unmarshal(feishuPermissionJSON, &catalog); err != nil {
		panic("load Feishu OpenAPI policy: " + err.Error())
	}
	shape := func(method, template string) string {
		parts := strings.Split(template, "/")
		for i, part := range parts {
			if strings.HasPrefix(part, "{") {
				parts[i] = "{}"
			}
		}
		return method + " " + strings.Join(parts, "/")
	}
	rules := make(map[string]routeRule, len(catalog))
	for _, row := range catalog {
		rules[shape(row.Method, row.Path)] = routeRule{
			method: row.Method, template: row.Path, groups: row.Scopes,
			fields: row.Fields, trailingSlash: row.TrailingSlash,
		}
	}
	for _, entry := range openAPIOverrides {
		key := shape(entry.method, entry.template)
		official := rules[key]
		entry.trailingSlash = official.trailingSlash || entry.template == "/open-apis/bot/v3/info"
		entry.fields = slices.Concat(entry.fields, official.fields)
		slices.Sort(entry.fields)
		entry.fields = slices.Compact(entry.fields)
		rules[key] = entry
	}

	buckets := make(map[routeBucket][]routeRule)
	allowed := 0
	for _, entry := range rules {
		entry.segments = strings.Split(entry.template, "/")
		if len(entry.segments) < 4 || entry.segments[1] != "open-apis" || strings.HasPrefix(entry.segments[2], "{") {
			panic("invalid Feishu OpenAPI route: " + entry.template)
		}
		var rank strings.Builder
		for _, part := range entry.segments {
			if strings.HasPrefix(part, "{") {
				rank.WriteByte('0')
			} else {
				rank.WriteByte('1')
			}
		}
		entry.specificity = rank.String()
		key := routeBucket{entry.method, entry.segments[2], len(entry.segments)}
		buckets[key] = append(buckets[key], entry)
		if len(entry.groups) > 0 {
			allowed++
		}
	}
	for key, entries := range buckets {
		slices.SortFunc(entries, func(a, b routeRule) int {
			return strings.Compare(b.specificity, a.specificity)
		})
		buckets[key] = entries
	}
	return buckets, allowed
}

func openAPIRule(method, p string) *routeRule {
	if p == "" {
		return nil
	}
	normalized := strings.TrimSuffix(p, "/")
	parts := strings.Split(normalized, "/")
	if len(parts) < 4 || parts[1] != "open-apis" {
		return nil
	}
	entries := openAPIRoutes[routeBucket{method, parts[2], len(parts)}]
	for i := range entries {
		entry := &entries[i]
		matching := true
		for j, part := range entry.segments {
			if part != parts[j] && !strings.HasPrefix(part, "{") {
				matching = false
				break
			}
		}
		if matching {
			// A documented user-only or credential route may overlap a
			// parameterized business route. Its literal segments take priority.
			if len(entry.groups) == 0 || (normalized != p && !entry.trailingSlash) {
				return nil
			}
			return entry
		}
	}
	return nil
}

func (r *routeRule) allows(scopes []string, p, appID string) bool {
	// self_manage authorizes the caller's own app only. Keep any tenant-wide
	// alternatives on the route available for other app IDs.
	if strings.HasPrefix(r.template, "/open-apis/application/v6/applications/{app_id}/") {
		target := strings.SplitN(p, "/", 7)[5]
		if !amongst(target, appID, "me") {
			scopes = slices.DeleteFunc(slices.Clone(scopes), func(scope string) bool {
				return scope == "application:application:self_manage"
			})
		}
	}
	return hasScopes(scopes, r.groups)
}

func hasScopes(scopes []string, groups [][]string) bool {
	for _, group := range groups {
		if slices.ContainsFunc(group, func(scope string) bool { return !slices.Contains(scopes, scope) }) {
			continue
		}
		return true
	}
	return false
}
