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
const permissionSetVersion = "feishu-docs-2026-12-19+lark-cli-ed12508"

type routeRule struct {
	method, template string
	groups           [][]string
	fields           []string
	ownApp           bool
	trailingSlash    bool
	segments         []string
	specificity      string
}

// Layer gateway-specific protections and SDK compatibility on allowed routes.
// A nil groups field keeps the operation scopes from the generated catalog.
var openAPIOverrides = []routeRule{
	{method: "POST", template: "/open-apis/im/v1/messages", fields: []string{employeeID}},
	{method: "GET", template: "/open-apis/im/v1/messages", groups: [][]string{
		{"im:message", "im:message.group_msg"}, {"im:message:readonly", "im:message.group_msg"}, {"im:message.history:readonly", "im:message.group_msg"},
	}, fields: []string{employeeID}},
	{method: "GET", template: "/open-apis/im/v1/messages/{message_id}", groups: [][]string{
		{"im:message", "im:message.group_msg"}, {"im:message:readonly", "im:message.group_msg"},
	}, fields: []string{employeeID}},
	{method: "GET", template: "/open-apis/im/v1/messages/{message_id}/resources/{file_key}", groups: [][]string{
		{"im:resource"}, {"im:message", "im:message.group_msg"}, {"im:message:readonly", "im:message.group_msg"}, {"im:message.history:readonly", "im:message.group_msg"},
	}},
	{method: "GET", template: "/open-apis/im/v1/images/{image_key}", groups: [][]string{{"im:resource"}}},
	{method: "GET", template: "/open-apis/im/v1/files/{file_key}", groups: [][]string{{"im:resource"}}},
	{method: "GET", template: "/open-apis/im/v1/chats", fields: []string{employeeID}},
	{method: "POST", template: "/open-apis/im/v1/chats", fields: []string{employeeID}},
	{method: "GET", template: "/open-apis/im/v1/chats/{chat_id}", fields: []string{employeeID}},
	{method: "PUT", template: "/open-apis/im/v1/chats/{chat_id}", fields: []string{employeeID}},
	{method: "GET", template: "/open-apis/im/v1/chats/{chat_id}/members", fields: []string{employeeID}},
	{method: "POST", template: "/open-apis/im/v1/chats/{chat_id}/members", fields: []string{employeeID}},
	{method: "DELETE", template: "/open-apis/im/v1/chats/{chat_id}/members", fields: []string{employeeID}},
	{method: "GET", template: "/open-apis/im/v1/messages/{message_id}/reactions", fields: []string{employeeID}},
	{method: "PATCH", template: "/open-apis/im/v1/messages/{message_id}/urgent_app", fields: []string{employeeID}},
	{method: "PATCH", template: "/open-apis/im/v1/messages/{message_id}/urgent_sms", fields: []string{employeeID}},
	{method: "PATCH", template: "/open-apis/im/v1/messages/{message_id}/urgent_phone", fields: []string{employeeID}},
	{method: "GET", template: "/open-apis/bot/v3/info", trailingSlash: true},
	{method: "GET", template: "/open-apis/application/v6/scopes", groups: [][]string{{"application:application:self_manage"}}},
	{method: "POST", template: "/open-apis/application/v6/app_badge/set",
		groups: [][]string{{"application:application:self_manage"}}, fields: []string{employeeID}},
	{method: "GET", template: "/open-apis/application/v6/applications/{app_id}", ownApp: true, fields: []string{employeeID}},
	{method: "GET", template: "/open-apis/contact/v3/users/{user_id}", fields: []string{
		"directory:employee.base.email:read", "contact:user.assign_info:read", "contact:user.base:readonly", "contact:user.department:readonly",
		"contact:user.department_path:readonly", "contact:user.dotted_line_leader_info.read", "contact:user.employee:readonly", "contact:user.employee_number:read",
		"contact:user.gender:readonly", "contact:user.phone:readonly", employeeID, "contact:user.user_geo", "contact:user.email:readonly",
		"contact:user.job_family:readonly", "contact:user.job_level:readonly", "contact:contact:access_as_app", "contact:contact:readonly", "contact:contact:readonly_as_app",
	}},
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
	for _, override := range openAPIOverrides {
		key := shape(override.method, override.template)
		entry := rules[key]
		if len(entry.groups) == 0 {
			continue
		}
		if len(override.groups) > 0 {
			entry.groups = override.groups
		}
		entry.ownApp = override.ownApp
		entry.trailingSlash = entry.trailingSlash || override.trailingSlash
		entry.fields = slices.Concat(entry.fields, override.fields)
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
