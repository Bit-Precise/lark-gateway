package gateway

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"time"
)

const employeeID = "contact:user.employee_id:readonly"
const permissionSetVersion = "2026-12-19"

type routeRule struct {
	method, template string
	groups           [][]string
	fields           []string
	ownApp           bool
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
// Rules cover tenant access only. Routes absent from this table are denied.
var openAPIRules = []routeRule{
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
	var result struct {
		Code *int
		Data struct {
			App struct {
				ID     string `json:"app_id"`
				Scopes *[]struct {
					Name  string   `json:"scope"`
					Types []string `json:"token_types"`
				}
			}
		}
	}
	err := u.s.feishuJSON(ctx, "GET", "/open-apis/application/v6/applications/"+a.AppID, url.Values{"lang": {"zh_cn"}}, token, nil, &result)
	if err != nil || result.Code == nil || *result.Code != 0 || result.Data.App.ID != a.AppID || result.Data.App.Scopes == nil {
		return nil, errUnavailable
	}
	scopes := []string{}
	for _, item := range *result.Data.App.Scopes {
		if len(item.Types) == 0 || slices.Contains(item.Types, "tenant") {
			scopes = append(scopes, item.Name)
		}
	}
	return scopes, nil
}

func openAPIRule(method, p string) *routeRule {
	parts := strings.Split(p, "/")
	var best *routeRule
	var rank string
	for i := range openAPIRules {
		entry := &openAPIRules[i]
		if entry.method != method {
			continue
		}
		segments := strings.Split(entry.template, "/")
		if len(segments) != len(parts) {
			continue
		}
		points := make([]byte, len(parts))
		match := true
		for j, segment := range segments {
			switch {
			case segment == parts[j]:
				points[j] = '1'
			case strings.HasPrefix(segment, "{") && parts[j] != "":
				points[j] = '0'
			default:
				match = false
			}
		}
		if match && string(points) > rank {
			rank = string(points)
			best = entry
		}
	}
	return best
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
