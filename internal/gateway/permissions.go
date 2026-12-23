package gateway

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const employeeID = "contact:user.employee_id:readonly"
const permissionSetVersion = "feishu-docs-2026-12-21+lark-cli-ed12508"

type routeRule struct {
	template      string
	groups        [][]string
	fields        []string
	requestFields []requestFieldRule
	chatTarget    chatTarget
	excluded      string
	segments      []string
	specificity   string
}

type requestFieldRule struct {
	In       string   `json:"in"`
	Name     string   `json:"name"`
	Scope    string   `json:"scope"`
	Value    string   `json:"value"`
	Values   []string `json:"values"`
	Default  string   `json:"default"`
	Required bool     `json:"required"`
}

func hasFieldScopes(fields, consumer []string) bool {
	return !slices.ContainsFunc(fields, func(field string) bool { return !slices.Contains(consumer, field) })
}

func (r *routeRule) checkRequestFields(req *http.Request, scopes []string) *apiError {
	var query url.Values
	var body map[string]any
	for _, rule := range r.requestFields {
		var applies bool
		switch rule.In {
		case "query":
			if query == nil {
				var err error
				query, err = url.ParseQuery(req.URL.RawQuery)
				if err != nil {
					return errInvalid
				}
			}
			value := rule.Default
			switch param := query[rule.Name]; len(param) {
			case 0:
				if rule.Required {
					return errInvalid
				}
			case 1:
				value = param[0]
				if value == "" {
					return errInvalid
				}
			default:
				return errInvalid
			}
			// For values absent from our snapshot, keep the field check and
			// let Feishu decide whether it supports the value.
			applies = value == rule.Value || !slices.Contains(rule.Values, value)
		case "json":
			if body == nil && req.Body != nil && req.Body != http.NoBody {
				var err *apiError
				body, err = readJSONBodyForPolicy(req)
				if err != nil {
					return err
				}
			}
			for key := range body {
				if !strings.EqualFold(key, rule.Name) {
					continue
				}
				if applies {
					return errInvalid
				}
				applies = true
			}
		}
		if applies && !slices.Contains(scopes, rule.Scope) {
			return errForbidden
		}
	}
	return nil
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
		RequestFields []requestFieldRule `json:"request_fields"`
		ChatTarget    chatTarget         `json:"chat_target"`
		Excluded      string
	}
	if err := json.Unmarshal(feishuPermissionJSON, &catalog); err != nil {
		panic("load Feishu OpenAPI policy: " + err.Error())
	}
	buckets := make(map[routeBucket][]routeRule)
	allowed := 0
	for _, row := range catalog {
		entry := routeRule{template: row.Path, groups: row.Scopes, fields: row.Fields, requestFields: row.RequestFields,
			chatTarget: row.ChatTarget, excluded: row.Excluded}
		switch entry.chatTarget {
		case "", receiveIDWithOrigin, bodyMessageID, queryMessageID:
		default:
			panic("invalid Feishu chat target: " + row.Method + " " + row.Path)
		}
		for _, field := range entry.requestFields {
			if field.Name == "" || field.Scope == "" ||
				(field.In == "query" && (!slices.Contains(field.Values, field.Value) ||
					(!field.Required && !slices.Contains(field.Values, field.Default)))) ||
				!amongst(field.In, "query", "json") {
				panic("invalid Feishu request field permission: " + row.Method + " " + row.Path)
			}
		}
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
		key := routeBucket{row.Method, entry.segments[2], len(entry.segments)}
		buckets[key] = append(buckets[key], entry)
		if entry.excluded == "" {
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
			if part != parts[j] && (parts[j] == "" || !strings.HasPrefix(part, "{")) {
				matching = false
				break
			}
		}
		if matching {
			return entry
		}
	}
	return nil
}

func (r *routeRule) allows(scopes []string, p, appID string) bool {
	// self_manage authorizes the caller's own app only. Keep any tenant-wide
	// alternatives on the route available for other app IDs.
	if strings.HasPrefix(r.template, "/open-apis/application/v6/applications/{app_id}") {
		target := strings.SplitN(p, "/", 7)[5]
		if !amongst(target, appID, "me") {
			scopes = slices.DeleteFunc(slices.Clone(scopes), func(scope string) bool {
				return scope == "application:application:self_manage"
			})
		}
	}
	return len(r.groups) == 0 || hasScopes(scopes, r.groups)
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
