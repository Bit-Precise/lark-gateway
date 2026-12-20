package gateway

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type consumerOption struct {
	Value       string `json:"value"`
	Label       string `json:"label,omitempty"`
	Description string `json:"description,omitempty"`
}

type feishuScope struct {
	Name        string   `json:"scope"`
	Description string   `json:"description"`
	Types       []string `json:"token_types"`
}

func (s feishuScope) tenant() bool {
	return len(s.Types) == 0 || slices.Contains(s.Types, "tenant")
}

type feishuApp struct {
	ID      string        `json:"app_id"`
	Version string        `json:"online_version_id"`
	Scopes  []feishuScope `json:"scopes"`
	Event   struct {
		Types []string `json:"subscribed_events"`
	} `json:"event"`
	Callback     feishuCallbacks `json:"callback"`
	CallbackInfo feishuCallbacks `json:"callback_info"`
}

type feishuCallbacks struct {
	Types []string `json:"subscribed_callbacks"`
}

func (s *Server) readFeishuApp(ctx context.Context, id, token string) (feishuApp, error) {
	var result struct {
		Code *int
		Data struct{ App feishuApp }
	}
	path := "/open-apis/application/v6/applications/" + id
	err := s.feishuJSON(ctx, http.MethodGet, path, url.Values{"lang": {"zh_cn"}}, token, nil, &result)
	if err != nil || result.Code == nil || *result.Code != 0 || result.Data.App.ID != id {
		return feishuApp{}, errUnavailable
	}
	return result.Data.App, nil
}

func (s *Server) getConsumerOptions(w http.ResponseWriter, r *http.Request, u user) error {
	ctx := r.Context()
	a, err := lookupApp(ctx, s.db, r.PathValue("appId"))
	if err != nil {
		return err
	}
	if a.Status == "deleted" {
		return errNotFound
	}
	if err := requireApp(ctx, s.db, a, u, false); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	var scopes []consumerOption
	var events, callbacks []consumerOption
	if token, err := s.upstream.accessToken(ctx, a); err == nil {
		appCtx, cancelApp := context.WithTimeout(ctx, 4*time.Second)
		app, _ := s.readFeishuApp(appCtx, a.AppID, token)
		cancelApp()
		scopes = scopeOptions(app.Scopes)
		if scopes == nil {
			scopes = s.readScopeGrants(ctx, token)
		}
		events = typeOptions(app.Event.Types)
		if events == nil && app.Version != "" {
			events = s.readVersionEvents(ctx, app, token)
		}
		if app.CallbackInfo.Types != nil || app.Callback.Types != nil {
			callbacks = typeOptions(slices.Concat(app.CallbackInfo.Types, app.Callback.Types))
			if callbacks == nil {
				callbacks = []consumerOption{}
			}
		}
	}
	noCache(w)
	writeJSON(w, http.StatusOK, struct {
		Scopes     []consumerOption `json:"scopes"`
		EventTypes []consumerOption `json:"event_types"`
	}{scopes, supportedEventOptions(events, callbacks)})
	return nil
}

func scopeOptions(scopes []feishuScope) []consumerOption {
	if scopes == nil {
		return nil
	}
	out := make([]consumerOption, 0, len(scopes))
	for _, scope := range scopes {
		if scope.Name != "" && scope.tenant() {
			out = append(out, consumerOption{Value: scope.Name, Label: scope.Description})
		}
	}
	return sortedOptions(out)
}

// The scope grant API does not require an additional permission to read.
func (s *Server) readScopeGrants(ctx context.Context, token string) []consumerOption {
	var result struct {
		Code *int
		Data struct {
			Scopes []struct {
				Name   string `json:"scope_name"`
				Type   string `json:"scope_type"`
				Status int    `json:"grant_status"`
			}
		}
	}
	err := s.feishuJSON(ctx, http.MethodGet, "/open-apis/application/v6/scopes", nil, token, nil, &result)
	if err != nil || result.Code == nil || *result.Code != 0 || result.Data.Scopes == nil {
		return nil
	}
	out := make([]consumerOption, 0, len(result.Data.Scopes))
	for _, scope := range result.Data.Scopes {
		if scope.Name != "" && scope.Status == 1 && amongst(scope.Type, "", "tenant") {
			out = append(out, consumerOption{Value: scope.Name})
		}
	}
	return sortedOptions(out)
}

func (s *Server) readVersionEvents(ctx context.Context, app feishuApp, token string) []consumerOption {
	if strings.Contains(app.Version, "/") || amongst(app.Version, ".", "..") {
		return nil
	}
	var result struct {
		Code *int
		Data struct {
			Version struct {
				AppID  string   `json:"app_id"`
				ID     string   `json:"version_id"`
				Events []string `json:"events"`
				Info   []struct {
					Type        string `json:"event_type"`
					Name        string `json:"event_name"`
					Description string `json:"event_description"`
				} `json:"event_infos"`
			} `json:"app_version"`
		}
	}
	path := "/open-apis/application/v6/applications/" + app.ID + "/app_versions/" + app.Version
	err := s.feishuJSON(ctx, http.MethodGet, path, url.Values{"lang": {"zh_cn"}}, token, nil, &result)
	v := result.Data.Version
	if err != nil || result.Code == nil || *result.Code != 0 || v.AppID != app.ID || v.ID != app.Version {
		return nil
	}
	out := typeOptions(v.Events)
	if v.Info != nil {
		out = make([]consumerOption, 0, len(v.Info)+len(v.Events))
		for _, entry := range v.Info {
			out = append(out, consumerOption{Value: entry.Type, Label: entry.Name, Description: entry.Description})
		}
		out = append(out, typeOptions(v.Events)...)
	}
	return out
}

func typeOptions(types []string) []consumerOption {
	if types == nil {
		return nil
	}
	out := make([]consumerOption, 0, len(types))
	for _, kind := range types {
		out = append(out, consumerOption{Value: kind})
	}
	return out
}

func supportedEventOptions(events, callbacks []consumerOption) []consumerOption {
	out := make([]consumerOption, 0, len(eventScopeRules))
	for _, rule := range eventScopeRules {
		if rule.Excluded == "" && ((rule.Callback && callbacks == nil) || (!rule.Callback && events == nil)) {
			out = append(out, consumerOption{Value: rule.Type, Label: rule.Label})
		}
	}
	for _, options := range [][]consumerOption{events, callbacks} {
		for _, option := range options {
			if rule := eventScopeRules[option.Value]; rule.Excluded == "" && eventPattern.MatchString(option.Value) {
				if option.Label == "" {
					option.Label = rule.Label
				}
				out = append(out, option)
			}
		}
	}
	return sortedOptions(out)
}

func sortedOptions(options []consumerOption) []consumerOption {
	slices.SortStableFunc(options, func(a, b consumerOption) int { return strings.Compare(a.Value, b.Value) })
	return slices.CompactFunc(options, func(a, b consumerOption) bool { return a.Value == b.Value })
}
