package gateway

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

type appChat struct {
	ID          string `json:"chat_id"`
	Name        string `json:"name"`
	Avatar      string `json:"avatar_url,omitempty"`
	Description string `json:"description,omitempty"`
}

func (s *Server) listAppChats(w http.ResponseWriter, r *http.Request, _ user) error {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return errInvalid
	}
	for key, values := range query {
		if !amongst(key, "query", "page", "page_size") || len(values) != 1 {
			return errInvalid
		}
	}
	p, err := pageParams(r)
	if err != nil {
		return err
	}
	search := strings.ToLower(strings.TrimSpace(query.Get("query")))
	if !utf8.ValidString(search) || utf8.RuneCountInString(search) > 131 {
		return errInvalid
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	app, err := lookupApp(ctx, s.db, r.PathValue("appId"))
	if err != nil {
		return err
	}
	if app.Status == "deleted" {
		return errNotFound
	}
	token, err := s.upstream.accessToken(ctx, app)
	if err != nil {
		return errUnavailable
	}
	upstreamQuery := url.Values{"sort_type": {"ByCreateTimeAsc"}}
	out := page[appChat]{Data: []appChat{}, pagination: p}
	// Traverse all upstream pages so total counts every matching group even
	// when the requested management page is empty.
	readErr := s.walkJoinedChats(ctx, upstreamQuery, token, &chatReadResult{}, func(item map[string]any) bool {
		name := stringField(item, "name")
		id := stringField(item, "chat_id")
		if mode := stringField(item, "chat_mode"); mode != "" {
			s.chats.modes.Put(app.resourceKey(id), mode)
		} else {
			s.chats.modes.Put(app.resourceKey(id), "group")
		}
		if !strings.Contains(strings.ToLower(name), search) && !strings.Contains(strings.ToLower(id), search) {
			return true
		}
		if out.Total/p.Size == p.Page-1 {
			chat := appChat{ID: id, Name: name, Description: stringField(item, "description")}
			avatar := stringField(item, "avatar")
			if image, err := url.Parse(avatar); err == nil && image.Scheme == "https" && image.Hostname() != "" && image.User == nil {
				chat.Avatar = avatar
			}
			out.Data = append(out.Data, chat)
		}
		out.Total++
		return true
	})
	if readErr != nil {
		return readErr
	}
	noCache(w)
	writeJSON(w, 200, out)
	return nil
}
