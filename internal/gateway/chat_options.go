package gateway

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type appChat struct {
	ID     string `json:"chat_id"`
	Name   string `json:"name"`
	Avatar string `json:"avatar_url,omitempty"`
}

func (s *Server) listAppChats(w http.ResponseWriter, r *http.Request, _ user) error {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return errInvalid
	}
	for key, values := range query {
		if !amongst(key, "query", "page_size", "page_token") || len(values) != 1 {
			return errInvalid
		}
	}
	pageSize := chatPageSize(query)
	search := strings.ToLower(strings.TrimSpace(query.Get("query")))
	if pageSize == 0 || !utf8.ValidString(search) || utf8.RuneCountInString(search) > 128 {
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
	if cursor := query.Get("page_token"); cursor != "" {
		upstreamQuery.Set("page_token", cursor)
	}
	read := chatRead{path: chatListPath, query: upstreamQuery, pageSize: pageSize}
	subject := "admin-app:" + app.ID + ":" + strconv.Itoa(app.Version) + ":" + search
	page, readErr := s.readJoinedChats(ctx, read, subject, token, 0, func(item map[string]any) bool {
		return strings.Contains(strings.ToLower(stringField(item, "name")), search)
	}, &chatReadResult{})
	if readErr != nil {
		return readErr
	}
	chats := make([]appChat, 0, len(page.items))
	for _, item := range page.items {
		chat := appChat{ID: stringField(item, "chat_id"), Name: stringField(item, "name")}
		avatar := stringField(item, "avatar")
		if image, err := url.Parse(avatar); err == nil && image.Scheme == "https" && image.Hostname() != "" && image.User == nil {
			chat.Avatar = avatar
		}
		chats = append(chats, chat)
	}
	noCache(w)
	writeJSON(w, 200, map[string]any{"items": chats, "next_page_token": page.next})
	return nil
}
