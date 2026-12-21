package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	larkcore "github.com/larksuite/oapi-sdk-go/v3/core"
)

const (
	chatListPath    = "/open-apis/im/v1/chats"
	chatDetailPath  = chatListPath + "/{chat_id}"
	messageListPath = "/open-apis/im/v1/messages"
	messageGetPath  = messageListPath + "/{message_id}"
	chatScopeDenied = "chat_scope_denied"
)

var (
	chatIDPattern    = regexp.MustCompile(`^oc_[A-Za-z0-9_-]{1,128}$`)
	messageIDPattern = regexp.MustCompile(`^om_[A-Za-z0-9_-]{1,128}$`)
	errChatScope     = problem(403, chatScopeDenied, "chat access denied")
)

func (c consumerView) allowsChat(id string) bool {
	return c.AllowedChats == nil || slices.Contains(c.AllowedChats, id)
}

type chatRead struct {
	path, template, chatID, messageID string
	query                             url.Values
	pageSize                          int
}

func restrictedChatRead(r *http.Request, p string, route *routeRule, consumer consumerView) (chatRead, *apiError) {
	var read chatRead
	if r.Method != http.MethodGet || route == nil {
		return read, errChatScope
	}
	read.path, read.template = strings.TrimSuffix(p, "/"), route.template
	var keys []string
	switch route.template {
	case chatListPath:
		keys = []string{"page_size", "page_token", "sort_type", "types", "user_id_type"}
	case chatDetailPath:
		keys = []string{"user_id_type"}
		read.chatID = strings.TrimPrefix(read.path, chatListPath+"/")
	case messageListPath:
		keys = []string{"container_id_type", "container_id", "start_time", "end_time", "sort_type", "page_size", "page_token"}
	case messageGetPath:
		keys = []string{"user_id_type"}
		read.messageID = strings.TrimPrefix(read.path, messageListPath+"/")
		if !messageIDPattern.MatchString(read.messageID) {
			return read, errInvalid
		}
	default:
		return read, errChatScope
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return read, errInvalid
	}
	for key, values := range query {
		if !slices.Contains(keys, key) || len(values) != 1 {
			return read, errInvalid
		}
	}
	read.query = query
	switch route.template {
	case chatListPath:
		if !amongst(query.Get("types"), "", "group") {
			return read, errChatScope
		}
		read.pageSize = chatPageSize(query)
		if read.pageSize == 0 {
			return read, errInvalid
		}
	case messageListPath:
		if query.Get("container_id_type") != "chat" {
			return read, errChatScope
		}
		read.chatID = query.Get("container_id")
	}
	if amongst(read.template, chatDetailPath, messageListPath) &&
		(!chatIDPattern.MatchString(read.chatID) || !consumer.allowsChat(read.chatID)) {
		return read, errChatScope
	}
	return read, nil
}

func chatPageSize(query url.Values) int {
	if !query.Has("page_size") {
		return 20
	}
	size, err := strconv.Atoi(query.Get("page_size"))
	if err != nil || size < 1 || size > 100 {
		return 0
	}
	return size
}

type chatReadResult struct {
	body              map[string]any
	chatID, requestID string
	upstreamStatus    int
}

func (s *Server) fetchChatRead(ctx context.Context, path string, query url.Values, token string, result *chatReadResult) *apiError {
	target := *s.config.FeishuURL
	target.Path, target.RawPath, target.RawQuery = path, "", query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return errUnavailable
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept-Encoding", "identity")
	response, err := s.transport.RoundTrip(request)
	if err != nil {
		return errUnavailable
	}
	defer response.Body.Close()
	result.upstreamStatus = response.StatusCode
	result.requestID = (larkcore.ApiResp{Header: response.Header}).RequestId()
	if response.StatusCode != http.StatusOK || !amongst(response.Header.Get("Content-Encoding"), "", "identity") {
		return errUnavailable
	}
	const limit = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(raw) > limit {
		return errUnavailable
	}
	body, err := decodeEventEnvelope(raw)
	if err != nil || body["code"] != json.Number("0") || objectField(body, "data") == nil {
		return errUnavailable
	}
	result.body = body
	return nil
}

func (s *Server) executeChatRead(ctx context.Context, read chatRead, consumer consumerView, token string) (chatReadResult, *apiError) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var result chatReadResult
	if read.template == chatListPath {
		err := s.listAllowedChats(ctx, read, consumer, token, &result)
		return result, err
	}
	var paginationBinding string
	if read.template == messageListPath {
		encoded := read.query.Get("page_token")
		read.query.Del("page_token")
		paginationBinding = chatCursorBinding(chatConsumerBinding(consumer), read)
		if encoded != "" {
			cursor, ok := s.openChatCursor(paginationBinding, encoded)
			if !ok || cursor.Token == "" || cursor.Offset != 0 {
				return result, errInvalid
			}
			read.query.Set("page_token", cursor.Token)
		}
	}
	if err := s.fetchChatRead(ctx, read.path, read.query, token, &result); err != nil {
		if read.template == messageGetPath && result.upstreamStatus > 0 && result.upstreamStatus < 500 {
			return result, errChatScope
		}
		return result, err
	}
	result.chatID = read.chatID
	data := objectField(result.body, "data")
	if read.template == chatDetailPath {
		if !amongst(stringField(data, "chat_mode"), "group", "topic") {
			return result, errChatScope
		}
		return result, nil
	}
	items, ok := data["items"].([]any)
	if !ok && (data["items"] != nil || read.template == messageGetPath) {
		return result, errChatScope
	}
	found := read.template != messageGetPath
	for _, value := range items {
		item, _ := value.(map[string]any)
		id := stringField(item, "chat_id")
		if !chatIDPattern.MatchString(id) || !consumer.allowsChat(id) || (result.chatID != "" && result.chatID != id) {
			return result, errChatScope
		}
		result.chatID = id
		found = found || stringField(item, "message_id") == read.messageID
	}
	if !found {
		return result, errChatScope
	}
	// An administrator can enter an ID directly. Check the conversation type
	// independently since message responses use an oc_ ID for both groups and DMs.
	var group chatReadResult
	if err := s.fetchChatRead(ctx, chatListPath+"/"+result.chatID, nil, token, &group); err != nil {
		return result, err
	}
	if !amongst(stringField(objectField(group.body, "data"), "chat_mode"), "group", "topic") {
		return result, errChatScope
	}
	if read.template == messageListPath {
		if more, _ := data["has_more"].(bool); more {
			next := stringField(data, "page_token")
			if next == "" || len(next) > 4096 {
				return result, errUnavailable
			}
			data["page_token"] = s.sealChatCursor(paginationBinding, chatPageCursor{Token: next})
		} else {
			delete(data, "page_token")
		}
	}
	return result, nil
}

// Save the position before the next permitted item, even if it is on a later
// upstream page. Clients only see pages and cursors for their filtered list.
type chatPageCursor struct {
	Token  string
	Offset int
}

func chatConsumerBinding(consumer consumerView) string {
	return "consumer:" + consumer.ID + ":" + jsonText(consumer.AllowedChats)
}

func chatCursorBinding(subject string, read chatRead) string {
	return "chat-page:" + subject + ":" + read.path + ":" + read.query.Encode()
}

func (s *Server) openChatCursor(binding, encoded string) (chatPageCursor, bool) {
	var cursor chatPageCursor
	if len(encoded) > 8192 {
		return cursor, false
	}
	sealed, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return cursor, false
	}
	raw, err := s.db.openSecret(binding, sealed)
	if err != nil || json.Unmarshal([]byte(raw), &cursor) != nil {
		return cursor, false
	}
	return cursor, len(cursor.Token) <= 4096 && cursor.Offset >= 0 && cursor.Offset < 100
}

func (s *Server) sealChatCursor(binding string, cursor chatPageCursor) string {
	return base64.RawURLEncoding.EncodeToString(s.db.seal(binding, jsonText(cursor)))
}

func (s *Server) listAllowedChats(ctx context.Context, read chatRead, consumer consumerView, token string, result *chatReadResult) *apiError {
	page := joinedChatPage{items: []map[string]any{}}
	if len(consumer.AllowedChats) > 0 || read.query.Get("page_token") != "" {
		var err *apiError
		page, err = s.readJoinedChats(ctx, read, chatConsumerBinding(consumer), token, len(consumer.AllowedChats),
			func(item map[string]any) bool { return consumer.allowsChat(stringField(item, "chat_id")) }, result)
		if err != nil {
			return err
		}
	}
	data := map[string]any{"items": page.items, "has_more": page.next != ""}
	if page.next != "" {
		data["page_token"] = page.next
	}
	result.body = map[string]any{"code": 0, "msg": "success", "data": data}
	return nil
}

type joinedChatPage struct {
	items []map[string]any
	next  string
}

func (s *Server) readJoinedChats(ctx context.Context, read chatRead, subject, token string, maxMatches int,
	include func(map[string]any) bool, result *chatReadResult) (joinedChatPage, *apiError) {
	joined := joinedChatPage{items: make([]map[string]any, 0, read.pageSize)}
	var cursor chatPageCursor
	encoded := read.query.Get("page_token")
	read.query.Del("page_token")
	read.query.Set("page_size", "100")
	read.query.Set("types", "group")
	binding := chatCursorBinding(subject, read)
	if encoded != "" {
		var ok bool
		cursor, ok = s.openChatCursor(binding, encoded)
		if !ok {
			return joined, errInvalid
		}
	}
	seenTokens := map[string]bool{}
	seenChats := map[string]bool{}
	for {
		if seenTokens[cursor.Token] {
			return joined, errUnavailable
		}
		seenTokens[cursor.Token] = true
		if cursor.Token == "" {
			read.query.Del("page_token")
		} else {
			read.query.Set("page_token", cursor.Token)
		}
		if err := s.fetchChatRead(ctx, read.path, read.query, token, result); err != nil {
			return joined, err
		}
		data := objectField(result.body, "data")
		page, ok := data["items"].([]any)
		more, valid := data["has_more"].(bool)
		if (!ok && data["items"] != nil) || !valid || len(page) > 100 {
			return joined, errUnavailable
		}
		for i := min(cursor.Offset, len(page)); i < len(page); i++ {
			item, _ := page[i].(map[string]any)
			id := stringField(item, "chat_id")
			if !chatIDPattern.MatchString(id) || seenChats[id] || stringField(item, "chat_mode") == "p2p" || !include(item) {
				continue
			}
			if len(joined.items) == read.pageSize {
				position := chatPageCursor{Token: cursor.Token, Offset: i}
				joined.next = s.sealChatCursor(binding, position)
				return joined, nil
			}
			seenChats[id] = true
			joined.items = append(joined.items, item)
		}
		if !more || (maxMatches > 0 && len(joined.items) == maxMatches) {
			return joined, nil
		}
		pageToken := stringField(data, "page_token")
		if pageToken == "" || len(pageToken) > 4096 {
			return joined, errUnavailable
		}
		cursor = chatPageCursor{Token: pageToken}
	}
}
