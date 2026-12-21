package gateway

import (
	"context"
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
		if len(query.Get("page_token")) > 4096 {
			return read, errInvalid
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
	// Message responses use an oc_ ID for both groups and DMs, so verify the
	// conversation type before returning the contents.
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
		} else {
			delete(data, "page_token")
		}
	}
	return result, nil
}

func (s *Server) listAllowedChats(ctx context.Context, read chatRead, consumer consumerView, token string, result *chatReadResult) *apiError {
	var offset int
	if pageToken := read.query.Get("page_token"); pageToken != "" {
		var err error
		offset, err = strconv.Atoi(pageToken)
		if err != nil || offset < 1 || strconv.Itoa(offset) != pageToken {
			return errInvalid
		}
	}
	items := make([]map[string]any, 0, min(read.pageSize, len(consumer.AllowedChats)))
	var next string
	if offset < len(consumer.AllowedChats) {
		matched := 0
		err := s.walkJoinedChats(ctx, read.query, token, result, func(item map[string]any) bool {
			if !consumer.allowsChat(stringField(item, "chat_id")) {
				return true
			}
			// The cursor counts only authorized groups and carries no upstream state.
			if matched < offset {
				matched++
				return true
			}
			if len(items) == read.pageSize {
				next = strconv.Itoa(matched)
				return false
			}
			items = append(items, item)
			matched++
			return matched < len(consumer.AllowedChats)
		})
		if err != nil {
			return err
		}
	}
	data := map[string]any{"items": items, "has_more": next != ""}
	if next != "" {
		data["page_token"] = next
	}
	result.body = map[string]any{"code": 0, "msg": "success", "data": data}
	return nil
}

func (s *Server) walkJoinedChats(ctx context.Context, query url.Values, token string,
	result *chatReadResult, visit func(map[string]any) bool) *apiError {
	query.Set("page_size", "100")
	query.Set("types", "group")
	seenTokens := map[string]bool{}
	seenChats := map[string]bool{}
	var pageToken string
	for {
		if seenTokens[pageToken] {
			return errUnavailable
		}
		seenTokens[pageToken] = true
		if pageToken == "" {
			query.Del("page_token")
		} else {
			query.Set("page_token", pageToken)
		}
		if err := s.fetchChatRead(ctx, chatListPath, query, token, result); err != nil {
			return err
		}
		data := objectField(result.body, "data")
		page, ok := data["items"].([]any)
		more, valid := data["has_more"].(bool)
		if (!ok && data["items"] != nil) || !valid || len(page) > 100 {
			return errUnavailable
		}
		for _, value := range page {
			item, _ := value.(map[string]any)
			id := stringField(item, "chat_id")
			if !chatIDPattern.MatchString(id) || seenChats[id] || stringField(item, "chat_mode") == "p2p" {
				continue
			}
			seenChats[id] = true
			if !visit(item) {
				return nil
			}
		}
		if !more {
			return nil
		}
		pageToken = stringField(data, "page_token")
		if pageToken == "" || len(pageToken) > 4096 {
			return errUnavailable
		}
	}
}
