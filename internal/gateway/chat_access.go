package gateway

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"mime"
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
	chatListPath       = "/open-apis/im/v1/chats"
	chatSearchPath     = chatListPath + "/search"
	chatSearchV2Path   = "/open-apis/im/v2/chats/search"
	chatDetailPath     = chatListPath + "/{chat_id}"
	messageListPath    = "/open-apis/im/v1/messages"
	messageGetPath     = messageListPath + "/{message_id}"
	messageBatchPath   = messageListPath + "/mget"
	maxMessageBatch    = 50
	chatScopeDenied    = "chat_scope_denied"
	maxJoinedChatPages = 200
)

var (
	chatIDPattern    = regexp.MustCompile(`^oc_[A-Za-z0-9_-]{1,128}$`)
	messageIDPattern = regexp.MustCompile(`^om_[A-Za-z0-9_-]{1,128}$`)
	threadIDPattern  = regexp.MustCompile(`^omt_[A-Za-z0-9_-]{1,128}$`)
	errChatScope     = problem(403, chatScopeDenied, "chat access denied")
)

func (c consumerView) allowsChat(id string) bool {
	return c.AllowedChats == nil || slices.Contains(c.AllowedChats, id)
}

type chatAccessMode int

const (
	chatAccessBypass chatAccessMode = iota
	chatAccessInterceptRead
	chatAccessForward
)

type chatTarget string

const (
	receiveIDWithOrigin chatTarget = "receive_id_with_origin"
	bodyMessageID       chatTarget = "body_message_id"
	queryMessageID      chatTarget = "query_message_id"
)

type chatAccessPlan struct {
	mode              chatAccessMode
	read              chatRead
	chatID            string
	threadIDs         []string
	messageIDs        []string
	requireGroupChat  bool
	skipChatModeFetch bool
	verifyMessageChat bool // True when messageIDs must belong to an allowed group (not DM); false when DM is also permitted.
}

type chatRead struct {
	path, template, chatID, messageID string
	query                             url.Values
	body                              []byte
	pageSize                          int
}

func bufferJSONBody(r *http.Request) ([]byte, *apiError) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return nil, errInvalid
	}
	const maxPolicyBody = 2 << 20
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxPolicyBody+1))
	r.Body.Close()
	if err != nil || len(raw) == 0 || len(raw) > maxPolicyBody {
		return nil, errInvalid
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	r.ContentLength = int64(len(raw))
	return raw, nil
}

func readJSONBodyForPolicy(r *http.Request) (map[string]any, *apiError) {
	raw, failure := bufferJSONBody(r)
	if failure != nil {
		return nil, failure
	}
	body, err := decodeEventEnvelope(raw)
	if err != nil {
		return nil, errInvalid
	}
	return body, nil
}

func extractSegment(path string, index int) string {
	parts := strings.Split(strings.TrimSuffix(path, "/"), "/")
	if index >= 0 && index < len(parts) {
		return parts[index]
	}
	return ""
}

func isChatOrIMPath(p string) bool {
	return strings.HasPrefix(p, "/open-apis/im/") ||
		strings.HasPrefix(p, "/open-apis/ephemeral/") ||
		strings.HasPrefix(p, "/open-apis/interactive/") ||
		strings.HasPrefix(p, "/open-apis/message/") ||
		strings.HasPrefix(p, "/open-apis/docx/v1/chats/")
}

func classifyChatAccess(r *http.Request, p string, route *routeRule, consumer consumerView) (chatAccessPlan, *apiError) {
	var plan chatAccessPlan
	normalized := strings.TrimSuffix(p, "/")
	if route == nil {
		if normalized == chatSearchV2Path {
			return plan, errChatScope
		}
		// Unlisted routes fall back to standard scope/passthrough policy.
		return plan, nil
	}
	tmpl := route.template
	if route.chatTarget != "" {
		plan, _, failure := classifyChatTarget(r, route.chatTarget)
		return plan, failure
	}

	// Intercepted JSON read endpoints that filter items or verify response payloads.
	if (r.Method == http.MethodGet && amongst(tmpl, chatListPath, chatSearchPath, chatDetailPath, messageListPath, messageGetPath, messageBatchPath)) ||
		(r.Method == http.MethodPost && tmpl == chatSearchV2Path) {
		read, err := restrictedChatRead(r, p, route, consumer)
		if err != nil {
			return plan, err
		}
		plan.mode = chatAccessInterceptRead
		plan.read = read
		plan.chatID = read.chatID
		return plan, nil
	}

	// Sub-routes under /open-apis/im/v1/chats/{chat_id}... or /open-apis/docx/v1/chats/{chat_id}...
	if strings.HasPrefix(tmpl, "/open-apis/im/v1/chats/{chat_id}") || strings.HasPrefix(tmpl, "/open-apis/docx/v1/chats/{chat_id}") {
		id := extractSegment(normalized, 5)
		if !chatIDPattern.MatchString(id) || !consumer.allowsChat(id) {
			return plan, errChatScope
		}
		plan.mode = chatAccessForward
		plan.chatID = id
		plan.requireGroupChat = true
		// Bot self-join runs before the bot is in the allowed public group, so
		// GET /chats/{chat_id} may not return chat_mode yet; rely on the allowlist ID check.
		plan.skipChatModeFetch = tmpl == "/open-apis/im/v1/chats/{chat_id}/members/me_join"
		return plan, nil
	}

	if !isChatOrIMPath(normalized) {
		return plan, nil
	}

	// Endpoints that do not read or target an existing group chat (e.g. create group,
	// batch user/department DMs, self-owned media, card token updates, app feed cards, tags)
	// are governed purely by Feishu scopes.
	switch {
	case tmpl == chatListPath && r.Method == http.MethodPost,
		tmpl == "/open-apis/message/v4/batch_send",
		strings.HasPrefix(tmpl, "/open-apis/im/v1/batch_messages/"),
		tmpl == "/open-apis/im/v1/images" || tmpl == "/open-apis/im/v1/images/{image_key}",
		tmpl == "/open-apis/im/v1/files" || tmpl == "/open-apis/im/v1/files/{file_key}",
		tmpl == "/open-apis/im/v2/app_feed_card" || strings.HasPrefix(tmpl, "/open-apis/im/v2/app_feed_card/"),
		tmpl == "/open-apis/im/v2/feed_cards/bot_time_sentive",
		tmpl == "/open-apis/im/v2/tags" || tmpl == "/open-apis/im/v2/tags/{tag_id}",
		tmpl == "/open-apis/im/v2/url_previews/batch_update",
		tmpl == "/open-apis/interactive/v1/card/update":
		return plan, nil
	}

	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return plan, errInvalid
	}

	switch tmpl {
	case "/open-apis/im/v1/messages":
		// POST /open-apis/im/v1/messages
		if r.Method != http.MethodPost {
			return plan, errChatScope
		}
		recvType := query.Get("receive_id_type")
		if len(query["receive_id_type"]) != 1 || recvType == "" {
			return plan, errInvalid
		}
		if recvType == "chat_id" {
			body, err := readJSONBodyForPolicy(r)
			if err != nil {
				return plan, err
			}
			id := stringField(body, "receive_id")
			if !chatIDPattern.MatchString(id) || !consumer.allowsChat(id) {
				return plan, errChatScope
			}
			plan.mode = chatAccessForward
			plan.chatID = id
			plan.requireGroupChat = true
			return plan, nil
		}
		if recvType == "thread_id" {
			body, err := readJSONBodyForPolicy(r)
			if err != nil {
				return plan, err
			}
			tid := stringField(body, "receive_id")
			if !threadIDPattern.MatchString(tid) {
				return plan, errInvalid
			}
			plan.mode = chatAccessForward
			plan.threadIDs = []string{tid}
			return plan, nil
		}
		if amongst(recvType, "open_id", "user_id", "union_id", "email") {
			// Direct message to user: allowed by scopes without group chat restriction.
			return plan, nil
		}
		return plan, errChatScope

	case "/open-apis/im/v1/messages/merge_forward":
		recvType := query.Get("receive_id_type")
		if len(query["receive_id_type"]) != 1 || recvType == "" {
			return plan, errInvalid
		}
		body, err := readJSONBodyForPolicy(r)
		if err != nil {
			return plan, err
		}
		rawList, ok := body["message_id_list"].([]any)
		if !ok || len(rawList) == 0 || len(rawList) > 100 {
			return plan, errInvalid
		}
		ids := make([]string, 0, len(rawList))
		for _, item := range rawList {
			mid, ok := item.(string)
			if !ok || !messageIDPattern.MatchString(mid) {
				return plan, errInvalid
			}
			ids = append(ids, mid)
		}
		switch recvType {
		case "chat_id":
			cid := stringField(body, "receive_id")
			if !chatIDPattern.MatchString(cid) || !consumer.allowsChat(cid) {
				return plan, errChatScope
			}
			plan.chatID = cid
			plan.requireGroupChat = true
		case "thread_id":
			tid := stringField(body, "receive_id")
			if !threadIDPattern.MatchString(tid) {
				return plan, errInvalid
			}
			plan.threadIDs = []string{tid}
		case "open_id", "user_id", "union_id", "email":
		default:
			return plan, errChatScope
		}
		plan.mode = chatAccessForward
		plan.messageIDs = ids
		return plan, nil

	case "/open-apis/im/v1/files/{file_key}/folder":
		if query.Get("srctype") != "message" {
			return plan, errChatScope
		}
		mid := query.Get("srcid")
		if !messageIDPattern.MatchString(mid) {
			return plan, errInvalid
		}
		plan.mode = chatAccessForward
		plan.messageIDs = []string{mid}
		return plan, nil

	case "/open-apis/im/v1/threads/{thread_id}/forward":
		tid := extractSegment(normalized, 5)
		if !threadIDPattern.MatchString(tid) {
			return plan, errInvalid
		}
		recvType := query.Get("receive_id_type")
		if len(query["receive_id_type"]) != 1 || recvType == "" {
			return plan, errInvalid
		}
		plan.threadIDs = []string{tid}
		switch recvType {
		case "chat_id":
			body, err := readJSONBodyForPolicy(r)
			if err != nil {
				return plan, err
			}
			cid := stringField(body, "receive_id")
			if !chatIDPattern.MatchString(cid) || !consumer.allowsChat(cid) {
				return plan, errChatScope
			}
			plan.chatID = cid
			plan.requireGroupChat = true
		case "thread_id":
			body, err := readJSONBodyForPolicy(r)
			if err != nil {
				return plan, err
			}
			destTid := stringField(body, "receive_id")
			if !threadIDPattern.MatchString(destTid) {
				return plan, errInvalid
			}
			plan.threadIDs = append(plan.threadIDs, destTid)
		case "open_id", "user_id", "union_id", "email":
		default:
			return plan, errChatScope
		}
		plan.mode = chatAccessForward
		return plan, nil

	case "/open-apis/im/v1/messages/reactions/batch_query":
		body, err := readJSONBodyForPolicy(r)
		if err != nil {
			return plan, err
		}
		queries, ok := body["queries"].([]any)
		if !ok || len(queries) == 0 || len(queries) > 50 {
			return plan, errInvalid
		}
		ids := make([]string, 0, len(queries))
		for _, q := range queries {
			qObj, _ := q.(map[string]any)
			mid := stringField(qObj, "message_id")
			if !messageIDPattern.MatchString(mid) {
				return plan, errInvalid
			}
			ids = append(ids, mid)
		}
		plan.mode = chatAccessForward
		plan.messageIDs = ids
		return plan, nil

	case "/open-apis/im/v1/pins":
		switch r.Method {
		case http.MethodGet:
			if len(query["chat_id"]) != 1 {
				return plan, errInvalid
			}
			cid := query.Get("chat_id")
			if !chatIDPattern.MatchString(cid) || !consumer.allowsChat(cid) {
				return plan, errChatScope
			}
			plan.mode = chatAccessForward
			plan.chatID = cid
			plan.requireGroupChat = true
			return plan, nil
		case http.MethodPost:
			body, err := readJSONBodyForPolicy(r)
			if err != nil {
				return plan, err
			}
			mid := stringField(body, "message_id")
			if !messageIDPattern.MatchString(mid) {
				return plan, errInvalid
			}
			plan.mode = chatAccessForward
			plan.messageIDs = []string{mid}
			return plan, nil
		}
		return plan, errChatScope

	case "/open-apis/im/v1/pins/{message_id}":
		mid := extractSegment(normalized, 5)
		if !messageIDPattern.MatchString(mid) {
			return plan, errInvalid
		}
		plan.mode = chatAccessForward
		plan.messageIDs = []string{mid}
		return plan, nil

	case "/open-apis/ephemeral/v1/send":
		body, err := readJSONBodyForPolicy(r)
		if err != nil {
			return plan, err
		}
		cid := stringField(body, "chat_id")
		if !chatIDPattern.MatchString(cid) || !consumer.allowsChat(cid) {
			return plan, errChatScope
		}
		plan.mode = chatAccessForward
		plan.chatID = cid
		plan.requireGroupChat = true
		return plan, nil

	case "/open-apis/ephemeral/v1/delete":
		body, err := readJSONBodyForPolicy(r)
		if err != nil {
			return plan, err
		}
		mid := stringField(body, "message_id")
		if !messageIDPattern.MatchString(mid) {
			return plan, errInvalid
		}
		plan.mode = chatAccessForward
		plan.messageIDs = []string{mid}
		plan.verifyMessageChat = true
		return plan, nil

	case "/open-apis/im/v2/chat_button":
		body, err := readJSONBodyForPolicy(r)
		if err != nil {
			return plan, err
		}
		cid := stringField(body, "chat_id")
		if !chatIDPattern.MatchString(cid) || !consumer.allowsChat(cid) {
			return plan, errChatScope
		}
		plan.mode = chatAccessForward
		plan.chatID = cid
		plan.requireGroupChat = true
		return plan, nil

	case "/open-apis/im/v2/feed_cards/{feed_card_id}":
		cid := extractSegment(normalized, 5)
		if !chatIDPattern.MatchString(cid) || !consumer.allowsChat(cid) {
			return plan, errChatScope
		}
		plan.mode = chatAccessForward
		plan.chatID = cid
		plan.requireGroupChat = true
		return plan, nil

	case "/open-apis/im/v2/biz_entity_tag_relation":
		if r.Method == http.MethodGet {
			if query.Get("tag_biz_type") != "chat" {
				return plan, errChatScope
			}
			cid := query.Get("biz_entity_id")
			if !chatIDPattern.MatchString(cid) || !consumer.allowsChat(cid) {
				return plan, errChatScope
			}
			plan.mode = chatAccessForward
			plan.chatID = cid
			plan.requireGroupChat = true
			return plan, nil
		}
		body, err := readJSONBodyForPolicy(r)
		if err != nil {
			return plan, err
		}
		if stringField(body, "tag_biz_type") != "chat" {
			return plan, errChatScope
		}
		cid := stringField(body, "biz_entity_id")
		if !chatIDPattern.MatchString(cid) || !consumer.allowsChat(cid) {
			return plan, errChatScope
		}
		plan.mode = chatAccessForward
		plan.chatID = cid
		plan.requireGroupChat = true
		return plan, nil
	}

	// Sub-routes under /open-apis/im/v1/messages/{message_id}...
	if strings.HasPrefix(tmpl, "/open-apis/im/v1/messages/{message_id}") {
		mid := extractSegment(normalized, 5)
		if !messageIDPattern.MatchString(mid) {
			return plan, errInvalid
		}
		if tmpl == "/open-apis/im/v1/messages/{message_id}/forward" {
			recvType := query.Get("receive_id_type")
			if len(query["receive_id_type"]) != 1 || recvType == "" {
				return plan, errInvalid
			}
			switch recvType {
			case "chat_id":
				body, err := readJSONBodyForPolicy(r)
				if err != nil {
					return plan, err
				}
				cid := stringField(body, "receive_id")
				if !chatIDPattern.MatchString(cid) || !consumer.allowsChat(cid) {
					return plan, errChatScope
				}
				plan.chatID = cid
				plan.requireGroupChat = true
			case "thread_id":
				body, err := readJSONBodyForPolicy(r)
				if err != nil {
					return plan, err
				}
				tid := stringField(body, "receive_id")
				if !threadIDPattern.MatchString(tid) {
					return plan, errInvalid
				}
				plan.threadIDs = []string{tid}
			case "open_id", "user_id", "union_id", "email":
			default:
				return plan, errChatScope
			}
		}
		plan.mode = chatAccessForward
		plan.messageIDs = []string{mid}
		return plan, nil
	}

	return plan, errChatScope
}

func classifyChatTarget(r *http.Request, target chatTarget) (chatAccessPlan, map[string]any, *apiError) {
	plan := chatAccessPlan{mode: chatAccessForward}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return plan, nil, errInvalid
	}
	if target == queryMessageID {
		messageID := query.Get("message_id")
		if len(query["message_id"]) != 1 || !messageIDPattern.MatchString(messageID) ||
			hasAlternativeFieldSpelling(query, "message_id") {
			return plan, nil, errInvalid
		}
		plan.messageIDs = []string{messageID}
		return plan, nil, nil
	}

	body, failure := readJSONBodyForPolicy(r)
	if failure != nil {
		return plan, nil, failure
	}
	if target == bodyMessageID {
		messageID := stringField(body, "message_id")
		if !messageIDPattern.MatchString(messageID) || hasAlternativeFieldSpelling(body, "message_id") {
			return plan, nil, errInvalid
		}
		plan.messageIDs = []string{messageID}
		return plan, body, nil
	}

	receiverType := query.Get("receive_id_type")
	receiverID := stringField(body, "receive_id")
	if len(query["receive_id_type"]) != 1 || receiverID == "" ||
		hasAlternativeFieldSpelling(query, "receive_id_type") ||
		hasAlternativeFieldSpelling(body, "receive_id") || hasAlternativeFieldSpelling(body, "origin_message_id") {
		return plan, nil, errInvalid
	}
	switch receiverType {
	case "chat_id":
		if !chatIDPattern.MatchString(receiverID) {
			return plan, nil, errInvalid
		}
		plan.chatID = receiverID
	case "open_id", "union_id", "user_id", "email":
		// A direct recipient may still specify an origin message in a group.
	default:
		return plan, nil, errChatScope
	}
	if _, hasOrigin := body["origin_message_id"]; hasOrigin {
		origin := stringField(body, "origin_message_id")
		if !messageIDPattern.MatchString(origin) {
			return plan, nil, errInvalid
		}
		plan.messageIDs = []string{origin}
	}
	return plan, body, nil
}

// Keep the authorization view of the forwarded request unambiguous.
func hasAlternativeFieldSpelling[V any](object map[string]V, field string) bool {
	for key := range object {
		if key != field && strings.EqualFold(key, field) {
			return true
		}
	}
	return false
}

func restrictedChatRead(r *http.Request, p string, route *routeRule, consumer consumerView) (chatRead, *apiError) {
	var read chatRead
	if route == nil || (r.Method != http.MethodGet && !(r.Method == http.MethodPost && route.template == chatSearchV2Path)) {
		return read, errChatScope
	}
	read.path, read.template = strings.TrimSuffix(p, "/"), route.template
	var keys []string
	switch route.template {
	case chatListPath:
		keys = []string{"page_size", "page_token", "sort_type", "types", "user_id_type"}
	case chatSearchPath:
		keys = []string{"page_size", "page_token", "query", "user_id_type"}
	case chatSearchV2Path:
		keys = []string{"page_size", "page_token", "user_id_type"}
	case chatDetailPath:
		keys = []string{"user_id_type"}
		read.chatID = strings.TrimPrefix(read.path, chatListPath+"/")
	case messageListPath:
		keys = []string{
			"container_id_type", "container_id", "start_time", "end_time", "sort_type",
			"page_size", "page_token", "card_msg_content_type", "only_thread_root_messages", "with_sender_name",
		}
	case messageGetPath:
		keys = []string{"user_id_type", "card_msg_content_type", "with_sender_name"}
		read.messageID = strings.TrimPrefix(read.path, messageListPath+"/")
		if !messageIDPattern.MatchString(read.messageID) {
			return read, errInvalid
		}
	case messageBatchPath:
		keys = []string{"message_ids", "user_id_type", "card_msg_content_type", "with_sender_name"}
	default:
		return read, errChatScope
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return read, errInvalid
	}
	for key, values := range query {
		if !slices.Contains(keys, key) || (key != "message_ids" && len(values) != 1) {
			return read, errInvalid
		}
	}
	read.query = query
	switch route.template {
	case chatListPath:
		if !amongst(query.Get("types"), "", "group") {
			return read, errChatScope
		}
		read.pageSize = boundedPageSize(query, 20, 100)
		if read.pageSize == 0 {
			return read, errInvalid
		}
	case chatSearchPath:
		read.pageSize = boundedPageSize(query, 20, 100)
		if read.pageSize == 0 || len(query.Get("query")) > 512 {
			return read, errInvalid
		}
	case chatSearchV2Path:
		read.pageSize = boundedPageSize(query, 20, 100)
		if read.pageSize == 0 {
			return read, errInvalid
		}
		if r.Body == nil || r.Body == http.NoBody {
			break
		}
		body, failure := bufferJSONBody(r)
		if failure != nil {
			return read, failure
		}
		if _, err := decodeEventEnvelope(body); err != nil {
			return read, errInvalid
		}
		read.body = body
	case messageListPath:
		containerType := query.Get("container_id_type")
		if boundedPageSize(query, 20, 50) == 0 || len(query.Get("page_token")) > 4096 {
			return read, errInvalid
		}
		switch containerType {
		case "chat":
			read.chatID = query.Get("container_id")
			if !chatIDPattern.MatchString(read.chatID) || !consumer.allowsChat(read.chatID) {
				return read, errChatScope
			}
		case "thread":
			if query.Has("start_time") || query.Has("end_time") || !threadIDPattern.MatchString(query.Get("container_id")) {
				return read, errInvalid
			}
		default:
			return read, errChatScope
		}
	case messageBatchPath:
		ids := query["message_ids"]
		if len(ids) == 0 || len(ids) > maxMessageBatch || slices.ContainsFunc(ids, func(id string) bool {
			return !messageIDPattern.MatchString(id)
		}) {
			return read, errInvalid
		}
	}
	if read.template == chatDetailPath &&
		(!chatIDPattern.MatchString(read.chatID) || !consumer.allowsChat(read.chatID)) {
		return read, errChatScope
	}
	return read, nil
}

func boundedPageSize(query url.Values, defaultSize, maxSize int) int {
	if !query.Has("page_size") {
		return defaultSize
	}
	size, err := strconv.Atoi(query.Get("page_size"))
	if err != nil || size < 1 || size > maxSize {
		return 0
	}
	return size
}

type chatReadResult struct {
	body              map[string]any
	bodyBytes         int
	chatID, requestID string
	upstreamStatus    int
	feishuCode        int64
}

func (r chatReadResult) upstreamRejected() bool {
	if r.upstreamStatus == http.StatusTooManyRequests || r.upstreamStatus >= 500 || r.upstreamStatus == 0 {
		return false
	}
	if r.upstreamStatus != http.StatusOK {
		return true
	}
	// Feishu returns HTTP 200 with code != 0 for business rejections (invalid
	// parameters, missing app scopes, bot not in group, or unknown IDs). Treat
	// upstream rate-limit and token codes as gateway availability issues.
	if r.feishuCode == 0 || r.feishuCode == 99991400 || (r.feishuCode >= 99991660 && r.feishuCode <= 99991679 && r.feishuCode != 99991672) {
		return false
	}
	return true
}

func mapUpstreamChatError(template string, result chatReadResult) *apiError {
	if !result.upstreamRejected() {
		return errUnavailable
	}
	// Parameter validation errors on Feishu IM endpoints use 230001 / 232001 or HTTP 400.
	if result.feishuCode == 230001 || result.feishuCode == 232001 ||
		(result.upstreamStatus == http.StatusBadRequest && result.feishuCode == 0 && template != messageGetPath) {
		return errInvalid
	}
	return errChatScope
}

func (s *Server) fetchChatRead(ctx context.Context, read chatRead, token string, result *chatReadResult) *apiError {
	target := *s.config.FeishuURL
	target.Path, target.RawPath, target.RawQuery = read.path, "", read.query.Encode()
	method := http.MethodGet
	var bodyReader io.Reader
	if read.path == chatSearchV2Path {
		method = http.MethodPost
		if read.body != nil {
			bodyReader = bytes.NewReader(read.body)
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, target.String(), bodyReader)
	if err != nil {
		return errUnavailable
	}
	if read.body != nil {
		request.Header.Set("Content-Type", "application/json")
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
	if !amongst(response.Header.Get("Content-Encoding"), "", "identity") {
		return errUnavailable
	}
	const limit = 8 << 20
	raw, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(raw) > limit {
		return errUnavailable
	}
	body, err := decodeEventEnvelope(raw)
	if err != nil {
		return errUnavailable
	}
	if code, ok := body["code"].(json.Number); ok {
		if parsed, err := code.Int64(); err == nil {
			result.feishuCode = parsed
		}
	}
	if response.StatusCode != http.StatusOK || body["code"] != json.Number("0") || objectField(body, "data") == nil {
		return errUnavailable
	}
	result.body = body
	result.bodyBytes = len(raw)
	return nil
}

func isGroupChatMode(mode string) bool {
	return amongst(mode, "group", "topic")
}

func (s *Server) lookupChatMode(ctx context.Context, app appRow, chatID, token string) (string, *apiError) {
	return loadChatFact(ctx, s.chats.modes, app.resourceKey(chatID), func() (string, *apiError) {
		var group chatReadResult
		if err := s.fetchChatRead(ctx, chatRead{path: chatListPath + "/" + chatID}, token, &group); err != nil {
			if group.upstreamRejected() {
				return "", errChatScope
			}
			return "", err
		}
		mode := stringField(objectField(group.body, "data"), "chat_mode")
		if mode != "p2p" && !isGroupChatMode(mode) {
			return "", errChatScope
		}
		return mode, nil
	})
}

func (s *Server) verifyAllowedConversation(ctx context.Context, app appRow, consumer consumerView, chatID, token string, groupOnly bool) (string, *apiError) {
	if groupOnly && !consumer.allowsChat(chatID) {
		return "", errChatScope
	}
	mode, err := s.lookupChatMode(ctx, app, chatID, token)
	if err != nil {
		return "", err
	}
	if mode == "p2p" {
		if groupOnly {
			return "", errChatScope
		}
		// Direct messages are outside group allowlist scoping; omit group chat_id on audit.
		return "", nil
	}
	if !isGroupChatMode(mode) || !consumer.allowsChat(chatID) {
		return "", errChatScope
	}
	return chatID, nil
}

func (s *Server) lookupMessageChatID(ctx context.Context, app appRow, messageID, token string) (string, *apiError) {
	return loadChatFact(ctx, s.chats.messages, app.resourceKey(messageID), func() (string, *apiError) {
		var msg chatReadResult
		if err := s.fetchChatRead(ctx, chatRead{path: messageListPath + "/" + messageID}, token, &msg); err != nil {
			return "", mapUpstreamChatError(messageGetPath, msg)
		}
		items, _ := objectField(msg.body, "data")["items"].([]any)
		var chatID string
		for _, value := range items {
			item, _ := value.(map[string]any)
			id := stringField(item, "chat_id")
			if !chatIDPattern.MatchString(id) {
				return "", errChatScope
			}
			if stringField(item, "message_id") == messageID {
				if chatID != "" && chatID != id {
					return "", errChatScope
				}
				chatID = id
			}
		}
		if chatID == "" {
			return "", errChatScope
		}
		return chatID, nil
	})
}

func (s *Server) lookupThreadChatID(ctx context.Context, app appRow, threadID, token string) (string, *apiError) {
	return loadChatFact(ctx, s.chats.threads, app.resourceKey(threadID), func() (string, *apiError) {
		var res chatReadResult
		q := url.Values{
			"container_id_type": {"thread"},
			"container_id":      {threadID},
			"page_size":         {"1"},
		}
		if err := s.fetchChatRead(ctx, chatRead{path: messageListPath, query: q}, token, &res); err != nil {
			return "", mapUpstreamChatError(messageListPath, res)
		}
		items, ok := objectField(res.body, "data")["items"].([]any)
		if !ok || len(items) == 0 {
			return "", errChatScope
		}
		var chatID string
		for _, value := range items {
			item, _ := value.(map[string]any)
			id := stringField(item, "chat_id")
			if !chatIDPattern.MatchString(id) || (chatID != "" && chatID != id) {
				return "", errChatScope
			}
			chatID = id
		}
		return chatID, nil
	})
}

func (s *Server) verifyChatForwardPlan(ctx context.Context, app appRow, plan chatAccessPlan, consumer consumerView, token string) (string, *apiError) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	auditChatID := ""
	if plan.chatID != "" {
		if plan.skipChatModeFetch {
			if !consumer.allowsChat(plan.chatID) {
				return "", errChatScope
			}
			if mode, ok := s.chats.modes.Get(app.resourceKey(plan.chatID)); ok && !isGroupChatMode(mode) {
				return "", errChatScope
			}
			auditChatID = plan.chatID
		} else {
			cid, err := s.verifyAllowedConversation(ctx, app, consumer, plan.chatID, token, plan.requireGroupChat)
			if err != nil {
				return "", err
			}
			auditChatID = cid
		}
	}
	seenThreads := make(map[string]bool, len(plan.threadIDs))
	for _, tid := range plan.threadIDs {
		if seenThreads[tid] {
			continue
		}
		seenThreads[tid] = true
		cid, err := s.lookupThreadChatID(ctx, app, tid, token)
		if err != nil {
			return "", err
		}
		verifiedGroup, err := s.verifyAllowedConversation(ctx, app, consumer, cid, token, true)
		if err != nil {
			return "", err
		}
		if auditChatID == "" {
			auditChatID = verifiedGroup
		}
	}
	seenMessages := make(map[string]bool, len(plan.messageIDs))
	seenChats := make(map[string]string)
	for _, mid := range plan.messageIDs {
		if seenMessages[mid] {
			continue
		}
		seenMessages[mid] = true
		cid, err := s.lookupMessageChatID(ctx, app, mid, token)
		if err != nil {
			return "", err
		}
		verifiedGroup, cached := seenChats[cid]
		if !cached {
			verifiedGroup, err = s.verifyAllowedConversation(ctx, app, consumer, cid, token, plan.verifyMessageChat)
			if err != nil {
				return "", err
			}
			seenChats[cid] = verifiedGroup
		}
		if verifiedGroup != "" {
			if auditChatID == "" {
				auditChatID = verifiedGroup
			} else if auditChatID != verifiedGroup {
				// Multiple distinct group chats in one request: verified, keep target chat if set.
				if plan.chatID != "" {
					auditChatID = plan.chatID
				}
			}
		}
	}
	return auditChatID, nil
}

func (s *Server) executeChatRead(ctx context.Context, app appRow, read chatRead, consumer consumerView, token string) (chatReadResult, *apiError) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var result chatReadResult
	if amongst(read.template, chatListPath, chatSearchPath, chatSearchV2Path) {
		err := s.listAllowedChats(ctx, app, read, consumer, token, &result)
		return result, err
	}
	if err := s.fetchChatRead(ctx, read, token, &result); err != nil {
		return result, mapUpstreamChatError(read.template, result)
	}
	result.chatID = read.chatID
	data := objectField(result.body, "data")
	if read.template == chatDetailPath {
		mode := stringField(data, "chat_mode")
		if mode != "" {
			s.chats.modes.Put(app.resourceKey(result.chatID), mode)
		}
		if !isGroupChatMode(mode) {
			return result, errChatScope
		}
		return result, nil
	}
	if read.template == messageBatchPath {
		chatID, err := s.verifyBatchMessages(ctx, app, consumer, token, read.query["message_ids"], data)
		result.chatID = chatID
		return result, err
	}
	items, ok := data["items"].([]any)
	if !ok && (data["items"] != nil || read.template == messageGetPath) {
		return result, errChatScope
	}
	found := read.template != messageGetPath
	for _, value := range items {
		item, _ := value.(map[string]any)
		id := stringField(item, "chat_id")
		if !chatIDPattern.MatchString(id) {
			return result, errChatScope
		}
		if read.template == messageGetPath {
			if stringField(item, "message_id") == read.messageID {
				found = true
				result.chatID = id
			} else if result.chatID == "" && stringField(item, "upper_message_id") == "" {
				result.chatID = id
			}
			continue
		}
		if result.chatID != "" && result.chatID != id {
			return result, errChatScope
		}
		result.chatID = id
	}
	if !found {
		return result, errChatScope
	}
	// Empty thread message list cannot prove which group owns the thread unless verified.
	if read.template == messageListPath && result.chatID == "" && read.query.Get("container_id_type") == "thread" {
		cid, err := s.lookupThreadChatID(ctx, app, read.query.Get("container_id"), token)
		if err != nil {
			return result, err
		}
		result.chatID = cid
	}
	if result.chatID != "" {
		// Message get can target a direct message (p2p) or an allowed group;
		// message list (chat or thread container) requires an allowed group chat.
		groupID, err := s.verifyAllowedConversation(ctx, app, consumer, result.chatID, token, read.template == messageListPath)
		if err != nil {
			return result, err
		}
		for _, value := range items {
			item, _ := value.(map[string]any)
			if stringField(item, "chat_id") == result.chatID {
				s.chats.rememberMessage(app, item, result.chatID)
			}
		}
		if read.template == messageListPath && read.query.Get("container_id_type") == "thread" && len(items) > 0 {
			s.chats.threads.Put(app.resourceKey(read.query.Get("container_id")), result.chatID)
		}
		result.chatID = groupID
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

func (s *Server) verifyBatchMessages(ctx context.Context, app appRow, consumer consumerView, token string, ids []string, data map[string]any) (string, *apiError) {
	items, ok := data["items"].([]any)
	if !ok || len(items) > len(ids) {
		return "", errChatScope
	}
	messageChats := make(map[string]string, len(ids))
	for _, id := range ids {
		messageChats[id] = ""
	}
	verifiedChats := make(map[string]struct{})
	var auditChatID string
	for _, value := range items {
		item, _ := value.(map[string]any)
		messageID, chatID := stringField(item, "message_id"), stringField(item, "chat_id")
		previous, requested := messageChats[messageID]
		if !requested || !chatIDPattern.MatchString(chatID) || (previous != "" && previous != chatID) {
			return "", errChatScope
		}
		messageChats[messageID] = chatID
		if _, verified := verifiedChats[chatID]; !verified {
			groupID, err := s.verifyAllowedConversation(ctx, app, consumer, chatID, token, false)
			if err != nil {
				return "", err
			}
			verifiedChats[chatID] = struct{}{}
			if auditChatID == "" {
				auditChatID = groupID
			}
		}
	}
	// An omitted message leaves its conversation unverified for this consumer.
	for _, chatID := range messageChats {
		if chatID == "" {
			return "", errChatScope
		}
	}
	for _, value := range items {
		item := value.(map[string]any)
		s.chats.rememberMessage(app, item, stringField(item, "chat_id"))
	}
	return auditChatID, nil
}

func (s *Server) listAllowedChats(ctx context.Context, app appRow, read chatRead, consumer consumerView, token string, result *chatReadResult) *apiError {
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
	matched := 0
	withTotal := read.template == chatSearchV2Path
	if len(consumer.AllowedChats) > 0 && (withTotal || offset < len(consumer.AllowedChats)) {
		err := s.walkChatPages(ctx, &app, read, token, result, func(item map[string]any, id, mode string) bool {
			if mode != "" {
				s.chats.modes.Put(app.resourceKey(id), mode)
			} else if read.template == chatListPath {
				s.chats.modes.Put(app.resourceKey(id), "group")
			}
			if !consumer.allowsChat(id) {
				return true
			}
			// The cursor counts only authorized groups and carries no upstream state.
			if matched >= offset {
				if len(items) < read.pageSize {
					items = append(items, item)
				} else if next == "" {
					next = strconv.Itoa(matched)
					if !withTotal {
						return false
					}
				}
			}
			matched++
			return matched < len(consumer.AllowedChats)
		})
		if err != nil {
			return err
		}
	}
	data := map[string]any{"items": items, "has_more": next != ""}
	if withTotal {
		data["total"] = matched
	}
	if next != "" {
		data["page_token"] = next
	}
	result.body = map[string]any{"code": 0, "msg": "success", "data": data}
	return nil
}

func (s *Server) walkJoinedChats(ctx context.Context, query url.Values, token string,
	result *chatReadResult, visit func(item map[string]any, id, mode string) bool) *apiError {
	return s.walkChatPages(ctx, nil, chatRead{path: chatListPath, query: query}, token, result, visit)
}

func (s *Server) fetchChatPage(ctx context.Context, read chatRead, token string, result *chatReadResult) (chatPage, *apiError) {
	if err := s.fetchChatRead(ctx, read, token, result); err != nil {
		return chatPage{}, err
	}
	data := objectField(result.body, "data")
	items, ok := data["items"].([]any)
	more, valid := data["has_more"].(bool)
	if (!ok && data["items"] != nil) || !valid || len(items) > 100 {
		return chatPage{}, errUnavailable
	}
	return chatPage{items: items, next: stringField(data, "page_token"), hasMore: more, bodyBytes: result.bodyBytes}, nil
}

func (s *Server) cachedChatPage(ctx context.Context, key chatPageKey, read chatRead, token string, result *chatReadResult) (chatPage, *apiError) {
	page, err := s.chats.pages.GetOrLoad(ctx, key, func() (chatPage, error) {
		// Only the request that fetches a page records upstream audit metadata.
		var upstream chatReadResult
		page, failure := s.fetchChatPage(ctx, read, token, &upstream)
		if upstream.upstreamStatus != 0 {
			result.upstreamStatus, result.requestID = upstream.upstreamStatus, upstream.requestID
		}
		if failure != nil {
			return chatPage{}, mapUpstreamChatError(read.template, upstream)
		}
		return page, nil
	})
	if err == nil {
		return page, nil
	}
	if failure, ok := err.(*apiError); ok {
		return chatPage{}, failure
	}
	return chatPage{}, errUnavailable
}

func (s *Server) walkChatPages(ctx context.Context, app *appRow, read chatRead, token string,
	result *chatReadResult, visit func(item map[string]any, id, mode string) bool) *apiError {
	query := read.query
	if read.path == chatSearchV2Path {
		// Use the upstream default page size. The consumer's page size applies
		// after filtering and may differ from the v2 service's limits.
		query.Del("page_size")
	} else {
		query.Set("page_size", "100")
	}
	if read.path == chatListPath {
		query.Set("types", "group")
	}
	var cacheKey chatPageKey
	if app != nil {
		cacheKey.endpoint = app.resourceKey(read.path)
		cacheKey.bodyHash = sha256.Sum256(read.body)
	}
	seenTokens := map[string]bool{}
	seenChats := map[string]bool{}
	var pageToken string
	for pages := 0; pages < maxJoinedChatPages; pages++ {
		if seenTokens[pageToken] {
			return errUnavailable
		}
		seenTokens[pageToken] = true
		if pageToken == "" {
			query.Del("page_token")
		} else {
			query.Set("page_token", pageToken)
		}
		var page chatPage
		var err *apiError
		if app == nil {
			page, err = s.fetchChatPage(ctx, read, token, result)
		} else {
			cacheKey.query = query.Encode()
			page, err = s.cachedChatPage(ctx, cacheKey, read, token, result)
		}
		if err != nil {
			return err
		}
		for _, value := range page.items {
			item, _ := value.(map[string]any)
			metadata := item
			if read.path == chatSearchV2Path {
				metadata = objectField(item, "meta_data")
				// The search index's ID can be an internal ID. If it is an
				// open chat ID, it must agree with the returned chat metadata.
				if id := stringField(item, "id"); chatIDPattern.MatchString(id) && id != stringField(metadata, "chat_id") {
					continue
				}
			}
			id := stringField(metadata, "chat_id")
			mode := stringField(metadata, "chat_mode")
			if !chatIDPattern.MatchString(id) || seenChats[id] || mode == "p2p" {
				continue
			}
			seenChats[id] = true
			if !visit(item, id, mode) {
				return nil
			}
		}
		if !page.hasMore {
			return nil
		}
		pageToken = page.next
		if pageToken == "" || len(pageToken) > 4096 {
			return errUnavailable
		}
	}
	return errUnavailable
}
