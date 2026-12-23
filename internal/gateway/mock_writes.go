package gateway

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	messageReplyPath    = messageGetPath + "/reply"
	mockMessageIDPrefix = "om_mock_"
	messageCOTPath      = "/open-apis/im/v1/message_cot"
	completeCOTPath     = messageCOTPath + "/complete/{cot_id}"
	mockCOTIDPrefix     = "cot_mock_"
)

func isCOTWrite(route *routeRule) bool {
	return route != nil && amongst(route.template, messageCOTPath, completeCOTPath)
}

func isMockableMessageWrite(method string, route *routeRule) bool {
	return route != nil && ((method == http.MethodPost && amongst(route.template, messageListPath, messageReplyPath)) ||
		(method == http.MethodPatch && route.template == messageGetPath))
}

func mockWrite(r *http.Request, path string, route *routeRule, consumer consumerView, started time.Time) (map[string]any, *apiError) {
	if isCOTWrite(route) {
		return mockCOTWrite(r, path, route.chatTarget, consumer.ID)
	}
	return mockMessageWrite(r, path, route.template, consumer, started)
}

func mockMessageWrite(r *http.Request, path, template string, consumer consumerView, started time.Time) (map[string]any, *apiError) {
	request, err := readJSONBodyForPolicy(r)
	if err != nil {
		return nil, err
	}
	content := stringField(request, "content")
	if !json.Valid([]byte(content)) {
		return nil, errInvalid
	}
	target := extractSegment(path, 5)
	if template != messageListPath && !messageIDPattern.MatchString(target) {
		return nil, errInvalid
	}
	if template == messageGetPath {
		return map[string]any{}, nil
	}
	msgType := stringField(request, "msg_type")
	if strings.TrimSpace(msgType) == "" {
		return nil, errInvalid
	}
	messageID := mockMessageIDPrefix + gatewayID(r)
	if uuid := stringField(request, "uuid"); uuid != "" {
		// Repeated sends with the same client key get the same mock receipt.
		messageID = mockMessageIDPrefix + hex.EncodeToString(digest(consumer.ID + "\x00" + template + "\x00" + uuid)[:16])
	}
	timestamp := strconv.FormatInt(started.UnixMilli(), 10)
	data := map[string]any{
		"message_id": messageID, "msg_type": msgType,
		"create_time": timestamp, "update_time": timestamp, "deleted": false, "updated": false,
		"body": map[string]string{"content": content},
	}
	if template == messageReplyPath {
		data["parent_id"] = target
		return data, nil
	}
	query, queryErr := url.ParseQuery(r.URL.RawQuery)
	receiveID := stringField(request, "receive_id")
	if queryErr != nil || len(query["receive_id_type"]) != 1 || strings.TrimSpace(receiveID) == "" {
		return nil, errInvalid
	}
	switch query.Get("receive_id_type") {
	case "chat_id":
		if !chatIDPattern.MatchString(receiveID) {
			return nil, errInvalid
		}
		data["chat_id"] = receiveID
	case "thread_id":
		if !threadIDPattern.MatchString(receiveID) {
			return nil, errInvalid
		}
		data["thread_id"] = receiveID
	case "open_id", "user_id", "union_id", "email":
	default:
		return nil, errInvalid
	}
	return data, nil
}
