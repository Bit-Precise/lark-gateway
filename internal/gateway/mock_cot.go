package gateway

import (
	"encoding/hex"
	"net/http"
	"slices"
	"strings"
)

type cotWriteRequest struct {
	plan   chatAccessPlan
	cotID  string
	events []any
}

func readCOTWrite(r *http.Request, path string, target chatTarget) (cotWriteRequest, *apiError) {
	plan, body, failure := classifyChatTarget(r, target)
	request := cotWriteRequest{plan: plan}
	if failure != nil {
		return request, failure
	}
	switch target {
	case receiveIDWithOrigin:
	case bodyMessageID:
		request.cotID = stringField(body, "cot_id")
		if hasAlternativeFieldSpelling(body, "cot_id") {
			return request, errInvalid
		}
		request.events, _ = body["events"].([]any)
	case queryMessageID:
		request.cotID = extractSegment(path, 6)
	default:
		return request, errInvalid
	}
	return request, nil
}

func (r cotWriteRequest) usesMockID() bool {
	return strings.HasPrefix(r.cotID, mockCOTIDPrefix) ||
		slices.ContainsFunc(r.plan.messageIDs, func(id string) bool {
			return strings.HasPrefix(id, mockMessageIDPrefix)
		})
}

// Derive the message ID from the CoT ID and consumer to check the pair across restarts.
func mockCOTMessageID(consumerID, cotID string) string {
	return mockMessageIDPrefix + hex.EncodeToString(digest(consumerID + "\x00" + cotID)[:16])
}

func mockCOTWrite(r *http.Request, path string, target chatTarget, consumerID string) (map[string]any, *apiError) {
	request, failure := readCOTWrite(r, path, target)
	if failure != nil {
		return nil, failure
	}
	if target == receiveIDWithOrigin {
		cotID := mockCOTIDPrefix + gatewayID(r)
		return map[string]any{"cot_id": cotID, "message_id": mockCOTMessageID(consumerID, cotID)}, nil
	}

	id, isMock := strings.CutPrefix(request.cotID, mockCOTIDPrefix)
	if !isMock || !validUUID(id) || request.plan.messageIDs[0] != mockCOTMessageID(consumerID, request.cotID) {
		return nil, errInvalid
	}
	if target == bodyMessageID && (len(request.events) == 0 || len(request.events) > 50) {
		return nil, errInvalid
	}
	return map[string]any{}, nil
}
