package gateway

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	larkcore "github.com/larksuite/oapi-sdk-go/v3/core"
)

var openAPIPathPattern = regexp.MustCompile(`^/open-apis/[A-Za-z0-9_./@+:=~-]+$`)

func canonicalPath(r *http.Request) (string, error) {
	p := r.URL.Path
	if !strings.HasPrefix(p, "/open-apis/") {
		return "", nil
	}
	if !openAPIPathPattern.MatchString(p) || r.URL.RawPath != "" {
		// Values containing encoded separators or double escapes can match a
		// different upstream route. Keep a single canonical representation.
		return "", errInvalid
	}
	clean := path.Clean(p)
	if clean != strings.TrimSuffix(p, "/") {
		return "", errInvalid
	}
	return p, nil
}

func (s *Server) proxy(w http.ResponseWriter, r *http.Request) {
	started := time.Now().UTC()
	ctx := r.Context()
	token := bearer(r)
	if !strings.HasPrefix(token, "t-gw-") || len(token) != 48 {
		writeError(w, r, errUnauthenticated)
		return
	}
	var consumerID string
	var expiry int64
	var version int
	tokenHash := digest(token)
	err := s.db.QueryRowContext(ctx, "SELECT consumer_id,version,expires FROM tenant_tokens WHERE hash=$1", tokenHash).Scan(&consumerID, &version, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, r, errUnauthenticated)
		return
	}
	if err != nil {
		writeError(w, r, errUnavailable)
		return
	}
	consumer, err := scanConsumer(s.db.QueryRowContext(ctx, "SELECT "+consumerColumns+consumerJoin+"WHERE c.id=$1", consumerID))
	if err != nil {
		writeError(w, r, errUnavailable)
		return
	}
	app, err := lookupApp(ctx, s.db, consumer.AppID)
	if err != nil {
		writeError(w, r, errUnavailable)
		return
	}
	if expiry <= time.Now().Unix() || consumer.Version != version || consumer.Status != "enabled" || app.Status != "enabled" {
		writeError(w, r, errUnauthenticated)
		return
	}

	id := gatewayID(r)
	record := map[string]any{
		"id": id, "started_at": started, "app_id": app.AppID, "consumer_id": consumer.ID,
		"client_ip": s.clientIP(r), "user_agent": userAgent(r), "method": r.Method, "status": "pending",
	}
	status := 0
	upstreamStatus := 0
	result := "unknown"
	var reason string
	inserted := false
	defer func() {
		record["status"] = result
		if status != 0 {
			record["http_status"] = status
		}
		if upstreamStatus != 0 {
			record["upstream_http_status"] = upstreamStatus
		}
		if reason != "" {
			record["reason_code"] = reason
		}
		record["duration"] = time.Since(started).Milliseconds()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var err error
		if inserted {
			_, err = s.db.ExecContext(ctx, "UPDATE request_audit SET data=$1 WHERE id=$2", jsonText(record), id)
		} else {
			_, err = s.db.ExecContext(ctx, "INSERT INTO request_audit(id,ts,app_uuid,consumer_id,data) VALUES($1,$2,$3,$4,$5)", id, started.UnixNano(), app.ID, consumer.ID, jsonText(record))
		}
		if err != nil {
			slog.Error("write request audit", "id", id)
		}
	}()
	respondError := func(err *apiError, outcome, reasonCode string) {
		status, result, reason = err.status, outcome, reasonCode
		writeError(w, r, err)
	}
	checkPolicy := func(checkWriteMode bool) bool {
		var current bool
		// A request evaluated with an older allowlist is still safe after a pure addition.
		err := s.db.QueryRowContext(ctx, `SELECT EXISTS(
 SELECT 1 FROM tenant_tokens t JOIN consumers c ON c.id=t.consumer_id JOIN apps a ON a.id=c.app_uuid
 WHERE t.hash=$1 AND t.expires>$2 AND t.version=c.version AND c.status='enabled' AND a.status='enabled'
   AND a.credential_version=$3 AND c.scopes=$4 AND (NOT $6 OR c.mock_writes=$7)
   AND CASE WHEN c.allowed_chat_ids=$5 THEN true
            WHEN c.allowed_chat_ids='null' OR $5='null' THEN false
            ELSE c.allowed_chat_ids::jsonb @> $5::jsonb END)`,
			tokenHash, time.Now().Unix(), app.Version, jsonText(consumer.Scopes), jsonText(consumer.AllowedChats), checkWriteMode, consumer.MockWrites).Scan(&current)
		if err != nil {
			respondError(errUnavailable, "failed", "gateway_error")
			return false
		}
		if !current {
			respondError(errForbidden, "rejected", "policy_changed")
		}
		return current
	}
	p, err := canonicalPath(r)
	if err != nil || p == "" {
		respondError(errInvalid, "rejected", "ambiguous_path")
		return
	}
	route := openAPIRule(r.Method, p)
	if route != nil {
		record["path_template"] = route.template
	}
	// Credential endpoints belong to the gateway, even when the Feishu
	// catalog has no entry for a particular method or version.
	if strings.HasPrefix(p, "/open-apis/auth/") ||
		strings.HasPrefix(p, "/open-apis/authen/") ||
		strings.HasPrefix(p, "/open-apis/jssdk/") {
		respondError(errForbidden, "rejected", "route_denied")
		return
	}
	if route != nil && route.excluded != "" {
		respondError(errForbidden, "rejected", "route_denied")
		return
	}
	cotWrite := isCOTWrite(route)
	mockableWrite := cotWrite || isMockableMessageWrite(r.Method, route)
	if mockableWrite && consumer.MockWrites {
		data, err := mockWrite(r, p, route, consumer, started)
		if err != nil {
			respondError(err, "rejected", err.code)
			return
		}
		if !checkPolicy(true) {
			return
		}
		noCache(w)
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
		status, result = http.StatusOK, "mocked"
		msg := "success"
		if r.Method == http.MethodPatch {
			msg = "ok"
		}
		writeJSON(w, status, map[string]any{"code": 0, "msg": msg, "data": data})
		return
	}
	if strings.HasPrefix(p, messageListPath+"/") && strings.HasPrefix(extractSegment(p, 5), mockMessageIDPrefix) {
		respondError(errInvalid, "rejected", "mock_message_id")
		return
	}
	if route != nil && !route.allows(consumer.Scopes, p, app.AppID) {
		respondError(errForbidden, "rejected", "scope_denied")
		return
	}
	var chatPlan chatAccessPlan
	var denied *apiError
	if cotWrite {
		request, failure := readCOTWrite(r, p, route.chatTarget)
		if failure == nil && request.usesMockID() {
			respondError(errInvalid, "rejected", "mock_message_id")
			return
		}
		chatPlan, denied = request.plan, failure
	} else if consumer.AllowedChats != nil {
		chatPlan, denied = classifyChatAccess(r, p, route, consumer)
	}
	if denied != nil {
		noCache(w)
		respondError(denied, "rejected", denied.code)
		return
	}
	if consumer.AllowedChats != nil {
		if chatPlan.mode != chatAccessBypass {
			noCache(w)
		}
		if chatPlan.chatID != "" {
			record["chat_id"] = chatPlan.chatID
		}
	}
	if route != nil {
		if denied := route.checkRequestFields(r, consumer.Scopes); denied != nil {
			reason := denied.code
			if denied == errForbidden {
				reason = "field_scope_denied"
			}
			respondError(denied, "rejected", reason)
			return
		}
	}
	// Feishu's application model can contain the shared upstream app secret.
	// Protect that credential on the application detail endpoint.
	applicationDetails := route != nil && r.Method == http.MethodGet &&
		route.template == "/open-apis/application/v6/applications/{app_id}"
	upstreamToken, err := s.upstream.accessToken(ctx, app)
	if err != nil {
		respondError(errUnavailable, "failed", "upstream_token")
		return
	}
	if route != nil && !hasFieldScopes(route.fields, consumer.Scopes) {
		granted, err := s.upstream.grantedScopes(ctx, app, upstreamToken)
		if err != nil || exposesDeniedFields(route.fields, granted, consumer.Scopes) {
			respondError(errForbidden, "rejected", "field_scope_denied")
			return
		}
	}
	// Recheck the binding and policy after a potentially slow upstream token fetch.
	if !checkPolicy(false) {
		return
	}
	if consumer.AllowedChats != nil && chatPlan.mode == chatAccessForward {
		verifiedChat, denied := s.verifyChatForwardPlan(ctx, app, chatPlan, consumer, upstreamToken)
		if denied != nil {
			if denied == errUnavailable {
				respondError(denied, "failed", "upstream_chat_read")
			} else {
				respondError(denied, "rejected", denied.code)
			}
			return
		}
		if verifiedChat != "" {
			record["chat_id"] = verifiedChat
		} else {
			delete(record, "chat_id")
		}
		if !checkPolicy(false) {
			return
		}
	}
	if _, err := s.db.ExecContext(ctx, "INSERT INTO request_audit(id,ts,app_uuid,consumer_id,data) VALUES($1,$2,$3,$4,$5)", id, started.UnixNano(), app.ID, consumer.ID, jsonText(record)); err != nil {
		respondError(errUnavailable, "failed", "audit_unavailable")
		return
	}
	inserted = true
	if consumer.AllowedChats != nil && chatPlan.mode == chatAccessInterceptRead {
		verified, denied := s.executeChatRead(ctx, app, chatPlan.read, consumer, upstreamToken)
		upstreamStatus = verified.upstreamStatus
		if verified.requestID != "" {
			record["request_id"] = verified.requestID
		}
		if denied != nil {
			if denied == errUnavailable {
				respondError(denied, "failed", "upstream_chat_read")
			} else {
				respondError(denied, "rejected", denied.code)
			}
			return
		}
		body, err := json.Marshal(verified.body)
		if err != nil {
			respondError(errUnavailable, "failed", "upstream_chat_read")
			return
		}
		s.policyMu.Lock()
		if !checkPolicy(false) {
			s.policyMu.Unlock()
			return
		}
		if verified.chatID != "" {
			record["chat_id"] = verified.chatID
		} else {
			delete(record, "chat_id")
		}
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		status, result = http.StatusOK, "completed"
		w.WriteHeader(status)
		s.policyMu.Unlock()
		if _, err := w.Write(body); err != nil {
			result, reason = "failed", "stream_interrupted"
		}
		return
	}
	target := *s.config.FeishuURL
	target.Path = r.URL.Path
	target.RawPath = r.URL.RawPath
	target.RawQuery = r.URL.RawQuery
	target.ForceQuery = r.URL.ForceQuery
	up := r.Clone(r.Context())
	up.URL = &target
	up.Host = target.Host
	up.RequestURI = ""
	up.Header = r.Header.Clone()
	stripHopHeaders(up.Header)
	for _, header := range []string{"Cookie", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", larkcore.HttpHeaderKeyRequestId, larkcore.HttpHeaderKeyLogId, gatewayIDHeader, "Proxy-Authorization"} {
		up.Header.Del(header)
	}
	up.Header.Set("Authorization", "Bearer "+upstreamToken)
	if applicationDetails {
		up.Header.Set("Accept-Encoding", "identity")
		up.Header.Del("Range")
	}
	if _, ok := up.Header["User-Agent"]; !ok {
		up.Header["User-Agent"] = nil
	}
	if mockableWrite && !checkPolicy(true) {
		return
	}
	response, err := s.transport.RoundTrip(up)
	if err != nil {
		respondError(errUnavailable, "failed", "upstream_transport")
		return
	}
	defer response.Body.Close()
	upstreamStatus = response.StatusCode
	if upstreamID := (larkcore.ApiResp{Header: response.Header}).RequestId(); upstreamID != "" {
		record["request_id"] = upstreamID
	}
	var body io.Reader = response.Body
	if applicationDetails && upstreamStatus >= 200 && upstreamStatus < 300 && upstreamStatus != http.StatusNoContent {
		body, err = applicationDetailsBody(response)
		if err != nil {
			respondError(errUnavailable, "failed", "upstream_application_details")
			return
		}
	}
	s.policyMu.Lock()
	if !checkPolicy(false) {
		s.policyMu.Unlock()
		return
	}
	stripHopHeaders(response.Header)
	for k, values := range response.Header {
		if strings.EqualFold(k, gatewayIDHeader) || strings.EqualFold(k, "Set-Cookie") {
			continue
		}
		for _, v := range values {
			w.Header().Add(k, v)
		}
	}
	w.Header().Add("Content-Security-Policy", "sandbox; default-src 'none'")
	status = response.StatusCode
	w.WriteHeader(status)
	s.policyMu.Unlock()
	if _, err := io.Copy(w, body); err != nil {
		result, reason = "failed", "stream_interrupted"
	} else {
		result = "completed"
	}
}

// The application model can contain credential fields, so the proxy
// only exposes its metadata. Business responses use the streaming path above.
func applicationDetailsBody(response *http.Response) (io.Reader, error) {
	if encoding := response.Header.Get("Content-Encoding"); !amongst(encoding, "", "identity") {
		return nil, errUnavailable
	}
	const limit = 2 << 20
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(body) > limit {
		return nil, errUnavailable
	}
	var result map[string]json.RawMessage
	if decodeJSON(body, &result) != nil || result == nil {
		return nil, errUnavailable
	}
	var data map[string]json.RawMessage
	if raw := result["data"]; raw != nil && json.Unmarshal(raw, &data) != nil {
		return nil, errUnavailable
	}
	var app map[string]json.RawMessage
	if raw := data["app"]; raw != nil && json.Unmarshal(raw, &app) != nil {
		return nil, errUnavailable
	}
	scrubbed := false
	for key := range app {
		switch strings.ToLower(key) {
		case "secret", "app_secret", "encryption":
			delete(app, key)
			scrubbed = true
		}
	}
	if !scrubbed {
		return bytes.NewReader(body), nil
	}
	data["app"], _ = json.Marshal(app)
	result["data"], _ = json.Marshal(data)
	body, err = json.Marshal(result)
	for _, header := range []string{"Content-Length", "Content-Md5", "Content-Digest", "Digest", "ETag"} {
		response.Header.Del(header)
	}
	return bytes.NewReader(body), err
}

func stripHopHeaders(header http.Header) {
	for _, connection := range header.Values("Connection") {
		for token := range strings.SplitSeq(connection, ",") {
			header.Del(strings.TrimSpace(token))
		}
	}
	for _, field := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		header.Del(field)
	}
}

func (s *Server) feishuJSON(ctx context.Context, method, path string, query url.Values, token string, body, output any) error {
	u := *s.config.FeishuURL
	u.Path = path
	u.RawQuery = query.Encode()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewBufferString(jsonText(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if path == "/callback/ws/endpoint" {
		req.Header.Set("locale", "zh")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return errUnavailable
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(output)
}
