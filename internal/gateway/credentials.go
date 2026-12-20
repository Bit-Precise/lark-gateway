package gateway

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"
)

type credentialBucket struct {
	tokens float64
	at     time.Time
}
type credentialLimits struct {
	mu        sync.Mutex
	global    credentialBucket
	addresses map[string]credentialBucket
	swept     time.Time
}

func newCredentialLimits() *credentialLimits {
	return &credentialLimits{addresses: make(map[string]credentialBucket)}
}

func takeToken(bucket credentialBucket, now time.Time, rate, burst float64) (credentialBucket, bool) {
	if bucket.at.IsZero() {
		bucket.tokens = burst
	} else {
		bucket.tokens = min(burst, bucket.tokens+now.Sub(bucket.at).Seconds()*rate)
	}
	bucket.at = now
	if bucket.tokens < 1 {
		return bucket, false
	}
	bucket.tokens--
	return bucket, true
}

func (l *credentialLimits) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	var allowed bool
	l.global, allowed = takeToken(l.global, now, 200, 400)
	if !allowed {
		return false
	}
	if now.Sub(l.swept) > time.Minute {
		for key, bucket := range l.addresses {
			if now.Sub(bucket.at) > 2*time.Minute {
				delete(l.addresses, key)
			}
		}
		l.swept = now
	}
	bucket, exists := l.addresses[key]
	if !exists && len(l.addresses) >= 20000 {
		return false
	}
	l.addresses[key], allowed = takeToken(bucket, now, 20, 80)
	return allowed
}

func (s *Server) credentialLimit(w http.ResponseWriter, r *http.Request) bool {
	noCache(w)
	if s.limits.allow(s.clientIP(r)) {
		return true
	}
	w.Header().Set("Retry-After", "1")
	writeJSON(w, 429, map[string]any{"code": 99991400, "msg": "rate limit exceeded"})
	return false
}

func machineConsumer(ctx context.Context, q queryer, app, secret string) (consumerView, error) {
	return scanConsumer(q.QueryRowContext(ctx, "SELECT "+consumerColumns+consumerJoin+
		"WHERE a.app_id=$1 AND c.secret_hash=$2 AND c.status<>'deleted' AND a.status<>'deleted'", app, digest(secret)))
}

const tokenTTL = 2 * time.Hour

func (s *Server) tenantToken(w http.ResponseWriter, r *http.Request) {
	if !s.credentialLimit(w, r) {
		return
	}
	var in struct {
		AppID  string `json:"app_id"`
		Secret string `json:"app_secret"`
	}
	if err := decode(w, r, &in); err != nil || !appIDPattern.MatchString(in.AppID) || utf8.RuneCountInString(in.Secret) < 32 {
		writeJSON(w, 400, map[string]any{"code": 99991663, "msg": "invalid app credentials"})
		return
	}
	ctx := r.Context()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		writeError(w, r, err)
		return
	}
	defer tx.Rollback()
	c, err := machineConsumer(ctx, tx, in.AppID, in.Secret)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (c.Status != "enabled" || c.AppStatus != "enabled") {
		writeJSON(w, 200, map[string]any{"code": 99991663, "msg": "invalid app credentials"})
		return
	}
	if err != nil {
		writeError(w, r, err)
		return
	}
	token := "t-gw-" + newSecret()
	if _, err := tx.ExecContext(ctx, "INSERT INTO tenant_tokens(hash,consumer_id,version,expires) VALUES($1,$2,$3,$4)", digest(token), c.ID, c.Version, time.Now().Add(tokenTTL).Unix()); err != nil {
		writeError(w, r, err)
		return
	}
	if err := tx.Commit(); err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"code": 0, "msg": "ok", "tenant_access_token": token, "expire": int(tokenTTL.Seconds())})
}

func (s *Server) sdkEndpoint(w http.ResponseWriter, r *http.Request) {
	if !s.credentialLimit(w, r) {
		return
	}
	var in struct {
		AppID           string `json:"AppID"`
		Secret          string `json:"AppSecret"`
		ClientAssertion string `json:"ClientAssertion"`
	}
	if err := decode(w, r, &in); err != nil || !appIDPattern.MatchString(in.AppID) || utf8.RuneCountInString(in.Secret) < 32 || in.ClientAssertion != "" {
		writeJSON(w, 400, map[string]any{"code": 514, "msg": "invalid app credentials"})
		return
	}
	fail := func(code int, msg string) {
		writeJSON(w, 200, map[string]any{"code": code, "msg": msg, "data": map[string]any{}})
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	c, err := machineConsumer(r.Context(), s.db, in.AppID, in.Secret)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		fail(514, "authentication failed")
		return
	case err != nil:
		fail(1000040343, "upstream unavailable")
		return
	case c.Status != "enabled" || c.AppStatus != "enabled":
		fail(403, "disabled")
		return
	}
	ticket, ok := s.upstream.ticket(c)
	if !ok {
		fail(1000040343, "upstream unavailable")
		return
	}
	u := *s.config.PublicURL
	u.Scheme = "wss"
	if s.config.PublicURL.Scheme == "http" {
		u.Scheme = "ws"
	}
	u.Path = "/ws/v2"
	u.RawPath = ""
	q := u.Query()
	q.Set("ticket", ticket.token)
	q.Set("device_id", ticket.device)
	q.Set("service_id", strconv.FormatInt(int64(ticket.service), 10))
	u.RawQuery = q.Encode()
	writeJSON(w, 200, map[string]any{"code": 0, "msg": "ok", "data": map[string]any{"URL": u.String(), "ClientConfig": downstreamConfig}})
}
