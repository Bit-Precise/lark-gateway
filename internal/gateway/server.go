package gateway

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Bit-Precise/lark-gateway"
	"github.com/Bit-Precise/lark-gateway/internal/workqueue"
	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
)

const managementPrefix = "/lark-gateway"
const api = managementPrefix + "/api/v1"

type Server struct {
	config        Config
	db            *store
	client        *http.Client
	transport     *http.Transport
	upstream      *upstreams
	verify        func(*http.Request, bool) (identity, error)
	browserOIDC   *browserOIDC
	routes        *http.ServeMux
	limits        *credentialLimits
	chats         chatCache
	ctx           context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	eventAudit    chan eventAuditEntry
	chatRuleQueue *workqueue.Queue[chatRuleJob]
	reactionQueue *workqueue.Queue[reactionJob]
	chatRuleWake  chan struct{}
	eventRawBytes atomic.Int64
	policyMu      sync.Mutex // Serializes persisted consumer changes and runtime connection changes.
}

func New(ctx context.Context, c Config) (*Server, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableCompression = true
	transport.ResponseHeaderTimeout = 30 * time.Second
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	discover, cancel := context.WithTimeout(oidc.ClientContext(ctx, client), 15*time.Second)
	provider, err := oidc.NewProvider(discover, c.OIDCIssuer)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	s, err := newServer(ctx, c, client, transport)
	if err != nil {
		return nil, err
	}
	s.verify = oidcVerifier(provider, c, client)
	if c.OIDCClientID != "" {
		s.browserOIDC, err = newBrowserOIDC(provider, c, client)
		if err != nil {
			s.Close()
			return nil, err
		}
	}
	return s, nil
}

func newServer(parent context.Context, c Config, client *http.Client, transport *http.Transport) (*Server, error) {
	startup, cancelStartup := context.WithTimeout(parent, 15*time.Second)
	defer cancelStartup()
	db, err := openStore(startup, c.Database, c.EncryptionKey)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	s := &Server{config: c, db: db, client: client, transport: transport, ctx: ctx, cancel: cancel,
		routes: http.NewServeMux(), limits: newCredentialLimits(), chats: newChatCache()}
	s.eventAudit = make(chan eventAuditEntry, 8192)
	s.chatRuleWake = make(chan struct{}, 1)
	s.upstream = newUpstreams(s)
	s.chatRuleQueue = workqueue.New(ctx, 1, 256, s.persistChatRuleJob)
	s.reactionQueue = workqueue.New(ctx, reactionWorkers, reactionQueueSize, s.processReaction)
	if err := s.upstream.load(); err != nil {
		s.Close()
		return nil, err
	}
	s.routes.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	s.routes.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.db.PingContext(r.Context()); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	s.routes.HandleFunc("POST /callback/ws/endpoint", s.sdkEndpoint)
	s.routes.HandleFunc("GET /ws/v2", s.acceptWebSocket)
	s.routes.HandleFunc("POST /open-apis/auth/v3/tenant_access_token/internal", s.tenantToken)
	s.routes.HandleFunc("/callback/ws/endpoint", methodNotAllowed)
	s.routes.HandleFunc("/ws/v2", methodNotAllowed)
	s.routes.HandleFunc("/open-apis/auth/v3/tenant_access_token/internal", methodNotAllowed)
	s.routes.HandleFunc("GET "+browserLoginPath, s.startBrowserLogin)
	s.routes.HandleFunc("GET "+browserCallbackPath, s.finishBrowserLogin)
	s.routes.HandleFunc("POST "+browserLogoutPath, s.logoutBrowser)
	s.routes.HandleFunc("GET "+browserLogoutPath, methodNotAllowed)
	s.routes.HandleFunc("GET "+managementPrefix+"/spec/{view}", s.spec)
	s.routes.HandleFunc("GET "+managementPrefix+"/", s.frontend)
	s.routes.HandleFunc("GET "+managementPrefix+"/api/", func(w http.ResponseWriter, r *http.Request) { writeError(w, r, errNotFound) })
	s.routes.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, managementPrefix+"/", http.StatusTemporaryRedirect)
	})
	s.management()
	slog.Info("loaded Feishu OpenAPI permissions", "version", permissionSetVersion, "routes", openAPIRouteCount, "event_types", supportedEventTypeCount)
	s.wg.Go(s.writeEventAudit)
	s.wg.Go(s.runChatRules)
	s.wg.Go(s.maintenance)
	return s, nil
}

func methodNotAllowed(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, problem(405, "method_not_allowed", "unsupported method"))
}

func (s *Server) Close() error {
	s.cancel()
	s.policyMu.Lock()
	s.policyMu.Unlock()
	s.upstream.close()
	s.reactionQueue.Close()
	s.chatRuleQueue.Close()
	close(s.eventAudit)
	s.wg.Wait()
	s.transport.CloseIdleConnections()
	return s.db.Close()
}

type requestKey struct{}

const gatewayIDHeader = "X-Lark-Gateway-Id"

func gatewayID(r *http.Request) string { return r.Context().Value(requestKey{}).(string) }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := newID()
	w.Header().Set(gatewayIDHeader, id)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	r = r.WithContext(context.WithValue(r.Context(), requestKey{}, id))
	if strings.HasPrefix(r.URL.Path, "/open-apis/") {
		if r.URL.Path == "/open-apis/auth/v3/tenant_access_token/internal" && r.URL.RawPath == "" {
			s.routes.ServeHTTP(w, r)
		} else {
			s.proxy(w, r)
		}
		return
	}
	s.routes.ServeHTTP(w, r)
}

func (s *Server) spec(w http.ResponseWriter, r *http.Request) {
	files := map[string]string{"openapi.yaml": "openapi.yaml", "openapi.user.yaml": "docs/openapi.user.yaml", "openapi.admin.yaml": "docs/openapi.admin.yaml"}
	name, ok := files[r.PathValue("view")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	body, err := larkgateway.Specifications.ReadFile(name)
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Write(body)
}

func (s *Server) frontend(w http.ResponseWriter, r *http.Request) {
	// os.OpenRoot limits file serving to the web build directory, including symlinks.
	root, err := os.OpenRoot(s.config.WebDir)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer root.Close()
	name := strings.TrimPrefix(r.URL.Path, managementPrefix+"/")
	if name == "" || !strings.Contains(path.Base(name), ".") {
		w.Header().Set("Cache-Control", "no-cache")
		name = "index.html"
	}
	http.ServeFileFS(w, r, root.FS(), name)
}

type apiError struct {
	status        int
	code, message string
}

func (e *apiError) Error() string                        { return e.message }
func problem(status int, code, message string) *apiError { return &apiError{status, code, message} }

var (
	errInvalid           = problem(400, "invalid_request", "invalid request")
	errUnauthenticated   = problem(401, "unauthenticated", "invalid or missing credentials")
	errForbidden         = problem(403, "forbidden", "permission denied")
	errInsufficientScope = problem(403, "insufficient_scope", "the access token requires the openid scope")
	errNotFound          = problem(404, "not_found", "resource not found")
	errUnavailable       = problem(503, "unavailable", "service temporarily unavailable")
	errUplink            = problem(409, "uplink_consumer_conflict", "this application already has a consumer allowed to respond")
)

func writeJSON(w http.ResponseWriter, status int, data any) {
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	var e *apiError
	switch {
	case errors.As(err, &e):
	case errors.Is(err, sql.ErrNoRows):
		e = errNotFound
	default:
		slog.Error("gateway request failed", "id", gatewayID(r), "error_type", fmt.Sprintf("%T", err))
		e = errUnavailable
	}
	if e == errInsufficientScope {
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope", scope="openid"`)
	}
	writeJSON(w, e.status, map[string]any{"error": map[string]string{"code": e.code, "message": e.message, "id": gatewayID(r)}})
}

func decode(w http.ResponseWriter, r *http.Request, out any) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errInvalid
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	d := json.NewDecoder(r.Body)
	var raw json.RawMessage
	if err := d.Decode(&raw); err != nil || len(raw) == 0 || raw[0] != '{' {
		return errInvalid
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errInvalid
	}
	// encoding/json also matches names case-insensitively. The request schemas
	// use the exact JSON tags, including the fields of embedded consumer changes.
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return errInvalid
	}
	for _, field := range reflect.VisibleFields(reflect.TypeOf(out).Elem()) {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name != "" && name != "-" && field.IsExported() {
			if bytes.Equal(object[name], []byte("null")) && field.Tag.Get("nullable") != "true" {
				return errInvalid
			}
			delete(object, name)
		}
	}
	if len(object) != 0 {
		return errInvalid
	}
	fields := json.NewDecoder(bytes.NewReader(raw))
	fields.DisallowUnknownFields()
	if err := fields.Decode(out); err != nil {
		return errInvalid
	}
	return nil
}

// optional distinguishes an absent PATCH field from explicit null.
type optional[T any] struct {
	Set   bool
	Value T
}

func (o *optional[T]) UnmarshalJSON(b []byte) error {
	o.Set = true
	return json.Unmarshal(b, &o.Value)
}

var (
	appIDPattern  = regexp.MustCompile(`^cli_[0-9a-f]{16}$`)
	eventPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)
	methodPattern = regexp.MustCompile(`^[A-Z]+$`)
)

func validUUID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id.String() == strings.ToLower(s)
}

func pageParams(r *http.Request) (pagination, error) {
	p := pagination{1, 50}
	for _, field := range []struct {
		key  string
		dest *int
	}{{"page", &p.Page}, {"page_size", &p.Size}} {
		if values, ok := r.URL.Query()[field.key]; ok {
			if len(values) != 1 {
				return p, errInvalid
			}
			number, err := strconv.Atoi(values[0])
			if err != nil || number < 1 {
				return p, errInvalid
			}
			*field.dest = number
		}
	}
	if p.Size > 100 {
		return p, errInvalid
	}
	return p, nil
}

func noCache(w http.ResponseWriter) { w.Header().Set("Cache-Control", "no-store") }

func bearer(r *http.Request) string {
	kind, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(kind, "Bearer") || strings.ContainsAny(token, " \t\r\n") {
		return ""
	}
	return token
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return "0.0.0.0"
	}
	peer = peer.WithZone("").Unmap()
	if !s.trusted(peer) {
		return peer.String()
	}
	chain := []netip.Addr{}
	values := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if values == "" {
		for field := range strings.SplitSeq(strings.Join(r.Header.Values("Forwarded"), ","), ",") {
			var found string
			for value := range strings.SplitSeq(field, ";") {
				key, candidate, ok := strings.Cut(strings.TrimSpace(value), "=")
				if ok && strings.EqualFold(key, "for") {
					found = strings.Trim(candidate, "\"")
					break
				}
			}
			if found == "" {
				return peer.String()
			}
			if value, err := netip.ParseAddrPort(found); err == nil {
				found = value.Addr().String()
			}
			ip, err := netip.ParseAddr(strings.Trim(found, "[]"))
			if err != nil || ip.Zone() != "" {
				return peer.String()
			}
			chain = append(chain, ip.Unmap())
		}
	} else {
		for field := range strings.SplitSeq(values, ",") {
			ip, err := netip.ParseAddr(strings.TrimSpace(field))
			if err != nil || ip.Zone() != "" {
				return peer.String()
			}
			chain = append(chain, ip.Unmap())
		}
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if !s.trusted(chain[i]) {
			return chain[i].String()
		}
	}
	return peer.String()
}

func (s *Server) trusted(ip netip.Addr) bool {
	for _, prefix := range s.config.TrustedProxies {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func userAgent(r *http.Request) *string {
	if values := r.Header.Values("User-Agent"); len(values) > 0 {
		return &values[0]
	}
	return nil
}
