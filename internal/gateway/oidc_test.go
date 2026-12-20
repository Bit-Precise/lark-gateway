package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestOIDCAccessTokenAudienceAndProfile(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var issuer string
	var userInfo atomic.Value
	userInfo.Store(map[string]string{"sub": "admin", "picture": "https://example.com/avatar.png", "email": "lin@example.com"})
	oidc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, 200, map[string]any{"issuer": issuer, "jwks_uri": issuer + "/jwks", "userinfo_endpoint": issuer + "/userinfo", "id_token_signing_alg_values_supported": []string{"EdDSA"}})
		case "/jwks":
			writeJSON(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: "key", Algorithm: "EdDSA", Use: "sig"}}})
		case "/userinfo":
			writeJSON(w, 200, userInfo.Load())
		default:
			http.NotFound(w, r)
		}
	}))
	defer oidc.Close()
	issuer = oidc.URL
	origin, _ := url.Parse(issuer)
	s, err := New(context.Background(), Config{Database: testDatabase(t), EncryptionKey: make([]byte, 32),
		OIDCIssuer: issuer, OIDCAudience: "gateway", PublicURL: origin, FeishuURL: origin, Admins: []AdminIdentity{{issuer, "admin"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	token := func(audience, typ string, expires time.Time, scopes map[string]any) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: private}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", "key"))
		if err != nil {
			t.Fatal(err)
		}
		claims := map[string]any{"iss": issuer, "sub": "admin", "aud": audience, "exp": expires.Unix(), "iat": time.Now().Unix()}
		for key, value := range scopes {
			claims[key] = value
		}
		signed, err := signer.Sign([]byte(jsonText(claims)))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := signed.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	request := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", api+"/me", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	expires := time.Now().Add(time.Hour)
	openid := map[string]any{"scope": "openid profile"}
	access := token("gateway", "at+jwt", expires, openid)
	for _, bad := range []string{token("wrong", "at+jwt", expires, openid), token("gateway", "JWT", expires, openid), token("gateway", "at+jwt", time.Now().Add(-time.Hour), openid)} {
		if status := request(bad).Code; status != 401 {
			t.Fatalf("invalid token status %d", status)
		}
	}
	for _, scopes := range []map[string]any{nil, {"scope": "profile"}, {"scope": "openid_extra"}, {"scp": []string{"email"}}} {
		got := request(token("gateway", "at+jwt", expires, scopes))
		if got.Code != 403 || !strings.Contains(got.Header().Get("WWW-Authenticate"), `scope="openid"`) {
			t.Fatal("token without openid did not receive an insufficient_scope challenge", got.Code)
		}
	}
	for _, scp := range []any{[]string{"openid", "email"}, "email openid"} {
		if got := request(token("gateway", "at+jwt", expires, map[string]any{"scp": scp})); got.Code != 200 {
			t.Fatal("an access token with openid in scp was rejected", got.Code)
		}
	}
	first := request(access)
	var u user
	if first.Code != 200 || json.Unmarshal(first.Body.Bytes(), &u) != nil || !u.Admin || u.Email != "lin@example.com" || u.Nickname != "" {
		t.Fatal(first.Code, first.Body.String())
	}
	for _, example := range []struct {
		nickname, name, username, want string
	}{
		{name: "小林", want: "小林"},
		{nickname: "昵称", name: "姓名", username: "username", want: "昵称"},
		{nickname: " ", name: "姓名", username: "username", want: "姓名"},
		{username: "username", want: "username"},
	} {
		userInfo.Store(map[string]string{"sub": "admin", "nickname": example.nickname, "name": example.name, "preferred_username": example.username})
		next := request(access)
		var refreshed user
		if next.Code != 200 || json.Unmarshal(next.Body.Bytes(), &refreshed) != nil || refreshed.ID != u.ID || refreshed.Nickname != example.want {
			t.Fatalf("expected refreshed nickname %q: %d %s", example.want, next.Code, next.Body)
		}
	}
	userInfo.Store(map[string]string{"sub": "someone-else", "name": "wrong user"})
	if status := request(access).Code; status != 401 {
		t.Fatalf("mismatched subject status %d", status)
	}
}

func TestOIDCClientBindingAndCodeExchange(t *testing.T) {
	const clientID = "lark-gateway"
	const audience = "https://gateway.example.org"
	const redirect = audience + "/lark-gateway/auth/login/callback"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var issuer string
	var exchanges atomic.Int32
	var authorization atomic.Value
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, 200, map[string]any{
				"issuer": issuer, "jwks_uri": issuer + "/jwks", "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "userinfo_endpoint": issuer + "/userinfo",
				"end_session_endpoint":                  issuer + "/logout",
				"id_token_signing_alg_values_supported": []string{"EdDSA"},
			})
		case "/jwks":
			writeJSON(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: "access", Algorithm: "EdDSA"}}})
		case "/token":
			exchanges.Add(1)
			if err := r.ParseForm(); err != nil {
				t.Error("invalid token exchange form")
				w.WriteHeader(400)
				return
			}
			request := authorization.Load().(url.Values)
			challenge := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if r.Form.Get("client_id") != clientID || r.Form.Get("redirect_uri") != redirect ||
				r.Form.Get("client_secret") != "" || r.Form.Get("grant_type") != "authorization_code" ||
				request.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) {
				t.Error("unexpected authorization code exchange")
				w.WriteHeader(400)
				return
			}
			nonce := request.Get("nonce")
			if r.Form.Get("code") == "wrong-nonce" {
				nonce = "wrong"
			}
			writeJSON(w, 200, map[string]any{
				"access_token": signedBrowserToken(t, private, issuer, audience, clientID, "token-id", ""),
				"id_token":     signedBrowserToken(t, private, issuer, clientID, clientID, "", nonce),
				"token_type":   "Bearer", "expires_in": 3600,
			})
		case "/userinfo":
			writeJSON(w, 200, map[string]string{"sub": "admin", "nickname": "浏览器用户"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	issuer = idp.URL
	origin, _ := url.Parse(audience)
	upstream, _ := url.Parse(issuer)
	s, err := New(t.Context(), Config{
		Database: testDatabase(t), EncryptionKey: make([]byte, 32),
		OIDCIssuer: issuer, OIDCAudience: audience, OIDCClientID: clientID, OIDCAudienceParameter: "audience", OIDCRequireClientID: true,
		PublicURL: origin, FeishuURL: upstream, Admins: []AdminIdentity{{issuer, "admin"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	run := func(method, path, origin, bearer, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	browser := func(method, path, origin, marker string, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Lark-Gateway-Request", marker)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	returnTo := "/lark-gateway/apps/" + testApp + "/events?page=2"
	begin := func(target string) (string, *http.Cookie) {
		t.Helper()
		res := browser("GET", "/lark-gateway/auth/login?return_to="+url.QueryEscape(target), "", "", nil)
		location, err := url.Parse(res.Header().Get("Location"))
		if err != nil || res.Code != http.StatusFound || res.Header().Get("Cache-Control") != "no-store" ||
			location.Scheme+"://"+location.Host+location.Path != issuer+"/authorize" {
			t.Fatal("login did not redirect to configured IdP", res.Code, err)
		}
		query := location.Query()
		if query.Get("client_id") != clientID || query.Get("redirect_uri") != redirect ||
			query.Get("audience") != audience || query.Get("response_type") != "code" ||
			query.Get("scope") != "openid profile email" || query.Get("code_challenge_method") != "S256" ||
			query.Get("code_challenge") == "" || query.Get("nonce") == "" || query.Get("state") == "" {
			t.Fatal("missing authorization request parameters")
		}
		authorization.Store(query)
		cookies := res.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != browserStateCookie || !cookies[0].HttpOnly ||
			!cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/lark-gateway/auth/login/callback" {
			t.Fatal("login requires a protected state cookie")
		}
		return query.Get("state"), cookies[0]
	}
	state, stateCookie := begin(returnTo)
	callback := func(code, state string, cookie *http.Cookie) *httptest.ResponseRecorder {
		return browser("GET", "/lark-gateway/auth/login/callback?code="+url.QueryEscape(code)+"&state="+url.QueryEscape(state), "", "", cookie)
	}
	if got := callback("sample-code", state, nil); got.Code != 400 || exchanges.Load() != 0 {
		t.Fatal("callback without its state cookie reached the IdP", got.Code)
	}
	if got := callback("sample-code", "wrong", stateCookie); got.Code != 400 || exchanges.Load() != 0 {
		t.Fatal("callback with a mismatched state reached the IdP", got.Code)
	}
	if got := browser("HEAD", "/lark-gateway/auth/login/callback?code=sample-code&state="+url.QueryEscape(state), "", "", stateCookie); got.Code != 405 || exchanges.Load() != 0 {
		t.Fatal("HEAD callback reached the IdP", got.Code)
	}
	if got := callback("wrong-nonce", state, stateCookie); got.Code != http.StatusFound || got.Header().Get("Location") != "/lark-gateway/?login=failed" ||
		len(got.Result().Cookies()) != 1 {
		t.Fatal("invalid IdP nonce created a session", got.Code)
	}
	state, stateCookie = begin(returnTo)
	loggedIn := callback("sample-code", state, stateCookie)
	if loggedIn.Code != http.StatusFound || loggedIn.Header().Get("Location") != returnTo {
		t.Fatal("login did not return to the original console page", loggedIn.Code, loggedIn.Header().Get("Location"))
	}
	cookies := loggedIn.Result().Cookies()
	if len(cookies) != 2 || cookies[0].Name != browserStateCookie || cookies[0].MaxAge >= 0 ||
		cookies[0].Path != "/lark-gateway/auth/login/callback" ||
		cookies[1].Name != browserAccessCookie || len(cookies[1].Value) != 43 || !cookies[1].HttpOnly || !cookies[1].Secure {
		t.Fatal("login did not establish an opaque HttpOnly session")
	}
	session := cookies[1]
	me := browser("GET", api+"/me", "", "", session)
	if me.Code != 200 || !strings.Contains(me.Body.String(), `"nickname":"浏览器用户"`) || !strings.Contains(me.Body.String(), `"is_global_admin":true`) {
		t.Fatal("browser session did not preserve OIDC profile and RBAC", me.Code, me.Body)
	}
	if got := browser("POST", api+"/admin/apps", "https://elsewhere.example", "console", session); got.Code != 403 {
		t.Fatal("cross-origin cookie write reached the management operation", got.Code)
	}
	if got := browser("POST", api+"/admin/apps", audience, "", session); got.Code != 403 {
		t.Fatal("cookie write without its request header reached the management operation", got.Code)
	}
	if got := browser("POST", api+"/admin/apps", audience, "console", session); got.Code != 400 {
		t.Fatal("same-origin console write did not reach the management operation", got.Code)
	}
	if got := browser("POST", "/lark-gateway/auth/logout", "https://elsewhere.example", "", session); got.Code != 403 {
		t.Fatal("cross-origin logout was accepted", got.Code)
	}
	if got := browser("POST", "/lark-gateway/auth/logout", "", "", session); got.Code != 403 {
		t.Fatal("logout without Origin was accepted", got.Code)
	}
	got := browser("POST", "/lark-gateway/auth/logout", audience, "", session)
	logoutCookies := got.Result().Cookies()
	if got.Code != http.StatusSeeOther || len(logoutCookies) != 1 || logoutCookies[0].MaxAge >= 0 ||
		logoutCookies[0].Name != browserAccessCookie || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("logout did not expire the session cookie and redirect", got.Code)
	}
	target, err := url.Parse(got.Header().Get("Location"))
	if err != nil || target.Scheme+"://"+target.Host+target.Path != issuer+"/logout" {
		t.Fatal("logout did not use the configured IdP endpoint")
	}
	query := target.Query()
	logoutHint, err := s.browserOIDC.idVerifier.Verify(t.Context(), query.Get("id_token_hint"))
	if err != nil || logoutHint.Subject != "admin" || logoutHint.Nonce != authorization.Load().(url.Values).Get("nonce") ||
		query.Get("client_id") != clientID || query.Get("post_logout_redirect_uri") != audience+"/lark-gateway/" || query.Has("access_token") {
		t.Fatal("logout did not provide the session ID token and same-origin return address")
	}
	if got := browser("GET", api+"/me", "", "", session); got.Code != 401 {
		t.Fatal("revoked browser session still works", got.Code)
	}
	if got := browser("POST", "/lark-gateway/auth/logout", audience, "", session); got.Code != http.StatusSeeOther || got.Header().Get("Location") != "/lark-gateway/" {
		t.Fatal("logout without an active session should return to the console", got.Code)
	}
	legacy := &http.Cookie{Name: browserAccessCookie, Value: newSecret()}
	legacyAccess := signedBrowserToken(t, private, issuer, audience, clientID, "legacy-token-id", "")
	if _, err := s.db.ExecContext(t.Context(), "INSERT INTO browser_sessions(hash,encrypted_token,expires) VALUES($1,$2,$3)",
		digest(legacy.Value), s.db.seal(legacy.Value, legacyAccess), time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if got := browser("GET", api+"/me", "", "", legacy); got.Code != 200 {
		t.Fatal("previous browser session format was rejected", got.Code)
	}
	legacyLogout := browser("POST", "/lark-gateway/auth/logout", audience, "", legacy)
	legacyTarget, err := url.Parse(legacyLogout.Header().Get("Location"))
	if err != nil || legacyLogout.Code != http.StatusSeeOther || legacyTarget.Scheme+"://"+legacyTarget.Host+legacyTarget.Path != issuer+"/logout" ||
		legacyTarget.Query().Get("client_id") != clientID || legacyTarget.Query().Has("post_logout_redirect_uri") || legacyTarget.Query().Has("id_token_hint") {
		t.Fatal("previous browser session did not use the IdP's default logout return", legacyLogout.Code)
	}
	state, stateCookie = begin("//elsewhere.example/lark-gateway/apps")
	if got := callback("sample-code", state, stateCookie); got.Code != http.StatusFound || got.Header().Get("Location") != "/lark-gateway/apps" {
		t.Fatal("login allowed an external return URL", got.Code, got.Header().Get("Location"))
	}
	sign := func(aud, client, jti, nonce string) string {
		return signedBrowserToken(t, private, issuer, aud, client, jti, nonce)
	}
	valid := run("GET", api+"/me", "", sign(audience, clientID, "token-id", ""), "")
	if valid.Code != 200 || !strings.Contains(valid.Body.String(), `"is_global_admin":true`) {
		t.Fatal("OIDC provider access JWT was rejected", valid.Code, valid.Body)
	}
	for _, token := range []string{
		sign(clientID, clientID, "token-id", ""),
		sign(audience, "other-client", "token-id", ""),
		sign(audience, clientID, "", ""),
		sign(audience, clientID, "token-id", "nonce"),
	} {
		if got := run("GET", api+"/me", "", token, ""); got.Code != 401 {
			t.Fatal("token without OIDC provider access token claims was accepted", got.Code)
		}
	}
}

func signedBrowserToken(t *testing.T, private ed25519.PrivateKey, issuer, audience, clientID, jti, nonce string) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: private}, (&jose.SignerOptions{}).WithHeader("kid", "access"))
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{"iss": issuer, "sub": "admin", "aud": audience, "client_id": clientID,
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "jti": jti, "nonce": nonce}
	if nonce == "" {
		claims["scp"] = []string{"openid", "profile", "email"}
	}
	signed, err := signer.Sign([]byte(jsonText(claims)))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
