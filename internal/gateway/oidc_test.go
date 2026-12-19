package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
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
	s, err := New(context.Background(), Config{Database: filepath.Join(t.TempDir(), "oidc.db"), EncryptionKey: make([]byte, 32),
		OIDCIssuer: issuer, OIDCAudience: "gateway", PublicURL: origin, FeishuURL: origin, Admins: []AdminIdentity{{issuer, "admin"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	token := func(audience, typ string, expires time.Time) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: private}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", "key"))
		if err != nil {
			t.Fatal(err)
		}
		signed, err := signer.Sign([]byte(jsonText(map[string]any{"iss": issuer, "sub": "admin", "aud": audience, "exp": expires.Unix(), "iat": time.Now().Unix()})))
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
	access := token("gateway", "at+jwt", time.Now().Add(time.Hour))
	for _, bad := range []string{token("wrong", "at+jwt", time.Now().Add(time.Hour)), token("gateway", "JWT", time.Now().Add(time.Hour)), token("gateway", "at+jwt", time.Now().Add(-time.Hour))} {
		if status := request(bad).Code; status != 401 {
			t.Fatalf("invalid token status %d", status)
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
	const redirect = audience + "/lark-gateway/"
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var issuer string
	var exchanges atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, 200, map[string]any{
				"issuer": issuer, "jwks_uri": issuer + "/jwks", "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "id_token_signing_alg_values_supported": []string{"EdDSA"},
			})
		case "/jwks":
			writeJSON(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: "access", Algorithm: "EdDSA"}}})
		case "/token":
			exchanges.Add(1)
			if err := r.ParseForm(); err != nil || r.Form.Get("client_id") != clientID ||
				r.Form.Get("redirect_uri") != redirect || r.Form.Get("code_verifier") != "pkce" ||
				r.Form.Get("client_secret") != "" || r.Form.Get("code") != "sample-code" {
				t.Error("unexpected authorization code exchange")
			}
			writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()
	issuer = idp.URL
	origin, _ := url.Parse(audience)
	upstream, _ := url.Parse(issuer)
	s, err := New(t.Context(), Config{
		Database: filepath.Join(t.TempDir(), "hydra.db"), EncryptionKey: make([]byte, 32),
		OIDCIssuer: issuer, OIDCAudience: audience, OIDCClientID: clientID, OIDCAudienceParameter: "audience", OIDCProxyTokenEndpoint: true, OIDCRequireClientID: true,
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
	meta := run("GET", "/lark-gateway/oidc/discovery", "", "", "")
	var discovery map[string]any
	if meta.Code != 200 || json.Unmarshal(meta.Body.Bytes(), &discovery) != nil ||
		discovery["token_endpoint"] != audience+"/lark-gateway/oidc/token" || discovery["authorization_endpoint"] != issuer+"/authorize" {
		t.Fatal("browser must use OIDC provider for authorization and the gateway origin for exchange", meta.Code, meta.Body)
	}
	const bridge = "/lark-gateway/oidc/token"
	form := url.Values{
		"client_id": {clientID}, "redirect_uri": {redirect}, "grant_type": {"authorization_code"},
		"code": {"sample-code"}, "code_verifier": {"pkce"}, "client_secret": {"discard"},
	}
	if got := run("POST", bridge, "https://elsewhere.example", "", form.Encode()); got.Code != 403 {
		t.Fatal("cross-origin token exchange", got.Code)
	}
	form.Add("client_id", "other-client")
	if got := run("POST", bridge, audience, "", form.Encode()); got.Code != 400 || exchanges.Load() != 0 {
		t.Fatal("ambiguous client_id reached OIDC provider", got.Code)
	}
	form.Set("client_id", clientID)
	if got := run("POST", bridge, audience, "", form.Encode()); got.Code != 400 ||
		!strings.Contains(got.Body.String(), "invalid_grant") || exchanges.Load() != 1 {
		t.Fatal("OIDC provider token response was not returned", got.Code, got.Body)
	}
	sign := func(aud, client, jti, nonce string) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: private}, (&jose.SignerOptions{}).WithHeader("kid", "access"))
		if err != nil {
			t.Fatal(err)
		}
		claims := map[string]any{"iss": issuer, "sub": "admin", "aud": aud, "client_id": client,
			"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "jti": jti, "nonce": nonce}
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
