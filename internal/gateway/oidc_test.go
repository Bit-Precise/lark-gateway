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
	var userInfoSubject = "admin"
	oidc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSON(w, 200, map[string]any{"issuer": issuer, "jwks_uri": issuer + "/jwks", "userinfo_endpoint": issuer + "/userinfo", "id_token_signing_alg_values_supported": []string{"EdDSA"}})
		case "/jwks":
			writeJSON(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: "key", Algorithm: "EdDSA", Use: "sig"}}})
		case "/userinfo":
			writeJSON(w, 200, map[string]string{"sub": userInfoSubject, "nickname": "小林", "picture": "https://example.com/avatar.png", "email": "lin@example.com"})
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
	if first.Code != 200 || json.Unmarshal(first.Body.Bytes(), &u) != nil || !u.Admin || u.Email != "lin@example.com" || u.Nickname != "小林" {
		t.Fatal(first.Code, first.Body.String())
	}
	second := request(access)
	var secondUser user
	if second.Code != 200 || json.Unmarshal(second.Body.Bytes(), &secondUser) != nil || secondUser.ID != u.ID {
		t.Fatal(second.Code, second.Body.String())
	}
	userInfoSubject = "someone-else"
	if status := request(access).Code; status != 401 {
		t.Fatalf("mismatched subject status %d", status)
	}
}
