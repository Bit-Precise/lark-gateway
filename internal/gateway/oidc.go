package gateway

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type identity struct {
	Issuer, Subject          string
	Nickname, Picture, Email string
	Expires                  time.Time
}
type user struct {
	ID       string `json:"user_id"`
	Nickname string `json:"nickname,omitempty"`
	Picture  string `json:"picture,omitempty"`
	Email    string `json:"email,omitempty"`
	Admin    bool   `json:"is_global_admin"`
}

type profileClaims struct {
	Nickname          string `json:"nickname"`
	Name              string `json:"name"`
	PreferredUsername string `json:"preferred_username"`
	Picture           string `json:"picture"`
	Email             string `json:"email"`
}

func (c profileClaims) displayName() string {
	for _, value := range []string{c.Nickname, c.Name, c.PreferredUsername} {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

func oidcVerifier(provider *oidc.Provider, config Config, client *http.Client) func(*http.Request, bool) (identity, error) {
	verificationClient := *client
	verificationClient.Timeout = 8 * time.Second
	verifier := provider.VerifierContext(oidc.ClientContext(context.Background(), &verificationClient), &oidc.Config{ClientID: config.OIDCAudience})
	type claims struct {
		profileClaims
		Type      string          `json:"typ"`
		NotBefore int64           `json:"nbf"`
		ClientID  string          `json:"client_id"`
		TokenID   string          `json:"jti"`
		Nonce     string          `json:"nonce"`
		Scope     *string         `json:"scope"`
		Scopes    json.RawMessage `json:"scp"`
	}
	return func(r *http.Request, profile bool) (identity, error) {
		raw := bearer(r)
		if raw == "" {
			return identity{}, errUnauthenticated
		}
		ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), client), 8*time.Second)
		defer cancel()
		token, err := verifier.Verify(ctx, raw)
		if err != nil || token.Subject == "" {
			return identity{}, errUnauthenticated
		}
		var c claims
		if err := token.Claims(&c); err != nil {
			return identity{}, errUnauthenticated
		}
		first, _, _ := strings.Cut(raw, ".")
		body, err := base64.RawURLEncoding.DecodeString(first)
		var header struct {
			Type string `json:"typ"`
		}
		if err != nil || json.Unmarshal(body, &header) != nil {
			return identity{}, errUnauthenticated
		}
		isAccessToken := strings.EqualFold(header.Type, "at+jwt") || strings.EqualFold(header.Type, "application/at+jwt") || strings.EqualFold(c.Type, "Bearer")
		if config.OIDCRequireClientID {
			// Some providers issue untyped access JWTs. Require a signed
			// client_id and jti, with an audience distinct from the ID token.
			isAccessToken = config.OIDCClientID != "" && config.OIDCAudience != config.OIDCClientID &&
				c.ClientID == config.OIDCClientID && c.TokenID != "" && c.Nonce == ""
		}
		if !isAccessToken || c.NotBefore > time.Now().Unix() {
			return identity{}, errUnauthenticated
		}
		if !hasOpenIDScope(c.Scope, c.Scopes) {
			return identity{}, errInsufficientScope
		}
		id := identity{token.Issuer, token.Subject, c.displayName(), c.Picture, c.Email, token.Expiry}
		if profile {
			info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: raw, TokenType: "Bearer"}))
			if err == nil {
				if info.Subject != token.Subject {
					return identity{}, errUnauthenticated
				}
				var fresh profileClaims
				if err := info.Claims(&fresh); err == nil {
					id.Nickname, id.Picture, id.Email = fresh.displayName(), fresh.Picture, fresh.Email
				}
			}
		}
		return id, nil
	}
}

func hasOpenIDScope(scope *string, scp json.RawMessage) bool {
	if scope != nil {
		return slices.Contains(strings.Split(*scope, " "), oidc.ScopeOpenID)
	}
	var scopes []string
	if json.Unmarshal(scp, &scopes) == nil {
		return slices.Contains(scopes, oidc.ScopeOpenID)
	}
	var spaceSeparated string
	return json.Unmarshal(scp, &spaceSeparated) == nil && slices.Contains(strings.Split(spaceSeparated, " "), oidc.ScopeOpenID)
}

func (s *Server) isAdmin(issuer, subject string) bool {
	for _, admin := range s.config.Admins {
		if admin.Issuer == issuer && admin.Subject == subject {
			return true
		}
	}
	return false
}

func (s *Server) authenticate(r *http.Request, profile bool) (user, error) {
	if r.Header.Get("Authorization") == "" && s.browserOIDC != nil {
		var err error
		r, err = s.browserSessionRequest(r)
		if err != nil {
			return user{}, err
		}
	}
	id, err := s.verify(r, profile)
	if err != nil {
		return user{}, err
	}
	u := user{Admin: s.isAdmin(id.Issuer, id.Subject)}
	ctx := r.Context()
	if !profile {
		err = s.db.QueryRowContext(ctx, `SELECT id,nickname,picture,email FROM users WHERE issuer=$1 AND subject=$2`, id.Issuer, id.Subject).Scan(&u.ID, &u.Nickname, &u.Picture, &u.Email)
		if err == nil {
			return u, nil
		}
		if err != sql.ErrNoRows {
			return u, err
		}
		id, err = s.verify(r, true)
		if err != nil {
			return u, err
		}
	}
	if id.Picture != "" {
		if pic, err := url.Parse(id.Picture); err != nil || pic.Host == "" || (pic.Scheme != "https" && pic.Scheme != "http") {
			id.Picture = ""
		}
	}
	if id.Email != "" {
		if addr, err := mail.ParseAddress(id.Email); err != nil || addr.Address != id.Email {
			id.Email = ""
		}
	}
	stmt := `INSERT INTO users(id,issuer,subject,nickname,picture,email) VALUES($1,$2,$3,$4,$5,$6)
	ON CONFLICT(issuer,subject) DO UPDATE SET nickname=excluded.nickname,picture=excluded.picture,email=excluded.email
	RETURNING id,nickname,picture,email`
	if !profile {
		stmt = `INSERT INTO users(id,issuer,subject,nickname,picture,email) VALUES($1,$2,$3,$4,$5,$6)
		ON CONFLICT(issuer,subject) DO UPDATE SET subject=excluded.subject
		RETURNING id,nickname,picture,email`
	}
	err = s.db.QueryRowContext(ctx, stmt, newID(), id.Issuer, id.Subject, id.Nickname, id.Picture, id.Email).Scan(&u.ID, &u.Nickname, &u.Picture, &u.Email)
	return u, err
}
