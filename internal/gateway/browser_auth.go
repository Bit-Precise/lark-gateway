package gateway

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	browserLoginPath    = managementPrefix + "/auth/login"
	browserCallbackPath = browserLoginPath + "/callback"
	browserLogoutPath   = managementPrefix + "/auth/logout"
	browserStateCookie  = "lark_gateway_login"
	browserAccessCookie = "lark_gateway_session"
	browserLoginTTL     = 10 * time.Minute
)

type browserOIDC struct {
	oauth2      oauth2.Config
	idVerifier  *oidc.IDTokenVerifier
	endSession  *url.URL
	origin      string
	secure      bool
	audience    string
	audienceKey string
}

type browserLoginState struct {
	State, Verifier, Nonce, ReturnTo string
	Expires                          int64
}

type browserSessionTokens struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
}

func newBrowserOIDC(provider *oidc.Provider, config Config, client *http.Client) (*browserOIDC, error) {
	endpoint := provider.Endpoint()
	for _, address := range []string{endpoint.AuthURL, endpoint.TokenURL} {
		if _, err := baseURL(address); err != nil {
			return nil, fmt.Errorf("invalid OIDC authorization or token endpoint: %w", err)
		}
	}
	var metadata struct {
		EndSessionEndpoint string `json:"end_session_endpoint"`
	}
	if err := provider.Claims(&metadata); err != nil {
		return nil, fmt.Errorf("invalid OIDC metadata: %w", err)
	}
	var endSession *url.URL
	if metadata.EndSessionEndpoint != "" {
		var err error
		endSession, err = baseURL(metadata.EndSessionEndpoint)
		if err != nil {
			return nil, fmt.Errorf("invalid OIDC logout endpoint: %w", err)
		}
	}
	endpoint.AuthStyle = oauth2.AuthStyleInParams
	origin := config.PublicURL.Scheme + "://" + config.PublicURL.Host
	audienceKey := config.OIDCAudienceParameter
	if audienceKey == "" {
		audienceKey = "resource"
	}
	verificationClient := *client
	verificationClient.Timeout = 8 * time.Second
	return &browserOIDC{
		oauth2: oauth2.Config{
			ClientID: config.OIDCClientID, Endpoint: endpoint, RedirectURL: origin + browserCallbackPath,
			Scopes: []string{oidc.ScopeOpenID, "profile", "email"},
		},
		idVerifier: provider.VerifierContext(oidc.ClientContext(context.Background(), &verificationClient), &oidc.Config{ClientID: config.OIDCClientID}),
		endSession: endSession,
		origin:     origin, secure: config.PublicURL.Scheme == "https",
		audience: config.OIDCAudience, audienceKey: audienceKey,
	}, nil
}

func browserReturnPath(value string) string {
	const home = managementPrefix + "/apps"
	if len(value) > 2048 || strings.ContainsAny(value, "\\\r\n\t") {
		return home
	}
	target, err := url.Parse(value)
	if err != nil || target.IsAbs() || target.Host != "" || target.Fragment != "" || target.RawPath != "" {
		return home
	}
	if target.Path != path.Clean(target.Path) || !strings.HasPrefix(target.Path, managementPrefix+"/") {
		return home
	}
	section, _, _ := strings.Cut(strings.TrimPrefix(target.Path, managementPrefix+"/"), "/")
	if !amongst(section, "apps", "consumers", "events", "requests", "admin") {
		return home
	}
	return target.RequestURI()
}

func (b *browserOIDC) setCookie(w http.ResponseWriter, name, value, path string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: path, MaxAge: maxAge,
		HttpOnly: true, Secure: b.secure, SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) startBrowserLogin(w http.ResponseWriter, r *http.Request) {
	noCache(w)
	w.Header().Set("Referrer-Policy", "no-referrer")
	b := s.browserOIDC
	if b == nil {
		writeError(w, r, errUnavailable)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, r)
		return
	}
	state := browserLoginState{
		State: newSecret(), Verifier: oauth2.GenerateVerifier(), Nonce: newSecret(),
		ReturnTo: browserReturnPath(r.URL.Query().Get("return_to")), Expires: time.Now().Add(browserLoginTTL).Unix(),
	}
	sealed := s.db.seal(browserStateCookie, jsonText(state))
	b.setCookie(w, browserStateCookie, base64.RawURLEncoding.EncodeToString(sealed), browserCallbackPath, int(browserLoginTTL.Seconds()))
	http.Redirect(w, r, b.oauth2.AuthCodeURL(state.State, oauth2.S256ChallengeOption(state.Verifier),
		oauth2.SetAuthURLParam("nonce", state.Nonce), oauth2.SetAuthURLParam(b.audienceKey, b.audience)), http.StatusFound)
}

func (s *Server) finishBrowserLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, r)
		return
	}
	noCache(w)
	w.Header().Set("Referrer-Policy", "no-referrer")
	b := s.browserOIDC
	if b == nil {
		writeError(w, r, errUnavailable)
		return
	}
	stateCookie, err := r.Cookie(browserStateCookie)
	if err != nil {
		writeError(w, r, errInvalid)
		return
	}
	sealed, err := base64.RawURLEncoding.DecodeString(stateCookie.Value)
	if err != nil {
		writeError(w, r, errInvalid)
		return
	}
	plain, err := s.db.openSecret(browserStateCookie, sealed)
	query := r.URL.Query()
	var state browserLoginState
	if err != nil || json.Unmarshal([]byte(plain), &state) != nil || state.Expires <= time.Now().Unix() ||
		len(query["state"]) != 1 || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(state.State)) != 1 {
		writeError(w, r, errInvalid)
		return
	}
	b.setCookie(w, browserStateCookie, "", browserCallbackPath, -1)
	code := query.Get("code")
	if query.Has("error") || len(query["code"]) != 1 || code == "" || s.exchangeBrowserCode(w, r, state, code) != nil {
		http.Redirect(w, r, managementPrefix+"/?login=failed", http.StatusFound)
		return
	}
	http.Redirect(w, r, state.ReturnTo, http.StatusFound)
}

func (s *Server) exchangeBrowserCode(w http.ResponseWriter, r *http.Request, state browserLoginState, code string) error {
	b := s.browserOIDC
	ctx, cancel := context.WithTimeout(context.WithValue(r.Context(), oauth2.HTTPClient, s.client), 10*time.Second)
	defer cancel()
	token, err := b.oauth2.Exchange(ctx, code, oauth2.VerifierOption(state.Verifier))
	if err != nil || !strings.EqualFold(token.Type(), "Bearer") {
		return errUnauthenticated
	}
	rawID, _ := token.Extra("id_token").(string)
	idToken, err := b.idVerifier.Verify(ctx, rawID)
	if err != nil || idToken.Nonce != state.Nonce || idToken.Subject == "" {
		return errUnauthenticated
	}
	if idToken.AccessTokenHash != "" && idToken.VerifyAccessToken(token.AccessToken) != nil {
		return errUnauthenticated
	}
	request := r.Clone(ctx)
	request.Header.Set("Authorization", "Bearer "+token.AccessToken)
	access, err := s.verify(request, false)
	if err != nil || access.Subject != idToken.Subject {
		return errUnauthenticated
	}
	expires := access.Expires
	if !token.Expiry.IsZero() && token.Expiry.Before(expires) {
		expires = token.Expiry
	}
	remaining := time.Until(expires)
	if remaining < time.Second {
		return errUnauthenticated
	}
	session := newSecret()
	tokens := browserSessionTokens{AccessToken: token.AccessToken, IDToken: rawID}
	if _, err := s.db.ExecContext(ctx, "INSERT INTO browser_sessions(hash,encrypted_token,expires) VALUES($1,$2,$3)",
		digest(session), s.db.seal(session, jsonText(tokens)), expires.Unix()); err != nil {
		return err
	}
	b.setCookie(w, browserAccessCookie, session, managementPrefix+"/", int(remaining.Seconds()))
	return nil
}

func (s *Server) openBrowserSession(session string, encrypted []byte) (browserSessionTokens, error) {
	plain, err := s.db.openSecret(session, encrypted)
	if err != nil {
		return browserSessionTokens{}, err
	}
	var tokens browserSessionTokens
	if strings.HasPrefix(plain, "{") {
		err = json.Unmarshal([]byte(plain), &tokens)
	} else {
		// Earlier sessions serialized the access JWT alone.
		tokens.AccessToken = plain
	}
	return tokens, err
}

func (s *Server) browserSessionRequest(r *http.Request) (*http.Request, error) {
	cookie, err := r.Cookie(browserAccessCookie)
	if err != nil || len(cookie.Value) != 43 {
		return nil, errUnauthenticated
	}
	if r.Method != http.MethodGet && (r.Header.Get("Origin") != s.browserOIDC.origin || r.Header.Get("X-Lark-Gateway-Request") != "console") {
		return nil, errForbidden
	}
	var encrypted []byte
	err = s.db.QueryRowContext(r.Context(), "SELECT encrypted_token FROM browser_sessions WHERE hash=$1 AND expires>$2",
		digest(cookie.Value), time.Now().Unix()).Scan(&encrypted)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errUnauthenticated
	}
	if err != nil {
		return nil, err
	}
	tokens, err := s.openBrowserSession(cookie.Value, encrypted)
	if err != nil || tokens.AccessToken == "" {
		return nil, errUnauthenticated
	}
	request := r.Clone(r.Context())
	request.Header.Set("Authorization", "Bearer "+tokens.AccessToken)
	return request, nil
}

func (s *Server) logoutBrowser(w http.ResponseWriter, r *http.Request) {
	noCache(w)
	w.Header().Set("Referrer-Policy", "no-referrer")
	b := s.browserOIDC
	if b == nil {
		writeError(w, r, errUnavailable)
		return
	}
	if r.Header.Get("Origin") != b.origin {
		writeError(w, r, errForbidden)
		return
	}
	returnTo := managementPrefix + "/"
	target := returnTo
	if cookie, err := r.Cookie(browserAccessCookie); err == nil && len(cookie.Value) == 43 {
		var encrypted []byte
		var expires int64
		err := s.db.QueryRowContext(r.Context(), "DELETE FROM browser_sessions WHERE hash=$1 RETURNING encrypted_token,expires",
			digest(cookie.Value)).Scan(&encrypted, &expires)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			writeError(w, r, err)
			return
		}
		if err == nil && expires > time.Now().Unix() && b.endSession != nil {
			tokens, err := s.openBrowserSession(cookie.Value, encrypted)
			if err == nil && tokens.AccessToken != "" {
				endpoint := *b.endSession
				query := endpoint.Query()
				query.Set("client_id", b.oauth2.ClientID)
				if tokens.IDToken != "" {
					query.Set("id_token_hint", tokens.IDToken)
					query.Set("post_logout_redirect_uri", b.origin+returnTo)
				}
				endpoint.RawQuery = query.Encode()
				target = endpoint.String()
			}
		}
	}
	b.setCookie(w, browserAccessCookie, "", managementPrefix+"/", -1)
	http.Redirect(w, r, target, http.StatusSeeOther)
}
