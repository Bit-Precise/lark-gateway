package gateway

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

func (s *Server) registerOIDCBridge(provider *oidc.Provider) error {
	var metadata map[string]any
	if err := provider.Claims(&metadata); err != nil {
		return fmt.Errorf("read OIDC metadata: %w", err)
	}
	tokenURL := provider.Endpoint().TokenURL
	if _, err := baseURL(tokenURL); err != nil {
		return fmt.Errorf("invalid OIDC token endpoint: %w", err)
	}
	origin := s.config.PublicURL.Scheme + "://" + s.config.PublicURL.Host
	redirect := origin + managementPrefix + "/"
	metadata["token_endpoint"] = origin + managementPrefix + "/oidc/token"
	s.routes.HandleFunc("GET "+managementPrefix+"/oidc/discovery", func(w http.ResponseWriter, _ *http.Request) {
		noCache(w)
		writeJSON(w, 200, metadata)
	})
	s.routes.HandleFunc("POST "+managementPrefix+"/oidc/token", func(w http.ResponseWriter, r *http.Request) {
		noCache(w)
		if requestOrigin := r.Header.Get("Origin"); requestOrigin != "" && requestOrigin != origin {
			writeError(w, r, errForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			writeError(w, r, errInvalid)
			return
		}
		form := r.PostForm
		// This bridge is for this browser client and its PKCE code exchange.
		if form.Get("grant_type") != "authorization_code" || form.Get("client_id") != s.config.OIDCClientID ||
			form.Get("redirect_uri") != redirect || form.Get("code") == "" || form.Get("code_verifier") == "" {
			writeError(w, r, errInvalid)
			return
		}
		values := url.Values{}
		for _, key := range []string{"grant_type", "client_id", "redirect_uri", "code", "code_verifier"} {
			if len(form[key]) != 1 {
				writeError(w, r, errInvalid)
				return
			}
			values.Set(key, form.Get(key))
		}
		upstream, err := http.NewRequestWithContext(r.Context(), http.MethodPost, tokenURL, strings.NewReader(values.Encode()))
		if err != nil {
			writeError(w, r, errUnavailable)
			return
		}
		upstream.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response, err := s.client.Do(upstream)
		if err != nil {
			writeError(w, r, errUnavailable)
			return
		}
		defer response.Body.Close()
		if response.StatusCode >= 300 && response.StatusCode < 400 {
			writeError(w, r, errUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(response.StatusCode)
		io.Copy(w, io.LimitReader(response.Body, 1<<20))
	})
	return nil
}
