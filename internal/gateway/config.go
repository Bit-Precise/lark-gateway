package gateway

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type AdminIdentity struct {
	Issuer  string `json:"issuer"`
	Subject string `json:"subject"`
}

type Config struct {
	OIDCProxyTokenEndpoint, OIDCRequireClientID                      bool
	Listen, Database, WebDir, OIDCIssuer, OIDCAudience, OIDCClientID string
	OIDCAudienceParameter                                            string
	PublicURL, FeishuURL                                             *url.URL
	Admins                                                           []AdminIdentity
	EncryptionKey                                                    []byte
	TrustedProxies                                                   []netip.Prefix
	AuditRetention                                                   time.Duration
}

func ConfigFromEnv() (Config, error) {
	c := Config{
		Listen: env("LARK_GATEWAY_LISTEN", ":8080"),
		WebDir: env("LARK_GATEWAY_WEB_DIR", "web/dist"), OIDCIssuer: os.Getenv("LARK_GATEWAY_OIDC_ISSUER"),
		OIDCAudience: os.Getenv("LARK_GATEWAY_OIDC_AUDIENCE"), OIDCClientID: os.Getenv("LARK_GATEWAY_OIDC_CLIENT_ID"),
		OIDCAudienceParameter: env("LARK_GATEWAY_OIDC_AUDIENCE_PARAMETER", "resource"),
	}
	var err error
	c.Database, err = databaseURLFromEnv()
	if err != nil {
		return c, err
	}
	c.PublicURL, err = baseURL(env("LARK_GATEWAY_PUBLIC_URL", "http://localhost:8080"))
	if err != nil {
		return c, fmt.Errorf("public URL: %w", err)
	}
	if c.PublicURL.Path != "" && c.PublicURL.Path != "/" {
		return c, errors.New("public URL must use the origin root for the Feishu SDK routes")
	}
	c.FeishuURL, err = baseURL(env("LARK_GATEWAY_FEISHU_URL", "https://open.feishu.cn"))
	if err != nil {
		return c, fmt.Errorf("Feishu URL: %w", err)
	}
	if c.FeishuURL.Path != "" && c.FeishuURL.Path != "/" {
		return c, errors.New("Feishu URL must use the origin root")
	}
	if _, err := baseURL(c.OIDCIssuer); err != nil || c.OIDCAudience == "" {
		return c, errors.New("configure LARK_GATEWAY_OIDC_ISSUER and LARK_GATEWAY_OIDC_AUDIENCE")
	}
	if c.OIDCAudienceParameter != "resource" && c.OIDCAudienceParameter != "audience" {
		return c, errors.New("OIDC audience parameter must be resource or audience")
	}
	c.OIDCProxyTokenEndpoint, err = strconv.ParseBool(env("LARK_GATEWAY_OIDC_PROXY_TOKEN_ENDPOINT", "false"))
	if err != nil || c.OIDCProxyTokenEndpoint && c.OIDCClientID == "" {
		return c, errors.New("OIDC token proxy requires a browser client ID")
	}
	c.OIDCRequireClientID, err = strconv.ParseBool(env("LARK_GATEWAY_OIDC_REQUIRE_CLIENT_ID", "false"))
	if err != nil || c.OIDCRequireClientID && (c.OIDCClientID == "" || c.OIDCAudience == c.OIDCClientID) {
		return c, errors.New("OIDC client-bound JWTs require a browser client ID and a distinct API audience")
	}
	c.EncryptionKey, err = base64.StdEncoding.DecodeString(os.Getenv("LARK_GATEWAY_ENCRYPTION_KEY"))
	if err != nil || len(c.EncryptionKey) != 32 {
		return c, errors.New("LARK_GATEWAY_ENCRYPTION_KEY must be a base64-encoded 32-byte key")
	}
	if err := json.Unmarshal([]byte(env("LARK_GATEWAY_ADMINS", "[]")), &c.Admins); err != nil {
		return c, fmt.Errorf("admins: %w", err)
	}
	for _, admin := range c.Admins {
		if admin.Issuer != c.OIDCIssuer || admin.Subject == "" {
			return c, errors.New("each admin needs the configured OIDC issuer and a nonempty subject")
		}
	}
	for value := range strings.SplitSeq(os.Getenv("LARK_GATEWAY_TRUSTED_PROXIES"), ",") {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return c, fmt.Errorf("trusted proxy: %w", err)
		}
		c.TrustedProxies = append(c.TrustedProxies, prefix)
	}
	days, err := strconv.Atoi(env("LARK_GATEWAY_AUDIT_DAYS", "30"))
	if err != nil || days < 1 || days > 3650 {
		return c, errors.New("LARK_GATEWAY_AUDIT_DAYS must be between 1 and 3650")
	}
	c.AuditRetention = time.Duration(days) * 24 * time.Hour
	return c, nil
}

func databaseURLFromEnv() (string, error) {
	address, err := url.Parse(os.Getenv("LARK_GATEWAY_DATABASE_URL"))
	if err != nil || (address.Scheme != "postgres" && address.Scheme != "postgresql") || address.Hostname() == "" {
		return "", errors.New("configure LARK_GATEWAY_DATABASE_URL with a PostgreSQL URL")
	}
	if ca := os.Getenv("LARK_GATEWAY_DATABASE_CA"); ca != "" {
		params := address.Query()
		params.Set("sslmode", "verify-full")
		params.Set("sslrootcert", ca)
		address.RawQuery = params.Encode()
	}
	return address.String(), nil
}

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func baseURL(value string) (*url.URL, error) {
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("expected an HTTP(S) URL without credentials, query, or fragment")
	}
	return u, nil
}
