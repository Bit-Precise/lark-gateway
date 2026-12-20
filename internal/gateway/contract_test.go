package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Bit-Precise/lark-gateway"
)

func TestJSONRequestContract(t *testing.T) {
	g := startTest(t, http.NotFoundHandler())
	register(t, g, "disabled")
	path := api + "/admin/apps/" + testApp + "/consumers"
	for _, test := range []struct {
		name, contentType, body string
		status                  int
	}{
		{"extra case variant", "application/json", `{"consumer_name":"valid","Consumer_Name":"invalid","scopes":[],"event_types":[]}`, 400},
		{"missing exact name", "application/json", `{"Consumer_Name":"invalid","scopes":[],"event_types":[]}`, 400},
		{"wrong media type", "text/plain", `{"consumer_name":"valid","scopes":[],"event_types":[]}`, 400},
		{"missing media type", "", `{"consumer_name":"valid","scopes":[],"event_types":[]}`, 400},
		{"JSON with charset", "application/json; charset=utf-8", `{"consumer_name":"valid","scopes":[],"event_types":[]}`, 201},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(test.body))
			r.Header.Set("Authorization", "Bearer admin")
			if test.contentType != "" {
				r.Header.Set("Content-Type", test.contentType)
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != test.status || !json.Valid(w.Body.Bytes()) {
				t.Fatalf("expected JSON response with status %d, got %d: %s", test.status, w.Code, w.Body)
			}
		})
	}
}

func TestAllOpenAPIPathsAreMounted(t *testing.T) {
	g := startTest(t, http.NotFoundHandler())
	spec, err := larkgateway.Specifications.ReadFile("openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	paths := regexp.MustCompile(`(?m)^  (/[A-Za-z0-9/{}_.-]+):$|^    (get|post|patch|delete):$`)
	params := strings.NewReplacer("{appId}", testApp, "{consumerId}", newID(), "{userId}", newID(),
		"{eventId}", "feishu-event", "{requestId}", newID())
	var path string
	count := 0
	for _, line := range paths.FindAllStringSubmatch(string(spec), -1) {
		if line[1] != "" {
			path = params.Replace(line[1])
			continue
		}
		if path == "" {
			continue
		}
		method := strings.ToUpper(line[2])
		request := httptest.NewRequest(method, path, nil)
		_, pattern := g.routes.Handler(request)
		if !strings.HasPrefix(pattern, method+" ") || strings.HasSuffix(pattern, "/") {
			t.Errorf("no operation handler for %s %s, resolved %q", method, path, pattern)
		}
		count++
	}
	if count < 35 {
		t.Fatalf("only found %d OpenAPI operations", count)
	}
}

func TestFrontendAndSpecServed(t *testing.T) {
	g := startTest(t, http.NotFoundHandler())
	dir := t.TempDir()
	g.config.WebDir = dir
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>lark-gateway</h1>"), 0600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{
		"/":              307,
		"/lark-gateway/": 200,
		"/lark-gateway/apps/cli_0123456789abcdef/events":                                                  200,
		"/lark-gateway/apps/cli_0123456789abcdef/consumers/63f7a076-c720-4735-a824-07dedc3b7c8f/events":   200,
		"/lark-gateway/apps/cli_0123456789abcdef/consumers/63f7a076-c720-4735-a824-07dedc3b7c8f/requests": 200,
		"/lark-gateway/admin/users":             200,
		"/lark-gateway/config.json":             404,
		"/lark-gateway/auth/login":              503,
		"/lark-gateway/auth/login/callback":     503,
		"/lark-gateway/spec/openapi.yaml":       200,
		"/lark-gateway/spec/openapi.admin.yaml": 200,
		"/lark-gateway/spec/openapi.user.yaml":  200,
		"/lark-gateway/spec/other.yaml":         404,
		"/lark-gateway/asset.js":                404,
		"/lark-gateway/api/v1/me":               401,
		"/lark-gateway/api/v1/admin/websockets": 404,
		"/lark-gateway/api/v1/unknown":          404,
		"/lark-gateway/v1/me":                   404,
		"/healthz":                              200,
		"/readyz":                               200,
	} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest("GET", path, nil).WithContext(context.Background())
		g.ServeHTTP(recorder, request)
		if recorder.Code != want {
			t.Error(fmt.Sprintf("%s: got %d, want %d", path, recorder.Code, want))
		}
	}
}
