package maintenance

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type fakeKV struct {
	val   string
	found bool
	err   error
}

func (f *fakeKV) Get(context.Context, string) (string, bool, error) { return f.val, f.found, f.err }

func engine(g *Gate) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(g.Handler())
	ok := func(c *gin.Context) { c.String(200, "ok") }
	r.Any("/api/x", ok)
	r.GET("/healthz", ok)
	r.GET("/readyz", ok)
	r.POST("/auth/backchannel-logout", ok)
	r.Any(StatePath, ok)
	r.Any("/auth/me", ok)
	return r
}

func call(r *gin.Engine, method, path string, h map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, nil)
	for k, v := range h {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestStatic(t *testing.T) {
	if w := call(engine(New(Config{}, nil, nil)), "GET", "/api/x", nil); w.Code != 200 {
		t.Fatalf("off: %d", w.Code)
	}
	if w := call(engine(New(Config{Mode: Announce}, nil, nil)), "GET", "/api/x", nil); w.Code != 200 {
		t.Fatalf("announce must not block: %d", w.Code)
	}
	w := call(engine(New(Config{Mode: Block, Message: "back soon", RetryAfter: 120 * time.Second}, nil, nil)), "GET", "/api/x", nil)
	if w.Code != 503 || w.Header().Get("Retry-After") != "120" {
		t.Fatalf("block: %d %v", w.Code, w.Header())
	}
	if b := w.Body.String(); !strings.Contains(b, `"code":"maintenance"`) || !strings.Contains(b, "back soon") {
		t.Fatalf("body: %s", b)
	}
}

func TestAlwaysAllowed(t *testing.T) {
	r := engine(New(Config{Mode: Block}, nil, nil))
	for _, p := range []string{"/healthz", "/readyz", StatePath} {
		if w := call(r, "GET", p, nil); w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := call(r, "POST", "/auth/backchannel-logout", nil); w.Code != 200 {
		t.Errorf("backchannel: %d", w.Code)
	}
	// the admin app switches the mode off while it is blocked: every method of the state path, and GET /auth/me
	for _, m := range []string{"PUT", "DELETE", "OPTIONS"} {
		if w := call(r, m, StatePath, nil); w.Code == 503 {
			t.Errorf("%s %s blocked", m, StatePath)
		}
	}
	if w := call(r, "GET", "/auth/me", nil); w.Code != 200 {
		t.Errorf("GET /auth/me: %d", w.Code)
	}
	if w := call(r, "POST", "/auth/me", nil); w.Code != 503 {
		t.Errorf("POST /auth/me must stay blocked: %d", w.Code)
	}
}

func TestBypass(t *testing.T) {
	r := engine(New(Config{Mode: Block, BypassToken: "s3cret"}, nil, nil))
	if w := call(r, "GET", "/api/x", map[string]string{BypassHeader: "s3cret"}); w.Code != 200 {
		t.Errorf("right token: %d", w.Code)
	}
	if w := call(r, "GET", "/api/x", map[string]string{BypassHeader: "nope"}); w.Code != 503 {
		t.Errorf("wrong token: %d", w.Code)
	}
	// no token configured: an empty header must not match
	r = engine(New(Config{Mode: Block}, nil, nil))
	if w := call(r, "GET", "/api/x", map[string]string{BypassHeader: ""}); w.Code != 503 {
		t.Errorf("empty: %d", w.Code)
	}
}

func TestHTML(t *testing.T) {
	r := engine(New(Config{Mode: Block, Message: "<b>x</b>"}, nil, nil))
	w := call(r, "GET", "/api/x", map[string]string{"Accept": "text/html,application/xhtml+xml"})
	if w.Code != 503 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || strings.Contains(w.Body.String(), "<b>x</b>") {
		t.Fatalf("%d %s %s", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
}

func TestCORSOnBlock(t *testing.T) {
	r := engine(New(Config{Mode: Block, Origins: []string{"https://app.example.com"}}, nil, nil))
	w := call(r, "GET", "/api/x", map[string]string{"Origin": "https://app.example.com"})
	if w.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("no CORS: %v", w.Header())
	}
	w = call(r, "GET", "/api/x", map[string]string{"Origin": "https://evil.example"})
	if w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("CORS for unknown origin")
	}
	w = call(r, "OPTIONS", "/api/x", map[string]string{"Origin": "https://app.example.com"})
	if !strings.Contains(w.Header().Get("Access-Control-Allow-Headers"), "Csrf-Token") {
		t.Fatalf("preflight must allow the Csrf-Token header: %v", w.Header())
	}
}

func TestRedisKey(t *testing.T) {
	kv := &fakeKV{}
	now := time.Unix(1000, 0)
	g := New(Config{}, kv, nil)
	g.now = func() time.Time { return now }
	r := engine(g)
	if w := call(r, "GET", "/api/x", nil); w.Code != 200 {
		t.Fatalf("no key: %d", w.Code)
	}
	// plain string = block with that message; still cached for 2s
	kv.val, kv.found = "plain msg", true
	if w := call(r, "GET", "/api/x", nil); w.Code != 200 {
		t.Fatalf("cache: %d", w.Code)
	}
	now = now.Add(3 * time.Second)
	w := call(r, "GET", "/api/x", nil)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "plain msg") {
		t.Fatalf("plain: %d %s", w.Code, w.Body.String())
	}
	// JSON announce does not block and carries starts_at
	kv.val = `{"mode":"announce","message":"at 10","starts_at":"2026-12-05T10:00:00Z"}`
	now = now.Add(3 * time.Second)
	if w := call(r, "GET", "/api/x", nil); w.Code != 200 {
		t.Fatalf("announce: %d", w.Code)
	}
	if st := g.State(context.Background()); st.Mode != Announce || st.StartsAt != "2026-12-05T10:00:00Z" || st.Message != "at 10" {
		t.Fatalf("%+v", st)
	}
	// JSON block, then the key expires (TTL) -> open again
	kv.val = `{"mode":"block","message":"m"}`
	now = now.Add(3 * time.Second)
	if w := call(r, "GET", "/api/x", nil); w.Code != 503 {
		t.Fatalf("json block: %d", w.Code)
	}
	kv.found = false
	now = now.Add(3 * time.Second)
	if w := call(r, "GET", "/api/x", nil); w.Code != 200 {
		t.Fatalf("expired: %d", w.Code)
	}
}

func TestRedisErrorFailsOpen(t *testing.T) {
	kv := &fakeKV{err: errors.New("down")}
	if w := call(engine(New(Config{}, kv, nil)), "GET", "/api/x", nil); w.Code != http.StatusOK {
		t.Fatalf("%d", w.Code)
	}
	// a static block stays when Redis is down
	if w := call(engine(New(Config{Mode: Block}, kv, nil)), "GET", "/api/x", nil); w.Code != 503 {
		t.Fatalf("%d", w.Code)
	}
}
