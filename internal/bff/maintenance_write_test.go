package bff

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/huponx/gatekeeper/internal/maintenance"
	"github.com/huponx/gatekeeper/internal/routes"
	"github.com/huponx/gatekeeper/internal/session"
	"github.com/huponx/gocommon/jwtx"
	"go.uber.org/zap"
)

// memStore is Redis for the gate: the value, its TTL and a call counter.
type memStore struct {
	mu  sync.Mutex
	val string
	ttl time.Duration
	has bool
}

func (m *memStore) Get(_ context.Context, _ string) (string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.val, m.has, nil
}
func (m *memStore) Set(_ context.Context, _ string, v string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.val, m.ttl, m.has = v, ttl, true
	return nil
}
func (m *memStore) Del(context.Context, string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.val, m.ttl, m.has = "", 0, false
	return nil
}
func (m *memStore) TTL(context.Context, string) (time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ttl, nil
}

type maintEnv struct {
	r     *gin.Engine
	store *memStore
	sign  func(perms ...string) string
}

func newMaintEnv(t *testing.T) *maintEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jwtx.NewSigner(key, "k1")
	if err != nil {
		t.Fatal(err)
	}
	v, err := jwtx.NewVerifier(jwtx.VerifierConfig{Issuer: "https://auth.example.com", Audience: "gatekeeper", Keys: jwtx.StaticKeySet{"k1": key.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	tbl, err := routes.Parse([]byte("capabilities:\n  system.maintenance: {any_of: [\"system:maintenance:write\"]}\n"), routes.RuleMap{})
	if err != nil {
		t.Fatal(err)
	}
	store := &memStore{}
	gate := maintenance.New(maintenance.Config{Message: "down"}, store, zap.NewNop())
	s := New(Config{PublicURL: "https://api.example.com", Origins: uiOrigins, Secure: true}, nil, v, nil, nil, nil, tbl, zap.NewNop())
	s.SetMaintenance(gate)
	r := gin.New()
	r.Use(gate.Handler())
	s.Routes(r)
	sign := func(perms ...string) string {
		now := time.Now()
		tok, err := signer.Sign(&jwtx.Claims{
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer: "https://auth.example.com", Subject: "admin-1", Audience: jwt.ClaimStrings{"gatekeeper"},
				ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)), IssuedAt: jwt.NewNumericDate(now), ID: "j1",
			},
			Type: jwtx.TypeAccess, Perms: perms,
		})
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	return &maintEnv{r: r, store: store, sign: sign}
}

func (e *maintEnv) call(method, body, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/system/maintenance", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	e.r.ServeHTTP(w, req)
	return w
}

func TestMaintenanceWrite(t *testing.T) {
	e := newMaintEnv(t)
	put := `{"mode":"announce","message":"at 18:30","starts_at":"2026-12-05T11:30:00Z","ttl_seconds":600}`

	if w := e.call(http.MethodPut, put, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("no session: %d %s", w.Code, w.Body.String())
	}
	for _, m := range []string{http.MethodPut, http.MethodDelete} {
		if w := e.call(m, put, e.sign("system:status:read")); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"forbidden"`) {
			t.Fatalf("%s without the permission: %d %s", m, w.Code, w.Body.String())
		}
	}
	if e.store.has {
		t.Fatal("a refused request wrote the key")
	}
	admin := e.sign("system:maintenance:write")

	for name, body := range map[string]string{
		"mode":     `{"mode":"bogus","ttl_seconds":600}`,
		"no ttl":   `{"mode":"block"}`,
		"low ttl":  `{"mode":"block","ttl_seconds":59}`,
		"high ttl": `{"mode":"block","ttl_seconds":86401}`,
		"starts":   `{"mode":"block","ttl_seconds":600,"starts_at":"tomorrow"}`,
		"not json": `mode=block`,
		"unknown":  `{"mode":"block","ttl_seconds":600,"x":1}`,
	} {
		w := e.call(http.MethodPut, body, admin)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"code":"invalid_request"`) {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
	if e.store.has {
		t.Fatal("an invalid request wrote the key")
	}

	w := e.call(http.MethodPut, put, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("put: %d %s", w.Code, w.Body.String())
	}
	var st maintenance.State
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode != "announce" || st.Message != "at 18:30" || st.StartsAt != "2026-12-05T11:30:00Z" || st.ExpiresAt == "" || st.RetryAfter != 300 {
		t.Fatalf("put state: %+v", st)
	}
	if e.store.ttl != 10*time.Minute {
		t.Fatalf("ttl %v", e.store.ttl)
	}
	exp, err := time.Parse(time.RFC3339, st.ExpiresAt)
	if err != nil || time.Until(exp) < 9*time.Minute || time.Until(exp) > 11*time.Minute {
		t.Fatalf("expires_at %q", st.ExpiresAt)
	}
	// GET (public) tells the same, expires_at included
	w = e.call(http.MethodGet, "", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"mode":"announce"`) || !strings.Contains(w.Body.String(), `"expires_at"`) {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}

	// block: the traffic is stopped, but the admin still switches it off
	if w = e.call(http.MethodPut, `{"mode":"block","message":"moving the database","ttl_seconds":3600}`, admin); w.Code != 200 {
		t.Fatalf("block: %d %s", w.Code, w.Body.String())
	}
	if w = e.call(http.MethodGet, "", ""); !strings.Contains(w.Body.String(), `"mode":"block"`) {
		t.Fatalf("get block: %s", w.Body.String())
	}
	req := httptest.NewRequest(http.MethodGet, "/api/system/status", nil)
	rec := httptest.NewRecorder()
	e.r.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("traffic not blocked: %d", rec.Code)
	}
	if w = e.call(http.MethodPut, `{"mode":"announce","ttl_seconds":120}`, admin); w.Code != 200 || !strings.Contains(w.Body.String(), `"mode":"announce"`) {
		t.Fatalf("put while blocked: %d %s", w.Code, w.Body.String())
	}
	e.call(http.MethodPut, `{"mode":"block","ttl_seconds":3600}`, admin)
	if w = e.call(http.MethodDelete, "", e.sign("system:status:read")); w.Code != http.StatusForbidden {
		t.Fatalf("delete while blocked without permission: %d", w.Code)
	}
	w = e.call(http.MethodDelete, "", admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"mode":"off"`) || strings.Contains(w.Body.String(), "expires_at") || e.store.has {
		t.Fatalf("delete while blocked: %d %s", w.Code, w.Body.String())
	}
	// mode off is the same as DELETE
	e.call(http.MethodPut, `{"mode":"block","ttl_seconds":3600}`, admin)
	w = e.call(http.MethodPut, `{"mode":"off"}`, admin)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"mode":"off"`) || e.store.has {
		t.Fatalf("put off: %d %s", w.Code, w.Body.String())
	}
}

// A browser session needs the Origin of a UI and the Csrf-Token of the session (checkWrite), like every other write.
func TestMaintenanceWriteChecksCSRF(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{cfg: Config{Origins: uiOrigins}}
	sess := &session.Session{CSRF: "tok"}
	try := func(origin, csrf string) (bool, int) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPut, "/api/system/maintenance", nil)
		if origin != "" {
			c.Request.Header.Set("Origin", origin)
		}
		if csrf != "" {
			c.Request.Header.Set(csrfHeader, csrf)
		}
		return s.checkWrite(c, sess), w.Code
	}
	if ok, code := try("", "tok"); ok || code != 403 {
		t.Fatalf("no origin: %v %d", ok, code)
	}
	if ok, code := try("https://evil.example", "tok"); ok || code != 403 {
		t.Fatalf("foreign origin: %v %d", ok, code)
	}
	if ok, code := try("https://dict.example.com", ""); ok || code != 403 {
		t.Fatalf("no csrf: %v %d", ok, code)
	}
	if ok, _ := try("https://dict.example.com", "tok"); !ok {
		t.Fatal("valid origin and token refused")
	}
}
