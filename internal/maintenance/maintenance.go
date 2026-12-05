// Package maintenance is the maintenance mode of the gateway: a banner for the users (announce) and a 503 for
// their traffic (block), switched by GATEKEEPER_MAINTENANCE or, without a deploy, by the Redis key
// gatekeeper:maintenance. It only stops the traffic of the users that comes through gatekeeper.
package maintenance

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/huponx/gatekeeper/internal/metrics"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

// Modes.
const (
	Off      = "off"
	Announce = "announce" // the banner only, nothing is blocked
	Block    = "block"    // the banner and a 503 for every request
)

// Key is the Redis key that switches the mode at run time: JSON {"mode","message","starts_at"} or a plain string
// (= block with that string as the message). DEL turns it off; a TTL makes it turn itself off.
const Key = "gatekeeper:maintenance"

// BypassHeader lets the operators through a block when it carries Config.BypassToken.
const BypassHeader = "X-Maintenance-Bypass"

const cacheTTL = 2 * time.Second

// Always reachable, in every mode and for every method: the probes, the metrics, the back-channel logout of identity and
// the endpoint of the banner (GET public, PUT/DELETE for the admin app, authorized by their handler).
var passPaths = []string{"/healthz", "/readyz", "/metrics", "/auth/backchannel-logout", StatePath}

// StatePath is the public endpoint that tells the web apps what to show.
const StatePath = "/api/system/maintenance"

// State is what GET /api/system/maintenance returns.
type State struct {
	Mode       string `json:"mode"`
	Message    string `json:"message"`
	StartsAt   string `json:"starts_at,omitempty"`
	RetryAfter int    `json:"retry_after"`
	// ExpiresAt is when the Redis key (and so the mode) turns itself off; empty for the static mode and a key without TTL.
	ExpiresAt string `json:"expires_at,omitempty"`
}

// Limits of the TTL the admin app may set (the TTL is the safety net that turns the mode off by itself).
const (
	MinTTL = 60 * time.Second
	MaxTTL = 24 * time.Hour
)

// ErrInvalid is returned by Put for a request that is not allowed (bad mode, TTL out of range, bad starts_at).
var ErrInvalid = errors.New("invalid maintenance request")

// PutRequest is what PUT /api/system/maintenance carries.
type PutRequest struct {
	Mode       string `json:"mode"`
	Message    string `json:"message"`
	StartsAt   string `json:"starts_at"`
	TTLSeconds int    `json:"ttl_seconds"`
}

type Config struct {
	// Mode is the static mode (GATEKEEPER_MAINTENANCE); the Redis key overrides it while it exists.
	Mode string
	// Message is the default message (GATEKEEPER_MAINTENANCE_MESSAGE).
	Message string
	// RetryAfter is the Retry-After of a block, in seconds (default 300).
	RetryAfter time.Duration
	// BypassToken, when set, lets a request with the same X-Maintenance-Bypass header through a block.
	BypassToken string
	// Origins are the UI origins: a block answers them with CORS headers so the web app can read the 503.
	Origins []string
}

// Getter reads the key (found=false when it does not exist).
type Getter interface {
	Get(ctx context.Context, key string) (val string, found bool, err error)
}

type redisGetter struct{ rdb redis.Cmdable }

// FromRedis reads the key from Redis.
func FromRedis(rdb redis.Cmdable) Getter { return redisGetter{rdb} }

func (g redisGetter) Get(ctx context.Context, key string) (string, bool, error) {
	v, err := g.rdb.Get(ctx, key).Result()
	if errors.Is(err, redis.Nil) {
		return "", false, nil
	}
	return v, err == nil, err
}

// Writer sets and deletes the key; TTLer tells how long it still lives. The Redis source implements all three.
type Writer interface {
	Set(ctx context.Context, key, val string, ttl time.Duration) error
	Del(ctx context.Context, key string) error
}

// TTLer tells the remaining time of a key (<= 0: none or no expiry).
type TTLer interface {
	TTL(ctx context.Context, key string) (time.Duration, error)
}

func (g redisGetter) Set(ctx context.Context, key, val string, ttl time.Duration) error {
	return g.rdb.Set(ctx, key, val, ttl).Err()
}

func (g redisGetter) Del(ctx context.Context, key string) error { return g.rdb.Del(ctx, key).Err() }

func (g redisGetter) TTL(ctx context.Context, key string) (time.Duration, error) {
	return g.rdb.PTTL(ctx, key).Result()
}

// Gate computes the current state (cached for two seconds) and guards the requests.
type Gate struct {
	cfg Config
	src Getter // nil: only the static mode
	log *zap.Logger
	now func() time.Time

	mu      sync.Mutex
	at      time.Time
	cur     State
	logged  string
	hasLast bool
}

// New returns a Gate; src may be nil.
func New(cfg Config, src Getter, log *zap.Logger) *Gate {
	if cfg.RetryAfter <= 0 {
		cfg.RetryAfter = 300 * time.Second
	}
	if cfg.Message == "" {
		cfg.Message = "The system is under maintenance, please come back later."
	}
	if log == nil {
		log = zap.NewNop()
	}
	return &Gate{cfg: cfg, src: src, log: log, now: time.Now}
}

// State returns the current state. A Redis error never blocks: it keeps the static mode.
func (g *Gate) State(ctx context.Context) State {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.hasLast && g.now().Sub(g.at) < cacheTTL {
		return g.cur
	}
	st := g.static()
	if g.src != nil {
		cctx, cancel := context.WithTimeout(ctx, time.Second)
		v, found, err := g.src.Get(cctx, Key)
		cancel()
		switch {
		case err != nil:
			g.log.Warn("maintenance key unreadable, not blocking", zap.Error(err))
		case found:
			st = g.parse(v)
			if t, ok := g.src.(TTLer); ok {
				tctx, tcancel := context.WithTimeout(ctx, time.Second)
				if d, terr := t.TTL(tctx, Key); terr == nil && d > 0 {
					st.ExpiresAt = g.now().Add(d).UTC().Format(time.RFC3339)
				}
				tcancel()
			}
		}
	}
	g.at, g.cur, g.hasLast = g.now(), st, true
	if st.Mode != g.logged {
		g.log.Info("maintenance mode", zap.String("mode", st.Mode), zap.String("message", st.Message))
		g.logged = st.Mode
		if st.Mode == Block {
			metrics.Maintenance(true)
		} else {
			metrics.Maintenance(false)
		}
	}
	return st
}

// Put sets the mode at run time (the Redis key with a TTL). off is Delete. It returns the state that is now in effect.
// ErrInvalid (wrapped, with the reason) for a bad request; any other error is Redis failing.
func (g *Gate) Put(ctx context.Context, in PutRequest) (State, error) {
	if in.Mode == Off {
		return g.Delete(ctx)
	}
	if in.Mode != Announce && in.Mode != Block {
		return State{}, errors.Join(ErrInvalid, errors.New("mode must be off, announce or block"))
	}
	ttl := time.Duration(in.TTLSeconds) * time.Second
	if ttl < MinTTL || ttl > MaxTTL {
		return State{}, errors.Join(ErrInvalid, errors.New("ttl_seconds must be between 60 and 86400"))
	}
	if in.StartsAt != "" {
		if _, err := time.Parse(time.RFC3339, in.StartsAt); err != nil {
			return State{}, errors.Join(ErrInvalid, errors.New("starts_at must be RFC 3339"))
		}
	}
	w, ok := g.src.(Writer)
	if !ok {
		return State{}, errors.New("maintenance: no writable store")
	}
	val, _ := json.Marshal(map[string]string{"mode": in.Mode, "message": in.Message, "starts_at": in.StartsAt})
	if err := w.Set(ctx, Key, string(val), ttl); err != nil {
		return State{}, err
	}
	return g.refresh(ctx), nil
}

// Delete removes the key: the static mode (GATEKEEPER_MAINTENANCE) applies again, which is off by default.
func (g *Gate) Delete(ctx context.Context) (State, error) {
	w, ok := g.src.(Writer)
	if !ok {
		return State{}, errors.New("maintenance: no writable store")
	}
	if err := w.Del(ctx, Key); err != nil {
		return State{}, err
	}
	return g.refresh(ctx), nil
}

// refresh drops the cache so the change is seen at once by this replica (the others see it within two seconds).
func (g *Gate) refresh(ctx context.Context) State {
	g.mu.Lock()
	g.hasLast = false
	g.mu.Unlock()
	return g.State(ctx)
}

func (g *Gate) static() State {
	m := g.cfg.Mode
	if m != Announce && m != Block {
		m = Off
	}
	return State{Mode: m, Message: g.cfg.Message, RetryAfter: int(g.cfg.RetryAfter / time.Second)}
}

func (g *Gate) parse(v string) State {
	st := g.static()
	st.Mode = Block
	var in struct {
		Mode     string `json:"mode"`
		Message  string `json:"message"`
		StartsAt string `json:"starts_at"`
	}
	if len(v) == 0 || v[0] != '{' || json.Unmarshal([]byte(v), &in) != nil {
		if v != "" {
			st.Message = v
		}
		return st
	}
	if in.Mode == Announce || in.Mode == Off {
		st.Mode = in.Mode
	}
	if in.Message != "" {
		st.Message = in.Message
	}
	if _, err := time.Parse(time.RFC3339, in.StartsAt); err == nil {
		st.StartsAt = in.StartsAt
	}
	return st
}

// Handler is the Gin middleware: in block mode it answers 503 to everything except the paths that always pass and
// the requests that carry the bypass token.
func (g *Gate) Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		st := g.State(c.Request.Context())
		if st.Mode != Block || g.passes(c) || g.bypass(c) {
			c.Next()
			return
		}
		metrics.MaintenanceBlocked()
		g.cors(c)
		c.Header("Retry-After", strconv.Itoa(st.RetryAfter))
		c.Header("Cache-Control", "no-store")
		if c.Request.Method == http.MethodOptions {
			c.AbortWithStatus(http.StatusNoContent)
			return
		}
		if acceptsHTML(c.GetHeader("Accept")) {
			c.Header("Content-Type", "text/html; charset=utf-8")
			c.Status(http.StatusServiceUnavailable)
			_, _ = c.Writer.WriteString(page(st))
			c.Abort()
			return
		}
		c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"error": gin.H{"code": "maintenance", "message": st.Message}})
	}
}

// passes: the paths that always pass, and GET /auth/me so that the admin app still knows its session (and its CSRF
// token) and can switch the mode off; the handler of PUT/DELETE /api/system/maintenance checks the permission.
func (g *Gate) passes(c *gin.Context) bool {
	if slices.Contains(passPaths, c.Request.URL.Path) {
		return true
	}
	return c.Request.Method == http.MethodGet && c.Request.URL.Path == "/auth/me"
}

func (g *Gate) bypass(c *gin.Context) bool {
	t := c.GetHeader(BypassHeader)
	return g.cfg.BypassToken != "" && t != "" && subtle.ConstantTimeCompare([]byte(t), []byte(g.cfg.BypassToken)) == 1
}

// cors lets the web apps read the 503 (the CORS middleware of the BFF runs after this one).
func (g *Gate) cors(c *gin.Context) {
	origin := c.GetHeader("Origin")
	if origin == "" {
		return
	}
	h := c.Writer.Header()
	h.Add("Vary", "Origin")
	if !slices.Contains(g.cfg.Origins, origin) {
		return
	}
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Access-Control-Allow-Credentials", "true")
	if c.Request.Method == http.MethodOptions {
		h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE")
		h.Set("Access-Control-Allow-Headers", "Content-Type, Csrf-Token, Authorization")
		h.Set("Access-Control-Max-Age", "600")
	}
}

func acceptsHTML(accept string) bool { return strings.Contains(accept, "text/html") }

func page(st State) string {
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
		`<title>Maintenance</title><style>body{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f6f7f9;color:#1f2933}` +
		`main{max-width:28rem;padding:2rem;text-align:center}</style></head><body><main><h1>Maintenance</h1><p>` +
		html.EscapeString(st.Message) + `</p><p>Please try again in ` + strconv.Itoa((st.RetryAfter+59)/60) + ` minute(s).</p></main></body></html>`
}
