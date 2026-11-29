// Package metrics counts what gatekeeper does beyond the shared gocommon metrics (grpc_client_* per upstream, http_*):
// the open event streams and the life of the sessions. Every label takes a value from the fixed sets below.
package metrics

import "github.com/prometheus/client_golang/prometheus"

// Session events.
const (
	SessionCreated     = "created"      // a sign in completed
	SessionLogout      = "logout"       // the user signed out
	SessionRevoked     = "revoked"      // the token no longer verifies or the refresh token was refused: the session ended
	SessionBackChannel = "back_channel" // identity ended it (back-channel logout)
)

var (
	sseStreams = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "gatekeeper_sse_streams", Help: "Server-sent event streams open right now.",
	})
	sessions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gatekeeper_sessions_total", Help: "Session events, by event (created, logout, revoked, back_channel).",
	}, []string{"event"})
)

// Collectors are the collectors to give to gocommon's metrics.NewRegistry.
func Collectors() []prometheus.Collector { return []prometheus.Collector{sseStreams, sessions} }

// StreamOpened and StreamClosed bracket an event stream.
func StreamOpened() { sseStreams.Inc() }
func StreamClosed() { sseStreams.Dec() }

// Session records n sessions of the event.
func Session(event string, n int) {
	if n > 0 {
		sessions.WithLabelValues(event).Add(float64(n))
	}
}
