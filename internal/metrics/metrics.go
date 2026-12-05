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
	maintenance = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "gatekeeper_maintenance", Help: "1 while the maintenance mode blocks the traffic, else 0.",
	})
	maintenanceBlocked = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "gatekeeper_maintenance_blocked_total", Help: "Requests answered 503 by the maintenance mode.",
	})
	sessions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gatekeeper_sessions_total", Help: "Session events, by event (created, logout, revoked, back_channel).",
	}, []string{"event"})
)

// Collectors are the collectors to give to gocommon's metrics.NewRegistry.
func Collectors() []prometheus.Collector {
	return []prometheus.Collector{sseStreams, sessions, maintenance, maintenanceBlocked}
}

// StreamOpened and StreamClosed bracket an event stream.
func StreamOpened() { sseStreams.Inc() }
func StreamClosed() { sseStreams.Dec() }

// Session records n sessions of the event.
func Session(event string, n int) {
	if n > 0 {
		sessions.WithLabelValues(event).Add(float64(n))
	}
}

// Maintenance sets the gauge of the maintenance mode (true: blocking).
func Maintenance(on bool) {
	if on {
		maintenance.Set(1)
	} else {
		maintenance.Set(0)
	}
}

// MaintenanceBlocked counts a request refused by the maintenance mode.
func MaintenanceBlocked() { maintenanceBlocked.Inc() }
