package relay

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/sesori-ai/sesori_relay_server/internal/auth"
	"github.com/sesori-ai/sesori_relay_server/internal/notifications"
)

const connectionStatsLogInterval = 10 * time.Minute

// Server is the relay WebSocket server. It manages rooms, rate limiting, and
// delegates authentication to the provided Authenticator (nil = auth disabled).
type Server struct {
	addr                string
	manager             *GroupManager
	rateLimiter         *RateLimiter
	httpServer          *http.Server
	jwtAuth             *auth.JWTAuthenticator
	notifications       *notifications.Client
	trustCFConnectingIP bool
	connections         *openConnections
	relaySecret         string
}

// NewServer creates a relay server. Pass a nil authenticator to disable auth.
// trustCFConnectingIP uses Cloudflare's visitor IP header for rate limiting and
// must only be enabled when direct access to the origin is blocked. relaySecret
// authenticates the auth server's /internal/* calls, which exist only when it
// is set.
func NewServer(
	addr string,
	jwtAuth *auth.JWTAuthenticator,
	notifs *notifications.Client,
	trustCFConnectingIP bool,
	relaySecret string,
) *Server {
	return &Server{
		addr:                addr,
		manager:             NewGroupManager(),
		rateLimiter:         NewRateLimiter(defaultMaxPerIP, defaultMaxRooms),
		jwtAuth:             jwtAuth,
		notifications:       notifs,
		trustCFConnectingIP: trustCFConnectingIP,
		connections:         newOpenConnections(),
		relaySecret:         relaySecret,
	}
}

func (s *Server) Manager() *GroupManager {
	return s.manager
}

func (s *Server) Start(ctx context.Context) error {
	statsCtx, stopStats := context.WithCancel(ctx)
	defer stopStats()
	go s.logConnectionStats(statsCtx)

	s.httpServer = &http.Server{
		Addr:    s.addr,
		Handler: s.routes(),
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = s.httpServer.Shutdown(shutdownCtx)
	}()

	return s.httpServer.ListenAndServe()
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws", s.handleWebSocket)
	mux.HandleFunc("GET /status", handleStatus)
	mux.HandleFunc("GET /health", s.handleHealth)
	if s.relaySecret != "" {
		mux.HandleFunc("POST /internal/account-signed-out", s.handleAccountSignedOut)
		mux.HandleFunc("POST /internal/bridge-removed", s.handleBridgeRemoved)
	}
	return mux
}

func (s *Server) logConnectionStats(ctx context.Context) {
	ticker := time.NewTicker(connectionStatsLogInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			stats := s.rateLimiter.ConnectionStats()
			slog.Info(
				"relay connection stats",
				"activeConnections", stats.ActiveConnections,
				"activeClientIPs", stats.ActiveClientIPs,
				"maxConnectionsPerIP", stats.MaxConnectionsPerIP,
				"rejectedConnections", stats.RejectedConnections,
				"activeGroups", s.manager.Count(),
			)
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpServer == nil {
		return nil
	}
	return s.httpServer.Shutdown(ctx)
}

func handleStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "ok",
		"groups": s.manager.Count(),
	})
}
