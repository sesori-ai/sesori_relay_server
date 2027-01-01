package relay

import (
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/sesori-ai/sesori_relay_server/internal/protocol"
)

// relaySecretHeader carries RELAY_WEBHOOK_SECRET in both directions: on the
// relay's bridge-status reports and on the auth server's calls below.
const relaySecretHeader = "X-Relay-Secret"

const maxInternalBodyBytes = 4 * 1024

// accountSignedOutRequest ends every sign-in of an account up to a moment.
// Both times are Unix seconds on the auth server's clock, like the tokens' own
// iat and exp claims.
type accountSignedOutRequest struct {
	UserID           string `json:"userId"`
	TokensIssuedUpTo int64  `json:"tokensIssuedUpTo"`
	TokensExpireAt   int64  `json:"tokensExpireAt"`
}

type bridgeRemovedRequest struct {
	UserID   string `json:"userId"`
	BridgeID string `json:"bridgeId"`
}

func (s *Server) handleAccountSignedOut(w http.ResponseWriter, r *http.Request) {
	var body accountSignedOutRequest
	if !s.readInternalRequest(w, r, &body) {
		return
	}
	if body.UserID == "" || body.TokensIssuedUpTo <= 0 || body.TokensExpireAt <= body.TokensIssuedUpTo {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	ended := s.connections.SignOut(body.UserID, signOut{
		tokensIssuedUpTo: time.Unix(body.TokensIssuedUpTo, 0),
		tokensExpireAt:   time.Unix(body.TokensExpireAt, 0),
	})
	closeAll(ended, protocol.CloseAuthFailure, "signed out")
	slog.Info("account signed out", "closedConnections", len(ended))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleBridgeRemoved(w http.ResponseWriter, r *http.Request) {
	var body bridgeRemovedRequest
	if !s.readInternalRequest(w, r, &body) {
		return
	}
	if body.UserID == "" || !bridgeIDRegexp.MatchString(body.BridgeID) {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	removed := s.connections.Bridge(body.UserID, body.BridgeID)
	closeAll(removed, protocol.CloseBridgeRevoked, "bridge revoked")
	slog.Info("bridge removed", "closedConnections", len(removed))
	w.WriteHeader(http.StatusNoContent)
}

// readInternalRequest checks the shared secret and decodes the body into
// target. When it returns false it has answered the request.
func (s *Server) readInternalRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get(relaySecretHeader)), []byte(s.relaySecret)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxInternalBodyBytes)).Decode(target); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return false
	}
	return true
}

// closeAll closes every connection with code without waiting for the peers'
// close handshakes. Each connection's own handler then does its cleanup.
func closeAll(connections []*openConnection, code websocket.StatusCode, reason string) {
	for _, connection := range connections {
		go func() { _ = connection.conn.Close(code, reason) }()
	}
}
