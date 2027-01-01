package relay

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/sesori-ai/sesori_relay_server/internal/protocol"
)

func (e *testEnv) postInternal(t *testing.T, path, secret, body string) int {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, e.httpServer.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	request.Header.Set("X-Relay-Secret", secret)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	_ = response.Body.Close()
	return response.StatusCode
}

func signedOutBody(userID string, issuedUpTo time.Time) string {
	return fmt.Sprintf(`{"userId":%q,"tokensIssuedUpTo":%d,"tokensExpireAt":%d}`,
		userID, issuedUpTo.Unix(), issuedUpTo.Add(15*time.Minute).Unix())
}

func (e *testEnv) signOut(t *testing.T, userID string, issuedUpTo time.Time) {
	t.Helper()
	if got := e.postInternal(t, "/internal/account-signed-out", testRelaySecret, signedOutBody(userID, issuedUpTo)); got != http.StatusNoContent {
		t.Fatalf("account-signed-out status = %d, want 204", got)
	}
}

// expectClosedWith reads past control messages until the connection closes.
func expectClosedWith(t *testing.T, conn *websocket.Conn, want websocket.StatusCode) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		if _, _, err := conn.Read(ctx); err != nil {
			if got := websocket.CloseStatus(err); got != want {
				t.Fatalf("close status = %d (%v), want %d", got, err, want)
			}
			return
		}
	}
}

func expectStillRouted(t *testing.T, phone, bridge *websocket.Conn, payload string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := phone.Write(ctx, websocket.MessageBinary, []byte(payload)); err != nil {
		t.Fatalf("phone write: %v", err)
	}
	for {
		messageType, data, err := bridge.Read(ctx)
		if err != nil {
			t.Fatalf("bridge read: %v", err)
		}
		if messageType == websocket.MessageBinary {
			if got := string(data[2:]); got != payload {
				t.Fatalf("bridge got %q, want %q", got, payload)
			}
			return
		}
	}
}

func TestAccountSignedOutClosesOnlyThatAccount(t *testing.T) {
	env := newTestEnv(t)
	bridgeA := env.connectBridgeWithID(t, "user-signed-out", "br_signedOut0001")
	defer bridgeA.CloseNow()
	bridgeB := env.connectBridgeWithID(t, "user-signed-out", "br_signedOut0002")
	defer bridgeB.CloseNow()
	phone, _ := env.connectPhone(t, "user-signed-out")
	defer phone.CloseNow()
	otherBridge := env.connectBridge(t, "user-other")
	defer otherBridge.CloseNow()
	otherPhone, _ := env.connectPhone(t, "user-other")
	defer otherPhone.CloseNow()

	env.signOut(t, "user-signed-out", time.Now())

	for _, conn := range []*websocket.Conn{bridgeA, bridgeB, phone} {
		expectClosedWith(t, conn, protocol.CloseAuthFailure)
	}
	expectStillRouted(t, otherPhone, otherBridge, "still here")
}

func TestAccountSignedOutRefusesOldTokensAndAcceptsNewSignIn(t *testing.T) {
	env := newTestEnv(t)
	const userID = "user-signs-in-again"
	signedOutAt := time.Now().Add(-time.Minute).Truncate(time.Second)
	env.signOut(t, userID, signedOutAt)

	ctx := context.Background()
	for _, issuedAt := range []time.Time{signedOutAt.Add(-time.Minute), signedOutAt} {
		old, err := env.dial(ctx)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer old.CloseNow()
		if err := sendAuth(ctx, old, env.makeAccessTokenIssuedAt(userID, issuedAt), "phone", ""); err != nil {
			t.Fatalf("sendAuth: %v", err)
		}
		expectClosedWith(t, old, protocol.CloseAuthFailure)
	}

	bridge := env.connectBridge(t, userID)
	defer bridge.CloseNow()
	phone, _ := env.connectPhone(t, userID)
	defer phone.CloseNow()

	// A repeat of the same call, and a late one for an earlier sign-out, leave
	// the new sign-in connected and don't let the old tokens back in.
	env.signOut(t, userID, signedOutAt)
	env.signOut(t, userID, signedOutAt.Add(-time.Hour))
	expectStillRouted(t, phone, bridge, "new sign-in")
	if env.relay.connections.Add(userID, &openConnection{tokenIssuedAt: signedOutAt}) {
		t.Fatal("a late call for an earlier sign-out let an old token back in")
	}
}

func TestBridgeRemovedClosesOnlyThatBridge(t *testing.T) {
	env := newTestEnv(t)
	const userID = "user-removes-bridge"
	const removedID = "br_removedBridge"
	kept := env.connectBridgeWithID(t, userID, "br_keptBridge001")
	defer kept.CloseNow()
	removed := env.connectBridgeWithID(t, userID, removedID)
	defer removed.CloseNow()
	pinnedPhone, _ := env.connectPhoneWithBridgeID(t, userID, removedID)
	defer pinnedPhone.CloseNow()
	keptPhone, _ := env.connectPhoneWithBridgeID(t, userID, "br_keptBridge001")
	defer keptPhone.CloseNow()
	// Another account's bridge with the same id is someone else's.
	otherBridge := env.connectBridgeWithID(t, "user-same-id", removedID)
	defer otherBridge.CloseNow()
	otherPhone, _ := env.connectPhone(t, "user-same-id")
	defer otherPhone.CloseNow()

	body := fmt.Sprintf(`{"userId":%q,"bridgeId":%q}`, userID, removedID)
	if got := env.postInternal(t, "/internal/bridge-removed", testRelaySecret, body); got != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", got)
	}

	expectClosedWith(t, removed, protocol.CloseBridgeRevoked)
	// The phone that talked to it stays connected and hears that it left.
	message := readTextMsg(t, pinnedPhone, 2*time.Second)
	for strings.Contains(string(message), protocol.TypeBridgePresence) {
		message = readTextMsg(t, pinnedPhone, 2*time.Second)
	}
	if !strings.Contains(string(message), protocol.TypeBridgeDisconnected) {
		t.Fatalf("pinned phone got %s, want bridge_disconnected", message)
	}
	expectStillRouted(t, keptPhone, kept, "kept")
	expectStillRouted(t, otherPhone, otherBridge, "other account")
}

func TestInternalRoutesRejectInvalidRequests(t *testing.T) {
	env := newTestEnv(t)
	now := time.Now()
	tests := []struct {
		name, path, secret, body string
		want                     int
	}{
		{"wrong secret", "/internal/account-signed-out", "wrong", signedOutBody("user", now), http.StatusUnauthorized},
		{"no secret", "/internal/bridge-removed", "", `{"userId":"user","bridgeId":"br_removedBridge"}`, http.StatusUnauthorized},
		{"not JSON", "/internal/account-signed-out", testRelaySecret, "nope", http.StatusBadRequest},
		{"no user", "/internal/account-signed-out", testRelaySecret, signedOutBody("", now), http.StatusBadRequest},
		{"no times", "/internal/account-signed-out", testRelaySecret, `{"userId":"user"}`, http.StatusBadRequest},
		{"bad bridge id", "/internal/bridge-removed", testRelaySecret, `{"userId":"user","bridgeId":"nope"}`, http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := env.postInternal(t, tt.path, tt.secret, tt.body); got != tt.want {
				t.Fatalf("status = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestInternalRoutesAreAbsentWithoutSecret(t *testing.T) {
	env := newTestEnv(t)
	env.relay.relaySecret = ""
	env.httpServer.Config.Handler = env.relay.routes()
	if got := env.postInternal(t, "/internal/account-signed-out", "", signedOutBody("user", time.Now())); got != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", got)
	}
}

func TestOpenConnectionsForgetExpiredSignOutsAndClosedConnections(t *testing.T) {
	open := newOpenConnections()
	now := time.Now()
	open.SignOut("long-ago", signOut{tokensIssuedUpTo: now.Add(-time.Hour), tokensExpireAt: now.Add(-45 * time.Minute)})
	open.SignOut("recent", signOut{tokensIssuedUpTo: now, tokensExpireAt: now.Add(15 * time.Minute)})
	if _, kept := open.signOuts["long-ago"]; kept || len(open.signOuts) != 1 {
		t.Fatalf("sign-outs = %v, want only the recent one", open.signOuts)
	}

	connection := &openConnection{tokenIssuedAt: now}
	if !open.Add("user", connection) {
		t.Fatal("Add refused a connection of an account that never signed out")
	}
	open.Remove("user", connection)
	if len(open.byUser) != 0 {
		t.Fatalf("connections left after Remove: %v", open.byUser)
	}
}
