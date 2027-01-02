package relay

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// A client whose TCP connection ends without a WebSocket close must not leave
// the relay's side of the connection open.
func TestHandler_ClosesConnectionWhenClientDropsTCP(t *testing.T) {
	for _, role := range []string{"phone", "bridge"} {
		t.Run(role, func(t *testing.T) {
			env := newTestEnv(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			var tcp *net.TCPConn
			client := &http.Client{Transport: &http.Transport{
				DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
					conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
					if err != nil {
						return nil, err
					}
					tcp = conn.(*net.TCPConn)
					return conn, nil
				},
			}}
			conn, _, err := websocket.Dial(ctx, env.wsURL(), &websocket.DialOptions{HTTPClient: client})
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.CloseNow()
			if err := sendAuth(ctx, conn, env.makeAccessToken("user1"), role, "br_defaultTest01"); err != nil {
				t.Fatalf("sendAuth: %v", err)
			}
			waitForGroups(t, env, 1)

			// The relay reads the end of the stream; the client can still see
			// whether the relay closes its own side.
			if err := tcp.CloseWrite(); err != nil {
				t.Fatalf("CloseWrite: %v", err)
			}
			waitForGroups(t, env, 0)
			if err := tcp.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatalf("SetReadDeadline: %v", err)
			}
			if _, err := io.Copy(io.Discard, tcp); err != nil {
				t.Fatalf("relay did not close the connection: %v", err)
			}
		})
	}
}

// waitForGroups waits until the relay holds want account groups: one once the
// only client has joined, none once its handler has cleaned up.
func waitForGroups(t *testing.T, env *testEnv, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for env.relay.manager.Count() != want {
		if time.Now().After(deadline) {
			t.Fatalf("expected %d groups, got %d", want, env.relay.manager.Count())
		}
		time.Sleep(5 * time.Millisecond)
	}
}
