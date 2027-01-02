package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/golang-jwt/jwt/v5"
	"github.com/sesori-ai/sesori_relay_server/internal/auth"
	"github.com/sesori-ai/sesori_relay_server/internal/notifications"
	"github.com/sesori-ai/sesori_relay_server/internal/protocol"
)

const testRelaySecret = "test-relay-secret"

type testEnv struct {
	relay      *Server
	httpServer *httptest.Server
	privateKey *rsa.PrivateKey
}

type testEnvOpts struct {
	notificationsClient *notifications.Client
	trustCFConnectingIP bool
}

func newTestEnv(t *testing.T, opts ...testEnvOpts) *testEnv {
	t.Helper()

	var o testEnvOpts
	if len(opts) > 0 {
		o = opts[0]
	}

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	keyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(pubPEM)
	}))
	t.Cleanup(keyServer.Close)

	ks := auth.NewKeyStore(keyServer.URL)
	if err := ks.Load(); err != nil {
		t.Fatalf("KeyStore.Load: %v", err)
	}

	jwtAuth := auth.NewJWTAuthenticator(ks)
	relayServer := NewServer(":0", jwtAuth, o.notificationsClient, o.trustCFConnectingIP, testRelaySecret)

	httpSrv := httptest.NewServer(relayServer.routes())
	t.Cleanup(httpSrv.Close)

	return &testEnv{
		relay:      relayServer,
		httpServer: httpSrv,
		privateKey: privateKey,
	}
}

func TestResolveClientIP(t *testing.T) {
	tests := []struct {
		name                string
		remoteAddr          string
		cfConnectingIP      []string
		trustCFConnectingIP bool
		wantAddress         string
		wantPeerAddress     string
		wantSource          clientIPSource
	}{
		{
			name:                "ignores spoofed header when trust is disabled",
			remoteAddr:          "10.0.0.7:4312",
			cfConnectingIP:      []string{"198.51.100.44"},
			trustCFConnectingIP: false,
			wantAddress:         "10.0.0.7",
			wantPeerAddress:     "10.0.0.7",
			wantSource:          clientIPSourceRemoteAddr,
		},
		{
			name:                "uses trusted Cloudflare IPv4 address",
			remoteAddr:          "10.0.0.7:4312",
			cfConnectingIP:      []string{"198.51.100.44"},
			trustCFConnectingIP: true,
			wantAddress:         "198.51.100.44",
			wantPeerAddress:     "10.0.0.7",
			wantSource:          clientIPSourceCFConnectingIP,
		},
		{
			name:                "canonicalizes trusted Cloudflare IPv6 address",
			remoteAddr:          "[2001:db8::2]:4312",
			cfConnectingIP:      []string{"2001:0db8:0:0::7"},
			trustCFConnectingIP: true,
			wantAddress:         "2001:db8::7",
			wantPeerAddress:     "2001:db8::2",
			wantSource:          clientIPSourceCFConnectingIP,
		},
		{
			name:                "rejects malformed trusted header",
			remoteAddr:          "10.0.0.7:4312",
			cfConnectingIP:      []string{"not-an-ip"},
			trustCFConnectingIP: true,
			wantAddress:         "10.0.0.7",
			wantPeerAddress:     "10.0.0.7",
			wantSource:          clientIPSourceRemoteAddr,
		},
		{
			name:                "rejects comma-separated trusted header",
			remoteAddr:          "10.0.0.7:4312",
			cfConnectingIP:      []string{"198.51.100.44, 203.0.113.9"},
			trustCFConnectingIP: true,
			wantAddress:         "10.0.0.7",
			wantPeerAddress:     "10.0.0.7",
			wantSource:          clientIPSourceRemoteAddr,
		},
		{
			name:                "rejects duplicate trusted headers",
			remoteAddr:          "10.0.0.7:4312",
			cfConnectingIP:      []string{"198.51.100.44", "203.0.113.9"},
			trustCFConnectingIP: true,
			wantAddress:         "10.0.0.7",
			wantPeerAddress:     "10.0.0.7",
			wantSource:          clientIPSourceRemoteAddr,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "http://relay.test/ws", nil)
			request.RemoteAddr = tt.remoteAddr
			for _, value := range tt.cfConnectingIP {
				request.Header.Add(cfConnectingIPHeader, value)
			}

			got := resolveClientIP(request, tt.trustCFConnectingIP)
			if got.address != tt.wantAddress {
				t.Errorf("address = %q, want %q", got.address, tt.wantAddress)
			}
			if got.peerAddress != tt.wantPeerAddress {
				t.Errorf("peerAddress = %q, want %q", got.peerAddress, tt.wantPeerAddress)
			}
			if got.source != tt.wantSource {
				t.Errorf("source = %q, want %q", got.source, tt.wantSource)
			}
		})
	}
}

func TestHandleWebSocketRateLimitsByTrustedCloudflareIP(t *testing.T) {
	server := &Server{
		manager:             NewGroupManager(),
		rateLimiter:         NewRateLimiter(1, 100),
		trustCFConnectingIP: true,
	}
	const clientIP = "198.51.100.44"
	if !server.rateLimiter.AllowConnection(clientIP) {
		t.Fatal("failed to occupy the trusted client IP bucket")
	}

	request := httptest.NewRequest(http.MethodGet, "http://relay.test/ws", nil)
	request.RemoteAddr = "10.0.0.7:4312"
	request.Header.Set(cfConnectingIPHeader, clientIP)
	response := httptest.NewRecorder()

	server.handleWebSocket(response, request)

	if response.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusTooManyRequests)
	}
	if got := server.rateLimiter.ConnectionStats().RejectedConnections; got != 1 {
		t.Fatalf("rejected connections = %d, want 1", got)
	}
}

func (e *testEnv) wsURL() string {
	return "ws" + strings.TrimPrefix(e.httpServer.URL, "http") + "/ws"
}

func (e *testEnv) makeToken(userID string) string {
	return e.makeAccessToken(userID)
}

func (e *testEnv) makeAccessToken(userID string) string {
	return e.makeAccessTokenIssuedAt(userID, time.Now())
}

func (e *testEnv) makeAccessTokenIssuedAt(userID string, issuedAt time.Time) string {
	claims := jwt.MapClaims{
		"userId":    userID,
		"tokenType": "access",
		"aud":       "mobile",
		"iss":       "auth-backend",
		"iat":       float64(issuedAt.Unix()),
		"exp":       float64(time.Now().Add(time.Hour).Unix()),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	signed, err := token.SignedString(e.privateKey)
	if err != nil {
		panic(fmt.Sprintf("SignedString: %v", err))
	}
	return signed
}

// makeBridgeToken mints a legacy bridge-typed JWT. The auth server no longer
// issues these; the relay must reject them for both roles.
func (e *testEnv) makeBridgeToken(userID, bridgeID string) string {
	claims := jwt.MapClaims{
		"userId":    userID,
		"bridgeId":  bridgeID,
		"tokenType": "bridge",
		"aud":       "bridge",
		"iss":       "auth-backend",
		"exp":       float64(time.Now().Add(time.Hour).Unix()),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	signed, err := token.SignedString(e.privateKey)
	if err != nil {
		panic(fmt.Sprintf("SignedString: %v", err))
	}
	return signed
}

func (e *testEnv) dial(ctx context.Context) (*websocket.Conn, error) {
	conn, _, err := websocket.Dial(ctx, e.wsURL(), nil)
	return conn, err
}

func sendAuth(ctx context.Context, conn *websocket.Conn, token, role, bridgeID string) error {
	var msg string
	if bridgeID == "" {
		msg = fmt.Sprintf(`{"type":"auth","token":"%s","role":"%s"}`, token, role)
	} else {
		msg = fmt.Sprintf(`{"type":"auth","token":"%s","role":"%s","bridgeId":%q}`, token, role, bridgeID)
	}
	return conn.Write(ctx, websocket.MessageText, []byte(msg))
}

func (e *testEnv) connectBridge(t *testing.T, userID string) *websocket.Conn {
	return e.connectBridgeWithID(t, userID, "br_defaultTest01")
}

func (e *testEnv) connectBridgeWithID(t *testing.T, userID, bridgeID string) *websocket.Conn {
	t.Helper()
	ctx := context.Background()
	conn, err := e.dial(ctx)
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	if err := sendAuth(ctx, conn, e.makeAccessToken(userID), "bridge", bridgeID); err != nil {
		conn.CloseNow()
		t.Fatalf("sendAuth bridge: %v", err)
	}
	time.Sleep(60 * time.Millisecond)
	return conn
}

func (e *testEnv) connectBridgeNoID(t *testing.T, userID string) *websocket.Conn {
	return e.connectBridgeWithID(t, userID, "")
}

func (e *testEnv) connectPhone(t *testing.T, userID string) (*websocket.Conn, []byte) {
	t.Helper()
	return e.connectPhoneWithBridgeID(t, userID, "")
}

// connectPhoneWithBridgeID connects a phone pinned to bridgeID; an empty id is
// an older app that names no bridge.
func (e *testEnv) connectPhoneWithBridgeID(t *testing.T, userID, bridgeID string) (*websocket.Conn, []byte) {
	t.Helper()
	ctx := context.Background()
	conn, err := e.dial(ctx)
	if err != nil {
		t.Fatalf("dial phone: %v", err)
	}
	if err := sendAuth(ctx, conn, e.makeToken(userID), "phone", bridgeID); err != nil {
		conn.CloseNow()
		t.Fatalf("sendAuth phone: %v", err)
	}
	firstMsg := readTextMsg(t, conn, 2*time.Second)
	return conn, firstMsg
}

func readTextMsg(t *testing.T, conn *websocket.Conn, timeout time.Duration) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	msgType, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("readTextMsg: %v", err)
	}
	if msgType != websocket.MessageText {
		t.Fatalf("expected text message, got type %d", msgType)
	}
	return data
}

func readBinaryMsg(t *testing.T, conn *websocket.Conn, timeout time.Duration) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	msgType, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("readBinaryMsg: %v", err)
	}
	if msgType != websocket.MessageBinary {
		t.Fatalf("expected binary message, got type %d", msgType)
	}
	return data
}

// waitUntil polls condition and fails the test if it does not hold in time.
func waitUntil(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func expectClose(t *testing.T, conn *websocket.Conn, expected websocket.StatusCode) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _, err := conn.Read(ctx)
	if err == nil {
		t.Fatal("expected connection to be closed, but read succeeded")
	}
	code := websocket.CloseStatus(err)
	if code != expected {
		t.Errorf("expected close code %d, got %d (err: %v)", expected, code, err)
	}
}

func expectAnyClose(t *testing.T, conn *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _, err := conn.Read(ctx)
	if err == nil {
		t.Fatal("expected connection to be closed, but read succeeded")
	}
}

func expectNoMsg(t *testing.T, conn *websocket.Conn, timeout time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, _, err := conn.Read(ctx)
	if err == nil {
		t.Error("expected no message but received one")
	}
}

// expectOpen reads with a timeout and asserts the connection was NOT closed
// by the server: a read timeout means the connection is still open, while a
// close frame surfaces its status code.
func expectOpen(t *testing.T, conn *websocket.Conn, timeout time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, _, err := conn.Read(ctx)
	if err == nil {
		t.Fatal("expected no message on open connection, but received one")
	}
	if status := websocket.CloseStatus(err); status != -1 {
		t.Fatalf("expected connection to stay open, got close status %d (err: %v)", status, err)
	}
}

func parseJSON(t *testing.T, data []byte) map[string]interface{} {
	t.Helper()
	var m map[string]interface{}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("parseJSON %q: %v", data, err)
	}
	return m
}

func TestHandler_AuthRequired_BinaryMessage(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	conn, err := env.dial(ctx)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.CloseNow()

	if err := conn.Write(ctx, websocket.MessageBinary, []byte("binary")); err != nil {
		t.Fatalf("write: %v", err)
	}
	expectClose(t, conn, websocket.StatusCode(protocol.CloseAuthRequired))
}

func TestHandler_AuthFailure_InvalidJSON(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	conn, err := env.dial(ctx)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.CloseNow()

	if err := conn.Write(ctx, websocket.MessageText, []byte("not json")); err != nil {
		t.Fatalf("write: %v", err)
	}
	expectClose(t, conn, websocket.StatusCode(protocol.CloseAuthFailure))
}

func TestHandler_AuthFailure_InvalidToken(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	conn, err := env.dial(ctx)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.CloseNow()

	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"auth","token":"bad-token","role":"bridge"}`)); err != nil {
		t.Fatalf("write: %v", err)
	}
	expectClose(t, conn, websocket.StatusCode(protocol.CloseAuthFailure))
}

func TestHandler_AuthFailure_InvalidRole(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	conn, err := env.dial(ctx)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.CloseNow()

	token := env.makeToken("user123")
	msg := fmt.Sprintf(`{"type":"auth","token":"%s","role":"admin"}`, token)
	if err := conn.Write(ctx, websocket.MessageText, []byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	expectClose(t, conn, websocket.StatusCode(protocol.CloseAuthFailure))
}

func TestHandler_BridgeConnection(t *testing.T) {
	env := newTestEnv(t)

	bridge := env.connectBridge(t, "user1")
	defer bridge.CloseNow()

	if env.relay.manager.Count() != 1 {
		t.Errorf("expected 1 group, got %d", env.relay.manager.Count())
	}
}

func TestHandler_BridgeReplacement(t *testing.T) {
	env := newTestEnv(t)

	bridge1 := env.connectBridge(t, "user1")
	defer bridge1.CloseNow()

	bridge2 := env.connectBridge(t, "user1")
	defer bridge2.CloseNow()

	// A displaced bridge is closed with the dedicated CloseBridgeReplaced code
	// so it can recognise the takeover and back off instead of tight-looping.
	expectClose(t, bridge1, websocket.StatusCode(protocol.CloseBridgeReplaced))

	if env.relay.manager.Count() != 1 {
		t.Errorf("expected 1 group after replacement, got %d", env.relay.manager.Count())
	}
}

// A bridge displaced by a newer connection must not relay frames to phones,
// even a frame it managed to send before its close completed — the read-loop
// single-active-bridge guard drops it regardless of close/cancel timing.
func TestHandler_DisplacedBridgeDoesNotRelayToPhones(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	bridge1 := env.connectBridge(t, "user1")
	defer bridge1.CloseNow()

	phone, _ := env.connectPhone(t, "user1")
	defer phone.CloseNow()
	readTextMsg(t, bridge1, 2*time.Second) // phone_connected on bridge1

	// Displace bridge1 with a same-id reconnect. Immediately try to relay a
	// frame from the now-stale connection before it has observed its close.
	bridge2 := env.connectBridge(t, "user1")
	defer bridge2.CloseNow()

	payload := []byte("stale-broadcast")
	frame := append([]byte{0x00, 0x00}, payload...)
	// Best-effort: the write may fail if the close already landed; either way
	// the read-loop single-active-bridge guard must drop it.
	_ = bridge1.Write(ctx, websocket.MessageBinary, frame)

	// The phone legitimately receives a bridge_connected text notice for the
	// new bridge and its (repeated) online presence. Assert exactly that (text
	// frames, not the stale binary one): if the guard failed, these reads would
	// instead surface the binary payload.
	expectText(t, phone, connectedNotice("br_defaultTest01"))
	expectText(t, phone, presenceNotice("br_defaultTest01", true))
	// And no stale binary frame follows them.
	expectNoMsg(t, phone, 500*time.Millisecond)
}

func TestHandler_PhoneNoBridge(t *testing.T) {
	env := newTestEnv(t)

	phone, firstMsg := env.connectPhone(t, "user1")
	defer phone.CloseNow()

	// An unpinned phone lost no bridge, so the notice names none.
	if got := string(firstMsg); got != `{"type":"bridge_disconnected"}` {
		t.Errorf("got %s, want a bridge_disconnected without bridgeId", got)
	}
}

func TestHandler_PhoneWithBridge(t *testing.T) {
	env := newTestEnv(t)

	bridge := env.connectBridge(t, "user1")
	defer bridge.CloseNow()

	phone, firstMsg := env.connectPhone(t, "user1")
	defer phone.CloseNow()

	if got, want := string(firstMsg), connectedNotice("br_defaultTest01"); got != want {
		t.Errorf("got %s, want %s", got, want)
	}

	bridgeMsg := readTextMsg(t, bridge, 2*time.Second)
	bm := parseJSON(t, bridgeMsg)
	if bm["type"] != "phone_connected" {
		t.Errorf("bridge expected phone_connected, got %q", bm["type"])
	}
	if _, ok := bm["connId"]; !ok {
		t.Error("phone_connected missing connId field")
	}
}

func TestHandler_PhoneCap(t *testing.T) {
	env := newTestEnv(t)

	phones := make([]*websocket.Conn, 5)
	for i := 0; i < 5; i++ {
		phones[i], _ = env.connectPhone(t, "user1")
		defer phones[i].CloseNow()
	}

	conn6, err := env.dial(context.Background())
	if err != nil {
		t.Fatalf("dial 6th phone: %v", err)
	}
	defer conn6.CloseNow()

	if err := sendAuth(context.Background(), conn6, env.makeToken("user1"), "phone", ""); err != nil {
		t.Fatalf("sendAuth 6th phone: %v", err)
	}
	expectClose(t, conn6, websocket.StatusCode(protocol.CloseAccountFull))
}

func TestHandler_BinaryBroadcast(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	bridge := env.connectBridge(t, "user1")
	defer bridge.CloseNow()

	phone1, _ := env.connectPhone(t, "user1")
	defer phone1.CloseNow()
	readTextMsg(t, bridge, 2*time.Second)

	phone2, _ := env.connectPhone(t, "user1")
	defer phone2.CloseNow()
	readTextMsg(t, bridge, 2*time.Second)

	payload := []byte("broadcast-payload")
	frame := append([]byte{0x00, 0x00}, payload...)
	if err := bridge.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatalf("bridge write: %v", err)
	}

	msg1 := readBinaryMsg(t, phone1, 2*time.Second)
	msg2 := readBinaryMsg(t, phone2, 2*time.Second)

	if string(msg1) != string(payload) {
		t.Errorf("phone1: expected %q, got %q", payload, msg1)
	}
	if string(msg2) != string(payload) {
		t.Errorf("phone2: expected %q, got %q", payload, msg2)
	}
}

func TestHandler_BinaryUnicast(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	bridge := env.connectBridge(t, "user1")
	defer bridge.CloseNow()

	phone1, _ := env.connectPhone(t, "user1")
	defer phone1.CloseNow()
	readTextMsg(t, bridge, 2*time.Second)

	phone2, _ := env.connectPhone(t, "user1")
	defer phone2.CloseNow()
	phone2ConnMsg := readTextMsg(t, bridge, 2*time.Second)
	pm2 := parseJSON(t, phone2ConnMsg)
	connID2 := uint16(pm2["connId"].(float64))

	payload := []byte("unicast-payload")
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[:2], connID2)
	copy(frame[2:], payload)
	if err := bridge.Write(ctx, websocket.MessageBinary, frame); err != nil {
		t.Fatalf("bridge write: %v", err)
	}

	msg2 := readBinaryMsg(t, phone2, 2*time.Second)
	if string(msg2) != string(payload) {
		t.Errorf("phone2: expected %q, got %q", payload, msg2)
	}

	expectNoMsg(t, phone1, 200*time.Millisecond)
}

func TestHandler_PhoneToBridge(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	bridge := env.connectBridge(t, "user1")
	defer bridge.CloseNow()

	phone, _ := env.connectPhone(t, "user1")
	defer phone.CloseNow()

	bridgeMsg := readTextMsg(t, bridge, 2*time.Second)
	bm := parseJSON(t, bridgeMsg)
	connID := uint16(bm["connId"].(float64))

	payload := []byte("from-phone")
	if err := phone.Write(ctx, websocket.MessageBinary, payload); err != nil {
		t.Fatalf("phone write: %v", err)
	}

	data := readBinaryMsg(t, bridge, 2*time.Second)
	if len(data) < 2 {
		t.Fatalf("expected ≥2 bytes, got %d", len(data))
	}
	gotConnID := binary.BigEndian.Uint16(data[:2])
	gotPayload := data[2:]

	if gotConnID != connID {
		t.Errorf("connId: expected %d, got %d", connID, gotConnID)
	}
	if string(gotPayload) != string(payload) {
		t.Errorf("payload: expected %q, got %q", payload, gotPayload)
	}
}

// A phone that stops reading fills the relay's socket buffers until the
// forwarding write blocks. The write deadline must then close that phone, so
// the bridge's read loop keeps serving its other phones.
func TestHandler_StalledPhoneIsClosedAndDoesNotBlockOthers(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	bridge := env.connectBridge(t, "user1")
	defer bridge.CloseNow()

	stalled, _ := env.connectPhone(t, "user1")
	defer stalled.CloseNow()
	stalledConnID := uint16(parseJSON(t, readTextMsg(t, bridge, 2*time.Second))["connId"].(float64))

	healthy, _ := env.connectPhone(t, "user1")
	defer healthy.CloseNow()
	healthyConnID := uint16(parseJSON(t, readTextMsg(t, bridge, 2*time.Second))["connId"].(float64))

	// The stalled phone never reads. 32 MiB is far beyond loopback socket
	// buffers, so the relay's write to it blocks until the deadline.
	const frameSize = 64 * 1024
	frame := make([]byte, 2+frameSize)
	binary.BigEndian.PutUint16(frame[:2], stalledConnID)
	floodDone := make(chan error, 1)
	go func() {
		for i := 0; i < 512; i++ {
			if err := bridge.Write(ctx, websocket.MessageBinary, frame); err != nil {
				floodDone <- err
				return
			}
		}
		floodDone <- nil
	}()

	// The deadline is per write, and the kernel sometimes lets one more write
	// trickle through before the window stays shut, so allow a few deadlines.
	deadline := writeTimeout + time.Second*frameSize/writeAllowanceBytesPerSecond
	disconnected := parseJSON(t, readTextMsg(t, bridge, 3*deadline))
	if disconnected["type"] != "phone_disconnected" || uint16(disconnected["connId"].(float64)) != stalledConnID {
		t.Fatalf("expected phone_disconnected for connId %d, got %v", stalledConnID, disconnected)
	}
	select {
	case err := <-floodDone:
		if err != nil {
			t.Fatalf("bridge flood write: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bridge writes stayed blocked after the stalled phone was closed")
	}

	payload := []byte("still-flowing")
	unicast := append(binary.BigEndian.AppendUint16(nil, healthyConnID), payload...)
	if err := bridge.Write(ctx, websocket.MessageBinary, unicast); err != nil {
		t.Fatalf("bridge write: %v", err)
	}
	if got := readBinaryMsg(t, healthy, 2*time.Second); string(got) != string(payload) {
		t.Errorf("healthy phone: expected %q, got %q", payload, got)
	}
}

func TestHandler_BridgeDisconnect_NotifiesPhones(t *testing.T) {
	env := newTestEnv(t)

	bridge := env.connectBridge(t, "user1")

	phone, firstMsg := env.connectPhone(t, "user1")
	defer phone.CloseNow()

	if got, want := string(firstMsg), connectedNotice("br_defaultTest01"); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	readTextMsg(t, bridge, 2*time.Second)

	bridge.CloseNow()

	expectText(t, phone, disconnectedNotice("br_defaultTest01"))
	expectText(t, phone, presenceNotice("br_defaultTest01", false))
}

func TestHandler_PhoneDisconnect_NotifiesBridge(t *testing.T) {
	env := newTestEnv(t)

	bridge := env.connectBridge(t, "user1")
	defer bridge.CloseNow()

	phone, _ := env.connectPhone(t, "user1")

	bridgeMsg := readTextMsg(t, bridge, 2*time.Second)
	bm := parseJSON(t, bridgeMsg)
	connID := uint16(bm["connId"].(float64))

	phone.CloseNow()

	bridgeMsg2 := readTextMsg(t, bridge, 3*time.Second)
	dm := parseJSON(t, bridgeMsg2)
	if dm["type"] != "phone_disconnected" {
		t.Errorf("expected phone_disconnected, got %q", dm["type"])
	}
	if uint16(dm["connId"].(float64)) != connID {
		t.Errorf("connId: expected %d, got %v", connID, dm["connId"])
	}
}

func TestBinaryFraming_ConnIDParsing(t *testing.T) {
	cases := []struct {
		frame    []byte
		wantID   uint16
		wantData []byte
	}{
		{[]byte{0x00, 0x00, 'a', 'b'}, 0, []byte{'a', 'b'}},
		{[]byte{0x00, 0x03, 'x'}, 3, []byte{'x'}},
		{[]byte{0x01, 0x00, 'y'}, 256, []byte{'y'}},
		{[]byte{0xFF, 0xFF, 'z'}, 65535, []byte{'z'}},
	}

	for _, c := range cases {
		gotID := binary.BigEndian.Uint16(c.frame[:2])
		gotData := c.frame[2:]
		if gotID != c.wantID {
			t.Errorf("frame %v: connId expected %d, got %d", c.frame[:2], c.wantID, gotID)
		}
		if string(gotData) != string(c.wantData) {
			t.Errorf("frame %v: data expected %q, got %q", c.frame[:2], c.wantData, gotData)
		}
	}
}

func TestBinaryFraming_PhonePrepend(t *testing.T) {
	connID := uint16(42)
	payload := []byte("hello")

	framed := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(framed[:2], connID)
	copy(framed[2:], payload)

	if binary.BigEndian.Uint16(framed[:2]) != connID {
		t.Errorf("expected connId %d in prefix", connID)
	}
	if string(framed[2:]) != string(payload) {
		t.Errorf("expected payload %q after prefix", payload)
	}
}

func TestHandler_BridgeID_StoredOnConnection(t *testing.T) {
	env := newTestEnv(t)

	bridge := env.connectBridgeWithID(t, "user1", "br_abc12345")
	defer bridge.CloseNow()

	g := env.relay.manager.GetOrCreateGroup("user1")
	g.mu.Lock()
	registered := g.Bridges["br_abc12345"]
	g.mu.Unlock()
	if registered == nil {
		t.Fatal("expected bridge to be registered under its bridgeId")
	}
	if registered.BridgeID != "br_abc12345" {
		t.Errorf("expected bridgeId br_abc12345 on connection, got %q", registered.BridgeID)
	}
}

// The account's only other connection leaves just as a new one joins. The new
// connection must end up in the group the manager knows, or nobody finds it.
func TestHandler_JoinIsNotLostWhenLastConnectionLeaves(t *testing.T) {
	for _, role := range []string{"phone", "bridge"} {
		t.Run(role, func(t *testing.T) {
			env := newTestEnv(t)
			manager := env.relay.manager
			leaving, _ := env.connectPhone(t, "user1")
			defer leaving.CloseNow()
			group := manager.GetOrCreateGroup("user1")

			// Holding the group's lock stops the new connection right before it
			// joins. The manager must stay locked meanwhile: the cleanup of the
			// last connection needs that lock to remove the group.
			group.mu.Lock()
			unlockGroup := sync.OnceFunc(group.mu.Unlock)
			defer unlockGroup()
			joining, err := env.dial(context.Background())
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer joining.CloseNow()
			if err := sendAuth(context.Background(), joining, env.makeAccessToken("user1"), role, "br_defaultTest01"); err != nil {
				t.Fatalf("sendAuth: %v", err)
			}
			waitUntil(t, "the manager is locked while the new "+role+" joins", func() bool {
				if manager.mu.TryLock() {
					manager.mu.Unlock()
					return false
				}
				return true
			})
			unlockGroup()

			members := func() int {
				group.mu.Lock()
				defer group.mu.Unlock()
				return len(group.Phones) + len(group.Bridges)
			}
			waitUntil(t, "the new "+role+" has joined", func() bool { return members() == 2 })
			leaving.CloseNow()
			waitUntil(t, "the old phone has left", func() bool { return members() == 1 })
			if manager.GetOrCreateGroup("user1") != group {
				t.Fatalf("the new %s is in a group the manager does not know", role)
			}
		})
	}
}

func TestHandler_BridgeAuth_RequiresBridgeID(t *testing.T) {
	env := newTestEnv(t)

	bridge := env.connectBridgeNoID(t, "user1")
	expectClose(t, bridge, websocket.StatusCode(protocol.CloseAuthFailure))

	if env.relay.manager.Count() != 0 {
		t.Errorf("expected 0 groups (rejected), got %d", env.relay.manager.Count())
	}
}

func TestHandler_BridgeAuth_AcceptsBridgeID(t *testing.T) {
	env := newTestEnv(t)

	bridge := env.connectBridgeWithID(t, "user1", "br_abc12345")
	defer bridge.CloseNow()

	if env.relay.manager.Count() != 1 {
		t.Errorf("expected 1 group, got %d", env.relay.manager.Count())
	}
}

func TestHandler_BridgeAuth_AcceptsAccessTokenWithBridgeID(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	conn, err := env.dial(ctx)
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	defer conn.CloseNow()

	if err := sendAuth(ctx, conn, env.makeAccessToken("user1"), "bridge", "br_abc12345"); err != nil {
		t.Fatalf("sendAuth bridge: %v", err)
	}
	time.Sleep(60 * time.Millisecond)

	if env.relay.manager.Count() != 1 {
		t.Errorf("expected 1 group (access token + bridgeId accepted), got %d", env.relay.manager.Count())
	}
}

func TestHandler_BridgeAuth_RejectsBridgeTypedToken(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	conn, err := env.dial(ctx)
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	defer conn.CloseNow()

	if err := sendAuth(ctx, conn, env.makeBridgeToken("user1", "br_tokenBridge01"), "bridge", "br_tokenBridge01"); err != nil {
		t.Fatalf("sendAuth bridge: %v", err)
	}
	expectClose(t, conn, websocket.StatusCode(protocol.CloseAuthFailure))
}

func TestHandler_BridgeAuth_RejectsBridgeTokenWithoutBridgeID(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	conn, err := env.dial(ctx)
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	defer conn.CloseNow()

	if err := sendAuth(ctx, conn, env.makeBridgeToken("user1", "br_tokenBridge01"), "bridge", ""); err != nil {
		t.Fatalf("sendAuth bridge: %v", err)
	}
	expectClose(t, conn, websocket.StatusCode(protocol.CloseAuthFailure))
}

func TestHandler_BridgeAuth_InvalidBridgeID_Format(t *testing.T) {
	env := newTestEnv(t)

	bridge := env.connectBridgeWithID(t, "user1", "not-a-valid-bridge-id")
	expectClose(t, bridge, websocket.StatusCode(protocol.CloseAuthFailure))
}

func TestHandler_BridgeAuth_RejectsShortBridgeID(t *testing.T) {
	env := newTestEnv(t)

	bridge := env.connectBridgeWithID(t, "user1", "br_short")
	expectClose(t, bridge, websocket.StatusCode(protocol.CloseAuthFailure))
}

func TestHandler_PhoneAuth_RejectsInvalidBridgeID(t *testing.T) {
	env := newTestEnv(t)

	for _, bridgeID := range []string{"not-a-valid-bridge-id", "br_short"} {
		ctx := context.Background()
		conn, err := env.dial(ctx)
		if err != nil {
			t.Fatalf("dial phone: %v", err)
		}
		if err := sendAuth(ctx, conn, env.makeToken("user1"), "phone", bridgeID); err != nil {
			t.Fatalf("sendAuth: %v", err)
		}
		expectClose(t, conn, websocket.StatusCode(protocol.CloseAuthFailure))
		conn.CloseNow()
	}
	if env.relay.manager.Count() != 0 {
		t.Errorf("expected 0 groups (rejected), got %d", env.relay.manager.Count())
	}
}

func TestHandler_PhoneAuth_RejectsBridgeToken(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	conn, err := env.dial(ctx)
	if err != nil {
		t.Fatalf("dial phone: %v", err)
	}
	defer conn.CloseNow()

	if err := sendAuth(ctx, conn, env.makeBridgeToken("user1", "br_phoneBridge1"), "phone", ""); err != nil {
		t.Fatalf("sendAuth phone: %v", err)
	}
	expectClose(t, conn, websocket.StatusCode(protocol.CloseAuthFailure))
}

// --- end-to-end: bridgeId is forwarded in the /internal/bridge-status payload ---

func TestHandler_NotificationsClient_ForwardsBridgeID(t *testing.T) {
	const secret = "test-relay-secret"
	const bridgeID = "br_endToEnd1234"

	type captured struct {
		userID   string
		bridgeID string
		status   string
	}

	capturedCh := make(chan captured, 4)
	notifServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Relay-Secret"); got != secret {
			t.Errorf("expected X-Relay-Secret %q, got %q", secret, got)
		}
		var payload struct {
			UserID   string `json:"userId"`
			BridgeID string `json:"bridgeId"`
			Status   string `json:"status"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		select {
		case capturedCh <- captured{userID: payload.UserID, bridgeID: payload.BridgeID, status: payload.Status}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(notifServer.Close)

	notif := notifications.NewClient(notifServer.URL, secret)
	env := newTestEnv(t, testEnvOpts{notificationsClient: notif})

	conn := env.connectBridgeWithID(t, "user1", bridgeID)

	select {
	case c := <-capturedCh:
		if c.userID != "user1" {
			t.Errorf("expected userId user1, got %q", c.userID)
		}
		if c.bridgeID != bridgeID {
			t.Errorf("expected bridgeId %q, got %q", bridgeID, c.bridgeID)
		}
		if c.status != notifications.BridgeStatusConnected {
			t.Errorf("expected status connected, got %q", c.status)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for connected notification")
	}

	conn.CloseNow()

	select {
	case c := <-capturedCh:
		if c.userID != "user1" {
			t.Errorf("expected userId user1, got %q", c.userID)
		}
		if c.bridgeID != bridgeID {
			t.Errorf("expected bridgeId %q, got %q", bridgeID, c.bridgeID)
		}
		if c.status != notifications.BridgeStatusDisconnected {
			t.Errorf("expected status disconnected, got %q", c.status)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for disconnected notification")
	}
}

func TestHandler_BridgeDisconnectPolicyPreservesAwakeEligibility(t *testing.T) {
	const secret = "test-relay-secret"

	type captured struct {
		bridgeID string
		status   string
		event    string
		policy   string
	}
	capturedCh := make(chan captured, 12)
	notifServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			BridgeID string `json:"bridgeId"`
			Status   string `json:"status"`
			Event    string `json:"event"`
			Policy   string `json:"notificationPolicy"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		capturedCh <- captured{
			bridgeID: payload.BridgeID,
			status:   payload.Status,
			event:    payload.Event,
			policy:   payload.Policy,
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(notifServer.Close)

	notif := notifications.NewClient(notifServer.URL, secret)
	env := newTestEnv(t, testEnvOpts{notificationsClient: notif})
	readMatching := func(label string, matches func(captured) bool) captured {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for {
			select {
			case event := <-capturedCh:
				if matches(event) {
					return event
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %s", label)
				return captured{}
			}
		}
	}
	connect := func(bridgeID, policy string) *websocket.Conn {
		t.Helper()
		ctx := context.Background()
		conn, err := env.dial(ctx)
		if err != nil {
			t.Fatalf("dial bridge: %v", err)
		}
		message := fmt.Sprintf(
			`{"type":"auth","token":"%s","role":"bridge","bridgeId":%q,"connectionNotificationPolicy":%q}`,
			env.makeAccessToken("user1"),
			bridgeID,
			policy,
		)
		if err := conn.Write(ctx, websocket.MessageText, []byte(message)); err != nil {
			conn.CloseNow()
			t.Fatalf("send auth: %v", err)
		}
		return conn
	}

	awakeBridgeID := "br_awakePolicy01"
	awakeBridge := connect(awakeBridgeID, protocol.ConnectionNotificationPolicyNormal)
	readMatching("awake connected", func(event captured) bool {
		return event.bridgeID == awakeBridgeID && event.status == notifications.BridgeStatusConnected && event.event == ""
	})
	if err := awakeBridge.Write(context.Background(), websocket.MessageText, []byte(
		`{"type":"bridge_connection_notification_policy","policy":"suppress"}`,
	)); err != nil {
		t.Fatalf("send suppress policy: %v", err)
	}
	readMatching("awake suppress update", func(event captured) bool {
		return event.bridgeID == awakeBridgeID && event.event == "notification_policy" && event.policy == protocol.ConnectionNotificationPolicySuppress
	})
	awakeBridge.CloseNow()
	awakeDisconnect := readMatching("awake disconnect", func(event captured) bool {
		return event.bridgeID == awakeBridgeID && event.status == notifications.BridgeStatusDisconnected
	})
	if awakeDisconnect.policy != protocol.ConnectionNotificationPolicyNormal {
		t.Fatalf("awake connection lost offline eligibility: %+v", awakeDisconnect)
	}

	darkWakeBridgeID := "br_darkWakeOnly1"
	darkWakeBridge := connect(darkWakeBridgeID, protocol.ConnectionNotificationPolicySuppress)
	readMatching("DarkWake connected", func(event captured) bool {
		return event.bridgeID == darkWakeBridgeID && event.status == notifications.BridgeStatusConnected
	})
	darkWakeBridge.CloseNow()
	darkWakeDisconnect := readMatching("DarkWake disconnect", func(event captured) bool {
		return event.bridgeID == darkWakeBridgeID && event.status == notifications.BridgeStatusDisconnected
	})
	if darkWakeDisconnect.policy != protocol.ConnectionNotificationPolicySuppress {
		t.Fatalf("DarkWake-only connection became offline-eligible: %+v", darkWakeDisconnect)
	}

	promotedBridgeID := "br_wakePromoted1"
	promotedBridge := connect(promotedBridgeID, protocol.ConnectionNotificationPolicySuppress)
	readMatching("promoted bridge connected", func(event captured) bool {
		return event.bridgeID == promotedBridgeID && event.status == notifications.BridgeStatusConnected && event.event == ""
	})
	if err := promotedBridge.Write(context.Background(), websocket.MessageText, []byte(
		`{"type":"bridge_connection_notification_policy","policy":"normal"}`,
	)); err != nil {
		t.Fatalf("send normal policy: %v", err)
	}
	readMatching("full-wake policy update", func(event captured) bool {
		return event.bridgeID == promotedBridgeID && event.event == "notification_policy" && event.policy == protocol.ConnectionNotificationPolicyNormal
	})
	promotedBridge.CloseNow()
	promotedDisconnect := readMatching("promoted bridge disconnect", func(event captured) bool {
		return event.bridgeID == promotedBridgeID && event.status == notifications.BridgeStatusDisconnected
	})
	if promotedDisconnect.policy != protocol.ConnectionNotificationPolicyNormal {
		t.Fatalf("full-wake promotion did not restore offline eligibility: %+v", promotedDisconnect)
	}

	fallbackBridgeID := "br_wakeFallback1"
	fallbackBridge := connect(fallbackBridgeID, protocol.ConnectionNotificationPolicySuppress)
	readMatching("fallback bridge connected", func(event captured) bool {
		return event.bridgeID == fallbackBridgeID && event.event == ""
	})
	if err := fallbackBridge.Write(context.Background(), websocket.MessageText, []byte(
		`{"type":"bridge_connection_notification_policy","policy":"future-policy"}`,
	)); err != nil {
		t.Fatalf("send unknown policy: %v", err)
	}
	readMatching("conservative fallback update", func(event captured) bool {
		return event.bridgeID == fallbackBridgeID && event.event == "notification_policy" && event.policy == protocol.ConnectionNotificationPolicyConservative
	})
	fallbackBridge.CloseNow()
	fallbackDisconnect := readMatching("fallback bridge disconnect", func(event captured) bool {
		return event.bridgeID == fallbackBridgeID && event.status == notifications.BridgeStatusDisconnected
	})
	if fallbackDisconnect.policy != protocol.ConnectionNotificationPolicyConservative {
		t.Fatalf("unknown policy preserved prior suppression: %+v", fallbackDisconnect)
	}
}

func TestHandler_StatusReports_PerBridge(t *testing.T) {
	const secret = "test-relay-secret"

	type captured struct {
		bridgeID string
		status   string
	}

	capturedCh := make(chan captured, 8)
	readCaptured := func(label string) captured {
		t.Helper()
		select {
		case event := <-capturedCh:
			return event
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s notification", label)
			return captured{}
		}
	}
	expectCaptured := func(label, bridgeID, status string) {
		t.Helper()
		if event := readCaptured(label); event.bridgeID != bridgeID || event.status != status {
			t.Fatalf("%s: got %+v, want %s %s", label, event, bridgeID, status)
		}
	}
	notifServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Relay-Secret"); got != secret {
			t.Errorf("expected X-Relay-Secret %q, got %q", secret, got)
		}
		var payload struct {
			BridgeID string `json:"bridgeId"`
			Status   string `json:"status"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		capturedCh <- captured{bridgeID: payload.BridgeID, status: payload.Status}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(notifServer.Close)

	notif := notifications.NewClient(notifServer.URL, secret)
	env := newTestEnv(t, testEnvOpts{notificationsClient: notif})

	// A second computer connects alongside the first: only connected reports.
	first := env.connectBridgeWithID(t, "user1", "br_firstBridge1")
	defer first.CloseNow()
	expectCaptured("first connected", "br_firstBridge1", notifications.BridgeStatusConnected)
	second := env.connectBridgeWithID(t, "user1", "br_secondBridge")
	defer second.CloseNow()
	expectCaptured("second connected", "br_secondBridge", notifications.BridgeStatusConnected)

	// The second computer reconnects with its id: the displaced connection's
	// teardown reports nothing, so the bridge never reads as offline.
	replacement := env.connectBridgeWithID(t, "user1", "br_secondBridge")
	defer replacement.CloseNow()
	expectClose(t, second, websocket.StatusCode(protocol.CloseBridgeReplaced))
	expectCaptured("second reconnected", "br_secondBridge", notifications.BridgeStatusConnected)

	// Each computer's disconnect is reported for its own id.
	first.CloseNow()
	expectCaptured("first disconnected", "br_firstBridge1", notifications.BridgeStatusDisconnected)
	replacement.CloseNow()
	expectCaptured("second disconnected", "br_secondBridge", notifications.BridgeStatusDisconnected)
	select {
	case event := <-capturedCh:
		t.Fatalf("unexpected extra report %+v", event)
	case <-time.After(300 * time.Millisecond):
	}
}

// --- revocation enforcement: 404 on the connect-time status report closes
// the bridge with CloseBridgeRevoked; everything else is fail-open ---

func TestHandler_BridgeRevoked_ConnectReport404_ClosesWith4006(t *testing.T) {
	const secret = "test-relay-secret"

	notifServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Relay-Secret"); got != secret {
			t.Errorf("expected X-Relay-Secret %q, got %q", secret, got)
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(notifServer.Close)

	notif := notifications.NewClient(notifServer.URL, secret)
	env := newTestEnv(t, testEnvOpts{notificationsClient: notif})

	conn := env.connectBridgeWithID(t, "user1", "br_revoked001")
	defer conn.CloseNow()

	expectClose(t, conn, websocket.StatusCode(protocol.CloseBridgeRevoked))

	deadline := time.Now().Add(2 * time.Second)
	for env.relay.manager.Count() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("expected group cleanup after revoked close, got %d groups", env.relay.manager.Count())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestHandler_BridgeRevoked_ConnectReport5xx_FailOpen(t *testing.T) {
	notifServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(notifServer.Close)

	notif := notifications.NewClient(notifServer.URL, "test-relay-secret")
	env := newTestEnv(t, testEnvOpts{notificationsClient: notif})

	conn := env.connectBridgeWithID(t, "user1", "br_abc12345")
	defer conn.CloseNow()

	time.Sleep(150 * time.Millisecond) // let the async status report complete

	if env.relay.manager.Count() != 1 {
		t.Fatalf("expected bridge to stay connected on 5xx, got %d groups", env.relay.manager.Count())
	}
	expectOpen(t, conn, 300*time.Millisecond)
}

func TestHandler_BridgeRevoked_ConnectReportTransportError_FailOpen(t *testing.T) {
	notifServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	unreachableURL := notifServer.URL
	notifServer.Close()

	notif := notifications.NewClient(unreachableURL, "test-relay-secret")
	env := newTestEnv(t, testEnvOpts{notificationsClient: notif})

	conn := env.connectBridgeWithID(t, "user1", "br_abc12345")
	defer conn.CloseNow()

	time.Sleep(150 * time.Millisecond) // let the async status report fail

	if env.relay.manager.Count() != 1 {
		t.Fatalf("expected bridge to stay connected on transport error, got %d groups", env.relay.manager.Count())
	}
	expectOpen(t, conn, 300*time.Millisecond)
}

// --- multi-bridge routing: two computers, pinned and unpinned phones ---

// expectNotice reads one text frame and asserts its type, returning the
// decoded message.
func expectNotice(t *testing.T, conn *websocket.Conn, wantType string) map[string]interface{} {
	t.Helper()
	message := parseJSON(t, readTextMsg(t, conn, 2*time.Second))
	if message["type"] != wantType {
		t.Fatalf("expected %s, got %v", wantType, message)
	}
	return message
}

// expectText reads one text frame and asserts its exact payload.
func expectText(t *testing.T, conn *websocket.Conn, want string) {
	t.Helper()
	if got := string(readTextMsg(t, conn, 2*time.Second)); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func connectedNotice(bridgeID string) string {
	return `{"type":"bridge_connected","bridgeId":"` + bridgeID + `"}`
}

func disconnectedNotice(bridgeID string) string {
	return `{"type":"bridge_disconnected","bridgeId":"` + bridgeID + `"}`
}

func presenceNotice(bridgeID string, online bool) string {
	return fmt.Sprintf(`{"type":"bridge_presence","bridgeId":"%s","online":%t}`, bridgeID, online)
}

// expectPhoneNotice reads a phone_connected/phone_disconnected notice and
// asserts it names connID.
func expectPhoneNotice(t *testing.T, bridge *websocket.Conn, wantType string, connID uint16) {
	t.Helper()
	message := expectNotice(t, bridge, wantType)
	if got := uint16(message["connId"].(float64)); got != connID {
		t.Fatalf("%s connId = %d, want %d", wantType, got, connID)
	}
}

// collectMessages reads conn in the background without a deadline (a read
// deadline would close the socket and notify its peers) and returns
// everything it received within settle. A connection that closed during the
// window is recorded as a "read error: ..." entry, so a silence assertion
// fails instead of mistaking the close for silence. The collector has no
// deadline of its own; the test's deferred CloseNow ends it after the result
// was taken.
func collectMessages(conns ...*websocket.Conn) func(settle time.Duration) [][]string {
	received := make([]chan string, len(conns))
	for i, conn := range conns {
		received[i] = make(chan string, 16)
		go func(conn *websocket.Conn, out chan<- string) {
			for {
				_, data, err := conn.Read(context.Background())
				if err != nil {
					out <- "read error: " + err.Error()
					return
				}
				out <- string(data)
			}
		}(conn, received[i])
	}
	return func(settle time.Duration) [][]string {
		time.Sleep(settle)
		result := make([][]string, len(received))
		for i, ch := range received {
			for len(ch) > 0 {
				result[i] = append(result[i], <-ch)
			}
		}
		return result
	}
}

func phoneConnID(t *testing.T, bridge *websocket.Conn) uint16 {
	t.Helper()
	return uint16(expectNotice(t, bridge, protocol.TypePhoneConnected)["connId"].(float64))
}

func writeFrame(t *testing.T, conn *websocket.Conn, connID uint16, payload string) {
	t.Helper()
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[:2], connID)
	copy(frame[2:], payload)
	if err := conn.Write(context.Background(), websocket.MessageBinary, frame); err != nil {
		t.Fatalf("write frame: %v", err)
	}
}

func TestHandler_TwoBridges_FramesNeverCrossBridges(t *testing.T) {
	env := newTestEnv(t)
	ctx := context.Background()

	first := env.connectBridgeWithID(t, "user1", "br_firstBridge1")
	defer first.CloseNow()
	second := env.connectBridgeWithID(t, "user1", "br_secondBridge")
	defer second.CloseNow()

	// An older app names no bridge and lands on the most recent computer.
	oldApp, firstMsg := env.connectPhone(t, "user1")
	defer oldApp.CloseNow()
	if got, want := string(firstMsg), connectedNotice("br_secondBridge"); got != want {
		t.Fatalf("old app got %s, want %s", got, want)
	}
	oldAppID := phoneConnID(t, second)

	pinned, firstMsg := env.connectPhoneWithBridgeID(t, "user1", "br_firstBridge1")
	defer pinned.CloseNow()
	if got, want := string(firstMsg), connectedNotice("br_firstBridge1"); got != want {
		t.Fatalf("pinned phone got %s, want %s", got, want)
	}
	pinnedID := phoneConnID(t, first)

	// Phone -> bridge frames reach only the phone's target.
	if err := oldApp.Write(ctx, websocket.MessageBinary, []byte("to-second")); err != nil {
		t.Fatalf("old app write: %v", err)
	}
	if got := readBinaryMsg(t, second, 2*time.Second); binary.BigEndian.Uint16(got[:2]) != oldAppID || string(got[2:]) != "to-second" {
		t.Errorf("second bridge got %q, want old app frame", got)
	}
	if err := pinned.Write(ctx, websocket.MessageBinary, []byte("to-first")); err != nil {
		t.Fatalf("pinned write: %v", err)
	}
	if got := readBinaryMsg(t, first, 2*time.Second); binary.BigEndian.Uint16(got[:2]) != pinnedID || string(got[2:]) != "to-first" {
		t.Errorf("first bridge got %q, want pinned phone frame", got)
	}

	received := collectMessages(pinned, oldApp, first, second)
	// A bridge cannot reach another bridge's phone, even with its connId.
	writeFrame(t, first, oldAppID, "cross-unicast")
	writeFrame(t, second, pinnedID, "cross-unicast")
	// Broadcasts reach only each bridge's own phones.
	writeFrame(t, first, 0, "first-broadcast")
	writeFrame(t, second, 0, "second-broadcast")
	want := [][]string{{"first-broadcast"}, {"second-broadcast"}, nil, nil}
	if got := received(300 * time.Millisecond); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("received [pinned oldApp first second] = %q, want %q", got, want)
	}
}

func TestHandler_DefaultChange_RetargetsUnpinnedPhones(t *testing.T) {
	env := newTestEnv(t)

	first := env.connectBridgeWithID(t, "user1", "br_firstBridge1")
	defer first.CloseNow()
	unpinned, _ := env.connectPhone(t, "user1")
	defer unpinned.CloseNow()
	unpinnedID := phoneConnID(t, first)
	pinned, _ := env.connectPhoneWithBridgeID(t, "user1", "br_firstBridge1")
	defer pinned.CloseNow()
	phoneConnID(t, first)

	// A newer computer becomes the default: the unpinned phone moves with the
	// replacement sequence (no bridge_disconnected); the pinned one stays.
	// Every phone, on either bridge, learns the new computer is online.
	second := env.connectBridgeWithID(t, "user1", "br_secondBridge")
	defer second.CloseNow()
	expectPhoneNotice(t, first, protocol.TypePhoneDisconnected, unpinnedID)
	expectText(t, unpinned, connectedNotice("br_secondBridge"))
	expectText(t, unpinned, presenceNotice("br_secondBridge", true))
	expectText(t, pinned, presenceNotice("br_secondBridge", true))
	expectPhoneNotice(t, second, protocol.TypePhoneConnected, unpinnedID)

	// The default leaves while another computer remains: the unpinned phone
	// moves back with bridge_connected only, and every phone sees it offline.
	second.CloseNow()
	expectText(t, unpinned, connectedNotice("br_firstBridge1"))
	expectText(t, unpinned, presenceNotice("br_secondBridge", false))
	expectText(t, pinned, presenceNotice("br_secondBridge", false))
	expectPhoneNotice(t, first, protocol.TypePhoneConnected, unpinnedID)

	// No computer remains: both phones learn the bridge they lost is gone.
	first.CloseNow()
	expectText(t, unpinned, disconnectedNotice("br_firstBridge1"))
	expectText(t, unpinned, presenceNotice("br_firstBridge1", false))
	expectText(t, pinned, disconnectedNotice("br_firstBridge1"))
	expectText(t, pinned, presenceNotice("br_firstBridge1", false))
	if got := collectMessages(unpinned, pinned)(200 * time.Millisecond); fmt.Sprint(got) != fmt.Sprint([][]string{nil, nil}) {
		t.Errorf("unexpected extra messages: %q", got)
	}
}

func TestHandler_PinnedPhone_WaitsForItsBridge(t *testing.T) {
	env := newTestEnv(t)

	other := env.connectBridgeWithID(t, "user1", "br_otherBridge1")
	defer other.CloseNow()
	pinned, firstMsg := env.connectPhoneWithBridgeID(t, "user1", "br_pinnedBridge")
	defer pinned.CloseNow()
	// The phone learns which bridge it is waiting for.
	if got, want := string(firstMsg), disconnectedNotice("br_pinnedBridge"); got != want {
		t.Fatalf("phone pinned to an offline bridge got %s, want %s", got, want)
	}

	// Another computer connecting does not change the pinned phone's target;
	// the phone only learns it is online.
	another := env.connectBridgeWithID(t, "user1", "br_anotherBridg")
	defer another.CloseNow()
	expectText(t, pinned, presenceNotice("br_anotherBridg", true))

	target := env.connectBridgeWithID(t, "user1", "br_pinnedBridge")
	defer target.CloseNow()
	expectText(t, pinned, connectedNotice("br_pinnedBridge"))
	expectText(t, pinned, presenceNotice("br_pinnedBridge", true))
	pinnedID := phoneConnID(t, target)

	if err := pinned.Write(context.Background(), websocket.MessageBinary, []byte("hello")); err != nil {
		t.Fatalf("pinned write: %v", err)
	}
	if got := readBinaryMsg(t, target, 2*time.Second); binary.BigEndian.Uint16(got[:2]) != pinnedID {
		t.Errorf("pinned bridge got %q from the wrong connId", got)
	}
	if got := collectMessages(other, another)(200 * time.Millisecond); fmt.Sprint(got) != fmt.Sprint([][]string{nil, nil}) {
		t.Errorf("other bridges received %q", got)
	}

	// Its bridge going offline names the bridge the phone lost.
	target.CloseNow()
	expectText(t, pinned, disconnectedNotice("br_pinnedBridge"))
	expectText(t, pinned, presenceNotice("br_pinnedBridge", false))
}

func TestHandler_SameIDReconnect_NoDisconnectNoise(t *testing.T) {
	env := newTestEnv(t)

	old := env.connectBridgeWithID(t, "user1", "br_sameBridge01")
	defer old.CloseNow()
	phone, _ := env.connectPhone(t, "user1")
	defer phone.CloseNow()
	phoneID := phoneConnID(t, old)

	replacement := env.connectBridgeWithID(t, "user1", "br_sameBridge01")
	defer replacement.CloseNow()
	// Reading the close completes the handshake, so the displaced connection's
	// teardown runs before the assertions below.
	expectClose(t, old, websocket.StatusCode(protocol.CloseBridgeReplaced))
	// The reconnect repeats online; the displaced connection's teardown adds
	// neither bridge_disconnected nor offline presence.
	expectText(t, phone, connectedNotice("br_sameBridge01"))
	expectText(t, phone, presenceNotice("br_sameBridge01", true))
	expectPhoneNotice(t, replacement, protocol.TypePhoneConnected, phoneID)
	if got := collectMessages(phone, replacement)(300 * time.Millisecond); fmt.Sprint(got) != fmt.Sprint([][]string{nil, nil}) {
		t.Errorf("unexpected messages after same-id reconnect: %q", got)
	}
}

func TestHandler_BridgeCap(t *testing.T) {
	env := newTestEnv(t)

	bridges := make([]*websocket.Conn, maxBridgesPerAccount)
	for i := range bridges {
		bridges[i] = env.connectBridgeWithID(t, "user1", fmt.Sprintf("br_capBridge%03d", i))
		defer bridges[i].CloseNow()
	}

	extra := env.connectBridgeWithID(t, "user1", "br_capBridgeXtra")
	defer extra.CloseNow()
	expectClose(t, extra, websocket.StatusCode(protocol.CloseAccountFull))

	// The same computer reconnecting at the cap still replaces itself.
	again := env.connectBridgeWithID(t, "user1", "br_capBridge000")
	defer again.CloseNow()
	expectClose(t, bridges[0], websocket.StatusCode(protocol.CloseBridgeReplaced))
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestHandler_LogsCarryNoAccountID(t *testing.T) {
	logs := &lockedBuffer{}
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	waitForLog := func(message string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for !strings.Contains(logs.String(), message) {
			if time.Now().After(deadline) {
				t.Fatalf("missing log %q in:\n%s", message, logs.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	var status atomic.Int32
	status.Store(http.StatusInternalServerError)
	notifServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	t.Cleanup(notifServer.Close)
	env := newTestEnv(t, testEnvOpts{notificationsClient: notifications.NewClient(notifServer.URL, "test-relay-secret")})

	const account = "account-in-test"
	bridge := env.connectBridgeWithID(t, account, "br_abc12345")
	defer bridge.CloseNow()
	waitForLog("connection joined group")
	waitForLog("failed to notify bridge connected")
	_ = bridge.Close(websocket.StatusNormalClosure, "")
	waitForLog("failed to notify bridge disconnected")

	status.Store(http.StatusNotFound)
	revoked := env.connectBridgeWithID(t, account, "br_revoked001")
	defer revoked.CloseNow()
	waitForLog("bridge revoked; closing connection")

	noID := env.connectBridgeNoID(t, account)
	defer noID.CloseNow()
	waitForLog("bridgeId required")
	invalidID := env.connectBridgeWithID(t, account, "not-a-valid-bridge-id")
	defer invalidID.CloseNow()
	waitForLog("invalid bridgeId format")

	if strings.Contains(logs.String(), account) {
		t.Errorf("logs carry the account id:\n%s", logs.String())
	}
}
