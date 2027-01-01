package relay

import (
	"sync"
	"time"

	"github.com/coder/websocket"
)

// openConnection is one authenticated WebSocket, tracked from before it joins
// its account group until its handler returns.
type openConnection struct {
	conn          *websocket.Conn
	bridgeID      string // the bridge's own id; empty for phones, also pinned ones
	tokenIssuedAt time.Time
}

// signOut refuses an account's access tokens issued up to tokensIssuedUpTo.
// All of those have expired at tokensExpireAt, when the entry can go.
type signOut struct {
	tokensIssuedUpTo time.Time
	tokensExpireAt   time.Time
}

// openConnections knows every authenticated connection and the recent account
// sign-outs. Both live under one lock, so a connection that authenticates
// while its account signs out is either refused by Add or returned by SignOut.
// Account groups can't give that guarantee: a connection joins its group some
// time after its token was checked.
type openConnections struct {
	mu       sync.Mutex
	byUser   map[string]map[*openConnection]struct{}
	signOuts map[string]signOut
}

func newOpenConnections() *openConnections {
	return &openConnections{
		byUser:   make(map[string]map[*openConnection]struct{}),
		signOuts: make(map[string]signOut),
	}
}

// Add tracks connection, or reports false when its token was issued before the
// account's last sign-out.
func (o *openConnections) Add(userID string, connection *openConnection) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if last, ok := o.signOuts[userID]; ok && !connection.tokenIssuedAt.After(last.tokensIssuedUpTo) {
		return false
	}
	if o.byUser[userID] == nil {
		o.byUser[userID] = make(map[*openConnection]struct{})
	}
	o.byUser[userID][connection] = struct{}{}
	return true
}

func (o *openConnections) Remove(userID string, connection *openConnection) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.byUser[userID], connection)
	if len(o.byUser[userID]) == 0 {
		delete(o.byUser, userID)
	}
}

// SignOut records the sign-out and returns the open connections whose token it
// ends. A repeated or late call never moves an earlier cut back, and leaves
// connections of a newer sign-in open.
func (o *openConnections) SignOut(userID string, next signOut) []*openConnection {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	for id, past := range o.signOuts {
		if now.After(past.tokensExpireAt) {
			delete(o.signOuts, id)
		}
	}
	if last, ok := o.signOuts[userID]; !ok || next.tokensIssuedUpTo.After(last.tokensIssuedUpTo) {
		o.signOuts[userID] = next
	}
	var ended []*openConnection
	for connection := range o.byUser[userID] {
		if !connection.tokenIssuedAt.After(next.tokensIssuedUpTo) {
			ended = append(ended, connection)
		}
	}
	return ended
}

// Bridge returns the open connections of one bridge: usually one, briefly two
// while a reconnect replaces the previous one.
func (o *openConnections) Bridge(userID, bridgeID string) []*openConnection {
	o.mu.Lock()
	defer o.mu.Unlock()
	var connections []*openConnection
	for connection := range o.byUser[userID] {
		if connection.bridgeID == bridgeID {
			connections = append(connections, connection)
		}
	}
	return connections
}
