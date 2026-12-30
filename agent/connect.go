package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const (
	statusEvery  = 60 * time.Second
	pingEvery    = 30 * time.Second
	issuesEvery  = 5 * time.Second
	pendingEvery = 15 * time.Second
	ioTimeout    = 10 * time.Second
	maxBackoff   = 60 * time.Second
	closeRevoked = websocket.StatusCode(4003)
)

var (
	errRevoked = errors.New("revoked")
	errPending = errors.New("waiting for approval")
)

type message struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	Nonce     string `json:"nonce,omitempty"`
	Signature string `json:"signature,omitempty"`
}

// run keeps the agent connected until it is stopped or revoked.
func run(ctx context.Context, dir, policyPath string) error {
	id, err := loadIdentity(dir)
	if err != nil {
		return err
	}
	limits, err := loadPolicy(policyPath)
	if err != nil {
		return err
	}
	m := newManager(id, limits, dir)
	m.restore(ctx)
	go m.saver(ctx)
	go m.placer(ctx)
	defer m.issues.save()
	log.Printf("liberod %s: %s reporting to %s", version, id.Name, id.Hub)
	backoff, told := time.Second, false
	for {
		started := time.Now()
		err := session(ctx, m)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errRevoked) {
			return err
		}
		if errors.Is(err, errPending) {
			if !told {
				log.Printf("waiting for approval on the page; fingerprint %s", id.fingerprint())
				told = true
			}
			if !wait(ctx, pendingEvery) {
				return nil
			}
			continue
		}
		if time.Since(started) > maxBackoff {
			backoff = time.Second
		}
		// Random part, so agents don't all return at once after an outage.
		pause := backoff/2 + rand.N(backoff/2+1)
		log.Printf("disconnected: %v; retrying in %s", err, pause.Round(100*time.Millisecond))
		if !wait(ctx, pause) {
			return nil
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// session is one connection, from dialing to the first error.
func session(ctx context.Context, m *manager) error {
	id := m.id
	outer := ctx // jobs outlive this connection
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	dialCtx, dialDone := context.WithTimeout(ctx, 20*time.Second)
	defer dialDone()
	conn, res, err := websocket.Dial(dialCtx, "ws"+strings.TrimPrefix(id.Hub, "http")+"/agent/connect", &websocket.DialOptions{
		HTTPClient: httpClient(),
		HTTPHeader: http.Header{"X-Libero-Agent": {id.AgentID}},
	})
	if err != nil {
		if res != nil && res.StatusCode == http.StatusGone {
			return errRevoked
		}
		if res != nil && res.StatusCode == http.StatusLocked {
			return errPending
		}
		return err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(256 << 10)

	if err := authenticate(ctx, conn, id); err != nil {
		return closed(err)
	}
	log.Print("connected")

	// Reading also handles pongs and the hub's close message.
	configs := make(chan []byte, 1)
	checks := make(chan []byte, 4)
	readErr := make(chan error, 1)
	go func() {
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				readErr <- err
				return
			}
			bytesGot.Add(uint64(len(data)))
			var head message
			if json.Unmarshal(data, &head) != nil || head.V != 1 {
				continue
			}
			switch head.Type {
			case "config":
				select {
				case configs <- data:
				case <-ctx.Done():
					return
				}
			case "check":
				select {
				case checks <- data:
				default: // too many at once; the page shows that no answer came
				}
			}
		}
	}()

	go m.answerChecks(ctx, checks, func(v any) error { return send(ctx, conn, v) })

	sent := -1
	sendIssues := func() error {
		list, rev := m.issues.list()
		if rev == sent {
			return nil
		}
		sent = rev
		return send(ctx, conn, map[string]any{"v": 1, "type": "issues", "issues": fit(list)})
	}
	var told []byte
	sendStatus := func() error {
		s := m.status()
		if p := m.placeIfNew(told); p != nil {
			told, s.Place = p, json.RawMessage(p)
		}
		return send(ctx, conn, s)
	}
	if err := sendStatus(); err != nil {
		return closed(err)
	}
	if err := sendIssues(); err != nil {
		return closed(err)
	}
	status, ping, issues := time.NewTicker(statusEvery), time.NewTicker(pingEvery), time.NewTicker(issuesEvery)
	defer issues.Stop()
	defer status.Stop()
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			conn.Close(websocket.StatusNormalClosure, "agent stopping")
			return ctx.Err()
		case err := <-readErr:
			return closed(err)
		case data := <-configs:
			m.apply(outer, data)
			if err := sendStatus(); err != nil {
				return closed(err)
			}
		case <-issues.C:
			if err := sendIssues(); err != nil {
				return closed(err)
			}
		case <-status.C:
			if err := sendStatus(); err != nil {
				return closed(err)
			}
		case <-ping.C:
			// Finds dead networks. Pings don't wake the hub, so they cost nothing.
			pingCtx, done := context.WithTimeout(ctx, ioTimeout)
			err := conn.Ping(pingCtx)
			done()
			if err != nil {
				return closed(err)
			}
		}
	}
}

// authenticate signs the hub's one-time challenge. The hub's address is part of the signed
// text, so a signature given to one hub is useless at another.
func authenticate(ctx context.Context, conn *websocket.Conn, id identity) error {
	challenge, err := receive(ctx, conn, "challenge")
	if err != nil {
		return err
	}
	text := "libero-auth-v1\n" + id.Hub + "\n" + id.AgentID + "\n" + challenge.Nonce
	if err := send(ctx, conn, message{V: 1, Type: "auth", Signature: id.sign(text)}); err != nil {
		return err
	}
	_, err = receive(ctx, conn, "ready")
	return err
}

func receive(ctx context.Context, conn *websocket.Conn, want string) (message, error) {
	ctx, cancel := context.WithTimeout(ctx, ioTimeout)
	defer cancel()
	var m message
	_, data, err := conn.Read(ctx)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(data, &m); err != nil || m.V != 1 || m.Type != want {
		return m, fmt.Errorf("expected %q from the hub", want)
	}
	return m, nil
}

func send(ctx context.Context, conn *websocket.Conn, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, ioTimeout)
	defer cancel()
	bytesSent.Add(uint64(len(data)))
	return conn.Write(ctx, websocket.MessageText, data)
}

func closed(err error) error {
	if websocket.CloseStatus(err) == closeRevoked {
		return errRevoked
	}
	return err
}
