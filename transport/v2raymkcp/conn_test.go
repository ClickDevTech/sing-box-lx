package v2raymkcp

import (
	"bytes"
	"crypto/rand"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

// datagramLink delivers each Write as one datagram to the peer session,
// dropping a share of them.
type datagramLink struct {
	access sync.Mutex
	peer   *connection
	loss   float64
	closed bool
}

func (l *datagramLink) Write(p []byte) (int, error) {
	l.access.Lock()
	peer, closed := l.peer, l.closed
	l.access.Unlock()
	if closed {
		return 0, net.ErrClosed
	}
	if peer == nil || mrand.Float64() < l.loss {
		return len(p), nil
	}
	if segments := readSegments(append([]byte(nil), p...)); len(segments) > 0 {
		go peer.input(segments)
	}
	return len(p), nil
}

func (l *datagramLink) Close() error {
	l.access.Lock()
	l.closed = true
	l.access.Unlock()
	return nil
}

func newSessionPair(t *testing.T, options option.V2RayMKCPOptions, loss float64) (*connection, *connection, *datagramLink, *datagramLink) {
	t.Helper()
	kcpConfig, err := newConfig(options)
	if err != nil {
		t.Fatal(err)
	}
	clientLink := &datagramLink{loss: loss}
	serverLink := &datagramLink{loss: loss}
	client := newConnection(connMetadata{conversation: 42}, clientLink, clientLink, kcpConfig)
	server := newConnection(connMetadata{conversation: 42}, serverLink, serverLink, kcpConfig)
	clientLink.access.Lock()
	clientLink.peer = server
	clientLink.access.Unlock()
	serverLink.access.Lock()
	serverLink.peer = client
	serverLink.access.Unlock()
	return client, server, clientLink, serverLink
}

func transfer(t *testing.T, writer net.Conn, reader net.Conn, size int) {
	t.Helper()
	payload := make([]byte, size)
	_, _ = rand.Read(payload)
	writeErr := make(chan error, 1)
	go func() {
		_, err := writer.Write(payload)
		writeErr <- err
	}()
	reader.SetReadDeadline(time.Now().Add(60 * time.Second))
	received := make([]byte, size)
	if _, err := io.ReadFull(reader, received); err != nil {
		t.Fatal("read: ", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatal("write: ", err)
	}
	if !bytes.Equal(payload, received) {
		t.Fatal("payload mismatch")
	}
}

func TestConnectionTransfer(t *testing.T) {
	for _, testCase := range []struct {
		name string
		loss float64
		mtu  uint32
	}{
		{name: "clean", loss: 0},
		{name: "loss10", loss: 0.1},
		{name: "mtu800-loss5", loss: 0.05, mtu: 800},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			client, server, _, _ := newSessionPair(t, option.V2RayMKCPOptions{MTU: testCase.mtu}, testCase.loss)
			defer client.Close()
			defer server.Close()
			transfer(t, client, server, 1<<20)
			transfer(t, server, client, 1<<20)
		})
	}
}

func TestConnectionCloseHandshake(t *testing.T) {
	client, server, clientLink, serverLink := newSessionPair(t, option.V2RayMKCPOptions{}, 0)
	transfer(t, client, server, 4096)

	client.Close()
	server.SetReadDeadline(time.Now().Add(30 * time.Second))
	buffer := make([]byte, 16)
	if _, err := server.Read(buffer); err != io.EOF {
		t.Fatalf("server read after peer close: %v", err)
	}
	server.Close()

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		clientLink.access.Lock()
		serverLink.access.Lock()
		done := clientLink.closed && serverLink.closed
		serverLink.access.Unlock()
		clientLink.access.Unlock()
		if done {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("sessions not terminated: client=%d server=%d", client.getState(), server.getState())
}

func TestConnectionReadDeadline(t *testing.T) {
	client, server, _, _ := newSessionPair(t, option.V2RayMKCPOptions{}, 0)
	defer client.Close()
	defer server.Close()
	client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	start := time.Now()
	_, err := client.Read(make([]byte, 1))
	if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
		t.Fatalf("expected timeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("deadline fired after %v", elapsed)
	}
}

func TestConfigValidation(t *testing.T) {
	if _, err := newConfig(option.V2RayMKCPOptions{MTU: 20}); err == nil {
		t.Fatal("accepted mtu 20")
	}
	if _, err := newConfig(option.V2RayMKCPOptions{TTI: 5}); err == nil {
		t.Fatal("accepted tti 5")
	}
	kcpConfig, err := newConfig(option.V2RayMKCPOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if kcpConfig.mtu != 1350 || kcpConfig.tti != 50 || kcpConfig.sendingInFlightSize() != 5*1024*1024/1350/20 {
		t.Fatalf("unexpected defaults %+v", kcpConfig)
	}
}
