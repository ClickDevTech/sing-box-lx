package v2raymkcp

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

type capturedPacket struct {
	data []byte
	addr net.Addr
}

// fakePacketConn records writes and serves queued reads.
type fakePacketConn struct {
	writes chan capturedPacket
	reads  chan []byte
	closed chan struct{}
}

func newFakePacketConn() *fakePacketConn {
	return &fakePacketConn{
		writes: make(chan capturedPacket, 16),
		reads:  make(chan []byte, 16),
		closed: make(chan struct{}),
	}
}

func (c *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case data := <-c.reads:
		return copy(p, data), &net.IPAddr{}, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writes <- capturedPacket{data: append([]byte(nil), p...), addr: addr}
	return len(p), nil
}

func (c *fakePacketConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return nil
}

func (c *fakePacketConn) LocalAddr() net.Addr              { return &net.IPAddr{} }
func (c *fakePacketConn) SetDeadline(time.Time) error      { return nil }
func (c *fakePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

func newTestXICMP(dgram bool) (*xicmpConn, *fakePacketConn) {
	fake := newFakePacketConn()
	c := &xicmpConn{
		conn4:    fake,
		dgram:    dgram,
		targets:  []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		clientID: [8]byte{1, 2, 3, 4, 5, 6, 7, 8},
		id:       0xBEEF,
		seq:      1,
		readCh:   make(chan []byte, 16),
		closeCh:  make(chan struct{}),
	}
	go c.recvLoop(fake, false)
	return c, fake
}

func echoReply(id uint16, data []byte) []byte {
	message := make([]byte, 8+len(data))
	message[0] = icmpv4EchoReply
	binary.BigEndian.PutUint16(message[4:], id)
	copy(message[8:], data)
	binary.BigEndian.PutUint16(message[2:], icmpChecksum(message))
	return message
}

func TestXICMPRequestLayout(t *testing.T) {
	c, fake := newTestXICMP(false)
	defer c.Close()

	for seq := uint16(1); seq <= 2; seq++ {
		if _, err := c.Write([]byte("kcp")); err != nil {
			t.Fatal(err)
		}
		packet := <-fake.writes
		message := packet.data
		if message[0] != icmpv4EchoRequest || message[1] != 0 {
			t.Fatalf("type/code %d/%d", message[0], message[1])
		}
		if icmpChecksum(message) != 0 {
			t.Fatal("bad icmp checksum")
		}
		if got := binary.BigEndian.Uint16(message[4:]); got != 0xBEEF {
			t.Fatalf("id %#x", got)
		}
		if got := binary.BigEndian.Uint16(message[6:]); got != seq {
			t.Fatalf("seq %d, want %d", got, seq)
		}
		if !bytes.Equal(message[8:16], c.clientID[:]) || string(message[16:]) != "kcp" {
			t.Fatalf("data %x", message[8:])
		}
		if _, ok := packet.addr.(*net.IPAddr); !ok {
			t.Fatalf("raw socket must write to *net.IPAddr, got %T", packet.addr)
		}
	}
}

func TestXICMPDgramAddress(t *testing.T) {
	c, fake := newTestXICMP(true)
	defer c.Close()
	c.Write([]byte("x"))
	if packet := <-fake.writes; packet.addr.(*net.UDPAddr).IP.String() != "192.0.2.1" {
		t.Fatalf("dgram target %v", packet.addr)
	}
}

func readWithTimeout(c *xicmpConn) ([]byte, bool) {
	select {
	case data := <-c.readCh:
		return data, true
	case <-time.After(200 * time.Millisecond):
		return nil, false
	}
}

func TestXICMPReplyFiltering(t *testing.T) {
	c, fake := newTestXICMP(false)
	defer c.Close()

	// The server kernel's own reply echoes the request, clientID prefix included.
	fake.reads <- echoReply(0xBEEF, append(c.clientID[:], []byte("kcp")...))
	// Raw sockets see every echo reply on the host; foreign ids are not ours.
	fake.reads <- echoReply(0x1234, []byte("foreign"))
	fake.reads <- echoReply(0xBEEF, []byte("server-data"))

	data, ok := readWithTimeout(c)
	if !ok || string(data) != "server-data" {
		t.Fatalf("got %q, %v", data, ok)
	}
	if data, ok := readWithTimeout(c); ok {
		t.Fatalf("unexpected extra datagram %q", data)
	}
}

func TestXICMPDgramIgnoresID(t *testing.T) {
	c, fake := newTestXICMP(true)
	defer c.Close()
	// Ping sockets rewrite the identifier, the kernel already demultiplexes by it.
	fake.reads <- echoReply(0x1234, []byte("server-data"))
	if data, ok := readWithTimeout(c); !ok || string(data) != "server-data" {
		t.Fatalf("got %q, %v", data, ok)
	}
}
