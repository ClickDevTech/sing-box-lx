package v2raymkcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"sync"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
)

// XICMP wire format (Xray-core transport/internet/finalmask/xicmp, 26.x):
//
//	client -> server: ICMP Echo Request, data = clientID(8) || datagram
//	server -> client: ICMP Echo Reply,   data = datagram
//
// The server keys sessions by clientID and answers with the id/seq of the
// latest request it saw from that client. The kernel of the server also
// answers every request on its own; those replies echo the clientID prefix
// back and are dropped here.

const (
	xicmpMaxDatagram = 4096
	xicmpHeaderSize  = 8
	xicmpIDSize      = 8

	icmpv4EchoRequest = 8
	icmpv4EchoReply   = 0
	icmpv6EchoRequest = 128
	icmpv6EchoReply   = 129
)

type xicmpConn struct {
	conn4    net.PacketConn
	conn6    net.PacketConn
	dgram    bool
	targets  []netip.Addr
	clientID [xicmpIDSize]byte
	id       uint16

	seqAccess sync.Mutex
	seq       uint16

	readCh    chan []byte
	closeCh   chan struct{}
	closeOnce sync.Once
}

func newXICMPConn(ctx context.Context, dgram bool, targets []netip.Addr, controlFunc control.Func) (*xicmpConn, error) {
	c := &xicmpConn{
		dgram:   dgram,
		targets: targets,
		id:      uint16(mrand.IntN(65536)),
		seq:     1,
		readCh:  make(chan []byte, 256),
		closeCh: make(chan struct{}),
	}
	_, _ = rand.Read(c.clientID[:])
	var target4, target6 netip.Addr
	for _, target := range targets {
		if target.Is4() && !target4.IsValid() {
			target4 = target
		} else if target.Is6() && !target6.IsValid() {
			target6 = target
		}
	}
	var err error
	if target4.IsValid() {
		c.conn4, err = listenICMP(ctx, false, dgram, controlFunc, target4)
		if err != nil {
			return nil, E.Cause(err, "xicmp: open icmp socket")
		}
	}
	if target6.IsValid() {
		c.conn6, err = listenICMP(ctx, true, dgram, controlFunc, target6)
		if err != nil {
			if c.conn4 != nil {
				c.conn4.Close()
			}
			return nil, E.Cause(err, "xicmp: open icmpv6 socket")
		}
	}
	if c.conn4 != nil {
		go c.recvLoop(c.conn4, false)
	}
	if c.conn6 != nil {
		go c.recvLoop(c.conn6, true)
	}
	return c, nil
}

func (c *xicmpConn) recvLoop(conn net.PacketConn, is6 bool) {
	stripIPHeader := !is6 && c.dgram && (runtime.GOOS == "darwin" || runtime.GOOS == "ios")
	echoReply := byte(icmpv4EchoReply)
	if is6 {
		echoReply = icmpv6EchoReply
	}
	var buffer [xicmpMaxDatagram + 128]byte
	for {
		n, _, err := conn.ReadFrom(buffer[:])
		if err != nil {
			return
		}
		message := buffer[:n]
		if stripIPHeader && len(message) >= 20 && message[0]>>4 == 4 {
			headerLen := int(message[0]&0x0f) * 4
			if len(message) < headerLen {
				continue
			}
			message = message[headerLen:]
		}
		if len(message) < xicmpHeaderSize || message[0] != echoReply || message[1] != 0 {
			continue
		}
		if !c.dgram && binary.BigEndian.Uint16(message[4:]) != c.id {
			continue
		}
		data := message[xicmpHeaderSize:]
		if len(data) > xicmpIDSize && bytes.Equal(data[:xicmpIDSize], c.clientID[:]) {
			continue
		}
		select {
		case c.readCh <- append([]byte(nil), data...):
		case <-c.closeCh:
			return
		}
	}
}

func (c *xicmpConn) Read(p []byte) (int, error) {
	select {
	case data := <-c.readCh:
		return copy(p, data), nil
	case <-c.closeCh:
		return 0, net.ErrClosed
	}
}

func (c *xicmpConn) Write(p []byte) (int, error) {
	if len(p)+xicmpHeaderSize+xicmpIDSize > xicmpMaxDatagram {
		return len(p), nil
	}
	select {
	case <-c.closeCh:
		return 0, net.ErrClosed
	default:
	}

	c.seqAccess.Lock()
	seq := c.seq
	c.seq++
	c.seqAccess.Unlock()

	target := c.targets[0]
	if len(c.targets) > 1 {
		target = c.targets[mrand.IntN(len(c.targets))]
	}

	message := make([]byte, xicmpHeaderSize+xicmpIDSize+len(p))
	binary.BigEndian.PutUint16(message[4:], c.id)
	binary.BigEndian.PutUint16(message[6:], seq)
	copy(message[xicmpHeaderSize:], c.clientID[:])
	copy(message[xicmpHeaderSize+xicmpIDSize:], p)

	var (
		conn net.PacketConn
		addr net.Addr
	)
	if target.Is4() {
		conn = c.conn4
		message[0] = icmpv4EchoRequest
		binary.BigEndian.PutUint16(message[2:], icmpChecksum(message))
	} else {
		conn = c.conn6
		message[0] = icmpv6EchoRequest
	}
	if c.dgram {
		addr = &net.UDPAddr{IP: target.AsSlice()}
	} else {
		addr = &net.IPAddr{IP: target.AsSlice()}
	}
	if _, err := conn.WriteTo(message, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *xicmpConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closeCh)
		if c.conn4 != nil {
			c.conn4.Close()
		}
		if c.conn6 != nil {
			c.conn6.Close()
		}
	})
	return nil
}

// icmpChecksum is the RFC 1071 internet checksum of an ICMPv4 message whose
// checksum field is zero. ICMPv6 checksums are filled in by the kernel.
func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

var errXICMPUnsupported = E.New("xicmp: not supported on ", runtime.GOOS)
