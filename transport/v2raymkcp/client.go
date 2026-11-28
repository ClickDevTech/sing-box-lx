// Package v2raymkcp implements the client side of the Xray mKCP transport
// (`streamSettings.network: "kcp"`) for sing-box-lx, optionally carried in ICMP
// Echo like Xray finalmask `xicmp`. It is a native port: the KCP reliability
// layer follows Xray-core transport/internet/kcp line by line, the packet
// layer is either a dialer UDP conn or ICMP sockets opened through the
// dialer's ICMP control (protect on Android). TLS, when configured on the
// outbound, runs over the KCP stream exactly as in Xray.
// See SPECS/TASKS/167-MKCP_XICMP_TRANSPORT.
package v2raymkcp

import (
	"context"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var globalConv = atomic.Uint32{}

func init() {
	globalConv.Store(uint32(mrand.IntN(65536)))
}

var _ adapter.V2RayClientTransport = (*Client)(nil)

type Client struct {
	dialer     N.Dialer
	serverAddr M.Socksaddr
	config     *config
	tlsConfig  tls.Config

	xicmp       bool
	dgram       bool
	icmpTargets []netip.Addr
	icmpControl control.Func
}

func NewClient(ctx context.Context, outboundDialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayMKCPOptions, tlsConfig tls.Config) (*Client, error) {
	kcpConfig, err := newConfig(options)
	if err != nil {
		return nil, err
	}
	client := &Client{
		dialer:     outboundDialer,
		serverAddr: serverAddr,
		config:     kcpConfig,
		tlsConfig:  tlsConfig,
	}
	if options.XICMP != nil {
		client.xicmp = true
		client.dgram = options.XICMP.DGRAM
		for _, addr := range options.XICMP.IPs {
			client.icmpTargets = append(client.icmpTargets, addr.Unmap())
		}
		if len(client.icmpTargets) == 0 {
			if !serverAddr.IsIP() {
				return nil, E.New("xicmp: server address is a domain, set xicmp.ips")
			}
			client.icmpTargets = []netip.Addr{serverAddr.Addr.Unmap()}
		}
		defaultDialer, isDefault := common.Cast[*dialer.DefaultDialer](outboundDialer)
		if !isDefault {
			return nil, E.New("xicmp: detour is not supported, ICMP sockets are opened directly")
		}
		client.icmpControl = defaultDialer.ICMPControl()
	}
	return client, nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	var (
		packetConn io.ReadWriteCloser
		localAddr  net.Addr
		remoteAddr net.Addr
	)
	if c.xicmp {
		conn, err := newXICMPConn(ctx, c.dgram, c.icmpTargets, c.icmpControl)
		if err != nil {
			return nil, err
		}
		packetConn = conn
		localAddr = &net.UDPAddr{}
		remoteAddr = &net.UDPAddr{IP: c.icmpTargets[0].AsSlice()}
	} else {
		conn, err := c.dialer.DialContext(ctx, N.NetworkUDP, c.serverAddr)
		if err != nil {
			return nil, err
		}
		packetConn = conn
		localAddr = conn.LocalAddr()
		remoteAddr = conn.RemoteAddr()
	}

	session := newConnection(connMetadata{
		localAddr:    localAddr,
		remoteAddr:   remoteAddr,
		conversation: uint16(globalConv.Add(1)),
	}, packetConn, packetConn, c.config)
	go fetchInput(packetConn, session)

	if c.tlsConfig == nil {
		return session, nil
	}
	tlsConn, err := tls.ClientHandshake(ctx, session, c.tlsConfig)
	if err != nil {
		session.Close()
		return nil, err
	}
	return tlsConn, nil
}

func (c *Client) Close() error {
	return nil
}

// fetchInput feeds received datagrams into the session. Like Xray, a full
// backlog drops datagrams instead of stalling the socket reader.
func fetchInput(reader io.Reader, session *connection) {
	cache := make(chan []byte, 1024)
	go func() {
		defer close(cache)
		buffer := make([]byte, 65536)
		for {
			n, err := reader.Read(buffer)
			if err != nil {
				return
			}
			select {
			case cache <- append([]byte(nil), buffer[:n]...):
			default:
			}
		}
	}()
	for datagram := range cache {
		segments := readSegments(datagram)
		if len(segments) > 0 {
			session.input(segments)
		}
	}
}
