package v2raymkcp

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
)

// Windows has no unprivileged ICMP sockets; raw ICMP needs an elevated process.
func listenICMP(ctx context.Context, is6 bool, dgram bool, controlFunc control.Func, _ netip.Addr) (net.PacketConn, error) {
	if dgram {
		return nil, E.New("xicmp: dgram is not supported on windows, use raw sockets (dgram: false) with administrator rights")
	}
	listenConfig := net.ListenConfig{Control: controlFunc}
	if is6 {
		return listenConfig.ListenPacket(ctx, "ip6:ipv6-icmp", "::")
	}
	return listenConfig.ListenPacket(ctx, "ip4:icmp", "0.0.0.0")
}
