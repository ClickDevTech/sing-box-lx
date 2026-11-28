//go:build !unix && !windows

package v2raymkcp

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing/common/control"
)

func listenICMP(context.Context, bool, bool, control.Func, netip.Addr) (net.PacketConn, error) {
	return nil, errXICMPUnsupported
}
