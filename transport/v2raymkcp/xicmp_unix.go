//go:build unix

package v2raymkcp

import (
	"context"
	"net"
	"net/netip"
	"os"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

// listenICMP opens an unconnected ICMP socket and runs the dialer's control
// function on it before use, so on Android the fd goes through
// VpnService.protect() like every other outbound socket.
func listenICMP(_ context.Context, is6 bool, dgram bool, controlFunc control.Func, target netip.Addr) (net.PacketConn, error) {
	family, proto, network := unix.AF_INET, unix.IPPROTO_ICMP, "ip4"
	if is6 {
		family, proto, network = unix.AF_INET6, unix.IPPROTO_ICMPV6, "ip6"
	}
	sotype := unix.SOCK_RAW
	if dgram {
		sotype = unix.SOCK_DGRAM
	}
	fd, err := unix.Socket(family, sotype, proto)
	if err != nil {
		return nil, E.Cause(err, "socket()")
	}
	unix.CloseOnExec(fd)
	file := os.NewFile(uintptr(fd), "xicmp")
	defer file.Close()
	if controlFunc != nil {
		rawConn, err := file.SyscallConn()
		if err != nil {
			return nil, err
		}
		err = controlFunc(network, target.String(), rawConn)
		if err != nil {
			return nil, err
		}
	}
	var sockaddr unix.Sockaddr
	if is6 {
		sockaddr = &unix.SockaddrInet6{}
	} else {
		sockaddr = &unix.SockaddrInet4{}
	}
	err = unix.Bind(fd, sockaddr)
	if err != nil {
		return nil, E.Cause(err, "bind()")
	}
	return net.FilePacketConn(file)
}
