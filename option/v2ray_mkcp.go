package option

import (
	"net/netip"

	"github.com/sagernet/sing/common/json/badoption"
)

// V2RayMKCPOptions configures the mKCP client transport, wire-compatible with
// Xray-core `streamSettings.network: "kcp"` (Xray >= 26.x, where the legacy
// header/seed obfuscation moved to finalmask). Zero values select Xray's
// defaults. See SPECS/TASKS/167-MKCP_XICMP_TRANSPORT.
type V2RayMKCPOptions struct {
	// MTU is the maximum datagram size handed to the packet layer (Xray `mtu`,
	// default 1350, minimum 21).
	MTU uint32 `json:"mtu,omitempty"`
	// TTI is the flush interval in milliseconds (Xray `tti`, default 50, 10..1000).
	TTI uint32 `json:"tti,omitempty"`
	// UplinkCapacity in MB/s (Xray `uplinkCapacity`, default 5).
	UplinkCapacity uint32 `json:"uplink_capacity,omitempty"`
	// DownlinkCapacity in MB/s (Xray `downlinkCapacity`, default 20).
	DownlinkCapacity uint32 `json:"downlink_capacity,omitempty"`
	// CwndMultiplier (Xray `cwndMultiplier`, default 1).
	CwndMultiplier uint32 `json:"cwnd_multiplier,omitempty"`
	// MaxSendingWindow in bytes (Xray `maxSendingWindow`, default 2 MiB).
	MaxSendingWindow uint32 `json:"max_sending_window,omitempty"`
	// XICMP carries the mKCP datagrams in ICMP Echo instead of UDP — the
	// equivalent of Xray `finalmask.udp: [{"type": "xicmp"}]`.
	XICMP *V2RayXICMPOptions `json:"xicmp,omitempty"`
}

// V2RayXICMPOptions mirrors Xray finalmask `xicmp` settings.
type V2RayXICMPOptions struct {
	// DGRAM uses unprivileged datagram ICMP sockets (Linux/Android ping
	// sockets, macOS) instead of raw sockets that need CAP_NET_RAW or admin.
	DGRAM bool `json:"dgram,omitempty"`
	// IPs overrides the destination: each echo request goes to a random
	// address from the list. Required when the server address is a domain.
	IPs badoption.Listable[netip.Addr] `json:"ips,omitempty"`
}
