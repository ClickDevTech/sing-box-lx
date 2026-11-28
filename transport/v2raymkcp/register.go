//go:build with_mkcp

package v2raymkcp

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/v2ray"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// init registers the mKCP client transport. Without -tags with_mkcp "mkcp"
// stays an unknown transport type at runtime.
func init() {
	v2ray.RegisterClient(C.V2RayTransportTypeMKCP, func(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayTransportOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
		return NewClient(ctx, dialer, serverAddr, options.MKCPOptions, tlsConfig)
	})
}
