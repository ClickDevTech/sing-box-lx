package constant

const (
	V2RayTransportTypeHTTP        = "http"
	V2RayTransportTypeWebsocket   = "ws"
	V2RayTransportTypeQUIC        = "quic"
	V2RayTransportTypeGRPC        = "grpc"
	V2RayTransportTypeHTTPUpgrade = "httpupgrade"
	// lx: XHTTP transport (Xray-compatible), registered behind build tag with_xhttp. See SPECS/TASKS/002.
	V2RayTransportTypeXHTTP = "xhttp"
	// lx: mKCP transport (Xray-compatible, optional XICMP), registered behind build tag with_mkcp. See SPECS/TASKS/167.
	V2RayTransportTypeMKCP = "mkcp"
)
