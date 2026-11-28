//go:build with_mkcp

package include

// Blank-import the mKCP transport so its init() registers the "mkcp" client
// transport constructor with the v2ray registry. See SPECS/TASKS/167.
import _ "github.com/sagernet/sing-box/transport/v2raymkcp"
