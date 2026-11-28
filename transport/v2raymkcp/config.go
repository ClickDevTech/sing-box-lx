package v2raymkcp

import (
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// config holds the mKCP parameters with Xray-core defaults applied
// (infra/conf KCPConfig.Build and transport/internet/kcp/config.go).
type config struct {
	mtu              uint32
	tti              uint32
	uplinkCapacity   uint32
	downlinkCapacity uint32
	cwndMultiplier   uint32
	maxSendingWindow uint32
}

func newConfig(options option.V2RayMKCPOptions) (*config, error) {
	c := &config{
		mtu:              1350,
		tti:              50,
		uplinkCapacity:   5,
		downlinkCapacity: 20,
		cwndMultiplier:   1,
		maxSendingWindow: 2 * 1024 * 1024,
	}
	if options.MTU != 0 {
		c.mtu = options.MTU
	}
	if options.TTI != 0 {
		c.tti = options.TTI
	}
	if options.UplinkCapacity != 0 {
		c.uplinkCapacity = options.UplinkCapacity
	}
	if options.DownlinkCapacity != 0 {
		c.downlinkCapacity = options.DownlinkCapacity
	}
	if options.CwndMultiplier != 0 {
		c.cwndMultiplier = options.CwndMultiplier
	}
	if options.MaxSendingWindow != 0 {
		c.maxSendingWindow = options.MaxSendingWindow
	}
	if c.mtu < 21 {
		return nil, E.New("mkcp: mtu must be at least 21")
	}
	if c.tti < 10 || c.tti > 1000 {
		return nil, E.New("mkcp: tti must be between 10 and 1000")
	}
	if c.sendingBufferSize() == 0 {
		return nil, E.New("mkcp: max_sending_window must be at least ", c.mtu)
	}
	return c, nil
}

func (c *config) sendingInFlightSize() uint32 {
	size := c.uplinkCapacity * 1024 * 1024 / c.mtu / (1000 / c.tti)
	if size < 8 {
		size = 8
	}
	return size
}

func (c *config) sendingBufferSize() uint32 {
	return c.maxSendingWindow / c.mtu
}

func (c *config) receivingInFlightSize() uint32 {
	size := c.downlinkCapacity * 1024 * 1024 / c.mtu / (1000 / c.tti)
	if size < 8 {
		size = 8
	}
	return size
}
