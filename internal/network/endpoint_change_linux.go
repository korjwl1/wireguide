package network

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os/exec"
	"strconv"
	"time"
)

// A throw route can be installed even with no usable underlay in that
// address family. Verify the kernel's forwarding decision for WireGuard's
// outer packet, including the mark used by the full-tunnel policy rules.
func (m *LinuxManager) verifyEndpointRoute(c EndpointChange) error {
	args := []string{"-j", "route", "get", c.Next.String()}
	if c.FullTunnel {
		args = append(args, "mark", strconv.Itoa(m.fwmark))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "ip", args...).Output()
	if err != nil {
		return errors.New("no usable route to the new endpoint")
	}
	var routes []struct {
		Dev  string `json:"dev"`
		Type string `json:"type"`
	}
	if err := json.Unmarshal(data, &routes); err != nil || len(routes) != 1 {
		return errors.New("cannot verify new endpoint route")
	}
	r := routes[0]
	if r.Dev == "" || r.Dev == c.Interface || (r.Type != "" && r.Type != "unicast" && r.Type != "local") {
		return errors.New("new endpoint has no usable route outside the tunnel")
	}
	return nil
}

// SwitchEndpoint moves the endpoint's throw route, which only the full-tunnel
// policy table has. The crash journal records it before and after the switch.
func (m *LinuxManager) SwitchEndpoint(c EndpointChange, apply func() error) error {
	if !c.FullTunnel {
		if err := m.verifyEndpointRoute(c); err != nil {
			return err
		}
		return apply()
	}
	if !m.tableSet || m.table <= 0 || c.Checkpoint == nil {
		return errors.New("no recoverable endpoint policy table")
	}
	table := strconv.Itoa(m.table)
	key := func(ip netip.Addr) string { return netip.PrefixFrom(ip, ip.BitLen()).String() }
	op := endpointRoutes{
		owned: m.endpointThrowRoutes, key: key, save: c.Checkpoint,
		add: func(ip netip.Addr) error {
			family := "-4"
			if ip.Is6() {
				family = "-6"
			}
			return runCmd("ip", family, "route", "add", "throw", key(ip), "table", table)
		},
		verify: func(netip.Addr) error { return m.verifyEndpointRoute(c) },
		remove: func(ip netip.Addr) error { return runCmd("ip", endpointThrowRouteDeleteArgs(key(ip), table)...) },
	}
	err := op.switchPeer(c, apply)
	m.endpointThrowRoutes = op.owned
	return err
}
