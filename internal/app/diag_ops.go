package app

import (
	"github.com/korjwl1/wireguide/internal/diag"
	"github.com/korjwl1/wireguide/internal/ipc"
)

// DNSLeakResult mirrors diag.DNSLeakResult for Wails JSON serialisation.
type DNSLeakResult struct {
	Leaked     bool        `json:"leaked"`
	DNSServers []DNSServer `json:"dns_servers"`
	TestDomain string      `json:"test_domain"`
	Error      string      `json:"error,omitempty"`

	SplitMode           bool          `json:"split_mode,omitempty"`
	MissingMatchDomains []string      `json:"missing_match_domains,omitempty"`
	Domains             []DomainCheck `json:"domains,omitempty"`
}

// DomainCheck mirrors diag.DomainCheck.
type DomainCheck struct {
	Domain     string `json:"domain"`
	Resolver   string `json:"resolver,omitempty"`
	Registered bool   `json:"registered"`
	Search     bool   `json:"search,omitempty"`
	MDNS       bool   `json:"mdns,omitempty"`
	// State is diag.DomainCheck.State(): registered, other, mdns or absent.
	State string `json:"state"`
}

// ResolveResult mirrors diag.ResolveResult.
type ResolveResult struct {
	Name        string   `json:"name"`
	Addrs       []string `json:"addrs,omitempty"`
	Resolver    string   `json:"resolver,omitempty"`
	MatchDomain string   `json:"match_domain,omitempty"`
	TimeoutMs   int64    `json:"timeout_ms"`
	DurationMs  float64  `json:"duration_ms"`
	Error       string   `json:"error,omitempty"`
	ErrorCode   string   `json:"error_code,omitempty"`
}

// DNSServer mirrors diag.DNSServer.
type DNSServer struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	IsVPN    bool   `json:"is_vpn"`
	Leaked   bool   `json:"leaked"`
	Scope    string `json:"scope,omitempty"`
}

// RouteEntry mirrors diag.RouteEntry for Wails JSON serialisation.
type RouteEntry struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"interface"`
	Flags       string `json:"flags"`
}

// RunDNSLeakTest performs a DNS leak test using the currently active tunnel's
// DNS servers as the expected (VPN) resolvers. If no tunnel is connected, the
// expected set is empty — all detected resolvers will be flagged as leaks.
func (s *TunnelService) RunDNSLeakTest() (*DNSLeakResult, error) {
	// Best-effort: find the active tunnel's DNS config to know which resolvers
	// are expected to be in use. Ignore IPC errors — an empty expected set is
	// still a valid (conservative) test.
	var perTunnel [][]string
	var resp ipc.ActiveTunnelsResponse
	if err := s.call(ipc.MethodActiveTunnels, nil, &resp); err == nil {
		for _, name := range resp.Names {
			if cfg, err := s.tunnelStore.Load(name); err == nil && cfg != nil {
				perTunnel = append(perTunnel, cfg.Interface.DNS)
			}
		}
	}

	r := diag.RunDNSLeakTestForTunnels(perTunnel)
	out := &DNSLeakResult{
		Leaked:     r.Leaked,
		TestDomain: r.TestDomain,
		Error:      r.Error,

		SplitMode:           r.SplitMode,
		MissingMatchDomains: r.MissingMatchDomains,
	}
	for _, d := range r.Domains {
		out.Domains = append(out.Domains, DomainCheck{Domain: d.Domain, Resolver: d.Resolver, Registered: d.Registered, Search: d.Search, MDNS: d.MDNS, State: d.State()})
	}
	for _, srv := range r.DNSServers {
		out.DNSServers = append(out.DNSServers, DNSServer{
			IP:       srv.IP,
			Hostname: srv.Hostname,
			IsVPN:    srv.IsVPN,
			Leaked:   srv.Leaked,
			Scope:    srv.Scope,
		})
	}
	return out, nil
}

// GetRoutingTable returns the current OS routing table.
func (s *TunnelService) GetRoutingTable() ([]RouteEntry, error) {
	entries, err := diag.GetRoutingTable()
	if err != nil {
		return nil, err
	}
	out := make([]RouteEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, RouteEntry{
			Destination: e.Destination,
			Gateway:     e.Gateway,
			Interface:   e.Interface,
			Flags:       e.Flags,
		})
	}
	return out, nil
}

// ResolveHost resolves name with Go's default resolver (libSystem's
// getaddrinfo on macOS), which, unlike dig/nslookup, honours split-DNS
// supplemental resolvers, and reports which resolver the system routes the
// name to (from the resolver configuration, not from the answer). The whole
// call is bounded by diag.ProbeTimeout and cancelled when the service shuts
// down.
func (s *TunnelService) ResolveHost(name string) *ResolveResult {
	r := diag.Resolve(s.lifetimeContext(), name)
	return &ResolveResult{
		Name: r.Name, Addrs: r.Addrs, Resolver: r.Resolver, MatchDomain: r.MatchDomain,
		TimeoutMs: r.TimeoutMs, DurationMs: r.DurationMs,
		Error: r.Error, ErrorCode: r.ErrorCode,
	}
}
