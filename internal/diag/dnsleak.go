package diag

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/korjwl1/wireguide/internal/domain"
	"github.com/korjwl1/wireguide/internal/sysexec"
)

// DNSLeakResult holds the DNS leak test results.
type DNSLeakResult struct {
	Leaked     bool        `json:"leaked"`
	DNSServers []DNSServer `json:"dns_servers"`
	TestDomain string      `json:"test_domain"`
	// Error says the check could not complete. Split domains no tunnel
	// resolver owns are not errors: they are in MissingMatchDomains and
	// Domains, and SplitDNSSummary words them for the CLI.
	Error string `json:"error,omitempty"`
	// SplitMode is true when the tunnel uses split DNS ("~domain" entries):
	// default system resolvers are expected there, so they are not leaks.
	SplitMode           bool     `json:"split_mode,omitempty"`
	MissingMatchDomains []string `json:"missing_match_domains,omitempty"`
	// Domains has one row per split-DNS domain: whether the tunnel's resolver
	// owns it and, when it does not, the other nameserver (or mDNS) that
	// serves it. Derived from the same check as MissingMatchDomains.
	Domains []DomainCheck `json:"domains,omitempty"`
}

// DomainCheck is the per-domain result of the split-DNS ownership check.
type DomainCheck struct {
	Domain     string `json:"domain"`
	Resolver   string `json:"resolver,omitempty"` // tunnel nameserver when registered, else another nameserver serving the domain
	Registered bool   `json:"registered"`         // an expected tunnel resolver owns the domain
	Search     bool   `json:"search,omitempty"`   // plain search domain rather than a "~domain" entry
	MDNS       bool   `json:"mdns,omitempty"`     // a nameserver-less mDNS resolver serves the domain (macOS "local")
}

// DomainCheck states, from DomainCheck.State.
const (
	DomainRegistered = "registered" // an expected tunnel resolver owns the domain
	DomainOther      = "other"      // a nameserver other than the tunnel's serves the domain
	DomainMDNS       = "mdns"       // only multicast DNS serves the domain
	DomainAbsent     = "absent"     // no supplemental resolver for the domain
)

// State classifies the row; every presentation (summary, CLI, GUI) uses it
// so they agree. A nameserver outranks mDNS when both serve the domain.
func (c DomainCheck) State() string {
	switch {
	case c.Registered:
		return DomainRegistered
	case c.Resolver != "":
		return DomainOther
	case c.MDNS:
		return DomainMDNS
	}
	return DomainAbsent
}

// DNSServer represents a detected DNS resolver.
type DNSServer struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	IsVPN    bool   `json:"is_vpn"`          // true if this is the expected VPN DNS
	Leaked   bool   `json:"leaked"`          // this unexpected resolver actually answered
	Scope    string `json:"scope,omitempty"` // scoped or supplemental; neither is a default resolver
}

// The expectedDNS arguments below are the tunnel's raw `DNS=` entries. Any
// "~domain" token switches the test to split mode (see runSplitDNSCheck).

// RunDNSLeakTest is a context-less convenience wrapper for callers that
// don't have one. Bounded by a hard 10-second cap so a hung resolver
// can't lock up the diagnostic panel.
func RunDNSLeakTest(expectedDNS []string) *DNSLeakResult {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return RunDNSLeakTestContext(ctx, expectedDNS)
}

// RunDNSLeakTestContext checks if DNS queries are going through the VPN.
// It resolves a random subdomain via each configured system DNS server in
// PARALLEL and checks whether any non-VPN server actually handles the
// query. The whole test honours ctx — if the caller cancels (user closes
// the diagnostics panel) every in-flight resolver lookup aborts within
// its own per-request timeout slot.
//
// Parallel execution caps wall-clock at the slowest single resolver
// (typically <1s for working DNS, 3s for a dead one) instead of the sum
// (which on a machine with 8 system DNS entries could exceed a minute).
func RunDNSLeakTestContext(ctx context.Context, expectedDNS []string) *DNSLeakResult {
	result := &DNSLeakResult{}

	if parsed := domain.ParseDNSEntries(expectedDNS); len(parsed.Match) > 0 {
		result.SplitMode = true
		return runSplitDNSCheck(ctx, result, parsed)
	}

	return runGlobalDNSCheck(ctx, expectedDNS, systemResolverReader)
}

func runGlobalDNSCheck(ctx context.Context, expectedDNS []string, readResolvers func() ([]string, error)) *DNSLeakResult {
	result := &DNSLeakResult{}
	// Generate a fresh random subdomain so the test query can't be
	// served from any resolver's cache. crypto/rand (16 bytes hex)
	// gives 128 bits of randomness — far beyond any feasible cache
	// pre-population. .invalid is reserved by RFC 6761 for "must
	// always return NXDOMAIN" so the test can't accidentally hit a
	// real domain or load a third-party authoritative server.
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		result.Error = "cannot generate random domain"
		return result
	}
	testDomain := "wireguide-" + hex.EncodeToString(nonce[:]) + ".invalid"
	result.TestDomain = testDomain

	// Check system resolver configuration
	// On macOS: scutil --dns, on Linux: /etc/resolv.conf
	systemDNS, err := readResolvers()
	if err != nil {
		result.Error = fmt.Sprintf("cannot read system DNS resolvers: %v", err)
		return result
	}
	if len(systemDNS) == 0 {
		result.Error = "no system DNS resolvers found; cannot verify DNS leakage"
		return result
	}

	expectedSet := make(map[string]bool)
	for _, dns := range expectedDNS {
		expectedSet[dns] = true
	}

	type probeResult struct {
		idx      int
		hostname string
		responds bool
	}

	// Pre-fill DNSServers so each slot has at least the IP and IsVPN
	// flag even if its probe never returns. The earlier version left
	// timed-out slots zero-valued (empty IP, empty hostname, IsVPN=false),
	// so the UI rendered placeholder "!" badges with no IP next to them
	// whenever any probe hit the outer ctx deadline. The probe loop now
	// just overlays Hostname/IsVPN-promotion on top of these defaults.
	result.DNSServers = make([]DNSServer, len(systemDNS))
	for i, dns := range systemDNS {
		result.DNSServers[i] = DNSServer{
			IP:    dns,
			IsVPN: expectedSet[dns],
		}
	}

	probes := make(chan probeResult, len(systemDNS))
	for i, dns := range systemDNS {
		go func(idx int, dnsIP string) {
			// Per-resolver budget: 3s. Caller's ctx still acts as the
			// global ceiling — whichever expires first wins.
			lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()

			hn := ""
			if names, err := (&net.Resolver{}).LookupAddr(lookupCtx, dnsIP); err == nil && len(names) > 0 {
				hn = names[0]
			}
			responds := probeDNSServer(lookupCtx, dnsIP, testDomain)
			probes <- probeResult{idx: idx, hostname: hn, responds: responds}
		}(i, dns)
	}

	leaked := false
	responses := 0
	for range systemDNS {
		select {
		case <-ctx.Done():
			result.Error = "test cancelled or timed out"
			result.Leaked = leaked
			return result
		case p := <-probes:
			if p.responds {
				responses++
			}
			result.DNSServers[p.idx].Hostname = p.hostname
			if !result.DNSServers[p.idx].IsVPN && p.responds {
				result.DNSServers[p.idx].Leaked = true
				leaked = true
			}
		}
	}

	result.Leaked = leaked
	if responses == 0 {
		result.Error = "no DNS server responded; cannot verify DNS leakage"
	}
	return result
}

// testDNSServerCtx is testDNSServer with caller-supplied context. The
// existing testDNSServer wraps this for the (deprecated) context-less
// callers.
func testDNSServerCtx(ctx context.Context, server, domain string) bool {
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(_ context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "udp", server)
		},
	}
	_, err := resolver.LookupHost(ctx, domain)
	if err != nil {
		if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
			return true
		}
		return false
	}
	return true
}

// OS enumeration and packet probing are separate so tests can exercise
// failure/empty/unresponsive results without changing host networking.
// scutilDNSReader is the macOS resolver configuration source; tests replace
// it with fixtures so they do not depend on the host's `scutil --dns`.
var systemResolverReader = readSystemResolvers
var probeDNSServer = testDNSServerCtx
var scutilDNSReader = readScutilDNS

// readSystemResolvers detects configured DNS servers using OS-specific methods.
func readSystemResolvers() ([]string, error) {
	switch runtime.GOOS {
	case "linux":
		return readLinuxResolvers()
	case "darwin":
		return readDarwinResolvers()
	case "windows":
		return readWindowsResolvers()
	default:
		return nil, fmt.Errorf("unsupported OS: %s", runtime.GOOS)
	}
}

// readLinuxResolvers parses /etc/resolv.conf for nameserver entries.
func readLinuxResolvers() ([]string, error) {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return linuxResolverUpstreams(f, readResolvedSnapshot)
}

func parseResolvConf(scanner *bufio.Scanner) ([]string, error) {
	var servers []string
	seen := make(map[string]bool)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			ip := fields[1]
			if !seen[ip] {
				seen[ip] = true
				servers = append(servers, ip)
			}
		}
	}
	return servers, scanner.Err()
}

// readWindowsResolvers uses PowerShell to extract DNS server addresses.
func readWindowsResolvers() ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command",
		`(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses | Sort-Object -Unique`)
	sysexec.Hide(cmd)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("Get-DnsClientServerAddress: %w", err)
	}

	var servers []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(out), "\n") {
		ip := strings.TrimSpace(line)
		if net.ParseIP(ip) != nil && !seen[ip] {
			seen[ip] = true
			servers = append(servers, ip)
		}
	}
	return servers, nil
}

// readDarwinResolvers returns the DEFAULT resolvers from `scutil --dns`
// (see darwinDefaultResolvers): scoped and supplemental resolvers answer
// only their interface or domains and are not a global DNS leak.
func readDarwinResolvers() ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	blocks, err := scutilDNSReader(ctx)
	if err != nil {
		return nil, err
	}
	return darwinDefaultResolvers(blocks), nil
}
