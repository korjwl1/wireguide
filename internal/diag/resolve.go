package diag

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

// ProbeTimeout bounds every Resolve call, lookup and resolver attribution
// together. It runs on user request and must never hang the caller.
const ProbeTimeout = 3 * time.Second

// Stable ResolveResult.ErrorCode values; the UI localises them.
const (
	ResolveErrInvalidName = "invalid_name"
	ResolveErrNotFound    = "not_found"
	ResolveErrTimeout     = "timeout"
	ResolveErrFailed      = "lookup_failed"
)

// ResolveResult is the outcome of resolving one name through Go's default
// resolver (net.DefaultResolver). On macOS that resolver calls libSystem's
// getaddrinfo, which honours supplemental ("~domain") resolvers; dig,
// nslookup and Go's pure-Go resolver read /etc/resolv.conf and do not.
type ResolveResult struct {
	Name  string   `json:"name"`
	Addrs []string `json:"addrs,omitempty"`
	// Resolver is the first nameserver of the resolver the system routes the
	// name to, read from the resolver configuration, not from the answer. It
	// is set whether or not the lookup succeeded, and empty when the route is
	// unknown or has no nameserver (mDNS, IP literals, hosts-file names,
	// single-label names).
	Resolver string `json:"resolver,omitempty"`
	// MatchDomain is the supplemental resolver domain the name is routed by,
	// "" for the default resolver. It can be set without a Resolver (for
	// example "local", which mDNS answers).
	MatchDomain string `json:"match_domain,omitempty"`
	// TimeoutMs is the lookup budget: ProbeTimeout, or less when the
	// caller's context expires sooner.
	TimeoutMs  int64   `json:"timeout_ms"`
	DurationMs float64 `json:"duration_ms"`
	Error      string  `json:"error,omitempty"`
	// ErrorCode is one of the ResolveErr* values when Error is set;
	// ResolveErrNotFound covers NXDOMAIN and names without A/AAAA records.
	ErrorCode string `json:"error_code,omitempty"`
}

// resolveDeps are the seams for tests.
type resolveDeps struct {
	lookup    func(ctx context.Context, name string) ([]string, error)
	resolvers func(ctx context.Context) ([]scutilResolver, error)
	hostsFile string
}

func defaultResolveDeps() resolveDeps {
	return resolveDeps{
		lookup:    net.DefaultResolver.LookupHost,
		resolvers: readScutilDNS,
		hostsFile: "/etc/hosts",
	}
}

// Resolve resolves name with Go's default resolver within ProbeTimeout and,
// where the platform exposes its resolver configuration (macOS), reports
// which resolver the system routes the name to. Cancelling ctx aborts both.
func Resolve(ctx context.Context, name string) *ResolveResult {
	return resolveWith(ctx, defaultResolveDeps(), name)
}

// validHostname accepts a DNS name: at most 253 bytes (plus one optional
// trailing dot), labels of 1-63 bytes that neither start nor end with a
// hyphen, and no whitespace, control characters or path separators. Pure.
func validHostname(name string) bool {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, r := range name {
		if r <= ' ' || r == 0x7f || r == '/' || r == '\\' {
			return false
		}
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}

func resolveWith(ctx context.Context, d resolveDeps, name string) *ResolveResult {
	name = strings.TrimSpace(name)
	budget := lookupBudget(ctx)
	res := &ResolveResult{Name: name, TimeoutMs: budget.Milliseconds()}
	if !validHostname(name) {
		res.Error = "invalid host name"
		res.ErrorCode = ResolveErrInvalidName
		return res
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	// The resolver configuration is read concurrently with the lookup so the
	// whole call stays within ProbeTimeout.
	type config struct {
		blocks []scutilResolver
		err    error
	}
	var cfg chan config
	if attributable(name, d.hostsFile) {
		cfg = make(chan config, 1)
		go func() {
			blocks, err := d.resolvers(ctx)
			cfg <- config{blocks, err}
		}()
	}

	start := time.Now()
	addrs, err := d.lookup(ctx, name)
	res.DurationMs = float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		var dnsErr *net.DNSError
		switch {
		case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			res.Error = "no addresses found"
			res.ErrorCode = ResolveErrNotFound
		case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &dnsErr) && dnsErr.IsTimeout):
			res.Error = fmt.Sprintf("no answer within %s", budget)
			res.ErrorCode = ResolveErrTimeout
		default:
			res.Error = err.Error()
			res.ErrorCode = ResolveErrFailed
		}
	} else {
		res.Addrs = addrs
	}

	if cfg != nil {
		if c := <-cfg; c.err == nil {
			if b, ok := pickResolver(c.blocks, name); ok {
				res.MatchDomain = b.Domain
				if len(b.Nameservers) > 0 {
					res.Resolver = b.Nameservers[0]
				}
			}
		}
	}
	return res
}

// lookupBudget is ProbeTimeout, shortened to what is left of ctx's deadline
// when that comes sooner, rounded to whole milliseconds.
func lookupBudget(ctx context.Context) time.Duration {
	budget := ProbeTimeout
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl); left < budget {
			budget = max(left, 0)
		}
	}
	return budget.Round(time.Millisecond)
}

// attributable reports whether the resolver configuration says where name
// goes. IP literals are never queried, localhost and hosts-file names are
// answered locally, and single-label names are expanded with the search list,
// whose resolver the configuration does not determine; none of these is
// attributed.
func attributable(name, hostsFile string) bool {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if _, err := netip.ParseAddr(name); err == nil {
		return false
	}
	if !strings.Contains(name, ".") || name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return false
	}
	return !inHostsFile(hostsFile, name)
}

// inHostsFile reports whether name (lower case, no trailing dot) is listed in
// the hosts file at path. A missing or unreadable file lists nothing.
func inHostsFile(path, name string) bool {
	if path == "" {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		for _, h := range fields[1:] {
			if strings.ToLower(strings.TrimSuffix(h, ".")) == name {
				return true
			}
		}
	}
	return false
}

// pickResolver mirrors how the macOS resolver chooses a resolver for a name:
// the unscoped resolver with the longest matching domain, whether or not it
// lists nameservers (the "local" block is answered by mDNS), else the first
// domain-less (default) resolver with nameservers. Pure.
func pickResolver(blocks []scutilResolver, name string) (scutilResolver, bool) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	var best scutilResolver
	found := false
	for _, b := range blocks {
		if b.Scoped || b.Domain == "" {
			continue
		}
		if name == b.Domain || strings.HasSuffix(name, "."+b.Domain) {
			if !found || len(b.Domain) > len(best.Domain) {
				best, found = b, true
			}
		}
	}
	if found {
		return best, true
	}
	for _, b := range blocks {
		if !b.Scoped && b.Domain == "" && len(b.Nameservers) > 0 {
			return b, true
		}
	}
	return scutilResolver{}, false
}
