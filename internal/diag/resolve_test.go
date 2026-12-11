package diag

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPickResolver(t *testing.T) {
	blocks := parseScutilDNS(scutilSample)
	if b, ok := pickResolver(blocks, "nas.intranet.example"); !ok || b.Domain != "intranet.example" || b.Nameservers[0] != "192.168.1.1" {
		t.Fatalf("match domain: %+v %v", b, ok)
	}
	if b, ok := pickResolver(blocks, "example.com"); !ok || b.Domain != "" || b.Nameservers[0] != "192.168.50.1" {
		t.Fatalf("default: %+v %v", b, ok)
	}
	// corp.lan exists only in the scoped section and must not match.
	if b, _ := pickResolver(blocks, "x.corp.lan"); b.Domain == "corp.lan" {
		t.Fatalf("scoped resolver matched: %+v", b)
	}
	// The nameserver-less "local" block (mDNS) still owns .local names.
	if b, ok := pickResolver(blocks, "printer.local"); !ok || b.Domain != "local" || len(b.Nameservers) != 0 {
		t.Fatalf("mdns: %+v %v", b, ok)
	}
}

func staticResolvers(context.Context) ([]scutilResolver, error) {
	return parseScutilDNS(scutilSample), nil
}

func TestResolveWith(t *testing.T) {
	ok := resolveDeps{
		lookup:    func(context.Context, string) ([]string, error) { return []string{"192.168.1.20"}, nil },
		resolvers: staticResolvers,
	}
	r := resolveWith(context.Background(), ok, " nas.intranet.example ")
	if r.Error != "" || r.ErrorCode != "" || r.Resolver != "192.168.1.1" || r.MatchDomain != "intranet.example" || len(r.Addrs) != 1 {
		t.Fatalf("%+v", r)
	}
	nx := resolveDeps{
		lookup: func(context.Context, string) ([]string, error) {
			return nil, &net.DNSError{Err: "no such host", Name: "x", IsNotFound: true}
		},
		resolvers: staticResolvers,
	}
	if r := resolveWith(context.Background(), nx, "x.intranet.example"); r.ErrorCode != ResolveErrNotFound || r.Resolver != "192.168.1.1" {
		t.Fatalf("%+v", r)
	}
	to := resolveDeps{
		lookup:    func(context.Context, string) ([]string, error) { return nil, context.DeadlineExceeded },
		resolvers: func(context.Context) ([]scutilResolver, error) { return nil, errors.New("n/a") },
	}
	if r := resolveWith(context.Background(), to, "slow.example"); r.ErrorCode != ResolveErrTimeout || r.Resolver != "" || r.TimeoutMs != ProbeTimeout.Milliseconds() || r.Error != "no answer within 3s" {
		t.Fatalf("%+v", r)
	}
	failed := resolveDeps{
		lookup:    func(context.Context, string) ([]string, error) { return nil, errors.New("boom") },
		resolvers: staticResolvers,
	}
	if r := resolveWith(context.Background(), failed, "x.example"); r.ErrorCode != ResolveErrFailed || r.Error == "" {
		t.Fatalf("generic failure without code: %+v", r)
	}
	if r := resolveWith(context.Background(), ok, "bad name"); r.ErrorCode != ResolveErrInvalidName {
		t.Fatal("invalid name accepted")
	}
}

// A caller deadline shorter than ProbeTimeout is the budget reported, both in
// TimeoutMs and in the timeout message.
func TestResolveWithParentDeadline(t *testing.T) {
	d := resolveDeps{
		lookup: func(ctx context.Context, _ string) ([]string, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
		resolvers: staticResolvers,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	r := resolveWith(ctx, d, "slow.intranet.example")
	if r.ErrorCode != ResolveErrTimeout || r.TimeoutMs <= 0 || r.TimeoutMs > 200 {
		t.Fatalf("%+v", r)
	}
	if want := "no answer within " + (time.Duration(r.TimeoutMs) * time.Millisecond).String(); r.Error != want {
		t.Fatalf("error = %q, want %q", r.Error, want)
	}
}

// Names the resolver configuration does not route are not attributed to a
// resolver; mDNS names show the matched domain without a resolver.
func TestResolveWithAttribution(t *testing.T) {
	hosts := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(hosts, []byte("127.0.0.1 localhost\n192.168.50.9 nas.home.example nas # comment\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := resolveDeps{
		lookup:    func(context.Context, string) ([]string, error) { return []string{"192.168.50.9"}, nil },
		resolvers: staticResolvers,
		hostsFile: hosts,
	}
	for _, name := range []string{"8.8.8.8", "::1", "localhost", "app.localhost", "nas.home.example", "NAS.Home.Example.", "nas", "intranet"} {
		if r := resolveWith(context.Background(), d, name); r.Resolver != "" || r.MatchDomain != "" {
			t.Errorf("%s attributed: %+v", name, r)
		}
	}
	if r := resolveWith(context.Background(), d, "printer.local"); r.Resolver != "" || r.MatchDomain != "local" {
		t.Errorf("mdns: %+v", r)
	}
	if r := resolveWith(context.Background(), d, "www.example.com"); r.Resolver != "192.168.50.1" || r.MatchDomain != "" {
		t.Errorf("default: %+v", r)
	}
}

// The lookup and the resolver read share one ProbeTimeout budget and run
// concurrently, so the call never takes their sum.
func TestResolveWithRunsConfigConcurrently(t *testing.T) {
	var started atomic.Int32
	both := make(chan struct{})
	wait := func(ctx context.Context) error {
		if started.Add(1) == 2 {
			close(both)
		}
		select {
		case <-both:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	d := resolveDeps{
		lookup: func(ctx context.Context, _ string) ([]string, error) {
			if err := wait(ctx); err != nil {
				return nil, err
			}
			return []string{"10.66.66.20"}, nil
		},
		resolvers: func(ctx context.Context) ([]scutilResolver, error) {
			if err := wait(ctx); err != nil {
				return nil, err
			}
			return parseScutilDNS(scutilSample), nil
		},
	}
	start := time.Now()
	r := resolveWith(context.Background(), d, "nas.intranet.example")
	if r.Error != "" || r.Resolver != "192.168.1.1" || time.Since(start) >= ProbeTimeout {
		t.Fatalf("lookup and resolver read ran sequentially: %+v", r)
	}
}

// Cancelling the caller's context aborts the lookup.
func TestResolveWithHonoursCallerContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d := resolveDeps{
		lookup: func(ctx context.Context, _ string) ([]string, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
		resolvers: func(ctx context.Context) ([]scutilResolver, error) { return nil, ctx.Err() },
	}
	if r := resolveWith(ctx, d, "x.example"); r.Error == "" {
		t.Fatalf("%+v", r)
	}
}

func TestValidHostname(t *testing.T) {
	good := []string{"example.com", "example.com.", "nas", "_dmarc.example.com", "a-b.example", strings.Repeat("a", 63) + ".example"}
	for _, n := range good {
		if !validHostname(n) {
			t.Errorf("rejected %q", n)
		}
	}
	bad := []string{"", ".", "a..b", ".a", "a\x01b.com", "a\x00b", "a\x7fb", "bad name", "a/b", `a\b`, "-a.example", "a-.example", "a.b-",
		strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 127) + "ab"}
	for _, n := range bad {
		if validHostname(n) {
			t.Errorf("accepted %q", n)
		}
	}
}
