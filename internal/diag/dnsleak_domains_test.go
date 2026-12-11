package diag

import (
	"strings"
	"testing"

	"github.com/korjwl1/wireguide/internal/domain"
)

func TestSplitDomainChecks(t *testing.T) {
	plans := []domain.DNSEntries{domain.ParseDNSEntries([]string{"192.168.1.1", "~intranet.example", "~absent.lan"})}
	rows := splitDomainChecks(parseScutilDNS(scutilSample), plans)
	if len(rows) != 2 || rows[0].Domain != "absent.lan" || rows[0].Registered || rows[0].Resolver != "" ||
		rows[1].Domain != "intranet.example" || !rows[1].Registered || rows[1].Resolver != "192.168.1.1" {
		t.Fatalf("%+v", rows)
	}
	// The leak test's missing list is derived from the same rows.
	if got := missingOf(rows); len(got) != 1 || got[0] != "absent.lan" {
		t.Fatalf("missing = %v", got)
	}
	// Wrong owner: the domain has a resolver, just not this tunnel's.
	rows = splitDomainChecks(parseScutilDNS(scutilSample), []domain.DNSEntries{domain.ParseDNSEntries([]string{"10.0.0.53", "~intranet.example", "lan"})})
	if rows[0].Domain != "intranet.example" || rows[0].Registered || rows[0].Resolver != "192.168.1.1" || rows[0].Search {
		t.Fatalf("mismatch: %+v", rows)
	}
	if rows[1].Domain != "lan" || !rows[1].Search || rows[1].Registered {
		t.Fatalf("search: %+v", rows)
	}
}

// When the tunnel's server and another server both serve a domain, the row
// is not registered and names the other server, in every ordering.
func TestSplitDomainChecksMixedOwners(t *testing.T) {
	const tunnel, other = "10.66.66.1", "192.168.50.1"
	plans := []domain.DNSEntries{domain.ParseDNSEntries([]string{tunnel, "~corp.example"})}
	cases := map[string][]scutilResolver{
		"one block, tunnel first": {{Domain: "corp.example", Nameservers: []string{tunnel, other}}},
		"one block, other first":  {{Domain: "corp.example", Nameservers: []string{other, tunnel}}},
		"two blocks, tunnel first": {
			{Domain: "corp.example", Nameservers: []string{tunnel}},
			{Domain: "corp.example", Nameservers: []string{other}},
		},
		"two blocks, other first": {
			{Domain: "corp.example", Nameservers: []string{other}},
			{Domain: "corp.example", Nameservers: []string{tunnel}},
		},
	}
	for name, blocks := range cases {
		rows := splitDomainChecks(blocks, plans)
		if len(rows) != 1 || rows[0].Registered || rows[0].Resolver != other {
			t.Errorf("%s: %+v", name, rows)
		}
	}
}

func TestEvaluateSplitDNSResultFillsDomains(t *testing.T) {
	plans := []domain.DNSEntries{domain.ParseDNSEntries([]string{"192.168.1.1", "~intranet.example", "~absent.lan"})}
	r := evaluateSplitDNSResult(&DNSLeakResult{SplitMode: true}, plans, parseScutilDNS(scutilSample))
	if len(r.Domains) != 2 || len(r.MissingMatchDomains) != 1 || r.MissingMatchDomains[0] != "absent.lan" {
		t.Fatalf("%+v", r)
	}
}

// The summary separates domains without a supplemental resolver from domains
// another resolver owns.
func TestSplitDNSMessageDistinguishesMissingFromMismatch(t *testing.T) {
	plans := []domain.DNSEntries{domain.ParseDNSEntries([]string{"10.0.0.53", "~intranet.example", "~absent.lan"})}
	r := evaluateSplitDNSResult(&DNSLeakResult{SplitMode: true}, plans, parseScutilDNS(scutilSample))
	want := "split DNS: no supplemental resolver for absent.lan; routed to another resolver: intranet.example"
	if r.Error != want {
		t.Fatalf("error = %q, want %q", r.Error, want)
	}
	if got := splitDNSMessage([]DomainCheck{{Domain: "a.example", Registered: true}}); got != "" {
		t.Fatalf("registered domains produce %q", got)
	}
	if got := splitDNSMessage([]DomainCheck{{Domain: "a.example"}}); !strings.Contains(got, "no supplemental resolver for a.example") || strings.Contains(got, "another") {
		t.Fatalf("missing only: %q", got)
	}
}

// TestDNSLeakRowKeysTranslated asserts that the leak test's per-domain rows
// and "Try a name" strings exist in every locale with their placeholders.
func TestDNSLeakRowKeysTranslated(t *testing.T) {
	loc := loadLocales(t)
	keys := map[string][]string{
		"dns_domains": nil, "dns_domain_registered": nil, "dns_domain_missing": nil, "dns_domain_mismatch": nil,
		"dns_try_label": nil, "dns_try_placeholder": nil, "dns_try_run": nil, "dns_try_running": nil,
		"dns_try_via":             {"{resolver}"},
		"dns_try_via_domain":      {"{resolver}", "{domain}"},
		"dns_try_via_domain_only": {"{domain}"},
		"dns_try_not_found":       nil, "dns_try_invalid_name": nil, "dns_try_failed": nil,
		"dns_try_timeout":   {"{seconds}"},
		"dns_leak_dig_note": nil, "dns_leak_linux_note": nil,
	}
	for _, l := range localeLangs {
		for k, params := range keys {
			s := localeString(loc[l], "tools", k)
			if s == "" {
				t.Errorf("%s: tools.%s missing", l, k)
			}
			for _, p := range params {
				if !strings.Contains(s, p) {
					t.Errorf("%s: tools.%s lacks %s: %q", l, k, p, s)
				}
			}
		}
	}
}
