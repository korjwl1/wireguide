package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Limits for split-DNS ("~domain") entries in Interface.DNS.
const (
	maxSplitDomains   = 32
	maxSplitDomainLen = 253
)

// hostnameRegex matches RFC 1035 hostnames (single-label or FQDN).
// Used to accept entries like `corp.example.com` in the `DNS =` field,
// which wg-quick treats as search domains rather than servers.
var hostnameRegex = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

// IsValidHostOrIP reports whether s is an IP literal or an RFC 1035 hostname.
// Used for user-supplied probe targets that end up as ping arguments.
func IsValidHostOrIP(s string) bool {
	return net.ParseIP(s) != nil || (len(s) <= 253 && hostnameRegex.MatchString(s))
}

// ValidationError represents a single validation issue.
type ValidationError struct {
	Field   string // e.g., "Interface.PrivateKey", "Peer[0].PublicKey"
	Message string // Human-readable error
}

func (e ValidationError) Error() string {
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

// ValidationResult holds all validation errors found.
type ValidationResult struct {
	Errors []ValidationError
}

func (r *ValidationResult) addError(field, message string) {
	r.Errors = append(r.Errors, ValidationError{Field: field, Message: message})
}

// IsValid returns true if no errors were found.
func (r *ValidationResult) IsValid() bool {
	return len(r.Errors) == 0
}

// ParseValid parses content and rejects it unless Validate passes, the check
// every save path requires.
func ParseValid(content string) (*WireGuardConfig, error) {
	cfg, err := Parse(content)
	if err != nil {
		return nil, err
	}
	if result := Validate(cfg); !result.IsValid() {
		return nil, fmt.Errorf("validation failed: %s", strings.Join(result.ErrorMessages(), "; "))
	}
	return cfg, nil
}

// Validate checks a WireGuardConfig for correctness and returns all errors found.
func Validate(cfg *WireGuardConfig) *ValidationResult {
	result := &ValidationResult{}

	// Interface validation
	validateInterface(&cfg.Interface, result)

	// Must have at least one peer
	if len(cfg.Peers) == 0 {
		result.addError("Peer", "at least one [Peer] section is required")
	}

	// Peer validation
	for i := range cfg.Peers {
		validatePeer(&cfg.Peers[i], i, result)
	}

	return result
}

func validateInterface(iface *InterfaceConfig, result *ValidationResult) {
	// PrivateKey: required, Base64-encoded 32 bytes
	if iface.PrivateKey == "" {
		result.addError("Interface.PrivateKey", "PrivateKey is required")
	} else if !isValidWireGuardKey(iface.PrivateKey) {
		result.addError("Interface.PrivateKey", "invalid key format (must be Base64-encoded 32 bytes)")
	}

	// Address: required, valid CIDR. We additionally reject /0
	// prefixes here — assigning 0.0.0.0/0 (or ::/0) to a TUN
	// interface is structurally meaningless: it would claim every
	// possible address as "ours" and break local-network access.
	// Such a value is almost certainly a misconfiguration where the
	// user pasted AllowedIPs into Address.
	if len(iface.Address) == 0 {
		result.addError("Interface.Address", "Address is required")
	} else {
		for _, addr := range iface.Address {
			_, network, err := net.ParseCIDR(addr)
			if err != nil {
				result.addError("Interface.Address", fmt.Sprintf("invalid CIDR format: %q", addr))
				continue
			}
			if ones, _ := network.Mask.Size(); ones == 0 {
				result.addError("Interface.Address",
					fmt.Sprintf("/0 is not a valid Interface address (%q) — did you mean to put this in AllowedIPs?", addr))
			}
		}
	}

	// DNS: optional. Each entry is either an IP address (DNS server) or a
	// hostname (search domain) — matching wg-quick's `DNS = 1.1.1.1, corp.example.com`
	// syntax. The network adapter splits them at apply time.
	//
	// A "~name" entry is a split-DNS routing domain: the tunnel's IP servers
	// then answer only for that domain and system DNS is left alone.
	for _, msg := range dnsErrors(iface.DNS) {
		result.addError("Interface.DNS", msg)
	}

	// MTU: optional, valid range
	if iface.MTU != 0 && (iface.MTU < 576 || iface.MTU > 65535) {
		result.addError("Interface.MTU", fmt.Sprintf("MTU must be between 576 and 65535, got %d", iface.MTU))
	}

	// ListenPort: optional, valid range
	if iface.ListenPort != 0 && (iface.ListenPort < 1 || iface.ListenPort > 65535) {
		result.addError("Interface.ListenPort", fmt.Sprintf("ListenPort must be between 1 and 65535, got %d", iface.ListenPort))
	}
}

// dnsErrors returns the validation messages for an Interface DNS list. It is
// shared by Validate (blocking) and Lint (inline editor diagnostics) so both
// report identical text.
func dnsErrors(entries []string) []string {
	var errs []string
	var hasIP bool
	matchSeen := make(map[string]struct{})
	for _, dns := range entries {
		if strings.HasPrefix(dns, "~") {
			dom := dns[1:]
			switch {
			case dom == "":
				errs = append(errs, `invalid DNS entry "~": a split-DNS domain is required after "~"`)
			case dom == ".":
				errs = append(errs, `invalid DNS entry "~.": use plain DNS servers to send all queries through the tunnel`)
			case strings.HasPrefix(dom, "~"):
				errs = append(errs, fmt.Sprintf("invalid DNS entry %q: only one leading \"~\" is allowed", dns))
			case strings.HasSuffix(dom, "."):
				errs = append(errs, fmt.Sprintf("invalid DNS entry %q: trailing dot is not allowed", dns))
			case len(dom) > maxSplitDomainLen || !hostnameRegex.MatchString(dom):
				errs = append(errs, fmt.Sprintf("invalid split-DNS domain: %q", dns))
			default:
				matchSeen[strings.ToLower(dom)] = struct{}{}
			}
			continue
		}
		if net.ParseIP(dns) != nil {
			hasIP = true
			continue
		}
		if !hostnameRegex.MatchString(dns) {
			errs = append(errs, fmt.Sprintf("invalid DNS entry (not an IP or hostname): %q", dns))
		}
	}
	if len(matchSeen) > 0 && !hasIP {
		errs = append(errs, `split DNS ("~domain") requires at least one DNS server IP address`)
	}
	if len(matchSeen) > maxSplitDomains {
		errs = append(errs, fmt.Sprintf("too many split-DNS domains (%d, max %d)", len(matchSeen), maxSplitDomains))
	}

	if len(matchSeen) > 0 {
		parsed := (&InterfaceConfig{DNS: entries}).ParseDNS()
		if len(parsed.Match)+len(parsed.Search) > maxSplitDomains {
			errs = append(errs, "too many split DNS match/search domains (max 32 total)")
		}
		for _, line := range []string{
			"d.add ServerAddresses * " + strings.Join(parsed.Servers, " "),
			"d.add SupplementalMatchDomains * " + strings.Join(parsed.Match, " "),
			"d.add SupplementalMatchDomains * " + strings.Join(parsed.Search, " "),
		} {
			if len(line) > 2000 {
				errs = append(errs, "split DNS list exceeds the 2000-byte platform command limit")
				break
			}
		}
	}
	return errs
}

func validatePeer(peer *PeerConfig, index int, result *ValidationResult) {
	prefix := fmt.Sprintf("Peer[%d]", index)

	// PublicKey: required
	if peer.PublicKey == "" {
		result.addError(prefix+".PublicKey", "PublicKey is required")
	} else if !isValidWireGuardKey(peer.PublicKey) {
		result.addError(prefix+".PublicKey", "invalid key format (must be Base64-encoded 32 bytes)")
	}

	// PresharedKey: optional, but if present must be valid
	if peer.PresharedKey != "" && !isValidWireGuardKey(peer.PresharedKey) {
		result.addError(prefix+".PresharedKey", "invalid key format (must be Base64-encoded 32 bytes)")
	}

	// Endpoint: optional, but if present must be host:port
	if peer.Endpoint != "" {
		if err := validateEndpoint(peer.Endpoint); err != nil {
			result.addError(prefix+".Endpoint", err.Error())
		}
	}

	// AllowedIPs: required, valid CIDR
	if len(peer.AllowedIPs) == 0 {
		result.addError(prefix+".AllowedIPs", "AllowedIPs is required")
	} else {
		for _, ip := range peer.AllowedIPs {
			if _, _, err := net.ParseCIDR(ip); err != nil {
				result.addError(prefix+".AllowedIPs", fmt.Sprintf("invalid CIDR format: %q", ip))
			}
		}
	}

	// PersistentKeepalive: optional, valid range
	if peer.PersistentKeepalive < 0 || peer.PersistentKeepalive > 65535 {
		result.addError(prefix+".PersistentKeepalive",
			fmt.Sprintf("must be between 0 and 65535, got %d", peer.PersistentKeepalive))
	}
}

func isValidWireGuardKey(key string) bool {
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return false
	}
	return len(decoded) == 32
}

func validateEndpoint(endpoint string) error {
	// Endpoint can be host:port or [ipv6]:port
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return fmt.Errorf("invalid endpoint format: %q (expected host:port)", endpoint)
	}
	if host == "" {
		return fmt.Errorf("endpoint host is empty")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid endpoint port: %q", portStr)
	}
	return nil
}

// ErrorMessages returns human-readable error strings for all validation errors.
func (r *ValidationResult) ErrorMessages() []string {
	msgs := make([]string, len(r.Errors))
	for i, e := range r.Errors {
		msgs[i] = e.Error()
	}
	return msgs
}
