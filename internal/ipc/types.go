package ipc

import (
	"slices"

	"github.com/korjwl1/wireguide/internal/automation"
	"github.com/korjwl1/wireguide/internal/domain"
)

// Empty is used for requests/responses with no payload.
type Empty struct{}

// PingResponse is returned from Helper.Ping.
type PingResponse struct {
	Version       string   `json:"version"`     // IPC protocol version
	AppVersion    string   `json:"app_version"` // Application version (e.g. "0.1.5")
	PID           int      `json:"pid"`
	GUIAttached   bool     `json:"gui_attached"`
	WantedTunnels []string `json:"wanted_tunnels,omitempty"`
}

// GUIKnown distinguishes absent metadata in older helpers.
func (p PingResponse) GUIKnown() bool { return MinorOf(p.Version) >= 2 }

// ConnectRequest is the parameter for Tunnel.Connect.
type ConnectRequest struct {
	Config *domain.WireGuardConfig `json:"config"`
	// CheckStored makes the helper reject Config if it no longer matches the
	// saved profile.
	CheckStored bool `json:"check_stored,omitempty"`
}

// ConnectionStatus is the wire representation of the tunnel connection state.
// It is a direct alias of the domain type — there used to be a separate
// `ConnectionStatusDTO` here that drifted from the tunnel package's Status
// struct and caused a `handshake_age` vs `last_handshake` field-name bug in
// the frontend. Unifying on the domain type prevents that class of bug.
type ConnectionStatus = domain.ConnectionStatus

// KillSwitchRequest is the parameter for Firewall.SetKillSwitch.
type KillSwitchRequest struct {
	Enabled bool `json:"enabled"`
}

// DNSProtectionRequest is the parameter for Firewall.SetDNSProtection.
type DNSProtectionRequest struct {
	Enabled bool `json:"enabled"`
	// DNSServers is ignored: the helper derives the servers from every
	// connected tunnel (issue #48). Kept so older clients still decode.
	DNSServers []string `json:"dns_servers,omitempty"`
}

// ReconnectStateDTO describes ongoing reconnection.
type ReconnectStateDTO struct {
	Reconnecting bool   `json:"reconnecting"`
	Attempt      int    `json:"attempt"`
	MaxAttempts  int    `json:"max_attempts"`
	NextRetry    string `json:"next_retry,omitempty"`
}

// LogEntry is a single structured log record forwarded from the helper
// to the GUI (and from the GUI to the frontend LogViewer). We keep it flat
// — no nested attrs — because the viewer just renders a one-line per entry.
type LogEntry struct {
	Time    string `json:"time"`    // RFC3339
	Level   string `json:"level"`   // "debug" | "info" | "warn" | "error"
	Source  string `json:"source"`  // "helper" | "gui"
	Message string `json:"message"` // human-readable text (already includes attrs)
}

// SetPinInterfaceRequest is the parameter for Network.SetPinInterface.
type SetPinInterfaceRequest struct {
	Enabled bool `json:"enabled"`
}

// SetTunnelBackendRequest is the parameter for Network.SetTunnelBackend.
type SetTunnelBackendRequest struct {
	Backend string `json:"backend"`
}

// SetHealthCheckRequest is the parameter for Monitor.SetHealthCheck.
type SetHealthCheckRequest struct {
	Enabled bool `json:"enabled"`
}

// SetLogLevelRequest is the parameter for Helper.SetLogLevel.
type SetLogLevelRequest struct {
	Level string `json:"level"` // "debug" | "info" | "warn" | "error"
}

// DisconnectRequest is the parameter for Tunnel.Disconnect.
// If TunnelName is empty, all tunnels are disconnected (backward compat).
type DisconnectRequest struct {
	TunnelName string `json:"tunnel_name,omitempty"`
}

// RenameRequest is the parameter for Tunnel.Rename. Helper-side rename
// closes the connect/disconnect serialization window so a Connect arriving
// between the GUI's "is it active?" check and the file rename can't leave
// the new name in activeCfgs while the file path moved underneath it.
type RenameRequest struct {
	OldName string `json:"old_name"`
	NewName string `json:"new_name"`
}

// DeleteRequest serializes profile removal with connection/recovery work.
// The GUI rejects active tunnels; the CLI may explicitly disconnect first.
type DeleteRequest struct {
	TunnelName string `json:"tunnel_name"`
	Disconnect bool   `json:"disconnect,omitempty"`
}

// ActiveTunnelsRequest is optional. If the tunnel named in AwaitIdle is in
// use, the helper sends the next status even if unchanged, so a connection
// that ends between two broadcasts is still noticed.
type ActiveTunnelsRequest struct {
	AwaitIdle string `json:"await_idle,omitempty"`
}

// ActiveTunnelsResponse lists connected or connecting tunnels (Names) and
// tunnels the helper keeps up or will reconnect or restore (WantedTunnels).
type ActiveTunnelsResponse struct {
	Names         []string `json:"names"`
	WantedTunnels []string `json:"wanted_tunnels,omitempty"`
}

func (r ActiveTunnelsResponse) InUse(name string) bool {
	return slices.Contains(r.Names, name) || slices.Contains(r.WantedTunnels, name)
}

// CommitEditResponse distinguishes a deferral from a concurrent edit.
// A zero value must never be mistaken for a successful publication.
type CommitEditResponse struct {
	Applied bool `json:"applied,omitempty"`
	Busy    bool `json:"busy,omitempty"`
	Changed bool `json:"changed,omitempty"`
}

// BoolResponse wraps a single bool.
type BoolResponse struct {
	Value bool `json:"value"`
}

// StringResponse wraps a single string.
type StringResponse struct {
	Value string `json:"value"`
}

// RequestQuitResponse is returned from Helper.RequestQuit. NotifiedGUI
// distinguishes "the app is shutting down" from "there was no app, just a
// stray helper, and it's now stopping" so `ctl stop` can say which.
type RequestQuitResponse struct {
	NotifiedGUI bool `json:"notified_gui"`
}

// WifiSSIDPayload is broadcast by the helper whenever the system's
// active Wi-Fi SSID changes. The helper evaluates the automation rules
// itself; the GUI only displays the observed SSID and permission state.
type WifiSSIDPayload struct {
	OldSSID string `json:"old_ssid"`
	NewSSID string `json:"new_ssid"`
}

// ReportSSIDRequest is sent by the GUI to push the current SSID into the
// helper. On macOS 14+ the helper (a root LaunchDaemon) cannot read SSID
// via CoreWLAN because Location Services permission is tied to the GUI
// bundle. The GUI polls and forwards changes via this method.
type ReportSSIDRequest struct {
	SSID string `json:"ssid"`
}

// AutoConnectPayload is broadcast by the helper after a Wi-Fi rule auto-connects
// a tunnel. The GUI handles this by running the same post-connect refresh
// (refreshTunnels + refreshStatus) as after a manual connect click.
type AutoConnectPayload struct {
	TunnelName string `json:"tunnel_name"`
}

// AutomationSkippedPayload explains why a rule's connection was deferred.
type AutomationSkippedPayload struct {
	TunnelName string `json:"tunnel_name"`
	Reason     string `json:"reason"`
}

// ForcedDisconnectPayload names a tunnel the helper tore down on its own
// and why (EventForcedDisconnect).
type ForcedDisconnectPayload struct {
	TunnelName string `json:"tunnel_name"`
	Reason     string `json:"reason"`
}

// CriticalErrorPayload describes a permanently-dead helper goroutine.
// Where is the goSafe name (e.g. "eventLoop", "latencyLoop"); Detail is a
// short human-readable summary of the last panic / restart-budget breach.
type CriticalErrorPayload struct {
	Where  string `json:"where"`
	Detail string `json:"detail"`
}

// SettingsChangedPayload carries a single applied setting so a running
// GUI can reflect a change made through another client (the CLI). Only
// the field for the changed setting is non-nil.
type SettingsChangedPayload struct {
	KillSwitch    *bool   `json:"kill_switch,omitempty"`
	DNSProtection *bool   `json:"dns_protection,omitempty"`
	HealthCheck   *bool   `json:"health_check,omitempty"`
	PinInterface  *bool   `json:"pin_interface,omitempty"`
	LogLevel      *string `json:"log_level,omitempty"`
	TunnelBackend *string `json:"tunnel_backend,omitempty"`
}

// AutomationPreviewResponse is the read-only result of Automation.Preview:
// the network context the helper currently sees plus each rule-bearing
// tunnel's evaluated decision. No connect/disconnect is performed.
type AutomationPreviewResponse struct {
	SSID        string   `json:"ssid"`
	PhysicalIPs []string `json:"physical_ips"`
	GatewayMAC  string   `json:"gateway_mac"`
	// PrimaryIface is the default-route interface ("" when unknown).
	PrimaryIface  string `json:"primary_iface,omitempty"`
	PrimaryIsWiFi bool   `json:"primary_is_wifi,omitempty"`
	Online        bool   `json:"online"`
	// Settled is true once the network has been stable long enough for
	// negated rules to act; SettleRemainingSec counts down otherwise.
	Settled            bool                       `json:"settled"`
	SettleRemainingSec int                        `json:"settle_remaining_sec,omitempty"`
	Tunnels            []AutomationTunnelDecision `json:"tunnels"`
}

// AutomationTunnelDecision is one tunnel's evaluated desired state.
type AutomationTunnelDecision struct {
	Name      string `json:"name"`
	RuleCount int    `json:"rule_count"`
	// Decision is "connect" | "disconnect" | "unmanaged", or "held" (a
	// negated rule's input is unknown, so the tunnel is left alone) or
	// "latched" (a manual connect/disconnect overrides rules until the
	// network changes).
	Decision string `json:"decision"`
	Active   bool   `json:"active"`
	Held     bool   `json:"held,omitempty"`
	Latched  bool   `json:"latched,omitempty"`
	// Blocked is true when the loop watchdog has blocked this tunnel from
	// automatic (re)connects; a "connect" decision is then not acted on.
	Blocked    bool                      `json:"blocked,omitempty"`
	Evaluation *AutomationRuleEvaluation `json:"evaluation,omitempty"`
}

type AutomationRuleEvaluation struct {
	RuleIndex       int                   `json:"rule_index"`
	Condition       *automation.Condition `json:"condition,omitempty"`
	HasNegatedRules bool                  `json:"has_negated_rules"`
}

// RecoveryWarningPayload reports retained OS cleanup without disabling new connections.
type RecoveryWarningPayload struct {
	TunnelName string `json:"tunnel_name"`
	Detail     string `json:"detail"`
}
