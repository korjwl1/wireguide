// Package ipc provides JSON-RPC 2.0 IPC between GUI and helper processes.
package ipc

import (
	"encoding/json"
	"fmt"
)

// Protocol version uses simple major.minor semver:
//   - MAJOR bumps when fields are RENAMED or REMOVED, or a method's
//     semantics change incompatibly. Helper and GUI with different
//     MAJOR versions refuse to talk.
//   - MINOR bumps when fields are ADDED to existing requests/responses
//     or NEW methods are introduced. Older clients ignore the extra
//     fields; newer clients tolerate older servers via optional
//     handling.
//
// The on-the-wire format is "major.minor" so this stays trivial to
// compare in protocol_test.go.
// Minor 1 added Request.Transient and Helper.RequestQuit / event.quit.
// All three are additive: an older helper ignores the Transient field
// (treating a CLI client as a control connection, i.e. the pre-1.1
// behaviour) and answers RequestQuit with method-not-found, which the
// CLI reports as "this helper is too old to stop from the CLI".
// Minor 2 added PingResponse.GUIAttached. With launchd socket activation a
// successful dial no longer proves the app is running (the dial itself starts
// the helper), so the CLI needs the helper to say whether a GUI is attached.
// Minor 3 adds wanted_tunnels so pending restore/backoff remains visible to
// CLI status/disconnect/stop even when no GUI or transport is currently up.
// Minor 4 adds serialized profile deletion in the helper.
// Minor 5 adds WireGuard backend selection and its settings-change event field.
// Minor 6 adds AutomationTunnelDecision.Blocked (loop-watchdog block) to Automation.Preview.
// Minor 7 adds ConnectionStatus.CounterEpoch, a per-engine identity that keeps
// RX/TX totals apart across reconnects.
// Minor 8 adds ErrCodeNotConnected for a disconnect of a tunnel that is not
// connected; clients still accept the older helpers' generic error.
// Minor 9 adds event.network_changed. An older helper never sends it; the
// GUI then only misses this one rescan trigger.
// Minor 10 adds Tunnel.CommitEdit, ConnectRequest.CheckStored and optional
// wanted_tunnels in active/status responses. ActiveTunnels accepts an
// optional await_idle name for a deferred watch-folder edit.
const (
	ProtocolMajor = 1
	ProtocolMinor = 10
)

// ProtocolVersion is the canonical "major.minor" string used in
// PingResponse.Version. Mismatched majors abort the handshake.
// Derived from the constants above so bumping them cannot silently
// leave the wire string behind.
var ProtocolVersion = fmt.Sprintf("%d.%d", ProtocolMajor, ProtocolMinor)

// MajorVersionMatches reports whether two "major.minor" version strings
// share the same MAJOR. A missing dot is treated as MAJOR-only
// (backward-compatible with the legacy "1" wire format from old helpers).
func MajorVersionMatches(a, b string) bool {
	return majorOf(a) == majorOf(b)
}

// MinorOf returns the numeric minor of a "major.minor" version string, or 0
// when there is none (legacy "1" wire format) or it is not a number.
func MinorOf(v string) int {
	for i := 0; i < len(v); i++ {
		if v[i] == '.' {
			n := 0
			for _, c := range v[i+1:] {
				if c < '0' || c > '9' {
					break
				}
				n = n*10 + int(c-'0')
			}
			return n
		}
	}
	return 0
}

func majorOf(v string) string {
	for i := 0; i < len(v); i++ {
		if v[i] == '.' {
			return v[:i]
		}
	}
	return v
}

// Request is a JSON-RPC 2.0 request.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id,omitempty"` // 0 for notifications
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`

	// Transient marks a short-lived client (the `wireguide ctl` CLI) that
	// must NOT be counted as a control connection. Control connections
	// drive the helper's shutdown grace window: attaching cancels it and
	// detaching re-arms it. A CLI command connects and exits within
	// milliseconds, so without this flag every `ctl` invocation would
	// re-arm the 10s "GUI disconnected" window and cut a GUI-less
	// helper's remaining life down to 10 seconds — the CLI would be
	// killing the very helper it just talked to.
	//
	// The GUI leaves this false: it is the connection whose presence
	// legitimately means "the user wants WireGuide running".
	Transient bool `json:"transient,omitempty"`
}

// Response is a JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// Error is a JSON-RPC 2.0 error.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// Error codes
const (
	ErrCodeParseError     = -32700
	ErrCodeInvalidRequest = -32600
	ErrCodeMethodNotFound = -32601
	ErrCodeInvalidParams  = -32602
	ErrCodeInternalError  = -32603
	ErrCodeAppError       = -32000
	ErrCodeNotConnected   = -32001
)

// RPC method names
const (
	MethodPing     = "Helper.Ping"
	MethodShutdown = "Helper.Shutdown"
	// MethodForceShutdown is the escalation when MethodShutdown is ignored
	// or replied to with an error. The helper handler immediately
	// terminates the process (os.Exit) without running the graceful
	// teardown — used by the GUI's upgrade path when a wedged helper
	// must be cleared. The GUI cannot kill the helper from outside
	// because the helper runs as root/SYSTEM and the GUI is a normal
	// user, so cross-privilege kill is the helper's job.
	MethodForceShutdown = "Helper.ForceShutdown"
	MethodSubscribe     = "Helper.Subscribe"
	MethodSetLogLevel   = "Helper.SetLogLevel"
	MethodConnect       = "Tunnel.Connect"
	MethodDisconnect    = "Tunnel.Disconnect"
	MethodStatus        = "Tunnel.Status"
	MethodIsConnected   = "Tunnel.IsConnected"
	MethodActiveName    = "Tunnel.ActiveName"
	MethodActiveTunnels = "Tunnel.ActiveTunnels"
	// Profile mutations that inspect live state run under helper connectMu.
	MethodRename           = "Tunnel.Rename"
	MethodDelete           = "Tunnel.Delete"
	MethodCommitEdit       = "Tunnel.CommitEdit"
	MethodSetKillSwitch    = "Firewall.SetKillSwitch"
	MethodSetDNSProtection = "Firewall.SetDNSProtection"
	MethodSetHealthCheck   = "Monitor.SetHealthCheck"
	MethodSetPinInterface  = "Network.SetPinInterface"
	MethodSetTunnelBackend = "Network.SetTunnelBackend"
	MethodReportSSID       = "Wifi.ReportSSID"
	// MethodAutomationPreview is a read-only dry-run: it evaluates the
	// current Automation rules against the current network context and
	// returns each tunnel's decision WITHOUT connecting/disconnecting.
	MethodAutomationPreview = "Automation.Preview"
	// MethodRequestQuit asks the helper to bring the WHOLE app down —
	// this is `wireguide ctl stop`. It is deliberately NOT the same as
	// MethodShutdown: shutting the helper down while the GUI is still
	// running just makes the GUI's health monitor bring it back (on macOS
	// the reconnect itself re-activates it via launchd). Instead the helper broadcasts
	// EventQuit so a connected GUI terminates itself, and the GUI's own
	// shutdown path then stops the helper. With no GUI attached the
	// helper simply shuts itself down.
	MethodRequestQuit = "Helper.RequestQuit"
)

// Event names (server → client notifications)
const (
	EventStatus            = "event.status"
	EventReconnect         = "event.reconnect"
	EventLog               = "event.log"
	EventWifiSSID          = "event.wifi_ssid"
	EventAutomationChanged = "event.automation_changed"
	EventAutoConnect       = "event.auto_connect"
	EventAutomationSkipped = "event.automation_skipped"
	// EventForcedDisconnect tells the GUI the helper tore a tunnel down on
	// its own — the endpoint-route watchdog found a routing loop (#49) —
	// so the user learns why it went down and that it won't come back by
	// itself.
	EventForcedDisconnect = "event.forced_disconnect"
	// EventQuit tells a connected GUI to terminate — the cross-platform
	// half of `wireguide ctl stop`. The GUI runs its normal quit path
	// (which disconnects tunnels and stops the helper), so no per-OS
	// "quit that application" mechanism is needed.
	EventQuit = "event.quit"
	// EventCriticalError signals that a background goroutine inside the
	// helper has died permanently (e.g. exceeded goSafe restart budget).
	// The GUI is expected to surface this via a banner/toast so the user
	// knows tunnels may no longer reflect real state.
	EventCriticalError   = "event.critical_error"
	EventRecoveryWarning = "event.recovery_warning"
	// EventSettingsChanged is broadcast when a firewall/monitor setting is
	// applied via IPC (kill switch, DNS protection, health check, pin
	// interface, log level) — usually from the CLI. It carries the changed
	// value so a running GUI can update its toggle without racing a
	// re-read of config.json.
	EventSettingsChanged = "event.settings_changed"
	// EventNetworkChanged is broadcast (no payload) when the underlay
	// network changes: the primary interface switches (Wi-Fi, Ethernet,
	// handover). The VPN's own interfaces never trigger it. The GUI uses
	// it to rescan the watch folder, since a network share may have
	// changed while unreachable.
	EventNetworkChanged = "event.network_changed"
)

// CodedError is an error that carries a specific JSON-RPC error code.
// Handlers can return this to override the default ErrCodeAppError.
type CodedError struct {
	Code    int
	Message string
}

func (e *CodedError) Error() string { return e.Message }

// NewRequest creates a request with auto-serialized params.
func NewRequest(id uint64, method string, params interface{}) (*Request, error) {
	var raw json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return &Request{JSONRPC: "2.0", ID: id, Method: method, Params: raw}, nil
}

// NewNotification creates a notification (no ID, no response expected).
func NewNotification(method string, params interface{}) (*Request, error) {
	req, err := NewRequest(0, method, params)
	if err != nil {
		return nil, err
	}
	return req, nil
}

// NewResponse creates a successful response.
func NewResponse(id uint64, result interface{}) (*Response, error) {
	var raw json.RawMessage
	if result != nil {
		b, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return &Response{JSONRPC: "2.0", ID: id, Result: raw}, nil
}

// NewErrorResponse creates an error response.
func NewErrorResponse(id uint64, code int, message string) *Response {
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &Error{Code: code, Message: message},
	}
}

// IsNotification returns true if this is a notification (no ID).
func (r *Request) IsNotification() bool {
	return r.ID == 0
}
