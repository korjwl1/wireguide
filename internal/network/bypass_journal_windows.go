package network

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// noGateway stands for an on-link next hop in a journal record.
const noGateway = "-"

// InstalledEndpointRoutes returns the bypass routes this manager added, one
// "<endpoint> <adapter LUID> <gateway>" record each. Deleting a route needs
// all three, and a helper that starts after a crash has none of them in memory.
func (m *WindowsManager) InstalledEndpointRoutes() []string {
	return m.bypassRecords(m.bypassEndpoints)
}

func (m *WindowsManager) bypassRecords(endpoints []string) []string {
	records := make([]string, 0, len(endpoints))
	for _, endpoint := range endpoints {
		ip := net.ParseIP(endpoint)
		if ip == nil {
			continue
		}
		luid, gateway := m.bypassPhysLuidV4, m.origGateway
		if ip.To4() == nil {
			luid, gateway = m.bypassPhysLuidV6, m.origGatewayV6
		}
		if gateway == "" {
			gateway = noGateway
		}
		records = append(records, fmt.Sprintf("%s %d %s", endpoint, luid, gateway))
	}
	return records
}

// RestoreEndpointRoutes loads the records of a helper that died, so that
// RemoveRoutes and Cleanup delete its bypass routes. Records that do not
// parse are skipped.
func (m *WindowsManager) RestoreEndpointRoutes(records []string) {
	for _, record := range records {
		fields := strings.Fields(record)
		if len(fields) != 3 {
			continue
		}
		ip := net.ParseIP(fields[0])
		luid, err := strconv.ParseUint(fields[1], 10, 64)
		gateway := fields[2]
		if gateway == noGateway {
			gateway = ""
		}
		if ip == nil || err != nil || luid == 0 || (gateway != "" && net.ParseIP(gateway) == nil) {
			continue
		}
		// One adapter and gateway per address family, as at connect.
		if ip.To4() != nil {
			m.bypassPhysLuidV4, m.origGateway = luid, gateway
		} else {
			m.bypassPhysLuidV6, m.origGatewayV6 = luid, gateway
		}
		m.bypassEndpoints = append(m.bypassEndpoints, fields[0])
	}
}
