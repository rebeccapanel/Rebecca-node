package node

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const ipAccountingMarker = "ipacct.on"

type ipAccountingState struct {
	Last     map[string]int64               `json:"last"`
	LastDirs map[string]directionalCounters `json:"last_dirs,omitempty"`
	Owner    map[string]string              `json:"owner"`
}

func ipAccountingTable(name string) string {
	return "rebecca_acct_" + safeName(name)
}

func ipAccountingScript(table, iface string) string {
	return fmt.Sprintf(`table inet %s {
  set up {
    type ipv4_addr
    flags dynamic
    counter
    size 65536
  }
  set down {
    type ipv4_addr
    flags dynamic
    counter
    size 65536
  }
  chain in {
    type filter hook prerouting priority raw; policy accept;
    iifname "%s" add @up { ip saddr }
  }
  chain out {
    type filter hook postrouting priority 300; policy accept;
    oifname "%s" add @down { ip daddr }
  }
}
`, table, iface, iface)
}

func ensureIPAccounting(table, iface string) bool {
	return ensureIPAccountingState(table, iface, "")
}

func ensureIPAccountingState(table, iface, statePath string) bool {
	_ = exec.Command("ip", "link", "set", "dev", iface, "gso_max_size", "1500", "gso_max_segs", "1").Run()
	return ensureIPAccountingScript(table, iface, statePath, ipAccountingScript(table, iface))
}

func ipAccountingTableMatchesIface(listing, iface string) bool {
	if iface == "" {
		return true
	}
	return strings.Contains(listing, `iifname "`+iface+`"`) && strings.Contains(listing, `oifname "`+iface+`"`)
}

func ensureIPAccountingScript(table, iface, statePath, script string) bool {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return false
	}
	if output, err := exec.Command(nft, "list", "table", "inet", table).Output(); err == nil {
		if ipAccountingTableMatchesIface(string(output), iface) {
			return true
		}
		_ = exec.Command(nft, "delete", "table", "inet", table).Run()
		if statePath != "" {
			_ = os.Remove(statePath)
		}
	}
	command := exec.Command(nft, "-f", "-")
	command.Stdin = strings.NewReader(script)
	if command.Run() != nil {
		return false
	}
	if statePath != "" {
		_ = os.Remove(statePath)
	}
	return true
}

func removeIPAccounting(table string) {
	if nft, err := exec.LookPath("nft"); err == nil {
		_ = exec.Command(nft, "delete", "table", "inet", table).Run()
	}
}

func removeIPAccountingState(table, statePath string) {
	removeIPAccounting(table)
	if statePath != "" {
		_ = os.Remove(statePath)
	}
}

func readIPAccounting(table string) (map[string]int64, bool) {
	dirs, ok := readIPAccountingDirections(table)
	if !ok {
		return nil, false
	}
	totals := make(map[string]int64, len(dirs))
	for ip, counters := range dirs {
		totals[ip] = addUsageCounter(counters.Up, counters.Down)
	}
	return totals, true
}

func readIPAccountingDirections(table string) (map[string]directionalCounters, bool) {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return nil, false
	}
	output, err := exec.Command(nft, "-j", "list", "table", "inet", table).Output()
	if err != nil {
		return nil, false
	}
	return parseIPAccountingJSON(output)
}

func parseIPAccountingJSON(output []byte) (map[string]directionalCounters, bool) {
	var payload struct {
		Nftables []struct {
			Set *struct {
				Name string            `json:"name"`
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(output, &payload) != nil {
		return nil, false
	}
	totals := map[string]directionalCounters{}
	for _, item := range payload.Nftables {
		if item.Set == nil {
			continue
		}
		setName := strings.ToLower(strings.TrimSpace(item.Set.Name))
		if setName != "up" && setName != "down" {
			continue
		}
		for _, raw := range item.Set.Elem {
			var wrapped struct {
				Elem struct {
					Val     string `json:"val"`
					Counter struct {
						Bytes int64 `json:"bytes"`
					} `json:"counter"`
				} `json:"elem"`
			}
			if json.Unmarshal(raw, &wrapped) != nil || wrapped.Elem.Val == "" {
				continue
			}
			counters := totals[wrapped.Elem.Val]
			switch setName {
			case "up":
				counters.Up = addUsageCounter(counters.Up, wrapped.Elem.Counter.Bytes)
			case "down":
				counters.Down = addUsageCounter(counters.Down, wrapped.Elem.Counter.Bytes)
			}
			totals[wrapped.Elem.Val] = counters
		}
	}
	return totals, true
}

func collectIPAccounting(statePath, table string, owners map[string]string) (map[string]int64, bool) {
	dirs, ok := collectIPAccountingDirections(statePath, table, owners)
	if !ok {
		return nil, false
	}
	deltas := make(map[string]int64, len(dirs))
	for owner, counters := range dirs {
		if total := addUsageCounter(counters.Up, counters.Down); total > 0 {
			deltas[owner] = total
		}
	}
	return deltas, true
}

func collectIPAccountingDirections(statePath, table string, owners map[string]string) (map[string]directionalCounters, bool) {
	current, ok := readIPAccountingDirections(table)
	if !ok {
		return nil, false
	}
	return collectIPAccountingFromSnapshot(statePath, current, owners), true
}

func collectIPAccountingFromSnapshot(statePath string, current map[string]directionalCounters, owners map[string]string) map[string]directionalCounters {
	state := ipAccountingState{
		Last:     map[string]int64{},
		LastDirs: map[string]directionalCounters{},
		Owner:    map[string]string{},
	}
	if raw, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(raw, &state)
	}
	if state.Last == nil {
		state.Last = map[string]int64{}
	}
	if state.LastDirs == nil {
		state.LastDirs = map[string]directionalCounters{}
	}
	if state.Owner == nil {
		state.Owner = map[string]string{}
	}
	deltas := map[string]directionalCounters{}
	for ip, counters := range current {
		owner := owners[ip]
		if owner == "" {
			owner = state.Owner[ip]
		} else {
			state.Owner[ip] = owner
		}
		prevDir, hasPrevDir := state.LastDirs[ip]
		prevLegacy, hasLegacy := state.Last[ip]
		upDelta, downDelta := diffDirectionalCounters(counters.Up, counters.Down, prevDir, hasPrevDir, prevLegacy, hasLegacy)
		if owner != "" && (upDelta > 0 || downDelta > 0) {
			item := deltas[owner]
			item.Up = addUsageCounter(item.Up, upDelta)
			item.Down = addUsageCounter(item.Down, downDelta)
			deltas[owner] = item
		}
		state.Last[ip] = addUsageCounter(counters.Up, counters.Down)
		state.LastDirs[ip] = counters
	}
	if raw, err := json.Marshal(state); err == nil {
		_ = writeFileAtomic(statePath, raw, 0o600)
	}
	return deltas
}

func ipv4Field(parts []string) string {
	if len(parts) > 3 {
		return strings.TrimSpace(parts[3])
	}
	return ""
}
