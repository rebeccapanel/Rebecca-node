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
	Last  map[string]int64  `json:"last"`
	Owner map[string]string `json:"owner"`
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
	_ = exec.Command("ip", "link", "set", "dev", iface, "gso_max_size", "1500", "gso_max_segs", "1").Run()
	return ensureIPAccountingScript(table, ipAccountingScript(table, iface))
}

func ensureIPAccountingScript(table, script string) bool {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return false
	}
	if exec.Command(nft, "list", "table", "inet", table).Run() == nil {
		return true
	}
	command := exec.Command(nft, "-f", "-")
	command.Stdin = strings.NewReader(script)
	return command.Run() == nil
}

func removeIPAccounting(table string) {
	if nft, err := exec.LookPath("nft"); err == nil {
		_ = exec.Command(nft, "delete", "table", "inet", table).Run()
	}
}

func readIPAccounting(table string) (map[string]int64, bool) {
	nft, err := exec.LookPath("nft")
	if err != nil {
		return nil, false
	}
	output, err := exec.Command(nft, "-j", "list", "table", "inet", table).Output()
	if err != nil {
		return nil, false
	}
	var payload struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal(output, &payload) != nil {
		return nil, false
	}
	totals := map[string]int64{}
	for _, item := range payload.Nftables {
		if item.Set == nil {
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
			totals[wrapped.Elem.Val] += wrapped.Elem.Counter.Bytes
		}
	}
	return totals, true
}

func collectIPAccounting(statePath, table string, owners map[string]string) (map[string]int64, bool) {
	current, ok := readIPAccounting(table)
	if !ok {
		return nil, false
	}
	state := ipAccountingState{Last: map[string]int64{}, Owner: map[string]string{}}
	if raw, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(raw, &state)
	}
	if state.Last == nil {
		state.Last = map[string]int64{}
	}
	if state.Owner == nil {
		state.Owner = map[string]string{}
	}
	deltas := map[string]int64{}
	for ip, total := range current {
		previous := state.Last[ip]
		if total < previous {
			previous = 0
		}
		owner := owners[ip]
		if owner == "" {
			owner = state.Owner[ip]
		} else {
			state.Owner[ip] = owner
		}
		if delta := total - previous; delta > 0 && owner != "" {
			deltas[owner] += delta
		}
		state.Last[ip] = total
	}
	if raw, err := json.Marshal(state); err == nil {
		_ = writeFileAtomic(statePath, raw, 0o600)
	}
	return deltas, true
}

func ipv4Field(parts []string) string {
	if len(parts) > 3 {
		return strings.TrimSpace(parts[3])
	}
	return ""
}
