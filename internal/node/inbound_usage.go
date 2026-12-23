package node

import (
	"math"
	"sort"
	"strings"

	"github.com/rebeccapanel/rebecca-node/internal/xray"
)

var runtimeTunnelInboundPrefixes = []string{
	"__rebecca_ov_tunnel__",
	"__rebecca_wg_tunnel__",
	"__rebecca_l2tp_tunnel__",
	"__rebecca_pptp_tunnel__",
	"__rebecca_ikev2_tunnel__",
	"__rebecca_anyconnect_tunnel__",
	"__rebecca_sstp_tunnel__",
	"__rebecca_awg_tunnel__",
	"__rebecca_gre_tunnel__",
}

type directionalCounters struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

func canonicalRuntimeInboundTag(tag string) string {
	tag = strings.TrimSpace(tag)
	for _, prefix := range runtimeTunnelInboundPrefixes {
		if rest, ok := strings.CutPrefix(tag, prefix); ok {
			if rest = strings.TrimSpace(rest); rest != "" {
				return rest
			}
		}
	}
	return tag
}

func normalizeInboundStats(stats []xray.InboundStat) []xray.InboundStat {
	if len(stats) == 0 {
		return nil
	}
	totals := make(map[string]xray.InboundStat, len(stats))
	for _, stat := range stats {
		addInboundUsage(totals, stat.Tag, stat.Up, stat.Down)
	}
	return inboundUsageStats(totals)
}

func vpnInboundUsesTProxy(tunnelPort int, settings map[string]any) bool {
	return tunnelPort > 0 && boolValue(settings["tproxy_enabled"], true)
}

func addInboundUsage(totals map[string]xray.InboundStat, tag string, up, down int64) {
	tag = canonicalRuntimeInboundTag(tag)
	if tag == "" || (up <= 0 && down <= 0) {
		return
	}
	item := totals[tag]
	item.Tag = tag
	item.Up = addUsageCounter(item.Up, up)
	item.Down = addUsageCounter(item.Down, down)
	totals[tag] = item
}

func inboundUsageStats(totals map[string]xray.InboundStat) []xray.InboundStat {
	if len(totals) == 0 {
		return nil
	}
	tags := make([]string, 0, len(totals))
	for tag, stat := range totals {
		if stat.Up > 0 || stat.Down > 0 {
			tags = append(tags, tag)
		}
	}
	if len(tags) == 0 {
		return nil
	}
	sort.Strings(tags)
	result := make([]xray.InboundStat, 0, len(tags))
	for _, tag := range tags {
		result = append(result, totals[tag])
	}
	return result
}

func diffDirectionalCounters(curUp, curDown int64, prev directionalCounters, hasPrev bool, legacyTotal int64, hasLegacy bool) (int64, int64) {
	return diffDirectionalCountersMode(curUp, curDown, prev, hasPrev, legacyTotal, hasLegacy, true)
}

func diffMonotonicDirectionalCounters(curUp, curDown int64, prev directionalCounters, hasPrev bool, legacyTotal int64, hasLegacy bool) (int64, int64) {
	return diffDirectionalCountersMode(curUp, curDown, prev, hasPrev, legacyTotal, hasLegacy, false)
}

func diffDirectionalCountersMode(curUp, curDown int64, prev directionalCounters, hasPrev bool, legacyTotal int64, hasLegacy bool, allowReset bool) (int64, int64) {
	if curUp < 0 {
		curUp = 0
	}
	if curDown < 0 {
		curDown = 0
	}
	if hasPrev {
		prevUp, prevDown := maxInt64(prev.Up, 0), maxInt64(prev.Down, 0)
		var upDelta, downDelta int64
		if curUp >= prevUp {
			upDelta = curUp - prevUp
		} else if allowReset {
			upDelta = curUp
		}
		if curDown >= prevDown {
			downDelta = curDown - prevDown
		} else if allowReset {
			downDelta = curDown
		}
		return upDelta, downDelta
	}
	if hasLegacy {
		legacyTotal = maxInt64(legacyTotal, 0)
		curTotal := addUsageCounter(curUp, curDown)
		if curTotal < legacyTotal {
			if allowReset {
				return curUp, curDown
			}
			return 0, 0
		}
		return splitLegacyDelta(curUp, curDown, curTotal, legacyTotal)
	}
	return curUp, curDown
}

func splitLegacyDelta(curUp, curDown, curTotal, legacyTotal int64) (int64, int64) {
	rem := curTotal - legacyTotal
	if rem <= 0 {
		return 0, 0
	}
	if curUp <= 0 {
		return 0, min(rem, curDown)
	}
	if curDown <= 0 {
		return min(rem, curUp), 0
	}
	scaled := float64(rem) * (float64(curUp) / float64(curTotal))
	var upDelta int64
	switch {
	case scaled >= float64(math.MaxInt64):
		upDelta = min(rem, curUp)
	case scaled <= 0:
		upDelta = 0
	default:
		upDelta = int64(scaled)
	}
	if upDelta > curUp {
		upDelta = curUp
	}
	if upDelta > rem {
		upDelta = rem
	}
	downDelta := rem - upDelta
	if downDelta > curDown {
		overflow := downDelta - curDown
		downDelta = curDown
		upDelta = addUsageCounter(upDelta, overflow)
		if upDelta > curUp {
			upDelta = curUp
		}
	}
	return upDelta, downDelta
}
