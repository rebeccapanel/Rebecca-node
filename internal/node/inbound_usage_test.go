package node

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"

	nodev1 "github.com/rebeccapanel/rebecca-node/internal/proto/node/v1"
	"github.com/rebeccapanel/rebecca-node/internal/xray"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestCanonicalRuntimeInboundTagAndNormalizeInboundStats(t *testing.T) {
	prefixes := []string{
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
	for _, prefix := range prefixes {
		for _, tag := range []string{"edge", "AmneziaWG (Nord US T)", "tag__with__underscores"} {
			if got := canonicalRuntimeInboundTag(prefix + tag); got != tag {
				t.Fatalf("canonicalRuntimeInboundTag(%q) = %q, want %q", prefix+tag, got, tag)
			}
		}
	}
	if got := canonicalRuntimeInboundTag("vless-reality"); got != "vless-reality" {
		t.Fatalf("ordinary tag changed: %q", got)
	}
	if got := canonicalRuntimeInboundTag("__rebecca_awg_tunnel__"); got != "__rebecca_awg_tunnel__" {
		t.Fatalf("prefix-only tag changed unexpectedly: %q", got)
	}

	normalized := normalizeInboundStats([]xray.InboundStat{
		{Tag: "__rebecca_awg_tunnel__AmneziaWG (Nord US T)", Up: 100, Down: 200},
		{Tag: "AmneziaWG (Nord US T)", Up: 50, Down: 75},
		{Tag: "__rebecca_wg_tunnel__wg-edge", Up: 10, Down: 20},
		{Tag: "__rebecca_gre_tunnel__gre-edge", Up: 30, Down: 40},
		{Tag: "zero-only", Up: 0, Down: 0},
		{Tag: "", Up: 99, Down: 99},
	})
	if len(normalized) != 3 {
		t.Fatalf("normalized = %#v, want 3 entries", normalized)
	}
	want := []xray.InboundStat{
		{Tag: "AmneziaWG (Nord US T)", Up: 150, Down: 275},
		{Tag: "gre-edge", Up: 30, Down: 40},
		{Tag: "wg-edge", Up: 10, Down: 20},
	}
	for i := range want {
		if normalized[i] != want[i] {
			t.Fatalf("normalized[%d] = %+v, want %+v", i, normalized[i], want[i])
		}
	}
}

func TestDiffDirectionalCountersEdgeCases(t *testing.T) {
	t.Run("steady state increments", func(t *testing.T) {
		up, down := diffDirectionalCounters(250, 600, directionalCounters{Up: 100, Down: 200}, true, 0, false)
		if up != 150 || down != 400 {
			t.Fatalf("got (%d, %d), want (150, 400)", up, down)
		}
	})

	t.Run("counter reset recovers fresh bytes", func(t *testing.T) {
		up, down := diffDirectionalCounters(30, 40, directionalCounters{Up: 1000, Down: 2000}, true, 0, false)
		if up != 30 || down != 40 {
			t.Fatalf("got (%d, %d), want (30, 40)", up, down)
		}
	})

	t.Run("upgrade from legacy total has zero spike when unchanged", func(t *testing.T) {
		up, down := diffDirectionalCounters(100, 200, directionalCounters{}, false, 300, true)
		if up != 0 || down != 0 {
			t.Fatalf("got (%d, %d), want (0, 0)", up, down)
		}
	})

	t.Run("upgrade from legacy total preserves exact delta", func(t *testing.T) {
		up, down := diffDirectionalCounters(150, 300, directionalCounters{}, false, 300, true)
		if up+down != 150 || up < 0 || up > 150 || down < 0 || down > 300 {
			t.Fatalf("got (%d, %d), want sum 150 within bounds", up, down)
		}
	})

	t.Run("upgrade with counter reset counts fresh bytes", func(t *testing.T) {
		up, down := diffDirectionalCounters(20, 30, directionalCounters{}, false, 1000, true)
		if up != 20 || down != 30 {
			t.Fatalf("got (%d, %d), want (20, 30)", up, down)
		}
	})

	t.Run("negative counters clamp to zero", func(t *testing.T) {
		up, down := diffDirectionalCounters(-5, 10, directionalCounters{}, false, 0, false)
		if up != 0 || down != 10 {
			t.Fatalf("got (%d, %d), want (0, 10)", up, down)
		}
	})

	t.Run("legacy split near MaxInt64 does not overflow int64", func(t *testing.T) {
		up, down := diffDirectionalCounters(math.MaxInt64-10, 10, directionalCounters{}, false, 1, true)
		if up != math.MaxInt64-10 || down != 9 {
			t.Fatalf("got (%d, %d), want (%d, 9)", up, down, int64(math.MaxInt64-10))
		}
		up, down = diffDirectionalCounters(math.MaxInt64, 0, directionalCounters{}, false, 0, true)
		if up != math.MaxInt64 || down != 0 {
			t.Fatalf("got (%d, %d), want (MaxInt64, 0)", up, down)
		}
		up, down = diffDirectionalCounters(0, math.MaxInt64, directionalCounters{}, false, 5, true)
		if up != 0 || down != math.MaxInt64-5 {
			t.Fatalf("got (%d, %d), want (0, MaxInt64-5)", up, down)
		}
	})
}

func TestParseIPAccountingJSONAndDirectionalDeltas(t *testing.T) {
	raw := []byte(`{
	  "nftables": [
	    {"set": {"family": "inet", "name": "up", "elem": [
	      {"elem": {"val": "10.73.0.2", "counter": {"packets": 10, "bytes": 1200}}},
	      {"elem": {"val": "224.0.0.22", "counter": {"packets": 1, "bytes": 64}}}
	    ]}},
	    {"set": {"family": "inet", "name": "down", "elem": [
	      {"elem": {"val": "10.73.0.2", "counter": {"packets": 20, "bytes": 4800}}}
	    ]}},
	    {"set": {"family": "inet", "name": "other", "elem": [
	      {"elem": {"val": "10.73.0.2", "counter": {"packets": 5, "bytes": 9999}}},
	      {"elem": {"val": "10.73.0.99", "counter": {"packets": 1, "bytes": 500}}}
	    ]}},
	    {"set": {"family": "inet", "name": "", "elem": [
	      {"elem": {"val": "10.73.0.100", "counter": {"packets": 1, "bytes": 250}}}
	    ]}}
	  ]
	}`)
	parsed, ok := parseIPAccountingJSON(raw)
	if !ok {
		t.Fatal("parseIPAccountingJSON failed")
	}
	if got := parsed["10.73.0.2"]; got != (directionalCounters{Up: 1200, Down: 4800}) {
		t.Fatalf("parsed 10.73.0.2 = %+v, want {Up:1200 Down:4800}", got)
	}
	if _, exists := parsed["10.73.0.99"]; exists {
		t.Fatalf("unknown nft set 'other' should be ignored, got %+v", parsed["10.73.0.99"])
	}
	if _, exists := parsed["10.73.0.100"]; exists {
		t.Fatalf("unnamed nft set should be ignored, got %+v", parsed["10.73.0.100"])
	}

	statePath := filepath.Join(t.TempDir(), "ipacct.json")
	owners := map[string]string{"10.73.0.2": "42"}

	// First poll: reports full directional delta and ignores unowned multicast IP.
	first := collectIPAccountingFromSnapshot(statePath, parsed, owners)
	if len(first) != 1 || first["42"] != (directionalCounters{Up: 1200, Down: 4800}) {
		t.Fatalf("first deltas = %+v", first)
	}
	// Second poll with identical counters: zero delta.
	second := collectIPAccountingFromSnapshot(statePath, parsed, owners)
	if len(second) != 0 {
		t.Fatalf("second deltas should be empty, got %+v", second)
	}
	// Third poll with increased counters and removed owner (falls back to saved state.Owner).
	next := map[string]directionalCounters{"10.73.0.2": {Up: 1500, Down: 6000}}
	third := collectIPAccountingFromSnapshot(statePath, next, map[string]string{})
	if third["42"] != (directionalCounters{Up: 300, Down: 1200}) {
		t.Fatalf("third deltas = %+v, want {Up:300 Down:1200}", third)
	}

	// Upgrade migration from legacy state file without last_dirs must not spike.
	legacyPath := filepath.Join(t.TempDir(), "legacy-ipacct.json")
	if err := os.WriteFile(legacyPath, []byte(`{"last":{"10.73.0.2":6000},"owner":{"10.73.0.2":"42"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	unchanged := collectIPAccountingFromSnapshot(legacyPath, map[string]directionalCounters{"10.73.0.2": {Up: 1200, Down: 4800}}, owners)
	if len(unchanged) != 0 {
		t.Fatalf("legacy upgrade with unchanged total spiked: %+v", unchanged)
	}
	afterUpgrade := collectIPAccountingFromSnapshot(legacyPath, map[string]directionalCounters{"10.73.0.2": {Up: 1300, Down: 5000}}, owners)
	if afterUpgrade["42"] != (directionalCounters{Up: 100, Down: 200}) {
		t.Fatalf("post-upgrade deltas = %+v, want {Up:100 Down:200}", afterUpgrade)
	}
}

func TestCollectWGInboundTrafficTProxyVsDirectAndLegacyMigration(t *testing.T) {
	key, err := wgtypes.ParseKey(wgTestKey1)
	if err != nil {
		t.Fatal(err)
	}
	keyText := key.String()
	peers := []wgtypes.Peer{{PublicKey: key, ReceiveBytes: 500, TransmitBytes: 1500}}
	userByKey := map[string]int64{keyText: 7}
	peerByKey := map[string]wgRuntimePeer{keyText: {UserID: 7, PublicKey: keyText, Address: "10.70.0.2/32"}}

	t.Run("tproxy enabled skips native inbound stats to prevent double counting", func(t *testing.T) {
		totals := map[userUsageKey]int64{}
		inboundTotals := map[string]xray.InboundStat{}
		inbound := wgRuntimeInbound{Tag: "wg-tproxy", TunnelPort: 41940, Settings: map[string]any{"tproxy_enabled": true}}
		collectWGInboundTraffic(inbound, peers, userByKey, peerByKey, nil, nil, nil, totals, inboundTotals)
		if totals[userUsageKey{UID: "wg:7", InboundTag: "wg-tproxy"}] != 2000 {
			t.Fatalf("unexpected user totals: %+v", totals)
		}
		if len(inboundTotals) != 0 {
			t.Fatalf("tproxy WG inbound must not emit native inbound stats: %+v", inboundTotals)
		}
	})

	t.Run("non-tproxy emits directional inbound stats and avoids legacy spike", func(t *testing.T) {
		totals := map[userUsageKey]int64{}
		inboundTotals := map[string]xray.InboundStat{}
		inbound := wgRuntimeInbound{Tag: "wg-direct", TunnelPort: 0, Settings: map[string]any{"tproxy_enabled": false}}
		// Simulate upgrade from legacy baselines.json where 2000 bytes were already counted.
		_, nextDirs, _, _ := collectWGInboundTraffic(inbound, peers, userByKey, peerByKey, map[string]int64{keyText: 2000}, nil, nil, totals, inboundTotals)
		if len(totals) != 0 || len(inboundTotals) != 0 {
			t.Fatalf("legacy upgrade spiked: users=%+v inbounds=%+v", totals, inboundTotals)
		}
		// Next poll with +300 RX and +700 TX.
		nextPeers := []wgtypes.Peer{{PublicKey: key, ReceiveBytes: 800, TransmitBytes: 2200}}
		collectWGInboundTraffic(inbound, nextPeers, userByKey, peerByKey, map[string]int64{keyText: 2000}, nextDirs, nil, totals, inboundTotals)
		if totals[userUsageKey{UID: "wg:7", InboundTag: "wg-direct"}] != 1000 {
			t.Fatalf("unexpected user totals: %+v", totals)
		}
		if got := inboundTotals["wg-direct"]; got != (xray.InboundStat{Tag: "wg-direct", Up: 300, Down: 700}) {
			t.Fatalf("unexpected inbound stats: %+v", got)
		}
	})
}

func TestCollectOVAndL2TPInboundTrafficTProxyVsDirect(t *testing.T) {
	t.Run("openvpn non-tproxy reports inbound stats and tproxy skips them", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			runtimeJSON string
			wantInbound bool
		}{
			{
				name:        "direct",
				runtimeJSON: `{"inbounds":[{"tag":"ov-direct","tunnel_port":0,"settings":{"tproxy_enabled":false}}]}`,
				wantInbound: true,
			},
			{
				name:        "tproxy",
				runtimeJSON: `{"inbounds":[{"tag":"ov-tproxy","tunnel_port":41940,"settings":{"tproxy_enabled":true}}]}`,
				wantInbound: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				tag := "ov-" + tc.name
				inboundDir := filepath.Join(dir, "openvpn", tag)
				if err := os.MkdirAll(inboundDir, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "openvpn", "runtime.json"), []byte(tc.runtimeJSON), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(inboundDir, "users.tsv"), []byte("42\talice\tpass\t10.66.0.2\t0\t0\tactive\t\t0\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				status := "CLIENT_LIST,alice,198.51.100.10:5555,10.66.0.2,200,300,now,0,UNDEF,1,0\n"
				if err := os.WriteFile(filepath.Join(inboundDir, "status.log"), []byte(status), 0o600); err != nil {
					t.Fatal(err)
				}
				manager := newOVManager(dir, "binary")
				users, inbounds := manager.CollectUsageWithInbounds()
				if len(users) != 1 || users[0].Value != 500 {
					t.Fatalf("users = %#v", users)
				}
				if tc.wantInbound {
					if len(inbounds) != 1 || inbounds[0] != (xray.InboundStat{Tag: tag, Up: 200, Down: 300}) {
						t.Fatalf("inbounds = %#v, want Up=200 Down=300", inbounds)
					}
				} else if len(inbounds) != 0 {
					t.Fatalf("tproxy OpenVPN must not emit native inbound stats: %#v", inbounds)
				}
			})
		}
	})

	t.Run("l2tp non-tproxy reports inbound stats and tproxy skips them", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			runtimeJSON string
			wantInbound bool
		}{
			{
				name:        "direct",
				runtimeJSON: `{"inbounds":[{"tag":"l2-direct","tunnel_port":0,"settings":{"tproxy_enabled":false}}]}`,
				wantInbound: true,
			},
			{
				name:        "tproxy",
				runtimeJSON: `{"inbounds":[{"tag":"l2-tproxy","tunnel_port":1702,"settings":{"tproxy_enabled":true}}]}`,
				wantInbound: false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				oldRoot := pppNetStatRoot
				pppNetStatRoot = filepath.Join(dir, "sys")
				defer func() { pppNetStatRoot = oldRoot }()

				base := filepath.Join(dir, "l2tp")
				if err := os.MkdirAll(filepath.Join(pppNetStatRoot, "ppp0", "statistics"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(base, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(base, "runtime.json"), []byte(tc.runtimeJSON), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(base, "users.tsv"), []byte("42\talice\tpass\t10.67.0.2\t0\t0\tactive\t\t0\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(base, "sessions.tsv"), []byte("alice\tppp0\t123\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				_ = os.WriteFile(filepath.Join(pppNetStatRoot, "ppp0", "statistics", "rx_bytes"), []byte("250\n"), 0o600)
				_ = os.WriteFile(filepath.Join(pppNetStatRoot, "ppp0", "statistics", "tx_bytes"), []byte("750\n"), 0o600)

				users, inbounds := newL2TPManager(dir, "binary").CollectUsageWithInbounds()
				if len(users) != 1 || users[0].Value != 1000 {
					t.Fatalf("users = %#v", users)
				}
				if tc.wantInbound {
					if len(inbounds) != 1 || inbounds[0] != (xray.InboundStat{Tag: "l2-direct", Up: 250, Down: 750}) {
						t.Fatalf("inbounds = %#v, want Up=250 Down=750", inbounds)
					}
				} else if len(inbounds) != 0 {
					t.Fatalf("tproxy L2TP must not emit native inbound stats: %#v", inbounds)
				}
			})
		}
	})
}

func TestCollectAllUsageIncludesDirectVPNAndSSHInboundStats(t *testing.T) {
	dataDir := t.TempDir()
	ov := newOVManager(dataDir, "binary")
	inboundDir := filepath.Join(ov.baseDir, "ov-direct")
	if err := os.MkdirAll(inboundDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ov.baseDir, "runtime.json"), []byte(`{"inbounds":[{"tag":"ov-direct","tunnel_port":0,"settings":{"tproxy_enabled":false}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inboundDir, "users.tsv"), []byte("42\talice\tpass\t10.66.0.2\t0\t0\tactive\t\t0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inboundDir, "status.log"), []byte("CLIENT_LIST,alice,198.51.100.10:5555,10.66.0.2,120,380,now,0,UNDEF,1,0\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ssh := newSSHProxyManager(dataDir)
	ssh.addUsage("ssh:9", "ssh-edge", true, 40)
	ssh.addUsage("ssh:9", "ssh-edge", false, 60)

	buf, err := newPersistentUsageBuffer(filepath.Join(dataDir, "usage-spool.json"))
	if err != nil {
		t.Fatal(err)
	}
	api := &grpcAPI{server: &Server{
		core:     &xray.Core{},
		ov:       ov,
		sshProxy: ssh,
		usage:    buf,
	}}

	res, err := api.CollectAllUsage(context.Background(), &nodev1.CollectAllUsageRequest{Reset_: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.GetOutbound() == nil || res.GetOutbound().GetBatchId() == "" {
		t.Fatalf("expected outbound batch carrying inbound stats, got %#v", res)
	}
	gotByTag := map[string]xray.InboundStat{}
	for _, sample := range res.GetOutbound().GetInboundStats() {
		gotByTag[sample.GetTag()] = xray.InboundStat{Tag: sample.GetTag(), Up: int64(sample.GetUp()), Down: int64(sample.GetDown())}
	}
	if got := gotByTag["ov-direct"]; got != (xray.InboundStat{Tag: "ov-direct", Up: 120, Down: 380}) {
		t.Fatalf("ov-direct inbound stat = %+v", got)
	}
	if got := gotByTag["ssh-edge"]; got != (xray.InboundStat{Tag: "ssh-edge", Up: 40, Down: 60}) {
		t.Fatalf("ssh-edge inbound stat = %+v", got)
	}

	ack, err := api.AckAllUsage(context.Background(), &nodev1.AckAllUsageRequest{
		UserBatchId:     res.GetUsers().GetBatchId(),
		OutboundBatchId: res.GetOutbound().GetBatchId(),
	})
	if err != nil || !ack.GetUsersAcknowledged() || !ack.GetOutboundAcknowledged() {
		t.Fatalf("ack failed: ack=%#v err=%v", ack, err)
	}

	second, err := api.CollectAllUsage(context.Background(), &nodev1.CollectAllUsageRequest{Reset_: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.GetOutbound().GetInboundStats()) != 0 {
		t.Fatalf("expected no duplicate inbound stats after ack, got %#v", second.GetOutbound().GetInboundStats())
	}
}

func TestMonotonicAccountingRecordNeverDoubleBillsOnDropsOrDisconnectBumps(t *testing.T) {
	// Brand-new session records initial bytes and directional high-water marks.
	up, down, rec := advanceMonotonicAccountingRecord(ovAccountingRecord{UserID: "42", Base: 100}, false, 573100, 1000000)
	if up != 573100 || down != 1000000 || !rec.HasDirs || rec.Up != 573100 || rec.Down != 1000000 || rec.Total != 1573100 {
		t.Fatalf("initial = (%d,%d) rec=%+v", up, down, rec)
	}

	// Simulated AnyConnect occtl fallback with slightly smaller rounded counts must
	// emit zero delta and preserve the higher watermark.
	up, down, rec = advanceMonotonicAccountingRecord(rec, true, 563200, 993280)
	if up != 0 || down != 0 || rec.Up != 573100 || rec.Down != 1000000 || rec.Total != 1573100 {
		t.Fatalf("fallback drop double-billed or lowered watermark: (%d,%d) rec=%+v", up, down, rec)
	}

	// Subsequent exact ip-link read reports only the true incremental increase.
	up, down, rec = advanceMonotonicAccountingRecord(rec, true, 573600, 1001000)
	if up != 500 || down != 1000 || rec.Up != 573600 || rec.Down != 1001000 || rec.Total != 1574600 {
		t.Fatalf("recovery delta = (%d,%d) rec=%+v", up, down, rec)
	}

	// Disconnect hook bumped $3 total (invalidating directional columns -> HasDirs=false),
	// and a stale live read returns a smaller total: must emit zero and keep high total.
	hookRec := ovAccountingRecord{UserID: "42", Base: 100, Total: 5000, HasDirs: false}
	up, down, nextHook := advanceMonotonicAccountingRecord(hookRec, true, 2000, 2500)
	if up != 0 || down != 0 || nextHook.Total != 5000 || nextHook.HasDirs {
		t.Fatalf("disconnect-hook race double-billed: (%d,%d) rec=%+v", up, down, nextHook)
	}

	// Legacy 5-column record with growth reports exact delta and upgrades to HasDirs=true.
	up, down, upgraded := advanceMonotonicAccountingRecord(hookRec, true, 2100, 3400)
	if up+down != 500 || up < 0 || up > 2100 || down < 0 || down > 3400 || !upgraded.HasDirs || upgraded.Total != 5500 {
		t.Fatalf("legacy growth = (%d,%d) rec=%+v", up, down, upgraded)
	}
}

func TestIPAccountingTableMatchesIface(t *testing.T) {
	listing := `table inet rebecca_acct_gre_edge {
	chain in {
		type filter hook prerouting priority raw; policy accept;
		iifname "rbgre11111111" add @up { ip saddr }
	}
	chain out {
		type filter hook postrouting priority 300; policy accept;
		oifname "rbgre11111111" add @down { ip daddr }
	}
}`
	if !ipAccountingTableMatchesIface(listing, "rbgre11111111") {
		t.Fatal("expected matching GRE interface")
	}
	if ipAccountingTableMatchesIface(listing, "rbgre22222222") {
		t.Fatal("mismatched GRE interface after local_address change must not match")
	}
	if ipAccountingTableMatchesIface("", "rbgre11111111") {
		t.Fatal("empty nft listing must not match")
	}
}

func TestCollectOutboundUsageNormalizesPreUpgradeSpoolEntries(t *testing.T) {
	dataDir := t.TempDir()
	buf, err := newPersistentUsageBuffer(filepath.Join(dataDir, "usage-spool.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := buf.appendUsage(nil, nil, []xray.InboundStat{
		{Tag: "__rebecca_awg_tunnel__AmneziaWG (Nord US T)", Up: 250, Down: 750},
		{Tag: "AmneziaWG (Nord US T)", Up: 50, Down: 150},
	}); err != nil {
		t.Fatal(err)
	}

	api := &grpcAPI{server: &Server{
		core:  &xray.Core{},
		usage: buf,
	}}
	batch, err := api.CollectOutboundUsage(context.Background(), &nodev1.CollectUsageRequest{Reset_: true})
	if err != nil {
		t.Fatal(err)
	}
	if batch.GetBatchId() == "" || len(batch.GetInboundStats()) != 1 {
		t.Fatalf("unexpected batch: %#v", batch)
	}
	got := batch.GetInboundStats()[0]
	if got.GetTag() != "AmneziaWG (Nord US T)" || got.GetUp() != 300 || got.GetDown() != 900 {
		t.Fatalf("normalized pre-upgrade inbound stat = %#v, want tag='AmneziaWG (Nord US T)' up=300 down=900", got)
	}

	ack, err := api.AckOutboundUsage(context.Background(), &nodev1.AckUsageRequest{BatchId: batch.GetBatchId()})
	if err != nil || !ack.GetAcknowledged() {
		t.Fatalf("ack failed: ack=%#v err=%v", ack, err)
	}

	next, err := api.CollectOutboundUsage(context.Background(), &nodev1.CollectUsageRequest{Reset_: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(next.GetInboundStats()) != 0 {
		t.Fatalf("expected spool to be fully cleared after ack, got %#v", next.GetInboundStats())
	}
}

func TestIKEv2PendingInboundPreservesOnlyDirectTrafficAcrossTProxySwitch(t *testing.T) {
	dataDir := t.TempDir()
	manager := newRemoteAccessManager(dataDir, "binary")
	dir := filepath.Join(manager.baseDir, "ikev2")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Suppose the background IKEv2 poller accumulated direct bytes before the inbound
	// was switched to tproxy_enabled=true. Those pre-switch direct bytes must still flush
	// once without requiring the current config to remain non-TPROXY.
	if err := os.WriteFile(filepath.Join(dir, "runtime.json"), []byte(`{"inbounds":[{"tag":"ike-main","tunnel_port":41942,"settings":{"tproxy_enabled":true}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	manager.ikev2PendingInbound = map[string]directionalCounters{
		"ike-main": {Up: 400, Down: 900},
	}

	_, inbounds := manager.CollectUsageWithInbounds("ikev2")
	if len(inbounds) != 1 || inbounds[0] != (xray.InboundStat{Tag: "ike-main", Up: 400, Down: 900}) {
		t.Fatalf("inbounds = %#v, want pre-switch direct bytes {Up:400 Down:900}", inbounds)
	}
	_, second := manager.CollectUsageWithInbounds("ikev2")
	if len(second) != 0 {
		t.Fatalf("pending inbound counters must drain after first collection, got %#v", second)
	}
}
