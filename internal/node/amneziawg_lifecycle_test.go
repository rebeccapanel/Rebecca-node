//go:build linux

package node

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rebeccapanel/rebecca-node/internal/xray"
)

func TestCollectAWGInboundTrafficTProxyVsDirectAndFallback(t *testing.T) {
	inboundDirect := extraRuntimeInbound{
		Tag:        "AWG-Direct",
		Protocol:   "amneziawg",
		TunnelPort: 0,
		Settings:   map[string]any{"tproxy_enabled": false},
		Peers:      []wgRuntimePeer{{UserID: 7, PublicKey: "peer-key", Address: "10.73.0.2/32"}},
	}
	inboundTProxy := extraRuntimeInbound{
		Tag:        "AmneziaWG (Nord US T)",
		Protocol:   "amneziawg",
		TunnelPort: 24500,
		Settings:   map[string]any{"tproxy_enabled": true},
		Peers:      []wgRuntimePeer{{UserID: 7, PublicKey: "peer-key", Address: "10.73.0.2/32"}},
	}
	byKey := map[string]wgRuntimePeer{"peer-key": {UserID: 7, PublicKey: "peer-key", Address: "10.73.0.2/32"}}
	peers := []awgPeerSnapshot{{PublicKey: "peer-key", RX: 400, TX: 1200}}
	acctDeltas := map[string]directionalCounters{"7": {Up: 350, Down: 1150}}

	t.Run("tproxy with ip_accounting omits native inbound stats", func(t *testing.T) {
		totals := map[userUsageKey]int64{}
		inboundTotals := map[string]xray.InboundStat{}
		collectAWGInboundTraffic(inboundTProxy, awgUsageState{}, peers, byKey, acctDeltas, true, totals, inboundTotals)
		if totals[userUsageKey{UID: "amneziawg:7", InboundTag: inboundTProxy.Tag}] != 1500 {
			t.Fatalf("unexpected user totals: %+v", totals)
		}
		if len(inboundTotals) != 0 {
			t.Fatalf("tproxy AWG must not emit native inbound stats: %+v", inboundTotals)
		}
	})

	t.Run("non-tproxy with ip_accounting emits directional inbound stats", func(t *testing.T) {
		totals := map[userUsageKey]int64{}
		inboundTotals := map[string]xray.InboundStat{}
		collectAWGInboundTraffic(inboundDirect, awgUsageState{}, peers, byKey, acctDeltas, true, totals, inboundTotals)
		if totals[userUsageKey{UID: "amneziawg:7", InboundTag: inboundDirect.Tag}] != 1500 {
			t.Fatalf("unexpected user totals: %+v", totals)
		}
		if got := inboundTotals[inboundDirect.Tag]; got != (xray.InboundStat{Tag: inboundDirect.Tag, Up: 350, Down: 1150}) {
			t.Fatalf("unexpected inbound stats: %+v", got)
		}
	})

	t.Run("non-tproxy awg dump fallback emits directional stats and avoids legacy spike", func(t *testing.T) {
		totals := map[userUsageKey]int64{}
		inboundTotals := map[string]xray.InboundStat{}
		legacyState := awgUsageState{Counters: map[string]int64{"peer-key": 1600}}
		nextCounters, nextDirs := collectAWGInboundTraffic(inboundDirect, legacyState, peers, byKey, nil, false, totals, inboundTotals)
		if len(totals) != 0 || len(inboundTotals) != 0 {
			t.Fatalf("legacy upgrade spiked: users=%+v inbounds=%+v", totals, inboundTotals)
		}
		nextPeers := []awgPeerSnapshot{{PublicKey: "peer-key", RX: 650, TX: 2000}}
		collectAWGInboundTraffic(inboundDirect, awgUsageState{Counters: nextCounters, PeerCounters: nextDirs}, nextPeers, byKey, nil, false, totals, inboundTotals)
		if totals[userUsageKey{UID: "amneziawg:7", InboundTag: inboundDirect.Tag}] != 1050 {
			t.Fatalf("unexpected user totals: %+v", totals)
		}
		if got := inboundTotals[inboundDirect.Tag]; got != (xray.InboundStat{Tag: inboundDirect.Tag, Up: 250, Down: 800}) {
			t.Fatalf("unexpected inbound stats: %+v", got)
		}
	})

	t.Run("tproxy awg dump fallback omits native inbound stats", func(t *testing.T) {
		totals := map[userUsageKey]int64{}
		inboundTotals := map[string]xray.InboundStat{}
		collectAWGInboundTraffic(inboundTProxy, awgUsageState{}, peers, byKey, nil, false, totals, inboundTotals)
		if totals[userUsageKey{UID: "amneziawg:7", InboundTag: inboundTProxy.Tag}] != 1600 {
			t.Fatalf("unexpected user totals: %+v", totals)
		}
		if len(inboundTotals) != 0 {
			t.Fatalf("tproxy AWG fallback must not emit native inbound stats: %+v", inboundTotals)
		}
	})
}

func TestCollectGREInboundOwnersAndTraffic(t *testing.T) {
	inbound := extraRuntimeInbound{
		Tag:      "gre-direct",
		Protocol: "gre",
		Users: []extraRuntimeUser{
			{UserID: 10, IPv4Addresses: []string{"10.74.0.2/32", "10.74.0.3"}},
			{UserID: 11, IPv4Address: "10.74.0.4/32"},
		},
	}
	owners := greInboundOwners(inbound)
	if owners["10.74.0.2"] != greOwnerSelf || owners["10.74.0.3"] != greOwnerSelf || owners["10.74.0.4"] != greOwnerSelf {
		t.Fatalf("unexpected GRE owners: %+v", owners)
	}
	statePath := filepath.Join(t.TempDir(), "gre-ipacct.json")
	inboundTotals := map[string]xray.InboundStat{}
	collectGREInboundFromSnapshot(statePath, inbound, map[string]directionalCounters{
		"10.74.0.2": {Up: 100, Down: 200},
		"10.74.0.4": {Up: 50, Down: 75},
		"10.75.0.2": {Up: 999, Down: 999}, // another GRE inbound on the same interface
	}, inboundTotals)
	if got := inboundTotals["gre-direct"]; got != (xray.InboundStat{Tag: "gre-direct", Up: 150, Down: 275}) {
		t.Fatalf("GRE inbound stat = %+v, want {Up:150 Down:275}", got)
	}

	// Removing 10.74.0.4 from this inbound (e.g. reassigned to another GRE inbound
	// sharing the same rbgre interface) must stop attributing its traffic here while
	// keeping baselines synced so returning it later causes no spike.
	inboundWithout4 := extraRuntimeInbound{
		Tag:      "gre-direct",
		Protocol: "gre",
		Users:    []extraRuntimeUser{{UserID: 10, IPv4Addresses: []string{"10.74.0.2/32"}}},
	}
	secondTotals := map[string]xray.InboundStat{}
	collectGREInboundFromSnapshot(statePath, inboundWithout4, map[string]directionalCounters{
		"10.74.0.2": {Up: 120, Down: 240},
		"10.74.0.4": {Up: 550, Down: 775},
	}, secondTotals)
	if got := secondTotals["gre-direct"]; got != (xray.InboundStat{Tag: "gre-direct", Up: 20, Down: 40}) {
		t.Fatalf("GRE stat after IP removal = %+v, want {Up:20 Down:40}", got)
	}

	thirdTotals := map[string]xray.InboundStat{}
	collectGREInboundFromSnapshot(statePath, inbound, map[string]directionalCounters{
		"10.74.0.2": {Up: 120, Down: 240},
		"10.74.0.4": {Up: 580, Down: 825},
	}, thirdTotals)
	if got := thirdTotals["gre-direct"]; got != (xray.InboundStat{Tag: "gre-direct", Up: 30, Down: 50}) {
		t.Fatalf("GRE stat after IP return = %+v, want {Up:30 Down:50}", got)
	}
}

func TestAWGCommandLineIfaceValidation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cmdline []byte
		want    string
		ok      bool
	}{
		{
			name:    "valid amneziawg-go command line",
			cmdline: []byte("/var/lib/rebecca-node/extra-vpn/bin/amneziawg-go\x00--foreground\x00rbwg821f885b\x00"),
			want:    "rbwg821f885b",
			ok:      true,
		},
		{
			name:    "unrelated process",
			cmdline: []byte("/bin/sleep\x0060\x00"),
			ok:      false,
		},
		{
			name:    "non-rebecca interface",
			cmdline: []byte("/usr/bin/amneziawg-go\x00--foreground\x00wg0\x00"),
			ok:      false,
		},
		{
			name:    "prefix without suffix",
			cmdline: []byte("/usr/bin/amneziawg-go\x00--foreground\x00rbwg\x00"),
			ok:      false,
		},
		{
			name:    "path traversal rejected",
			cmdline: []byte("/usr/bin/amneziawg-go\x00--foreground\x00rbwg../evil\x00"),
			ok:      false,
		},
		{
			name:    "empty cmdline",
			cmdline: nil,
			ok:      false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := awgCommandLineIface(tc.cmdline)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("awgCommandLineIface() = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestExtraVPNStopTerminatesManagedAWGProcessCleanly(t *testing.T) {
	dataDir := t.TempDir()
	manager := newExtraVPNManager(dataDir, "binary", nil)

	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()

	tag := "awg-unit-stop-test"
	pidDir := filepath.Join(manager.baseDir, "amneziawg", safeName(tag))
	if err := os.MkdirAll(pidDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(pidDir, "amneziawg.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ifacePath := filepath.Join(pidDir, "amneziawg.iface")
	if err := os.WriteFile(ifacePath, []byte(awgIfaceName(tag)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ipacctPath := filepath.Join(pidDir, "ipacct.json")
	if err := os.WriteFile(ipacctPath, []byte(`{"last":{"10.73.0.2":500}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	usagePath := filepath.Join(pidDir, "usage.json")
	saveAWGUsageState(usagePath, awgUsageState{
		Counters:     map[string]int64{"peer-a": 500},
		PeerCounters: map[string]directionalCounters{"peer-a": {Up: 200, Down: 300}},
		Sessions:     map[string]wgSessionState{"peer-a": {UserID: 7, SessionID: "s1"}},
	})
	manager.awgProcesses[tag] = managedProcess{pid: cmd.Process.Pid, done: done}

	// Keep host networking binaries unreachable during the unit test.
	t.Setenv("PATH", t.TempDir())
	start := time.Now()
	manager.Stop()
	elapsed := time.Since(start)

	select {
	case <-done:
	case <-time.After(time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("managed process was not terminated by Stop()")
	}
	if managedProcessAlive(cmd.Process.Pid) {
		t.Fatal("managed process is still alive after Stop()")
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("pidfile was not removed: %v", err)
	}
	if _, err := os.Stat(ifacePath); !os.IsNotExist(err) {
		t.Fatalf("iface file was not removed: %v", err)
	}
	if _, err := os.Stat(ipacctPath); !os.IsNotExist(err) {
		t.Fatalf("stale ipacct.json was not removed on stop: %v", err)
	}
	usageAfter := loadAWGUsageState(usagePath)
	if len(usageAfter.Counters) != 0 || len(usageAfter.PeerCounters) != 0 {
		t.Fatalf("stale AWG counters were not reset on stop: %+v", usageAfter)
	}
	if usageAfter.Sessions["peer-a"].SessionID != "s1" {
		t.Fatalf("active AWG sessions should be preserved across counter reset: %+v", usageAfter.Sessions)
	}
	if len(manager.awgProcesses) != 0 {
		t.Fatalf("awgProcesses not cleared: %+v", manager.awgProcesses)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Stop() took too long (%v), expected graceful fast exit", elapsed)
	}
}

func TestStopManagedProcessIgnoresAlreadyExitedPIDReuse(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "/bin/sleep 30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	closedDone := make(chan struct{})
	close(closedDone)
	reused := managedProcess{pid: cmd.Process.Pid, done: closedDone}
	if reused.running() {
		t.Fatal("managedProcess with closed done channel must not report running")
	}
	stopManagedProcess(reused)
	if !managedProcessAlive(cmd.Process.Pid) {
		t.Fatal("stopManagedProcess signaled an unrelated process whose PID matched an already-exited child")
	}
}

func TestStopStaleAWGProcessIgnoresUnrelatedProcess(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "sleep 30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	pidPath := filepath.Join(t.TempDir(), "amneziawg.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if iface := stopStaleAWGProcess(pidPath, "rbwg12345678"); iface != "" {
		t.Fatalf("unrelated process matched as AWG: %q", iface)
	}
	if !managedProcessAlive(cmd.Process.Pid) {
		t.Fatal("unrelated process was killed by stopStaleAWGProcess")
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("stale pidfile was not cleaned up: %v", err)
	}
}

func TestCleanupStaleAWGPIDsCleansRemovedInboundAfterProcessExitAndPreservesDesired(t *testing.T) {
	dataDir := t.TempDir()
	manager := newExtraVPNManager(dataDir, "binary", nil)

	fakeBin := t.TempDir()
	nftLog := filepath.Join(t.TempDir(), "nft.log")
	nftScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + strconv.Quote(nftLog) + "\n"
	if err := os.WriteFile(filepath.Join(fakeBin, "nft"), []byte(nftScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin)

	// Spawn and reap a short-lived process so we have a guaranteed non-running PID.
	exitedCmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := exitedCmd.Run(); err != nil {
		t.Fatal(err)
	}
	deadPID := strconv.Itoa(exitedCmd.Process.Pid) + "\n"

	seedDir := func(tag string, writePID, writeIPAcct, writeUsage bool, ifaceText string) string {
		dir := filepath.Join(manager.baseDir, "amneziawg", safeName(tag))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if writePID {
			if err := os.WriteFile(filepath.Join(dir, "amneziawg.pid"), []byte(deadPID), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if ifaceText != "" {
			if err := os.WriteFile(filepath.Join(dir, "amneziawg.iface"), []byte(ifaceText+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if writeIPAcct {
			if err := os.WriteFile(filepath.Join(dir, "ipacct.json"), []byte(`{"last":{"10.73.0.2":500}}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if writeUsage {
			saveAWGUsageState(filepath.Join(dir, "usage.json"), awgUsageState{
				Counters:     map[string]int64{"peer-a": 500},
				PeerCounters: map[string]directionalCounters{"peer-a": {Up: 200, Down: 300}},
				Sessions:     map[string]wgSessionState{"peer-a": {UserID: 7, SessionID: "s1"}},
			})
		}
		return dir
	}

	keptIface := awgIfaceName("awg-kept")
	desiredIface := awgIfaceName("awg-desired")
	removedIface := awgIfaceName("awg-removed")
	keptDir := seedDir("awg-kept", true, true, true, keptIface)
	desiredDir := seedDir("awg-desired", true, true, true, desiredIface)
	removedDir := seedDir("awg-removed", true, true, true, removedIface)
	removedBadIfaceDir := seedDir("awg-removed-bad-iface", false, false, false, "rbwg../evil")
	removedNoFilesDir := seedDir("awg-removed-no-files", false, false, false, "")

	kept := map[string]struct{}{"awg-kept": {}}
	desired := map[string]struct{}{"awg-kept": {}, "awg-desired": {}}
	manager.cleanupStaleAWGPIDsLocked(kept, desired)

	// Kept inbound must be completely untouched.
	if _, err := os.Stat(filepath.Join(keptDir, "amneziawg.pid")); err != nil {
		t.Fatalf("kept pidfile unexpectedly removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(keptDir, "amneziawg.iface")); err != nil {
		t.Fatalf("kept iface file unexpectedly removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(keptDir, "ipacct.json")); err != nil {
		t.Fatalf("kept ipacct.json unexpectedly removed: %v", err)
	}
	if got := loadAWGUsageState(filepath.Join(keptDir, "usage.json")); got.Counters["peer-a"] != 500 {
		t.Fatalf("kept usage counters altered: %+v", got)
	}

	// Desired (about to be started by startAWGLocked) with no live orphan process:
	// stale pidfile is removed, while surviving ipacct.json / iface / nft table / usage state remain intact.
	if _, err := os.Stat(filepath.Join(desiredDir, "amneziawg.pid")); !os.IsNotExist(err) {
		t.Fatalf("stale pidfile on desired inbound was not removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(desiredDir, "amneziawg.iface")); err != nil {
		t.Fatalf("desired inbound iface file should be preserved when no orphan was killed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(desiredDir, "ipacct.json")); err != nil {
		t.Fatalf("desired inbound ipacct.json should be preserved when no orphan was killed: %v", err)
	}
	if got := loadAWGUsageState(filepath.Join(desiredDir, "usage.json")); got.Counters["peer-a"] != 500 {
		t.Fatalf("desired inbound usage counters should be preserved until startAWGLocked: %+v", got)
	}

	// Removed inbound whose amneziawg-go already exited (e.g. via Pdeathsig):
	// pidfile, iface file, ipacct.json, accounting & TProxy nft tables, and usage counters must all be cleaned up.
	if _, err := os.Stat(filepath.Join(removedDir, "amneziawg.pid")); !os.IsNotExist(err) {
		t.Fatalf("removed inbound pidfile not removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(removedDir, "amneziawg.iface")); !os.IsNotExist(err) {
		t.Fatalf("removed inbound iface file not removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(removedBadIfaceDir, "amneziawg.iface")); !os.IsNotExist(err) {
		t.Fatalf("invalid iface file on removed inbound not removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(removedDir, "ipacct.json")); !os.IsNotExist(err) {
		t.Fatalf("removed inbound ipacct.json not removed: %v", err)
	}
	removedUsage := loadAWGUsageState(filepath.Join(removedDir, "usage.json"))
	if len(removedUsage.Counters) != 0 || len(removedUsage.PeerCounters) != 0 {
		t.Fatalf("removed inbound usage counters were not reset: %+v", removedUsage)
	}
	if removedUsage.Sessions["peer-a"].SessionID != "s1" {
		t.Fatalf("removed inbound sessions unexpectedly dropped: %+v", removedUsage.Sessions)
	}
	_ = removedNoFilesDir

	rawLog, err := os.ReadFile(nftLog)
	if err != nil {
		t.Fatalf("expected nft delete invocations, got read error: %v", err)
	}
	logText := string(rawLog)
	if !strings.Contains(logText, "delete table inet rebecca_acct_awg_awg-removed\n") {
		t.Fatalf("missing accounting nft table cleanup for removed inbound; log:\n%s", logText)
	}
	if !strings.Contains(logText, "delete table inet "+wgTProxyTableName(removedIface)+"\n") {
		t.Fatalf("missing TProxy nft table cleanup for removed inbound after process exit; log:\n%s", logText)
	}
	if !strings.Contains(logText, "delete table inet rebecca_acct_awg_awg-removed-no-files\n") {
		t.Fatalf("missing nft table cleanup for removed inbound without state files; log:\n%s", logText)
	}
	if strings.Contains(logText, "evil") {
		t.Fatalf("invalid persisted iface must not be passed to nft; log:\n%s", logText)
	}
	if strings.Contains(logText, "rebecca_acct_awg_awg-kept") || strings.Contains(logText, wgTProxyTableName(keptIface)) {
		t.Fatalf("kept inbound nft tables must not be deleted; log:\n%s", logText)
	}
	if strings.Contains(logText, "rebecca_acct_awg_awg-desired") || strings.Contains(logText, wgTProxyTableName(desiredIface)) {
		t.Fatalf("desired inbound nft tables must not be deleted when no orphan was killed; log:\n%s", logText)
	}

	// Stop() passes (nil, nil), so even previously desired leftover directories without
	// live processes have their accounting & TProxy nft tables and state cleaned up.
	if err := os.WriteFile(nftLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	manager.Stop()
	if _, err := os.Stat(filepath.Join(desiredDir, "amneziawg.iface")); !os.IsNotExist(err) {
		t.Fatalf("Stop() did not remove leftover amneziawg.iface: %v", err)
	}
	if _, err := os.Stat(filepath.Join(desiredDir, "ipacct.json")); !os.IsNotExist(err) {
		t.Fatalf("Stop() did not remove leftover ipacct.json: %v", err)
	}
	if got := loadAWGUsageState(filepath.Join(desiredDir, "usage.json")); len(got.Counters) != 0 || len(got.PeerCounters) != 0 {
		t.Fatalf("Stop() did not reset leftover usage counters: %+v", got)
	}
	stopLog, err := os.ReadFile(nftLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stopLog), "delete table inet rebecca_acct_awg_awg-desired\n") {
		t.Fatalf("Stop() did not delete leftover accounting nft table; log:\n%s", string(stopLog))
	}
	if !strings.Contains(string(stopLog), "delete table inet "+wgTProxyTableName(desiredIface)+"\n") {
		t.Fatalf("Stop() did not delete leftover TProxy nft table; log:\n%s", string(stopLog))
	}
}

func TestExtraVPNStatePrunesExitedAWGFingerprint(t *testing.T) {
	manager := newExtraVPNManager(t.TempDir(), "binary", nil)
	closedDone := make(chan struct{})
	close(closedDone)
	manager.awgProcesses["awg-exited"] = managedProcess{pid: 999999, done: closedDone}
	manager.awgFingerprints["awg-exited"] = "fp-1"

	_, running := manager.State("amneziawg")
	if running != 0 {
		t.Fatalf("running = %d, want 0", running)
	}
	if _, exists := manager.awgProcesses["awg-exited"]; exists {
		t.Fatal("exited AWG process should be pruned from awgProcesses")
	}
	if _, exists := manager.awgFingerprints["awg-exited"]; exists {
		t.Fatal("exited AWG fingerprint should be pruned from awgFingerprints")
	}
}

func TestCleanupStaleGREAccountingDeletesTableAndPrunesEmptyDir(t *testing.T) {
	manager := newExtraVPNManager(t.TempDir(), "binary", nil)
	fakeBin := t.TempDir()
	nftLog := filepath.Join(t.TempDir(), "nft.log")
	nftScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + strconv.Quote(nftLog) + "\n"
	if err := os.WriteFile(filepath.Join(fakeBin, "nft"), []byte(nftScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin)

	keptDir := filepath.Join(manager.baseDir, "gre", "gre-kept")
	removedWithStateDir := filepath.Join(manager.baseDir, "gre", "gre-removed")
	removedEmptyDir := filepath.Join(manager.baseDir, "gre", "gre-removed-before-poll")
	for _, dir := range []string{keptDir, removedWithStateDir, removedEmptyDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(keptDir, "ipacct.json"), []byte(`{"last":{"10.74.0.2":100}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(removedWithStateDir, "ipacct.json"), []byte(`{"last":{"10.74.0.3":200}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	manager.cleanupStaleGREAccountingLocked(map[string]struct{}{"gre-kept": {}})

	if _, err := os.Stat(filepath.Join(keptDir, "ipacct.json")); err != nil {
		t.Fatalf("kept GRE ipacct.json unexpectedly removed: %v", err)
	}
	if _, err := os.Stat(removedWithStateDir); !os.IsNotExist(err) {
		t.Fatalf("removed GRE dir should be pruned when empty: %v", err)
	}
	if _, err := os.Stat(removedEmptyDir); !os.IsNotExist(err) {
		t.Fatalf("removed GRE dir created before first poll should be pruned: %v", err)
	}
	rawLog, err := os.ReadFile(nftLog)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(rawLog)
	if !strings.Contains(logText, "delete table inet rebecca_acct_gre_gre-removed\n") {
		t.Fatalf("missing GRE nft cleanup for gre-removed; log:\n%s", logText)
	}
	if !strings.Contains(logText, "delete table inet rebecca_acct_gre_gre-removed-before-poll\n") {
		t.Fatalf("missing GRE nft cleanup for gre-removed-before-poll; log:\n%s", logText)
	}
	if strings.Contains(logText, "rebecca_acct_gre_gre-kept") {
		t.Fatalf("kept GRE nft table must not be deleted; log:\n%s", logText)
	}
}

func TestEnsureIPAccountingScriptRebuildsMismatchedIfaceAndResetsState(t *testing.T) {
	fakeBin := t.TempDir()
	nftLog := filepath.Join(t.TempDir(), "nft.log")
	listingFile := filepath.Join(t.TempDir(), "listing.txt")
	failApplyFlag := filepath.Join(t.TempDir(), "fail-apply")
	nftScript := `#!/bin/sh
printf '%s\n' "$*" >> ` + strconv.Quote(nftLog) + `
if [ "$1" = "list" ]; then
  if [ -f ` + strconv.Quote(listingFile) + ` ]; then
    while IFS= read -r line; do printf '%s\n' "$line"; done < ` + strconv.Quote(listingFile) + `
    exit 0
  fi
  exit 1
fi
if [ "$1" = "-f" ]; then
  if [ -f ` + strconv.Quote(failApplyFlag) + ` ]; then
    exit 1
  fi
  exit 0
fi
exit 0
`
	if err := os.WriteFile(filepath.Join(fakeBin, "nft"), []byte(nftScript), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin)

	statePath := filepath.Join(t.TempDir(), "ipacct.json")
	if err := os.WriteFile(statePath, []byte(`{"last":{"10.74.0.2":100}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(listingFile, []byte("iifname \"rbgre11111111\"\noifname \"rbgre11111111\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Matching iface keeps both table and ipacct.json untouched.
	if !ensureIPAccountingScript("rebecca_acct_gre_test", "rbgre11111111", statePath, "table inet rebecca_acct_gre_test {}") {
		t.Fatal("expected matching iface table to succeed")
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("matching iface should preserve ipacct.json: %v", err)
	}
	firstLog, err := os.ReadFile(nftLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(firstLog), "delete") || strings.Contains(string(firstLog), "-f") {
		t.Fatalf("matching iface should not delete or recreate table; log:\n%s", string(firstLog))
	}

	// Mismatched iface deletes old table, recreates, and removes stale ipacct.json.
	if err := os.WriteFile(nftLog, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !ensureIPAccountingScript("rebecca_acct_gre_test", "rbgre22222222", statePath, "table inet rebecca_acct_gre_test {}") {
		t.Fatal("expected mismatched iface table rebuild to succeed")
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("mismatched iface rebuild should reset ipacct.json: %v", err)
	}
	rebuildLog, err := os.ReadFile(nftLog)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rebuildLog), "delete table inet rebecca_acct_gre_test\n") || !strings.Contains(string(rebuildLog), "-f -\n") {
		t.Fatalf("mismatched iface should delete and recreate table; log:\n%s", string(rebuildLog))
	}

	// Even if recreating the table fails after deleting the mismatched table, ipacct.json is still cleared.
	if err := os.WriteFile(statePath, []byte(`{"last":{"10.74.0.2":200}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(failApplyFlag, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ensureIPAccountingScript("rebecca_acct_gre_test", "rbgre33333333", statePath, "table inet rebecca_acct_gre_test {}") {
		t.Fatal("expected failed nft -f apply to return false")
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("ipacct.json should be cleared once mismatched table is deleted even if recreate fails: %v", err)
	}
}
