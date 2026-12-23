//go:build linux

package node

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rebeccapanel/rebecca-node/internal/xray"
)

const awgSessionTimeout = 3 * time.Minute

type awgPeerSnapshot struct {
	PublicKey string
	Endpoint  string
	Address   string
	Handshake int64
	RX        int64
	TX        int64
}

type awgUsageState struct {
	Counters     map[string]int64               `json:"counters"`
	PeerCounters map[string]directionalCounters `json:"peer_counters,omitempty"`
	Sessions     map[string]wgSessionState      `json:"sessions"`
}

func (m *extraVPNManager) applyAWGLocked(inbounds []extraRuntimeInbound, callback *vpnSessionCallback) error {
	if m.awgFingerprints == nil {
		m.awgFingerprints = map[string]string{}
	}
	desired := make(map[string]struct{}, len(inbounds))
	kept := map[string]struct{}{}
	for _, inbound := range inbounds {
		desired[inbound.Tag] = struct{}{}
		if m.syncAWGInPlace(inbound) {
			kept[inbound.Tag] = struct{}{}
		}
	}
	for tag, process := range m.awgProcesses {
		if _, ok := kept[tag]; ok {
			continue
		}
		m.stopAWGInboundLocked(tag, process)
	}
	for tag := range m.awgFingerprints {
		if _, ok := kept[tag]; !ok {
			delete(m.awgFingerprints, tag)
		}
	}
	m.cleanupStaleAWGPIDsLocked(kept, desired)
	if len(inbounds) == 0 {
		return nil
	}
	binDir := filepath.Join(m.baseDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return err
	}
	awgGo, awg := filepath.Join(binDir, "amneziawg-go"), filepath.Join(binDir, "awg")
	if err := m.installAsset("amneziawg-go", awgGo, 1<<20, 100<<20); err != nil {
		return err
	}
	if err := m.installAsset("amneziawg-tools", awg, 100<<10, 20<<20); err != nil {
		return err
	}
	if err := ensureWGPrerequisites(); err != nil {
		return err
	}
	for _, inbound := range inbounds {
		if _, ok := kept[inbound.Tag]; ok {
			continue
		}
		if err := m.startAWGLocked(awgGo, awg, inbound); err != nil {
			return fmt.Errorf("AmneziaWG inbound %s: %w", inbound.Tag, err)
		}
	}
	return nil
}

func (m *extraVPNManager) startAWGLocked(awgGo, awg string, inbound extraRuntimeInbound) error {
	if inbound.Port < 1 || inbound.Port > 65535 {
		return fmt.Errorf("listen port must be between 1 and 65535")
	}
	iface := awgIfaceName(inbound.Tag)
	dir := filepath.Join(m.baseDir, "amneziawg", safeName(inbound.Tag))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	pidPath := filepath.Join(dir, "amneziawg.pid")
	ifacePath := filepath.Join(dir, "amneziawg.iface")
	stopStaleAWGProcess(pidPath, iface)
	_ = exec.Command("ip", "link", "del", "dev", iface).Run()
	_ = os.Remove(filepath.Join("/var/run/amneziawg", iface+".sock"))

	command := exec.Command(awgGo, "--foreground", iface)
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	logFile, err := os.OpenFile(filepath.Join(dir, "amneziawg.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	command.Stdout, command.Stderr = logFile, logFile
	if err := command.Start(); err != nil {
		_ = logFile.Close()
		return err
	}
	_ = writeFileAtomic(pidPath, []byte(strconv.Itoa(command.Process.Pid)+"\n"), 0o600)
	_ = writeFileAtomic(ifacePath, []byte(iface+"\n"), 0o600)
	resetAWGUsageCounters(filepath.Join(dir, "usage.json"))
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = command.Wait()
		close(done)
		_ = logFile.Close()
	}()
	managed := managedProcess{pid: command.Process.Pid, done: done}
	cleanup := func() {
		stopManagedProcess(managed)
		_ = os.Remove(pidPath)
		_ = os.Remove(ifacePath)
		_ = exec.Command("ip", "link", "del", "dev", iface).Run()
		_ = os.Remove(filepath.Join("/var/run/amneziawg", iface+".sock"))
		_ = wgRemoveTProxy(context.Background(), iface)
		_ = wgRemoveNAT(context.Background(), iface)
	}
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		select {
		case <-done:
			cleanup()
			return fmt.Errorf("amneziawg-go exited before interface %s became ready: %v", iface, waitErr)
		default:
		}
		if wgLinkExists(context.Background(), iface) && exec.Command(awg, "show", iface).Run() == nil {
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		cleanup()
		return fmt.Errorf("userspace interface did not become ready")
	}
	config, err := awgConfig(inbound)
	if err != nil {
		cleanup()
		return err
	}
	configPath := filepath.Join(dir, "awg.conf")
	if err := writeFileAtomic(configPath, []byte(config), 0o600); err != nil {
		cleanup()
		return err
	}
	if output, err := exec.Command(awg, "setconf", iface, configPath).CombinedOutput(); err != nil {
		cleanup()
		return fmt.Errorf("apply configuration: %v: %s", err, strings.TrimSpace(string(output)))
	}
	pool := firstString(inbound.Settings["ipv4_pool_cidr"], "10.73.0.0/16")
	serverAddress := firstString(inbound.Settings["server_address"])
	if serverAddress == "" {
		serverAddress, err = wgServerAddress(pool)
		if err != nil {
			cleanup()
			return err
		}
	}
	mtu := intSetting(inbound.Settings, "mtu", wgDefaultMTU)
	if output, err := exec.Command("ip", "addr", "replace", serverAddress, "dev", iface).CombinedOutput(); err != nil {
		cleanup()
		return fmt.Errorf("set server address: %v: %s", err, strings.TrimSpace(string(output)))
	}
	if output, err := exec.Command("ip", "link", "set", "dev", iface, "mtu", strconv.Itoa(mtu), "up").CombinedOutput(); err != nil {
		cleanup()
		return fmt.Errorf("bring interface up: %v: %s", err, strings.TrimSpace(string(output)))
	}
	converted := wgRuntimeInbound{Tag: inbound.Tag, TunnelTag: inbound.TunnelTag, ListenPort: inbound.Port, TunnelPort: inbound.TunnelPort, Settings: inbound.Settings, Peers: inbound.Peers}
	if vpnInboundUsesTProxy(inbound.TunnelPort, inbound.Settings) {
		if err := wgApplyTProxy(context.Background(), m.baseDir, converted, iface); err != nil {
			cleanup()
			return err
		}
		_ = wgRemoveNAT(context.Background(), iface)
	} else {
		if err := wgApplyNAT(context.Background(), iface, wgNetwork(pool)); err != nil {
			cleanup()
			return err
		}
		_ = wgRemoveTProxy(context.Background(), iface)
	}
	_ = ensureIPAccountingState(ipAccountingTable("awg_"+safeName(inbound.Tag)), iface, filepath.Join(dir, "ipacct.json"))
	m.awgProcesses[inbound.Tag] = managed
	m.awgFingerprints[inbound.Tag] = awgFingerprint(inbound)
	return nil
}

func (m *extraVPNManager) stopAWGInboundLocked(tag string, process managedProcess) {
	delete(m.awgFingerprints, tag)
	dir := filepath.Join(m.baseDir, "amneziawg", safeName(tag))
	removeIPAccountingState(ipAccountingTable("awg_"+safeName(tag)), filepath.Join(dir, "ipacct.json"))
	iface := awgIfaceName(tag)
	stopManagedProcess(process)
	resetAWGUsageCounters(filepath.Join(dir, "usage.json"))
	_ = os.Remove(filepath.Join(dir, "amneziawg.pid"))
	_ = os.Remove(filepath.Join(dir, "amneziawg.iface"))
	_ = exec.Command("ip", "link", "del", "dev", iface).Run()
	_ = os.Remove(filepath.Join("/var/run/amneziawg", iface+".sock"))
	_ = wgRemoveTProxy(context.Background(), iface)
	_ = wgRemoveNAT(context.Background(), iface)
	delete(m.awgProcesses, tag)
}

func (m *extraVPNManager) cleanupStaleAWGPIDsLocked(kept, desired map[string]struct{}) {
	keptDirs := make(map[string]struct{}, len(kept))
	for tag := range kept {
		keptDirs[safeName(tag)] = struct{}{}
	}
	desiredDirs := make(map[string]struct{}, len(desired))
	for tag := range desired {
		desiredDirs[safeName(tag)] = struct{}{}
	}
	entries, err := os.ReadDir(filepath.Join(m.baseDir, "amneziawg"))
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, ok := keptDirs[entry.Name()]; ok {
			continue
		}
		entryDir := filepath.Join(m.baseDir, "amneziawg", entry.Name())
		pidPath := filepath.Join(entryDir, "amneziawg.pid")
		ifacePath := filepath.Join(entryDir, "amneziawg.iface")
		iface := stopStaleAWGProcess(pidPath, "")
		_, stillDesired := desiredDirs[entry.Name()]
		if iface == "" && !stillDesired {
			iface = readAWGIface(ifacePath)
		}
		if iface != "" || !stillDesired {
			removeIPAccountingState(ipAccountingTable("awg_"+entry.Name()), filepath.Join(entryDir, "ipacct.json"))
			resetAWGUsageCounters(filepath.Join(entryDir, "usage.json"))
			_ = os.Remove(ifacePath)
		}
		if iface != "" {
			_ = exec.Command("ip", "link", "del", "dev", iface).Run()
			_ = os.Remove(filepath.Join("/var/run/amneziawg", iface+".sock"))
			_ = wgRemoveTProxy(context.Background(), iface)
			_ = wgRemoveNAT(context.Background(), iface)
		}
	}
}

func readAWGIface(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	iface := strings.TrimSpace(string(raw))
	if !isRebeccaWGIface(iface) {
		return ""
	}
	return iface
}

func stopStaleAWGProcess(pidPath, expectedIface string) string {
	pid := readPID(pidPath)
	if pid <= 1 {
		_ = os.Remove(pidPath)
		return ""
	}
	iface, ok := awgProcessIface(pid)
	if !ok || (expectedIface != "" && iface != expectedIface) {
		_ = os.Remove(pidPath)
		return ""
	}
	stopManagedProcess(managedProcess{pid: pid})
	_ = os.Remove(pidPath)
	return iface
}

func awgProcessIface(pid int) (string, bool) {
	if pid <= 1 {
		return "", false
	}
	cmdline, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return "", false
	}
	return awgCommandLineIface(cmdline)
}

func awgCommandLineIface(cmdline []byte) (string, bool) {
	parts := bytes.Split(bytes.TrimRight(cmdline, "\x00"), []byte{0})
	if len(parts) < 2 {
		return "", false
	}
	if filepath.Base(string(parts[0])) != "amneziawg-go" {
		return "", false
	}
	iface := strings.TrimSpace(string(parts[len(parts)-1]))
	if !isRebeccaWGIface(iface) {
		return "", false
	}
	return iface, true
}

func isRebeccaWGIface(iface string) bool {
	if len(iface) <= len(wgIfacePrefix) || !strings.HasPrefix(iface, wgIfacePrefix) {
		return false
	}
	for i := len(wgIfacePrefix); i < len(iface); i++ {
		c := iface[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func awgConfig(inbound extraRuntimeInbound) (string, error) {
	privateKey := stringSetting(inbound.Settings, "private_key")
	if privateKey == "" {
		return "", fmt.Errorf("private_key is required")
	}
	var config strings.Builder
	fmt.Fprintf(&config, "[Interface]\nPrivateKey = %s\nListenPort = %d\n", privateKey, inbound.Port)
	for _, line := range awgObfuscationLines(inbound.Settings) {
		config.WriteString(line + "\n")
	}
	for _, peer := range inbound.Peers {
		if !wgPeerActive(peer) {
			continue
		}
		address := wgPeerAddressHost(peer.Address)
		if net.ParseIP(address) == nil {
			return "", fmt.Errorf("peer %d has an invalid address", peer.UserID)
		}
		fmt.Fprintf(&config, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n", peer.PublicKey, address)
		if strings.TrimSpace(peer.PresharedKey) != "" {
			fmt.Fprintf(&config, "PresharedKey = %s\n", peer.PresharedKey)
		}
	}
	return config.String(), nil
}

func awgObfuscationLines(settings map[string]any) []string {
	text := func(key string) string {
		return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(firstString(settings[key])))
	}
	lines := []string{}
	for _, item := range []struct{ name, key string }{{"Jc", "jc"}, {"Jmin", "jmin"}, {"Jmax", "jmax"}, {"S1", "s1"}, {"S2", "s2"}} {
		lines = append(lines, fmt.Sprintf("%s = %d", item.name, intSetting(settings, item.key, 0)))
	}
	for _, item := range []struct{ name, key string }{{"S3", "s3"}, {"S4", "s4"}} {
		if _, ok := settings[item.key]; ok {
			lines = append(lines, fmt.Sprintf("%s = %d", item.name, intSetting(settings, item.key, 0)))
		}
	}
	for _, item := range []struct{ name, key string }{{"H1", "h1"}, {"H2", "h2"}, {"H3", "h3"}, {"H4", "h4"}} {
		value := text(item.key)
		if !strings.Contains(value, "-") {
			value = strconv.Itoa(intSetting(settings, item.key, 0))
		}
		lines = append(lines, item.name+" = "+value)
	}
	for _, item := range []struct{ name, key string }{
		{"I1", "i1"}, {"I2", "i2"}, {"I3", "i3"}, {"I4", "i4"}, {"I5", "i5"},
		{"HeaderProtectionKey", "header_protection_key"}, {"ContentPaddingAddition", "content_padding_addition"},
		{"RekeyAfterTime", "rekey_after_time"}, {"RekeyTimeout", "rekey_timeout"}, {"RejectAfterTime", "reject_after_time"},
		{"KeepaliveTimeout", "keepalive_timeout"}, {"MaxHandshakeAttempts", "max_handshake_attempts"},
	} {
		if value := text(item.key); value != "" {
			lines = append(lines, item.name+" = "+value)
		}
	}
	for _, item := range []struct{ name, key string }{{"RandomTrailers", "random_trailers"}, {"DisableCookies", "disable_cookies"}} {
		if boolValue(settings[item.key], false) {
			lines = append(lines, item.name+" = on")
		}
	}
	return lines
}

func (m *extraVPNManager) collectAWGUsageLocked() ([]xray.UserStat, []xray.InboundStat) {
	if m.runtime == nil {
		return nil, nil
	}
	totals := map[userUsageKey]int64{}
	inboundTotals := map[string]xray.InboundStat{}
	awg := filepath.Join(m.baseDir, "bin", "awg")
	for _, inbound := range filterExtraVPNInbounds(m.runtime.Inbounds, "amneziawg") {
		iface := awgIfaceName(inbound.Tag)
		output, err := exec.Command(awg, "show", iface, "dump").Output()
		if err != nil {
			continue
		}
		peers := parseAWGDump(string(output))
		byKey := map[string]wgRuntimePeer{}
		owners := map[string]string{}
		for _, peer := range inbound.Peers {
			byKey[strings.TrimSpace(peer.PublicKey)] = peer
			owners[wgPeerAddressHost(peer.Address)] = strconv.FormatInt(peer.UserID, 10)
		}
		statePath := filepath.Join(m.baseDir, "amneziawg", safeName(inbound.Tag), "usage.json")
		state := loadAWGUsageState(statePath)
		acctDeltas, acct := collectIPAccountingDirections(filepath.Join(m.baseDir, "amneziawg", safeName(inbound.Tag), "ipacct.json"), ipAccountingTable("awg_"+safeName(inbound.Tag)), owners)
		nextCounters, nextPeerCounters := collectAWGInboundTraffic(inbound, state, peers, byKey, acctDeltas, acct, totals, inboundTotals)
		nextSessions := map[string]wgSessionState{}
		for _, snapshot := range peers {
			peer, ok := byKey[snapshot.PublicKey]
			if !ok {
				continue
			}
			current := addUsageCounter(snapshot.RX, snapshot.TX)
			if peer.DataLimit != nil && *peer.DataLimit > 0 && peer.UsedTraffic+current >= *peer.DataLimit {
				_ = exec.Command(awg, "set", iface, "peer", snapshot.PublicKey, "remove").Run()
				continue
			}
			clientIP := endpointHost(snapshot.Endpoint)
			if snapshot.Handshake <= 0 || time.Since(time.Unix(snapshot.Handshake, 0)) > awgSessionTimeout {
				continue
			}
			sessionID := "awg:" + iface + ":" + snapshot.PublicKey
			previous, existed := state.Sessions[snapshot.PublicKey]
			if existed && previous.ClientIP != clientIP {
				vpnReleaseGoSession(vpnSessionsPath(m.baseDir), m.runtime.SessionCallback, vpnSessionEvent{UserID: peer.UserID, Protocol: "amneziawg", InboundTag: inbound.Tag, SessionID: sessionID, AssignedIP: wgPeerAddressHost(peer.Address), ClientIP: previous.ClientIP, Event: "stop"})
				existed = false
			}
			if !existed {
				event := vpnSessionEvent{UserID: peer.UserID, Protocol: "amneziawg", InboundTag: inbound.Tag, SessionID: sessionID, AssignedIP: wgPeerAddressHost(peer.Address), ClientIP: clientIP, Event: "start"}
				if !vpnAdmitGoSession(vpnSessionsPath(m.baseDir), m.runtime.SessionCallback, event, peer.DeviceLimit) {
					_ = exec.Command(awg, "set", iface, "peer", snapshot.PublicKey, "remove").Run()
					continue
				}
			}
			nextSessions[snapshot.PublicKey] = wgSessionState{UserID: peer.UserID, SessionID: sessionID, Address: peer.Address, ClientIP: clientIP, LastHandshakeUnix: snapshot.Handshake}
		}
		for key, previous := range state.Sessions {
			if _, ok := nextSessions[key]; !ok {
				vpnReleaseGoSession(vpnSessionsPath(m.baseDir), m.runtime.SessionCallback, vpnSessionEvent{UserID: previous.UserID, Protocol: "amneziawg", InboundTag: inbound.Tag, SessionID: previous.SessionID, AssignedIP: wgPeerAddressHost(previous.Address), ClientIP: previous.ClientIP, Event: "stop"})
			}
		}
		saveAWGUsageState(statePath, awgUsageState{Counters: nextCounters, PeerCounters: nextPeerCounters, Sessions: nextSessions})
	}
	return userUsageStats(totals), inboundUsageStats(inboundTotals)
}

func collectAWGInboundTraffic(
	inbound extraRuntimeInbound,
	state awgUsageState,
	peers []awgPeerSnapshot,
	byKey map[string]wgRuntimePeer,
	acctDeltas map[string]directionalCounters,
	acct bool,
	totals map[userUsageKey]int64,
	inboundTotals map[string]xray.InboundStat,
) (map[string]int64, map[string]directionalCounters) {
	tproxy := vpnInboundUsesTProxy(inbound.TunnelPort, inbound.Settings)
	if acct {
		for uid, delta := range acctDeltas {
			addUserUsage(totals, "amneziawg:"+uid, inbound.Tag, addUsageCounter(delta.Up, delta.Down))
			if !tproxy {
				addInboundUsage(inboundTotals, inbound.Tag, delta.Up, delta.Down)
			}
		}
	}
	nextCounters := make(map[string]int64, len(peers))
	nextPeerCounters := make(map[string]directionalCounters, len(peers))
	for _, snapshot := range peers {
		peer, ok := byKey[snapshot.PublicKey]
		if !ok {
			continue
		}
		current := addUsageCounter(snapshot.RX, snapshot.TX)
		nextCounters[snapshot.PublicKey] = current
		nextPeerCounters[snapshot.PublicKey] = directionalCounters{Up: snapshot.RX, Down: snapshot.TX}
		if acct {
			continue
		}
		prevDir, hasPrevDir := state.PeerCounters[snapshot.PublicKey]
		prevTotal, hasLegacy := state.Counters[snapshot.PublicKey]
		upDelta, downDelta := diffDirectionalCounters(snapshot.RX, snapshot.TX, prevDir, hasPrevDir, prevTotal, hasLegacy)
		if upDelta > 0 || downDelta > 0 {
			addUserUsage(totals, "amneziawg:"+strconv.FormatInt(peer.UserID, 10), inbound.Tag, addUsageCounter(upDelta, downDelta))
			if !tproxy {
				addInboundUsage(inboundTotals, inbound.Tag, upDelta, downDelta)
			}
		}
	}
	return nextCounters, nextPeerCounters
}

func parseAWGDump(raw string) []awgPeerSnapshot {
	result := []awgPeerSnapshot{}
	scanner := bufio.NewScanner(strings.NewReader(raw))
	first := true
	for scanner.Scan() {
		fields := strings.Split(strings.TrimSpace(scanner.Text()), "\t")
		if first {
			first = false
			continue
		}
		if len(fields) < 8 {
			continue
		}
		handshake, _ := strconv.ParseInt(fields[4], 10, 64)
		rx, _ := strconv.ParseInt(fields[5], 10, 64)
		tx, _ := strconv.ParseInt(fields[6], 10, 64)
		result = append(result, awgPeerSnapshot{PublicKey: fields[0], Endpoint: fields[2], Address: fields[3], Handshake: handshake, RX: rx, TX: tx})
	}
	return result
}

func endpointHost(endpoint string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(endpoint))
	if err == nil {
		return host
	}
	return strings.TrimSpace(endpoint)
}

func loadAWGUsageState(path string) awgUsageState {
	state := awgUsageState{
		Counters:     map[string]int64{},
		PeerCounters: map[string]directionalCounters{},
		Sessions:     map[string]wgSessionState{},
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(raw, &state)
	}
	if state.Counters == nil {
		state.Counters = map[string]int64{}
	}
	if state.PeerCounters == nil {
		state.PeerCounters = map[string]directionalCounters{}
	}
	if state.Sessions == nil {
		state.Sessions = map[string]wgSessionState{}
	}
	return state
}

func saveAWGUsageState(path string, state awgUsageState) {
	raw, err := json.Marshal(state)
	if err == nil {
		_ = writeFileAtomic(path, raw, 0o600)
	}
}

func resetAWGUsageCounters(path string) {
	if _, err := os.Stat(path); err != nil {
		return
	}
	state := loadAWGUsageState(path)
	if len(state.Counters) == 0 && len(state.PeerCounters) == 0 {
		return
	}
	state.Counters = map[string]int64{}
	state.PeerCounters = map[string]directionalCounters{}
	saveAWGUsageState(path, state)
}

func awgIfaceName(tag string) string { return wgIfaceName("awg:" + tag) }

func awgFingerprint(inbound extraRuntimeInbound) string {
	raw, _ := json.Marshal(struct {
		Tag        string
		Port       int
		TunnelPort int
		TunnelTag  string
		Settings   map[string]any
	}{inbound.Tag, inbound.Port, inbound.TunnelPort, inbound.TunnelTag, inbound.Settings})
	return string(raw)
}

func (m *extraVPNManager) syncAWGInPlace(inbound extraRuntimeInbound) bool {
	process, ok := m.awgProcesses[inbound.Tag]
	if !ok || !process.running() || m.awgFingerprints[inbound.Tag] != awgFingerprint(inbound) {
		return false
	}
	iface := awgIfaceName(inbound.Tag)
	if !wgLinkExists(context.Background(), iface) {
		return false
	}
	config, err := awgConfig(inbound)
	if err != nil {
		return false
	}
	awg := filepath.Join(m.baseDir, "bin", "awg")
	configPath := filepath.Join(m.baseDir, "amneziawg", safeName(inbound.Tag), "awg.conf")
	if writeFileAtomic(configPath, []byte(config), 0o600) != nil {
		return false
	}
	return exec.Command(awg, "syncconf", iface, configPath).Run() == nil
}
