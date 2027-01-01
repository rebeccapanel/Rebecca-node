//go:build linux

package node

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

type dnsTunnel struct {
	plan                          dnsTunnelPlan
	address, backend, fingerprint string
	process                       *masterDNSRunner
	proxy                         *localSocks
}

func (t *dnsTunnel) shutdown() {
	if t.process != nil {
		t.process.shutdown()
	}
	if t.proxy != nil {
		t.proxy.Close()
	}
}

func (m *externalProxyManager) applyDNSTunnelsLocked(inbounds []extraRuntimeInbound) error {
	plans := make([]dnsTunnelPlan, 0, len(inbounds))
	addresses := make([]string, 0, len(inbounds))
	fingerprints := map[string]string{}
	seen := map[string]bool{}
	for _, inbound := range inbounds {
		plan, err := planDNSTunnel(inbound)
		if err != nil {
			return fmt.Errorf("%s %q: %w", inbound.Protocol, inbound.Tag, err)
		}
		address, err := masterDNSListenAddress(plan.listen)
		if err != nil {
			return err
		}
		if seen[plan.tag] {
			return fmt.Errorf("duplicate DNS tunnel tag %q", plan.tag)
		}
		seen[plan.tag] = true
		plans, addresses = append(plans, plan), append(addresses, address)
	}
	if err := checkDNSTunnelDomains(plans, addresses); err != nil {
		return err
	}
	var failures []error
	sshLogins := map[string]dnsLogin{}
	for _, plan := range plans {
		if plan.ssh {
			for _, login := range plan.logins {
				if known, exists := sshLogins[login.User]; exists && known.Password != login.Password {
					return fmt.Errorf("user %q has different passwords in different tunnels", login.User)
				}
				sshLogins[login.User] = login
			}
		}
	}
	union := make([]dnsLogin, 0, len(sshLogins))
	for _, login := range sshLogins {
		union = append(union, login)
	}
	slices.SortFunc(union, func(a, b dnsLogin) int { return strings.Compare(a.User, b.User) })
	sshPort, sshErr := syncDNSSSH(union)
	if sshErr != nil {
		failures = append(failures, fmt.Errorf("SSH users: %w", sshErr))
	}
	usable, usableAddresses := plans[:0:0], addresses[:0:0]
	for index, plan := range plans {
		if plan.ssh {
			if sshErr != nil {
				continue
			}
			plan.upstream = net.JoinHostPort("127.0.0.1", strconv.Itoa(sshPort))
		}
		fingerprint, err := plan.fingerprint(addresses[index])
		if err != nil {
			return err
		}
		fingerprints[plan.tag] = fingerprint
		usable, usableAddresses = append(usable, plan), append(usableAddresses, addresses[index])
	}
	plans, addresses = usable, usableAddresses
	binaries := map[string]string{}
	for _, plan := range plans {
		if current := m.tunnels[plan.tag]; current != nil && current.fingerprint == fingerprints[plan.tag] {
			continue
		}
		binary, err := m.ensureDNSTunnelBinary(plan.protocol)
		if err != nil {
			return fmt.Errorf("%s %q: %w", plan.protocol, plan.tag, err)
		}
		binaries[plan.tag] = binary
	}
	for tag, current := range m.tunnels {
		if fingerprints[tag] == current.fingerprint {
			continue
		}
		m.closeDNSFrontLocked(current.address)
		current.shutdown()
		delete(m.tunnels, tag)
	}
	for index, plan := range plans {
		if m.tunnels[plan.tag] != nil {
			continue
		}
		m.closeDNSFrontLocked(addresses[index])
		tunnel, err := m.startDNSTunnel(plan, addresses[index], binaries[plan.tag])
		if err != nil {
			failures = append(failures, fmt.Errorf("%s %q: %w", plan.protocol, plan.tag, err))
			continue
		}
		tunnel.fingerprint = fingerprints[plan.tag]
		m.tunnels[plan.tag] = tunnel
	}
	if err := m.startDNSFrontsLocked(); err != nil {
		failures = append(failures, err)
	}
	if err := m.cleanDNSTunnelFiles(plans); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

func (m *externalProxyManager) dnsTunnelDir(protocol, tag string) string {
	sum := sha256.Sum256([]byte(tag))
	return filepath.Join(m.dir, protocol, "tunnels", hex.EncodeToString(sum[:8]))
}

func (m *externalProxyManager) startDNSTunnel(plan dnsTunnelPlan, address, binary string) (*dnsTunnel, error) {
	dir := m.dnsTunnelDir(plan.protocol, plan.tag)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tunnel := &dnsTunnel{plan: plan, address: address}
	started := false
	defer func() {
		if !started {
			tunnel.shutdown()
		}
	}()
	upstream := plan.upstream
	var err error
	if plan.proxy {
		if tunnel.proxy, err = startLocalSocks(plan.logins); err != nil {
			return nil, err
		}
		upstream = tunnel.proxy.listener.Addr().String()
	}
	port, err := reserveLoopbackPort()
	if err != nil {
		return nil, err
	}
	files, args := plan.render(dir, port, upstream)
	for name, body := range files {
		if err := writeFileAtomic(filepath.Join(dir, name), body, 0o600); err != nil {
			return nil, err
		}
	}
	if tunnel.process, err = startDNSProcess(plan.protocol, binary, dir, filepath.Join(dir, "server.log"), plan.env, args...); err != nil {
		return nil, err
	}
	tunnel.backend = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	started = true
	return tunnel, nil
}

func reserveLoopbackPort() (int, error) {
	var failure error
	for range 20 {
		packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return 0, err
		}
		port := packets.LocalAddr().(*net.UDPAddr).Port
		listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		_ = packets.Close()
		if err != nil {
			failure = err
			continue
		}
		_ = listener.Close()
		return port, nil
	}
	return 0, failure
}

func (m *externalProxyManager) closeDNSFrontLocked(address string) {
	if front := m.fronts[address]; front != nil {
		front.Close()
		delete(m.fronts, address)
	}
}

func (m *externalProxyManager) startDNSFrontsLocked() error {
	tags := make([]string, 0, len(m.tunnels))
	for tag := range m.tunnels {
		tags = append(tags, tag)
	}
	slices.Sort(tags)
	routes := map[string][]dnsRoute{}
	fallbacks := map[string]string{}
	tcp := map[string]bool{}
	for _, tag := range tags {
		tunnel := m.tunnels[tag]
		for _, domain := range tunnel.plan.domains {
			routes[tunnel.address] = append(routes[tunnel.address], dnsRoute{domain: strings.TrimSuffix(domain, "."), backend: tunnel.backend, tcp: tunnel.plan.backendTCP, bridge: tunnel.plan.tcp, allow: dnsAccessFilter(filepath.Join(m.dir, "access"), tunnel.plan.access)})
		}
		if fallbacks[tunnel.address] == "" {
			fallbacks[tunnel.address] = tunnel.plan.fallback
		}
		tcp[tunnel.address] = tcp[tunnel.address] || tunnel.plan.tcp
	}
	var failures []error
	for address, table := range routes {
		if m.fronts[address] != nil {
			continue
		}
		front, err := startDNSFront(net.JoinHostPort(address, "53"), table, dnsResolvedAddress, fallbacks[address], tcp[address])
		if err != nil {
			failures = append(failures, fmt.Errorf("port 53 on %s is not available: %w", address, err))
			continue
		}
		m.fronts[address] = front
	}
	return errors.Join(failures...)
}

func (m *externalProxyManager) cleanDNSTunnelFiles(plans []dnsTunnelPlan) error {
	keep := map[string]bool{}
	for _, plan := range plans {
		keep[m.dnsTunnelDir(plan.protocol, plan.tag)] = true
	}
	var failures []error
	for _, protocol := range dnsTunnelProtocols {
		failures = append(failures, os.RemoveAll(filepath.Join(m.dir, protocol, "config")))
		entries, err := os.ReadDir(filepath.Join(m.dir, protocol, "tunnels"))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		failures = append(failures, err)
		for _, entry := range entries {
			if path := filepath.Join(m.dir, protocol, "tunnels", entry.Name()); !keep[path] {
				failures = append(failures, os.RemoveAll(path))
			}
		}
	}
	return errors.Join(failures...)
}

func (m *externalProxyManager) ensureDNSTunnelBinary(protocol string) (string, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return "", errors.New("DNS tunnels require a Linux amd64 or arm64 node")
	}
	dir := filepath.Join(m.dir, protocol)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	switch protocol {
	case masterDNSProtocol:
		return ensureArchivedBinary(dir, "MasterDNS", masterDNSVersion, "https://github.com/masterking32/MasterDnsVPN/releases/download/", "MasterDnsVPN_Server", masterDNSAssets[runtime.GOARCH])
	case cottenDNSProtocol:
		return ensureArchivedBinary(dir, "CottenDNS", cottenDNSVersion, "https://github.com/WhiteDNS/CottenDNS/releases/download/", "CottenDns_Server", cottenDNSAssets[runtime.GOARCH])
	case vayDNSProtocol:
		return ensureVayDNSBinary(dir)
	}
	versions := map[string]string{dnsttProtocol: dnsttVersion, slipstreamProtocol: slipstreamVersion, soarProtocol: soarVersion}
	binary := filepath.Join(dir, "server-"+versions[protocol])
	installer := &extraVPNManager{updateChannel: m.updateChannel}
	return binary, installer.installAsset(protocol+"-server", binary, 1<<20, 50<<20)
}

func ensureArchivedBinary(dir, label, version, base, prefix string, asset dnsAsset) (string, error) {
	binary := filepath.Join(dir, "server-"+version)
	if fileExists(binary) {
		return binary, nil
	}
	archive, err := download(base+version+"/"+asset.name, 10*time.Minute)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", label, err)
	}
	body, err := extractDNSBinary(archive, asset.sha256, prefix)
	if err != nil {
		return "", fmt.Errorf("%s: %w", label, err)
	}
	if err := writeFileAtomic(binary, body, 0o700); err != nil {
		return "", err
	}
	return binary, nil
}

func ensureVayDNSBinary(dir string) (string, error) {
	asset := vayDNSAssets[runtime.GOARCH]
	binary := filepath.Join(dir, "server-"+vayDNSVersion)
	if fileExists(binary) {
		return binary, nil
	}
	body, err := download("https://github.com/net2share/vaydns/releases/download/"+vayDNSVersion+"/"+asset.name, 10*time.Minute)
	if err != nil {
		return "", fmt.Errorf("download VayDNS: %w", err)
	}
	if sum := sha256.Sum256(body); !strings.EqualFold(hex.EncodeToString(sum[:]), asset.sha256) {
		return "", errors.New("VayDNS download checksum mismatch")
	}
	if err := writeFileAtomic(binary, body, 0o700); err != nil {
		return "", err
	}
	return binary, nil
}
