//go:build linux

package node

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type vayDNSRunner struct {
	protocol    string
	fingerprint string
	process     *masterDNSRunner
	front       *dnsFront
	proxy       *localSocks
}

func (r *vayDNSRunner) shutdown() {
	if r.front != nil {
		r.front.Close()
	}
	if r.process != nil {
		r.process.shutdown()
	}
	if r.proxy != nil {
		r.proxy.Close()
	}
}

func (m *externalProxyManager) applyDNSTunnelsLocked(masterDNS, vayDNS []extraRuntimeInbound) error {
	if len(masterDNS)+len(vayDNS) > 1 {
		return errors.New("only one DNS tunnel inbound is allowed per node")
	}
	if len(vayDNS) == 0 {
		m.stopVayDNSLocked()
		for _, protocol := range []string{vayDNSProtocol, dnsttProtocol} {
			if err := os.RemoveAll(filepath.Join(m.dir, protocol, "config")); err != nil {
				return err
			}
		}
	}
	if err := m.applyMasterDNSLocked(masterDNS); err != nil {
		return fmt.Errorf("MasterDNS: %w", err)
	}
	if len(vayDNS) == 1 {
		if err := m.applyVayDNSLocked(vayDNS[0]); err != nil {
			return fmt.Errorf("%s: %w", vayDNS[0].Protocol, err)
		}
	}
	return nil
}

func (m *externalProxyManager) applyVayDNSLocked(inbound extraRuntimeInbound) error {
	config, err := parseVayDNSInbound(inbound)
	if err != nil {
		return err
	}
	address, err := masterDNSListenAddress(config.listen)
	if err != nil {
		return err
	}
	encoded, err := json.Marshal([]any{config.protocol, address, config.privateKey, config.upstream, config.user, config.password, config.domains, config.flags, config.fallback, config.noTCP})
	if err != nil {
		return err
	}
	fingerprint := string(encoded)
	if m.vayDNS != nil && m.vayDNS.fingerprint == fingerprint {
		return nil
	}
	dir := filepath.Join(m.dir, config.protocol)
	var binary string
	if config.protocol == dnsttProtocol {
		binary, err = m.ensureDNSTTBinary(dir)
	} else {
		binary, err = ensureVayDNSBinary(dir)
	}
	if err != nil {
		return err
	}
	configDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return err
	}
	keyFile := filepath.Join(configDir, "server.key")
	m.stopVayDNSLocked()
	if err := writeFileAtomic(keyFile, []byte(config.privateKey+"\n"), 0o600); err != nil {
		return err
	}
	runner := &vayDNSRunner{protocol: config.protocol, fingerprint: fingerprint}
	started := false
	defer func() {
		if !started {
			runner.shutdown()
		}
	}()
	upstream := config.upstream
	if upstream == "" {
		if runner.proxy, err = startLocalSocks(config.user, config.password); err != nil {
			return err
		}
		upstream = runner.proxy.listener.Addr().String()
	}
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	backend := reserved.Addr().String()
	_ = reserved.Close()
	if runner.process, err = startDNSProcess(config.protocol, binary, configDir, filepath.Join(dir, "server.log"), config.args(backend, keyFile, upstream)...); err != nil {
		return err
	}
	public := net.JoinHostPort(address, "53")
	if runner.front, err = startDNSFront(public, config.domains, backend, dnsResolvedAddress, config.fallback, !config.noTCP); err != nil {
		return fmt.Errorf("port 53 on %s is not available: %w", address, err)
	}
	started = true
	m.vayDNS = runner
	return nil
}

func (m *externalProxyManager) stopVayDNSLocked() {
	if m.vayDNS != nil {
		m.vayDNS.shutdown()
		m.vayDNS = nil
	}
}

func ensureVayDNSBinary(dir string) (string, error) {
	asset, ok := vayDNSAssets[runtime.GOARCH]
	if !ok {
		return "", errors.New("VayDNS requires a Linux amd64 or arm64 node")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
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

func (m *externalProxyManager) ensureDNSTTBinary(dir string) (string, error) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return "", errors.New("dnstt requires a Linux amd64 or arm64 node")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	binary := filepath.Join(dir, "server-"+dnsttVersion)
	installer := &extraVPNManager{updateChannel: m.updateChannel}
	return binary, installer.installAsset("dnstt-server", binary, 1<<20, 50<<20)
}
