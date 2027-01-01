//go:build linux

package node

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

type masterDNSRunner struct {
	fingerprint string
	stop        chan struct{}
	done        chan struct{}
}

func (r *masterDNSRunner) shutdown() {
	close(r.stop)
	<-r.done
}

func (m *externalProxyManager) applyMasterDNSLocked(inbounds []extraRuntimeInbound) error {
	dir := filepath.Join(m.dir, masterDNSProtocol)
	if len(inbounds) == 0 {
		m.stopMasterDNSLocked()
		return os.RemoveAll(filepath.Join(dir, "config"))
	}
	if len(inbounds) > 1 {
		return errors.New("only one MasterDNS inbound is allowed per node")
	}
	config, err := parseMasterDNSInbound(inbounds[0])
	if err != nil {
		return err
	}
	address, err := masterDNSListenAddress(config.listen)
	if err != nil {
		return err
	}
	content := config.toml(address)
	fingerprint := content + config.key
	if m.masterDNS != nil && m.masterDNS.fingerprint == fingerprint {
		return nil
	}
	binary, err := ensureMasterDNSBinary(dir)
	if err != nil {
		return err
	}
	configDir := filepath.Join(dir, "config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return err
	}
	m.stopMasterDNSLocked()
	probe, err := net.ListenPacket("udp4", net.JoinHostPort(address, "53"))
	if err != nil {
		return fmt.Errorf("UDP port 53 on %s is not available: %w", address, err)
	}
	_ = probe.Close()
	if err := writeFileAtomic(filepath.Join(configDir, "server_config.toml"), []byte(content), 0o600); err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(configDir, "encrypt_key.txt"), []byte(config.key), 0o600); err != nil {
		return err
	}
	runner, err := startDNSProcess("MasterDNS", binary, configDir, filepath.Join(dir, "server.log"),
		"-config", filepath.Join(configDir, "server_config.toml"), "-nowait")
	if err != nil {
		return err
	}
	runner.fingerprint = fingerprint
	m.masterDNS = runner
	return nil
}

func (m *externalProxyManager) stopMasterDNSLocked() {
	if m.masterDNS != nil {
		m.masterDNS.shutdown()
		m.masterDNS = nil
	}
}

func ensureMasterDNSBinary(dir string) (string, error) {
	asset, ok := masterDNSAssets[runtime.GOARCH]
	if !ok {
		return "", errors.New("MasterDNS requires a Linux amd64 or arm64 node")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	binary := filepath.Join(dir, "server-"+masterDNSVersion)
	if fileExists(binary) {
		return binary, nil
	}
	archive, err := download("https://github.com/masterking32/MasterDnsVPN/releases/download/"+masterDNSVersion+"/"+asset.name, 10*time.Minute)
	if err != nil {
		return "", fmt.Errorf("download MasterDNS: %w", err)
	}
	body, err := extractMasterDNSBinary(archive, asset.sha256)
	if err != nil {
		return "", err
	}
	if err := writeFileAtomic(binary, body, 0o700); err != nil {
		return "", err
	}
	return binary, nil
}

func startDNSProcess(label, binary, dir, logPath string, args ...string) (*masterDNSRunner, error) {
	launch := func() (*exec.Cmd, chan error, error) {
		flags := os.O_CREATE | os.O_APPEND | os.O_WRONLY
		if info, err := os.Stat(logPath); err == nil && info.Size() > 10<<20 {
			flags = os.O_CREATE | os.O_TRUNC | os.O_WRONLY
		}
		logFile, err := os.OpenFile(logPath, flags, 0o600)
		if err != nil {
			return nil, nil, err
		}
		command := exec.Command(binary, args...)
		command.Dir = dir
		command.Stdout, command.Stderr = logFile, logFile
		command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
		if err := command.Start(); err != nil {
			_ = logFile.Close()
			return nil, nil, fmt.Errorf("start %s: %w", label, err)
		}
		exited := make(chan error, 1)
		go func() {
			err := command.Wait()
			_ = logFile.Close()
			exited <- err
		}()
		return command, exited, nil
	}
	command, exited, err := launch()
	if err != nil {
		return nil, err
	}
	select {
	case err := <-exited:
		return nil, fmt.Errorf("%s stopped right after start, see %s: %v", label, logPath, err)
	case <-time.After(time.Second):
	}
	runner := &masterDNSRunner{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(runner.done)
		for {
			select {
			case <-runner.stop:
				_ = command.Process.Kill()
				<-exited
				return
			case <-exited:
			}
			for {
				select {
				case <-runner.stop:
					return
				case <-time.After(5 * time.Second):
				}
				if command, exited, err = launch(); err == nil {
					break
				}
			}
		}
	}()
	return runner, nil
}
