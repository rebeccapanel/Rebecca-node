//go:build linux

package node

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const (
	dnsSSHGroup     = "rebecca-dns-ssh"
	dnsSSHConfig    = "/etc/ssh/sshd_config"
	dnsSSHBlockOpen = "# Rebecca DNS tunnel SSH users"
	dnsSSHBlockEnd  = "# End Rebecca DNS tunnel SSH users"
)

const dnsSSHBlock = dnsSSHBlockOpen + `
Match Group ` + dnsSSHGroup + ` Address 127.0.0.1,::1
    PasswordAuthentication yes
    AuthenticationMethods any
    AllowTcpForwarding yes
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    ForceCommand /bin/false
    ClientAliveInterval 30
    ClientAliveCountMax 10
` + dnsSSHBlockEnd + "\n"

func runCommand(stdin string, name string, args ...string) error {
	command := exec.Command(name, args...)
	if stdin != "" {
		command.Stdin = strings.NewReader(stdin)
	}
	if output, err := command.CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(string(output)))
	}
	return nil
}

func dnsSSHMembers() (map[string]bool, error) {
	members := map[string]bool{}
	body, err := os.ReadFile("/etc/group")
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(body), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) >= 4 && parts[0] == dnsSSHGroup {
			for _, name := range strings.Split(parts[3], ",") {
				if name != "" {
					members[name] = true
				}
			}
		}
	}
	return members, nil
}

func dnsSSHGroupExists() bool {
	return exec.Command("getent", "group", dnsSSHGroup).Run() == nil
}

func sshdBinary() (string, error) {
	for _, candidate := range []string{"sshd", "/usr/sbin/sshd", "/usr/local/sbin/sshd"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path, nil
		}
	}
	return "", errors.New("the OpenSSH server (sshd) is not installed on this node")
}

func sshdPort(sshd string) int {
	output, err := exec.Command(sshd, "-T").Output()
	if err != nil {
		return 22
	}
	for _, line := range strings.Split(string(output), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "port" {
			if port, err := strconv.Atoi(fields[1]); err == nil && port > 0 {
				return port
			}
		}
	}
	return 22
}

func withDNSSSHBlock(config string, enable bool) string {
	if start := strings.Index(config, dnsSSHBlockOpen); start >= 0 {
		end := strings.Index(config[start:], dnsSSHBlockEnd)
		if end >= 0 {
			tail := config[start+end+len(dnsSSHBlockEnd):]
			config = strings.TrimRight(config[:start], "\n") + "\n" + strings.TrimPrefix(tail, "\n")
		}
	}
	config = strings.TrimRight(config, "\n") + "\n"
	if enable {
		config += "\n" + dnsSSHBlock
	}
	return config
}

func syncDNSSSH(logins []dnsLogin) (int, error) {
	if len(logins) == 0 {
		return 0, removeDNSSSH()
	}
	sshd, err := sshdBinary()
	if err != nil {
		return 0, err
	}
	if !dnsSSHGroupExists() {
		if err := runCommand("", "groupadd", "--system", dnsSSHGroup); err != nil {
			return 0, err
		}
	}
	members, err := dnsSSHMembers()
	if err != nil {
		return 0, err
	}
	wanted := map[string]bool{}
	for _, login := range logins {
		wanted[login.User] = true
		if !members[login.User] {
			if exec.Command("id", "-u", login.User).Run() == nil {
				return 0, fmt.Errorf("the system user %q already exists and is not managed by Rebecca", login.User)
			}
			if err := runCommand("", "useradd", "--system", "--no-create-home", "--shell", "/bin/false", "--gid", dnsSSHGroup, login.User); err != nil {
				return 0, err
			}
		}
		if err := runCommand(login.User+":"+login.Password+"\n", "chpasswd"); err != nil {
			return 0, err
		}
	}
	for name := range members {
		if !wanted[name] {
			_ = exec.Command("pkill", "-KILL", "-u", name).Run()
			_ = runCommand("", "userdel", "-f", name)
		}
	}
	if err := applyDNSSSHConfig(sshd, true); err != nil {
		return 0, err
	}
	return sshdPort(sshd), nil
}

func removeDNSSSH() error {
	if dnsSSHGroupExists() {
		members, err := dnsSSHMembers()
		if err != nil {
			return err
		}
		for name := range members {
			_ = exec.Command("pkill", "-KILL", "-u", name).Run()
			_ = runCommand("", "userdel", "-f", name)
		}
		_ = runCommand("", "groupdel", dnsSSHGroup)
	}
	body, err := os.ReadFile(dnsSSHConfig)
	if err != nil || !bytes.Contains(body, []byte(dnsSSHBlockOpen)) {
		return nil
	}
	sshd, err := sshdBinary()
	if err != nil {
		return err
	}
	return applyDNSSSHConfig(sshd, false)
}

func applyDNSSSHConfig(sshd string, enable bool) error {
	previous, err := os.ReadFile(dnsSSHConfig)
	if err != nil {
		return err
	}
	updated := withDNSSSHBlock(string(previous), enable)
	if updated == string(previous) {
		return nil
	}
	info, err := os.Stat(dnsSSHConfig)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dnsSSHConfig, []byte(updated), info.Mode().Perm()); err != nil {
		return err
	}
	if err := runCommand("", sshd, "-t"); err != nil {
		_ = os.WriteFile(dnsSSHConfig, previous, info.Mode().Perm())
		return fmt.Errorf("the SSH server rejected the new settings, so they were reverted: %w", err)
	}
	if err := runCommand("", "systemctl", "reload", "ssh"); err != nil {
		if err2 := runCommand("", "systemctl", "reload", "sshd"); err2 != nil {
			_ = os.WriteFile(dnsSSHConfig, previous, info.Mode().Perm())
			return fmt.Errorf("reload the SSH server: %w", err2)
		}
	}
	return nil
}
