package node

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rebeccapanel/rebecca-node/internal/xray"
)

type remoteAccessRuntime struct {
	GeneratedAt     string                       `json:"generated_at"`
	Target          string                       `json:"target,omitempty"`
	SessionCallback *vpnSessionCallback          `json:"session_callback,omitempty"`
	Inbounds        []remoteAccessRuntimeInbound `json:"inbounds"`
}

type remoteAccessRuntimeInbound struct {
	Tag        string                    `json:"tag"`
	TunnelTag  string                    `json:"tunnel_tag"`
	Port       int                       `json:"port"`
	TunnelPort int                       `json:"tunnel_port"`
	Settings   map[string]any            `json:"settings"`
	Users      []remoteAccessRuntimeUser `json:"users"`
}

type remoteAccessRuntimeUser struct {
	UserID      int64  `json:"user_id"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	IPv4Address string `json:"ipv4_address"`
	Status      string `json:"status"`
	UsedTraffic int64  `json:"used_traffic"`
	DataLimit   *int64 `json:"data_limit,omitempty"`
	Expire      *int64 `json:"expire,omitempty"`
	DeviceLimit int64  `json:"device_limit,omitempty"`
}

type remoteAccessManager struct {
	baseDir             string
	installMode         string
	mu                  sync.Mutex
	ikev2Pending        map[string]int64
	ikev2PendingInbound map[string]directionalCounters
	ikev2Active         bool
	ikev2PollStart      sync.Once
}

func (m *remoteAccessManager) startIKEv2Poller() {
	m.ikev2PollStart.Do(func() {
		go func() {
			for range time.Tick(2 * time.Second) {
				m.mu.Lock()
				if m.ikev2Active {
					stats := map[string]int64{}
					inboundTag, up, down := m.collectIKEv2Live(filepath.Join(m.baseDir, "ikev2"), stats)
					if m.ikev2Pending == nil {
						m.ikev2Pending = map[string]int64{}
					}
					for key, value := range stats {
						m.ikev2Pending[key] += value
					}
					if inboundTag != "" && (up > 0 || down > 0) {
						if m.ikev2PendingInbound == nil {
							m.ikev2PendingInbound = map[string]directionalCounters{}
						}
						cur := m.ikev2PendingInbound[inboundTag]
						cur.Up = addUsageCounter(cur.Up, up)
						cur.Down = addUsageCounter(cur.Down, down)
						m.ikev2PendingInbound[inboundTag] = cur
					}
				}
				m.mu.Unlock()
			}
		}()
	})
}

func (m *remoteAccessManager) sessionsPath() string {
	return filepath.Join(filepath.Dir(m.baseDir), "vpn-sessions.tsv")
}

func newRemoteAccessManager(dataDir, installMode string) *remoteAccessManager {
	return &remoteAccessManager{baseDir: filepath.Join(dataDir, "remote-access"), installMode: strings.ToLower(strings.TrimSpace(installMode))}
}

func (m *remoteAccessManager) ApplyIKEv2(config *remoteAccessRuntime) error {
	return m.apply("ikev2", config)
}

func (m *remoteAccessManager) ApplyAnyConnect(config *remoteAccessRuntime) error {
	return m.apply("anyconnect", config)
}

func (m *remoteAccessManager) apply(protocol string, config *remoteAccessRuntime) error {
	if m == nil || config == nil {
		return nil
	}
	if len(config.Inbounds) > 0 && m.installMode != "binary" {
		return fmt.Errorf("%s is supported only on binary Rebecca-node installs", protocol)
	}
	if protocol == "ikev2" && len(config.Inbounds) > 1 {
		return fmt.Errorf("only one IKEv2 inbound is supported per node because UDP 500/4500 are node-wide")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	dir := filepath.Join(m.baseDir, protocol)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileIfChanged(filepath.Join(dir, "runtime.json"), raw, 0o600); err != nil {
		return err
	}
	if len(config.Inbounds) == 0 {
		return m.stop(protocol)
	}
	if protocol == "ikev2" {
		m.ikev2Active = true
		m.startIKEv2Poller()
		return m.applyIKEv2(config.Inbounds[0], config.SessionCallback)
	}
	return m.applyAnyConnect(config.Inbounds, config.SessionCallback)
}

func (m *remoteAccessManager) applyIKEv2(inbound remoteAccessRuntimeInbound, callback *vpnSessionCallback) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if err := ensureIKEv2Prerequisites(); err != nil {
		return err
	}
	dir := filepath.Join(m.baseDir, "ikev2")
	if err := writeRemoteAccessFiles(dir, inbound, callback); err != nil {
		return err
	}
	allowCharonAppArmor(dir)
	poolConfigChanged, err := configureIKEv2Pool(dir, inbound.Users)
	if err != nil {
		return err
	}
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	caPath := filepath.Join(dir, "ca.crt")
	if err := writePEMSetting(certPath, inbound.Settings, "server_certificate"); err != nil {
		return err
	}
	if err := writePEMSetting(keyPath, inbound.Settings, "server_key"); err != nil {
		return err
	}
	if err := writePEMSetting(caPath, inbound.Settings, "ca_certificate"); err != nil {
		return err
	}
	updownPath := filepath.Join(dir, "updown.sh")
	if err := writeFileIfChanged(updownPath, []byte(ikev2UpdownScript(filepath.Join(dir, "users.tsv"), filepath.Join(dir, "usage.tsv"), filepath.Join(dir, "accounting.tsv"))), 0o755); err != nil {
		return err
	}
	_ = os.Chmod(updownPath, 0o755)
	if err := updateManagedBlock("/etc/ipsec.conf", "# BEGIN REBECCA IKEV2", "# END REBECCA IKEV2", ikev2IPSecConfig(inbound, certPath, caPath)+"  leftupdown="+updownPath+"\n"); err != nil {
		return err
	}
	if err := updateManagedBlock("/etc/ipsec.secrets", "# BEGIN REBECCA IKEV2", "# END REBECCA IKEV2", ikev2Secrets(inbound, keyPath)); err != nil {
		return err
	}
	if err := applyRemoteAccessNetworking("ikev2", "", inbound); err != nil {
		return err
	}
	if poolConfigChanged {
		if output, restartErr := exec.Command("ipsec", "restart").CombinedOutput(); restartErr != nil {
			return fmt.Errorf("restart IKEv2 after enabling static address pools: %v: %s", restartErr, strings.TrimSpace(string(output)))
		}
		return nil
	}
	if output, err := exec.Command("ipsec", "rereadsecrets").CombinedOutput(); err != nil {
		return fmt.Errorf("reload IKEv2 secrets: %v: %s", err, strings.TrimSpace(string(output)))
	}
	if output, err := exec.Command("ipsec", "reload").CombinedOutput(); err != nil {
		return fmt.Errorf("reload IKEv2 config: %v: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}

func (m *remoteAccessManager) applyAnyConnect(inbounds []remoteAccessRuntimeInbound, callback *vpnSessionCallback) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if err := ensureAnyConnectPrerequisites(); err != nil {
		return err
	}
	for i := range inbounds {
		left, err := netip.ParsePrefix(firstString(inbounds[i].Settings["ipv4_pool_cidr"]))
		if err != nil || !left.Addr().Is4() {
			return fmt.Errorf("AnyConnect inbound %s has an invalid IPv4 pool", inbounds[i].Tag)
		}
		for j := 0; j < i; j++ {
			right, _ := netip.ParsePrefix(firstString(inbounds[j].Settings["ipv4_pool_cidr"]))
			if left.Contains(right.Addr()) || right.Contains(left.Addr()) {
				return fmt.Errorf("AnyConnect inbounds %s and %s have overlapping IPv4 pools", inbounds[j].Tag, inbounds[i].Tag)
			}
		}
	}
	base := filepath.Join(m.baseDir, "anyconnect")
	desired := map[string]struct{}{}
	for _, inbound := range inbounds {
		name := safeName(inbound.Tag)
		desired[name] = struct{}{}
		dir := filepath.Join(base, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := writeRemoteAccessFiles(dir, inbound, callback); err != nil {
			return err
		}
		for path, key := range map[string]string{filepath.Join(dir, "server.crt"): "server_certificate", filepath.Join(dir, "server.key"): "server_key"} {
			if err := writePEMSetting(path, inbound.Settings, key); err != nil {
				return err
			}
		}
		if ca := firstString(inbound.Settings["ca_certificate"]); ca != "" {
			if err := writeFileIfChanged(filepath.Join(dir, "ca.crt"), []byte(ca+"\n"), 0o600); err != nil {
				return err
			}
		}
		if err := writeAnyConnectPAM(dir, name); err != nil {
			return err
		}
		if err := writeAnyConnectUserConfigs(dir, inbound.Users); err != nil {
			return err
		}
		conf := filepath.Join(dir, "ocserv.conf")
		oldConf, _ := os.ReadFile(conf)
		newConf := []byte(anyConnectConfig(inbound, dir, name))
		if err := writeFileIfChanged(conf, newConf, 0o600); err != nil {
			return err
		}
		if output, err := exec.Command("ocserv", "-t", "-c", conf).CombinedOutput(); err != nil {
			return fmt.Errorf("validate AnyConnect inbound %s: %v: %s", inbound.Tag, err, strings.TrimSpace(string(output)))
		}
		if err := applyRemoteAccessNetworking("anyconnect-"+name, anyConnectDevicePrefix(inbound.Port)+"*", inbound); err != nil {
			return err
		}
		if string(oldConf) != string(newConf) || !anyConnectRunning(dir) {
			if err := restartAnyConnect(name, conf, dir); err != nil {
				return err
			}
		}
		if err := terminateInvalidAnyConnectUsers(dir, inbound.Users); err != nil {
			return err
		}
	}
	if entries, err := os.ReadDir(base); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				if _, ok := desired[entry.Name()]; !ok {
					stopAnyConnect(entry.Name(), filepath.Join(base, entry.Name()))
				}
			}
		}
	}
	return nil
}

func writeRemoteAccessFiles(dir string, inbound remoteAccessRuntimeInbound, callback *vpnSessionCallback) error {
	if err := writeFileIfChanged(filepath.Join(dir, "users.tsv"), []byte(remoteAccessUsersTSV(inbound.Users)), 0o600); err != nil {
		return err
	}
	return writeVPNSessionCallback(vpnSessionCallbackPath(dir), callback)
}

func writePEMSetting(path string, settings map[string]any, key string) error {
	value := firstString(settings[key])
	if value == "" {
		return fmt.Errorf("%s is required", key)
	}
	return writeFileIfChanged(path, []byte(value+"\n"), 0o600)
}

func remoteAccessUsersTSV(users []remoteAccessRuntimeUser) string {
	var b strings.Builder
	for _, user := range users {
		limit, expire := "", ""
		if user.DataLimit != nil {
			limit = strconv.FormatInt(*user.DataLimit, 10)
		}
		if user.Expire != nil {
			expire = strconv.FormatInt(*user.Expire, 10)
		}
		line(&b, strings.Join([]string{strconv.FormatInt(user.UserID, 10), user.Username, user.Password, user.IPv4Address, strconv.FormatInt(user.UsedTraffic, 10), limit, user.Status, expire, strconv.FormatInt(user.DeviceLimit, 10)}, "\t"))
	}
	return b.String()
}

func ikev2IPSecConfig(inbound remoteAccessRuntimeInbound, certPath, caPath string) string {
	s := inbound.Settings
	auth := firstString(s["auth_mode"], "password")
	rightAuth, rightAuth2 := "eap-mschapv2", ""
	if auth == "certificate" {
		rightAuth = "pubkey"
	} else if auth == "password+certificate" {
		rightAuth, rightAuth2 = "pubkey", "eap-mschapv2"
	}
	var b strings.Builder
	line(&b, "conn rebecca-ikev2")
	line(&b, "  auto=add")
	line(&b, "  keyexchange=ikev2")
	line(&b, "  type=tunnel")
	line(&b, "  left=%any")
	line(&b, "  leftid="+firstString(s["server_identity"]))
	line(&b, "  leftcert="+certPath)
	line(&b, "  leftca="+caPath)
	leftSubnets := stringList(s["routes"])
	if boolValue(s["redirect_gateway"], true) || len(leftSubnets) == 0 {
		leftSubnets = []string{"0.0.0.0/0"}
	}
	line(&b, "  leftsubnet="+strings.Join(leftSubnets, ","))
	line(&b, "  leftsendcert="+map[bool]string{true: "always", false: "never"}[boolValue(s["send_cert"], true)])
	line(&b, "  right=%any")
	line(&b, "  rightauth="+rightAuth)
	if rightAuth2 != "" {
		line(&b, "  rightauth2="+rightAuth2)
	}
	if ikev2SQLPoolSupported() {
		line(&b, "  rightsourceip=%rebecca-ikev2")
	} else {
		line(&b, "  rightsourceip="+firstString(s["ipv4_pool_cidr"], "10.70.0.0/16"))
	}
	if dns := stringList(s["dns_servers"]); len(dns) > 0 {
		line(&b, "  rightdns="+strings.Join(dns, ","))
	}
	line(&b, "  eap_identity=%identity")
	line(&b, "  fragmentation="+firstString(s["fragmentation"], "yes"))
	line(&b, fmt.Sprintf("  mobike=%s", ipsecYesNo(boolValue(s["mobike"], true))))
	line(&b, fmt.Sprintf("  reauth=%s", ipsecYesNo(boolValue(s["reauth"], false))))
	line(&b, "  dpdaction=clear")
	line(&b, fmt.Sprintf("  dpddelay=%ds", boundedInt(s["dpd_delay"], 30, 0, 86400)))
	line(&b, fmt.Sprintf("  ikelifetime=%ds", boundedInt(s["ike_lifetime"], 10800, 60, 2592000)))
	line(&b, fmt.Sprintf("  lifetime=%ds", boundedInt(s["child_lifetime"], 3600, 60, 2592000)))
	line(&b, fmt.Sprintf("  rekeytime=%ds", boundedInt(s["rekey_time"], 3000, 0, 2592000)))
	line(&b, "  ike="+firstString(s["ike_proposals"]))
	line(&b, "  esp="+firstString(s["esp_proposals"]))
	return b.String()
}

func ikev2Secrets(inbound remoteAccessRuntimeInbound, keyPath string) string {
	var b strings.Builder
	line(&b, ": RSA "+keyPath)
	if firstString(inbound.Settings["auth_mode"], "password") != "certificate" {
		now := time.Now().Unix()
		for _, user := range inbound.Users {
			if user.Username != "" && user.Password != "" && remoteAccessRuntimeUserAvailable(user, now) {
				line(&b, fmt.Sprintf("%q : EAP %q", user.Username, user.Password))
			}
		}
	}
	return b.String()
}

func anyConnectConfig(inbound remoteAccessRuntimeInbound, dir, name string) string {
	s := inbound.Settings
	auth := firstString(s["auth_mode"], "password")
	var b strings.Builder
	if auth != "certificate" {
		line(&b, `auth = "pam"`)
	}
	if auth != "password" {
		line(&b, `auth = "certificate"`)
		line(&b, "ca-cert = "+filepath.Join(dir, "ca.crt"))
		line(&b, "cert-user-oid = "+firstString(s["cert_user_oid"], "2.5.4.3"))
	}
	if value := firstString(s["listen_host"]); value != "" {
		line(&b, "listen-host = "+value)
	}
	if value := firstString(s["udp_listen_host"]); value != "" && boolValue(s["udp_enabled"], true) {
		line(&b, "udp-listen-host = "+value)
	}
	if boolValue(s["listen_host_is_dyndns"], false) {
		line(&b, "listen-host-is-dyndns = true")
	}
	line(&b, "tcp-port = "+strconv.Itoa(inbound.Port))
	if boolValue(s["udp_enabled"], true) {
		line(&b, "udp-port = "+strconv.Itoa(boundedInt(s["udp_port"], inbound.Port, 1, 65535)))
	} else {
		line(&b, "udp-port = 0")
	}
	line(&b, "server-cert = "+filepath.Join(dir, "server.crt"))
	line(&b, "server-key = "+filepath.Join(dir, "server.key"))
	line(&b, "socket-file = "+filepath.Join(dir, "ocserv.sock"))
	line(&b, "pid-file = "+filepath.Join(dir, "ocserv.pid"))
	line(&b, "config-per-user = "+filepath.Join(dir, "users.d"))
	line(&b, "connect-script = "+filepath.Join(dir, "connect.sh"))
	line(&b, "disconnect-script = "+filepath.Join(dir, "disconnect.sh"))
	line(&b, "device = "+anyConnectDevicePrefix(inbound.Port))
	line(&b, "ipv4-network = "+firstString(s["ipv4_pool_cidr"], "10.71.0.0/16"))
	for _, dns := range stringList(s["dns_servers"]) {
		line(&b, "dns = "+dns)
	}
	for _, nbns := range stringList(s["nbns_servers"]) {
		line(&b, "nbns = "+nbns)
	}
	for _, domain := range stringList(s["split_dns"]) {
		line(&b, "split-dns = "+domain)
	}
	for _, route := range stringList(s["routes"]) {
		line(&b, "route = "+route)
	}
	for _, route := range stringList(s["no_routes"]) {
		line(&b, "no-route = "+route)
	}
	if boolValue(s["redirect_gateway"], true) && len(stringList(s["routes"])) == 0 {
		line(&b, "route = default")
	}
	for _, item := range []struct {
		key, directive     string
		fallback, min, max int
	}{
		{"max_clients", "max-clients", 1024, 1, 1000000},
		{"max_same_clients", "max-same-clients", 0, 0, 1000000},
		{"cookie_timeout", "cookie-timeout", 300, 0, 2592000},
		{"auth_timeout", "auth-timeout", 240, 1, 86400},
		{"min_reauth_time", "min-reauth-time", 300, 0, 2592000},
		{"idle_timeout", "idle-timeout", 1200, 0, 2592000},
		{"mobile_idle_timeout", "mobile-idle-timeout", 2400, 0, 2592000},
		{"session_timeout", "session-timeout", 0, 0, 2592000},
		{"keepalive", "keepalive", 300, 0, 2592000},
		{"dpd", "dpd", 60, 0, 2592000},
		{"mobile_dpd", "mobile-dpd", 300, 0, 2592000},
		{"max_ban_score", "max-ban-score", 80, 0, 1000000},
		{"ban_reset_time", "ban-reset-time", 1200, 0, 2592000},
		{"rekey_time", "rekey-time", 172800, 0, 2592000},
		{"switch_to_tcp_timeout", "switch-to-tcp-timeout", 25, 0, 86400},
		{"rate_limit_ms", "rate-limit-ms", 100, 0, 60000},
		{"mtu", "mtu", 1400, 576, 1500},
		{"no_compress_limit", "no-compress-limit", 256, 0, 65535},
	} {
		line(&b, fmt.Sprintf("%s = %d", item.directive, anyConnectInt(s, item.key, item.fallback, item.min, item.max)))
	}
	for _, item := range []struct {
		key, directive string
		fallback       bool
	}{
		{"compression", "compression", false},
		{"cisco_client_compat", "cisco-client-compat", true},
		{"deny_roaming", "deny-roaming", false},
		{"tunnel_all_dns", "tunnel-all-dns", true},
		{"restrict_user_to_routes", "restrict-user-to-routes", false},
	} {
		line(&b, fmt.Sprintf("%s = %s", item.directive, yesNo(boolValue(s[item.key], item.fallback))))
	}
	for _, item := range [][2]string{
		{"persistent_cookies", "persistent-cookies"},
		{"try_mtu_discovery", "try-mtu-discovery"},
		{"ping_leases", "ping-leases"},
		{"cisco_svc_client_compat", "cisco-svc-client-compat"},
		{"client_bypass_protocol", "client-bypass-protocol"},
		{"match_tls_dtls_ciphers", "match-tls-dtls-ciphers"},
	} {
		if boolValue(s[item[0]], false) {
			line(&b, item[1]+" = true")
		}
	}
	for _, item := range [][2]string{{"dtls_psk", "dtls-psk"}, {"dtls_legacy", "dtls-legacy"}} {
		if !boolValue(s[item[0]], true) {
			line(&b, item[1]+" = false")
		}
	}
	for _, item := range [][2]string{
		{"stats_report_time", "stats-report-time"}, {"rx_data_per_sec", "rx-data-per-sec"},
		{"tx_data_per_sec", "tx-data-per-sec"}, {"output_buffer", "output-buffer"},
		{"net_priority", "net-priority"},
	} {
		if value := intValue(s[item[0]]); value > 0 {
			line(&b, fmt.Sprintf("%s = %d", item[1], value))
		}
	}
	if value := firstString(s["banner"]); value != "" {
		line(&b, "banner = "+strconv.Quote(value))
	}
	if value := firstString(s["pre_login_banner"]); value != "" {
		line(&b, "pre-login-banner = "+strconv.Quote(value))
	}
	if value := firstString(s["default_domain"]); value != "" {
		line(&b, "default-domain = "+value)
	}
	if value := firstString(s["restrict_user_to_ports"]); value != "" {
		line(&b, "restrict-user-to-ports = "+strconv.Quote(value))
	}
	line(&b, "rekey-method = "+firstString(s["rekey_method"], "ssl"))
	line(&b, "tls-priorities = "+strconv.Quote(firstString(s["tls_priorities"], "NORMAL:%SERVER_PRECEDENCE:%COMPAT:-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1")))
	line(&b, "isolate-workers = "+yesNo(anyConnectWorkerIsolationSafe(commandOutput("ocserv", "--version"))))
	line(&b, "predictable-ips = true")
	line(&b, "use-occtl = true")
	line(&b, "occtl-socket-file = "+anyConnectOcctlSocket(dir))
	return b.String()
}

func anyConnectInt(settings map[string]any, key string, fallback, min, max int) int {
	value, ok := settings[key]
	if !ok || firstString(value) == "" {
		return fallback
	}
	return boundedInt(value, fallback, min, max)
}

func anyConnectWorkerIsolationSafe(version string) bool {
	return !strings.HasPrefix(strings.TrimSpace(version), "ocserv 1.1.")
}

func anyConnectDevicePrefix(port int) string {
	return "rac" + strconv.Itoa(port)
}

func writeAnyConnectPAM(dir, name string) error {
	base := filepath.Dir(dir)
	script := filepath.Join(base, "auth.sh")
	usersPath := filepath.Join(dir, "users.tsv")
	if err := writeFileIfChanged(script, []byte(anyConnectAuthScript(base)), 0o700); err != nil {
		return err
	}
	if err := writeFileIfChanged(filepath.Join(dir, "connect.sh"), []byte(anyConnectConnectScript(usersPath)), 0o700); err != nil {
		return err
	}
	if err := writeFileIfChanged(filepath.Join(dir, "disconnect.sh"), []byte(anyConnectDisconnectScript(usersPath, filepath.Join(dir, "usage.tsv"), filepath.Join(dir, "accounting.tsv"))), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile("/etc/pam.d/ocserv", []byte("auth required pam_exec.so expose_authtok quiet "+script+"\naccount required pam_permit.so\n"), 0o600); err != nil {
		return err
	}
	_ = os.Remove("/etc/pam.d/rebecca-ocserv-" + name)
	return nil
}

func anyConnectAuthScript(base string) string {
	return fmt.Sprintf(`#!/bin/sh
IFS= read -r password
now=$(date +%%s)
for users in %q/*/users.tsv; do
  [ -f "$users" ] || continue
  if awk -F '\t' -v u="$PAM_USER" -v p="$password" -v now="$now" '
    $2 == u && $3 == p && ($7 == "" || $7 == "active" || $7 == "on_hold") {
      if ($6 != "" && $5 >= $6) exit 2
      if ($8 != "" && now >= $8) exit 3
      found=1
      exit 0
    }
    END { exit found ? 0 : 1 }
  ' "$users"; then
    exit 0
  fi
done
exit 1
`, base)
}

func anyConnectConnectScript(usersPath string) string {
	return fmt.Sprintf(`#!/bin/sh
now=$(date +%%s)
awk -F '\t' -v u="$USERNAME" -v now="$now" '
  $2 == u && ($7 == "" || $7 == "active" || $7 == "on_hold") {
    if ($6 != "" && $5 >= $6) exit 2
    if ($8 != "" && now >= $8) exit 3
    found=1
    exit 0
  }
  END { exit found ? 0 : 1 }
' %q
`, usersPath)
}

func anyConnectDisconnectScript(usersPath string, usagePath string, accountingPath string) string {
	return fmt.Sprintf(`#!/bin/sh
USERS=%q
USAGE=%q
ACCOUNTING=%q
[ -n "$ID" ] && [ -n "$USERNAME" ] || exit 0
uid=$(awk -F '\t' -v u="$USERNAME" '$2 == u { print $1; exit }' "$USERS")
[ -n "$uid" ] || exit 0
total=$(( ${STATS_BYTES_IN:-0} + ${STATS_BYTES_OUT:-0} ))
touch "$ACCOUNTING"
(
  flock -x 9 || exit 0
  previous=$(awk -F '\t' -v sid="$ID" '$1 == sid { print $3; found=1; exit } END { if (!found) print 0 }' "$ACCOUNTING")
  case "$previous" in ''|*[!0-9]*) previous=0 ;; esac
  delta=$((total - previous))
  if [ "$delta" -gt 0 ]; then
    printf '%%s\t%%s\n' "$uid" "$delta" >> "$USAGE"
  fi
  tmp="${ACCOUNTING}.$$"
  awk -F '\t' -v OFS='\t' -v sid="$ID" -v total="$total" '$1 == sid { $3 = total } { print }' "$ACCOUNTING" > "$tmp"
  mv "$tmp" "$ACCOUNTING"
  chmod 600 "$ACCOUNTING"
) 9>"${ACCOUNTING}.lock"
exit 0
`, usersPath, usagePath, accountingPath)
}

func writeAnyConnectUserConfigs(dir string, users []remoteAccessRuntimeUser) error {
	usersDir := filepath.Join(dir, "users.d")
	if err := os.MkdirAll(usersDir, 0o700); err != nil {
		return err
	}
	desired := map[string]struct{}{}
	for _, user := range users {
		name := safeName(user.Username)
		desired[name] = struct{}{}
		if err := writeFileIfChanged(filepath.Join(usersDir, name), []byte("explicit-ipv4 = "+user.IPv4Address+"\n"), 0o600); err != nil {
			return err
		}
	}
	if entries, err := os.ReadDir(usersDir); err == nil {
		for _, entry := range entries {
			if _, ok := desired[entry.Name()]; !ok {
				_ = os.Remove(filepath.Join(usersDir, entry.Name()))
			}
		}
	}
	return nil
}

func applyRemoteAccessNetworking(name, iface string, inbound remoteAccessRuntimeInbound) error {
	pool := firstString(inbound.Settings["ipv4_pool_cidr"])
	if inbound.TunnelPort > 0 && boolValue(inbound.Settings["tproxy_enabled"], true) {
		enableVPNTProxyHostNetworking(pool)
		table := "rebecca_" + safeName(name)
		match := "ip saddr " + pool
		if iface != "" {
			match = `iifname "` + iface + `"`
		}
		rules := remoteAccessTProxyScript(table, match, pool, inbound.TunnelPort)
		_ = exec.Command("nft", "delete", "table", "inet", table).Run()
		cmd := exec.Command("nft", "-f", "-")
		cmd.Stdin = strings.NewReader(rules)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("apply %s nftables: %v: %s", name, err, strings.TrimSpace(string(output)))
		}
		if err := applyTProxyRouting(); err != nil {
			return err
		}
		return vpnRemoveDirectNAT(name)
	}
	return vpnApplyDirectNAT(name, iface, pool)
}

func remoteAccessTProxyScript(table, match, pool string, tunnelPort int) string {
	return fmt.Sprintf(`table inet %s {
  chain prerouting {
    type filter hook prerouting priority mangle; policy accept;
    %s meta mark != 0xff meta l4proto { tcp, udp } tproxy ip to 127.0.0.1:%d meta mark set 1 accept
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr %s meta l4proto icmp masquerade
  }
}
`, table, match, tunnelPort, pool)
}

func (m *remoteAccessManager) stop(protocol string) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if protocol == "ikev2" {
		m.ikev2Active = false
		_ = updateManagedBlock("/etc/ipsec.conf", "# BEGIN REBECCA IKEV2", "# END REBECCA IKEV2", "")
		_ = updateManagedBlock("/etc/ipsec.secrets", "# BEGIN REBECCA IKEV2", "# END REBECCA IKEV2", "")
		_ = runOptional("ipsec", "reload")
		return nil
	}
	base := filepath.Join(m.baseDir, "anyconnect")
	entries, _ := os.ReadDir(base)
	for _, entry := range entries {
		if entry.IsDir() {
			stopAnyConnect(entry.Name(), filepath.Join(base, entry.Name()))
		}
	}
	return nil
}

func ensureIKEv2Prerequisites() error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if strings.Contains(strings.ToLower(commandOutput("ipsec", "--version")), "strongswan") && commandExists("swanctl") && commandExists("sqlite3") && ikev2MSCHAPv2PluginInstalled() {
		return nil
	}
	if os.Geteuid() != 0 || !commandExists("apt-get") {
		return fmt.Errorf("IKEv2 requires strongSwan and automatic migration is supported on apt-based binary nodes")
	}
	_ = runInstallCommand([]string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", "remove", "-y", "libreswan")
	if err := runInstallCommand([]string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", "update"); err != nil {
		return err
	}
	return runInstallCommand([]string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", "install", "-y", "--no-install-recommends", "strongswan", "strongswan-starter", "strongswan-swanctl", "libcharon-extra-plugins", "libcharon-extauth-plugins", "libstrongswan-extra-plugins", "libstrongswan-standard-plugins", "sqlite3", "nftables", "iptables")
}

func ikev2MSCHAPv2PluginInstalled() bool {
	matches, _ := filepath.Glob("/usr/lib/ipsec/plugins/libstrongswan-eap-mschapv2.so")
	if len(matches) > 0 {
		return true
	}
	matches, _ = filepath.Glob("/usr/lib/*/ipsec/plugins/libstrongswan-eap-mschapv2.so")
	return len(matches) > 0
}

func ikev2SQLPoolSupported() bool {
	for _, plugin := range []string{"libstrongswan-sqlite.so", "libstrongswan-attr-sql.so"} {
		direct, _ := filepath.Glob("/usr/lib/ipsec/plugins/" + plugin)
		arch, _ := filepath.Glob("/usr/lib/*/ipsec/plugins/" + plugin)
		if len(direct)+len(arch) == 0 {
			return false
		}
	}
	return true
}

func configureIKEv2Pool(dir string, users []remoteAccessRuntimeUser) (bool, error) {
	if !ikev2SQLPoolSupported() {
		return false, nil
	}
	database := filepath.Join(dir, "leases.db")
	config := fmt.Sprintf("charon {\n  plugins {\n    attr-sql {\n      database = sqlite://%s\n      lease_history = yes\n    }\n  }\n}\npool {\n  database = sqlite://%s\n  load = sqlite\n}\n", database, database)
	before, _ := os.ReadFile("/etc/strongswan.conf")
	if err := updateManagedBlock("/etc/strongswan.conf", "# BEGIN REBECCA IKEV2 POOL", "# END REBECCA IKEV2 POOL", config); err != nil {
		return false, err
	}
	after, _ := os.ReadFile("/etc/strongswan.conf")
	configChanged := string(before) != string(after)
	databaseCreated := false
	if _, err := os.Stat(database); os.IsNotExist(err) {
		databaseCreated = true
		schema := ""
		for _, candidate := range []string{"/usr/share/strongswan/templates/database/sqlite.sql", "/usr/share/strongswan/templates/database/sqlite.sql.gz", "/usr/share/doc/strongswan/examples/sqlite.sql"} {
			if _, statErr := os.Stat(candidate); statErr == nil {
				schema = candidate
				break
			}
		}
		raw := []byte(ikev2PoolSchema)
		if schema != "" && !strings.HasSuffix(schema, ".gz") {
			packaged, readErr := os.ReadFile(schema)
			if readErr != nil {
				return false, readErr
			}
			raw = packaged
		}
		cmd := exec.Command("sqlite3", database)
		cmd.Stdin = strings.NewReader(string(raw))
		if output, runErr := cmd.CombinedOutput(); runErr != nil {
			return false, fmt.Errorf("initialize IKEv2 address pool: %v: %s", runErr, strings.TrimSpace(string(output)))
		}
		_ = os.Chmod(database, 0o600)
	}
	var leases strings.Builder
	for _, user := range users {
		if user.Username != "" && user.IPv4Address != "" && !strings.ContainsAny(user.Username, "\r\n=") {
			line(&leases, user.IPv4Address+"="+user.Username)
		}
	}
	addresses := filepath.Join(dir, "addresses.txt")
	old, _ := os.ReadFile(addresses)
	if !databaseCreated && string(old) == leases.String() {
		return configChanged, nil
	}
	pending := addresses + ".pending"
	if err := os.WriteFile(pending, []byte(leases.String()), 0o600); err != nil {
		return false, err
	}
	args := []string{"pool", "--replace", "rebecca-ikev2", "--addresses", pending, "--timeout", "0"}
	if output, err := exec.Command("ipsec", args...).CombinedOutput(); err != nil {
		if strings.Contains(string(output), "unknown command") {
			if sqlErr := writeIKEv2PoolSQL(database, leases.String()); sqlErr != nil {
				return false, fmt.Errorf("configure IKEv2 address pool: %w", sqlErr)
			}
		} else {
			args[1] = "--add"
			if retry, retryErr := exec.Command("ipsec", args...).CombinedOutput(); retryErr != nil {
				return false, fmt.Errorf("configure IKEv2 address pool: %v: %s; add: %v: %s", err, strings.TrimSpace(string(output)), retryErr, strings.TrimSpace(string(retry)))
			}
		}
	}
	_ = os.Remove(pending)
	if err := writeFileIfChanged(addresses, []byte(leases.String()), 0o600); err != nil {
		return false, err
	}
	return configChanged, nil
}

func ensureAnyConnectPrerequisites() error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if commandExists("ocserv") {
		_ = exec.Command("systemctl", "disable", "--now", "ocserv.service").Run()
		return nil
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("AnyConnect prerequisites are missing and automatic install requires root")
	}
	var err error
	switch {
	case commandExists("apt-get"):
		if err = runInstallCommand([]string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", "update"); err == nil {
			err = runInstallCommand([]string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", "install", "-y", "--no-install-recommends", "ocserv", "libpam-modules", "nftables", "iptables")
		}
	case commandExists("dnf"):
		err = runInstallCommand(nil, "dnf", "install", "-y", "ocserv", "nftables", "iptables")
	case commandExists("yum"):
		err = runInstallCommand(nil, "yum", "install", "-y", "ocserv", "nftables", "iptables")
	default:
		return fmt.Errorf("AnyConnect prerequisites are missing and no supported package manager was found")
	}
	if err == nil {
		_ = exec.Command("systemctl", "disable", "--now", "ocserv.service").Run()
	}
	return err
}

func restartAnyConnect(name, conf, dir string) error {
	stopAnyConnect(name, dir)
	cmd := exec.Command("ocserv", "--foreground", "-c", conf)
	logPath := filepath.Join(dir, "ocserv.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return err
	}
	_ = logFile.Close()
	go func() { _ = cmd.Wait() }()
	for range 20 {
		if anyConnectRunning(dir) {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("AnyConnect inbound %s exited before becoming ready; see %s", name, logPath)
}

func anyConnectRunning(dir string) bool {
	raw, err := os.ReadFile(filepath.Join(dir, "ocserv.pid"))
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	return err == nil && pid > 1 && processAlive(pid)
}

func processAlive(pid int) bool {
	if raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat")); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 2 && fields[2] == "Z" {
			return false
		}
	}
	return exec.Command("kill", "-0", strconv.Itoa(pid)).Run() == nil
}

func terminateInvalidAnyConnectUsers(dir string, users []remoteAccessRuntimeUser) error {
	allowed := make(map[string]struct{}, len(users))
	now := time.Now().Unix()
	for _, user := range users {
		if remoteAccessRuntimeUserAvailable(user, now) {
			allowed[user.Username] = struct{}{}
		}
	}
	output, err := exec.Command("occtl", "--json", "--socket-file", anyConnectOcctlSocket(dir), "show", "users").Output()
	if err != nil {
		return nil
	}
	var sessions []map[string]any
	if json.Unmarshal(output, &sessions) != nil {
		return nil
	}
	for _, session := range sessions {
		username := firstString(session["Username"], session["username"])
		if username == "" {
			continue
		}
		if _, ok := allowed[username]; ok {
			continue
		}
		_ = exec.Command("occtl", "--socket-file", anyConnectOcctlSocket(dir), "terminate", "user", username).Run()
	}
	return nil
}

func disconnectAnyConnectSession(dir string, session map[string]any) {
	socketArgs := []string{"--socket-file", anyConnectOcctlSocket(dir)}
	if id := firstString(session["ID"]); id != "" {
		if exec.Command("occtl", append(socketArgs, "disconnect", "id", id)...).Run() == nil {
			return
		}
	}
	if username := firstString(session["Username"], session["username"]); username != "" {
		_ = exec.Command("occtl", append(socketArgs, "terminate", "user", username)...).Run()
	}
}

func stopAnyConnect(name, dir string) {
	pidPath := filepath.Join(dir, "ocserv.pid")
	if raw, err := os.ReadFile(pidPath); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 1 {
			_ = exec.Command("kill", strconv.Itoa(pid)).Run()
			for range 40 {
				if !processAlive(pid) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if processAlive(pid) {
				_ = exec.Command("kill", "-KILL", strconv.Itoa(pid)).Run()
			}
		}
	}
	_ = os.Remove(pidPath)
	_ = exec.Command("nft", "delete", "table", "inet", "rebecca_anyconnect_"+safeName(name)).Run()
	_ = vpnRemoveDirectNAT("anyconnect-" + name)
}

func yesNo(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func (m *remoteAccessManager) CollectUsage(protocol string) []xray.UserStat {
	users, _ := m.CollectUsageWithInbounds(protocol)
	return users
}

func (m *remoteAccessManager) CollectUsageWithInbounds(protocol string) ([]xray.UserStat, []xray.InboundStat) {
	if m == nil {
		return nil, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	totals := map[userUsageKey]int64{}
	inboundTotals := map[string]xray.InboundStat{}
	base := filepath.Join(m.baseDir, protocol)
	entries := []string{base}
	if protocol == "anyconnect" {
		entries = nil
		if dirs, err := os.ReadDir(base); err == nil {
			for _, dir := range dirs {
				if dir.IsDir() {
					entries = append(entries, filepath.Join(base, dir.Name()))
				}
			}
		}
	}
	runtimeConfig := m.runtimeConfig(protocol)
	for _, dir := range entries {
		var matched remoteAccessRuntimeInbound
		hasInbound := false
		if runtimeConfig != nil {
			for _, inbound := range runtimeConfig.Inbounds {
				if protocol != "anyconnect" || safeName(inbound.Tag) == filepath.Base(dir) {
					matched = inbound
					hasInbound = true
					break
				}
			}
		}
		inboundTag := matched.Tag
		stats := map[string]int64{}
		var inboundUp, inboundDown int64
		if protocol == "anyconnect" {
			inboundUp, inboundDown = m.collectAnyConnectLive(dir, stats)
		} else if protocol == "ikev2" {
			liveTag, liveUp, liveDown := m.collectIKEv2Live(dir, stats)
			if liveTag != "" && (liveUp > 0 || liveDown > 0) {
				addInboundUsage(inboundTotals, liveTag, liveUp, liveDown)
			}
			for tag, pending := range m.ikev2PendingInbound {
				addInboundUsage(inboundTotals, tag, pending.Up, pending.Down)
			}
			m.ikev2PendingInbound = nil
			for key, value := range m.ikev2Pending {
				stats[key] += value
			}
			m.ikev2Pending = nil
		}
		file, err := os.Open(filepath.Join(dir, "usage.tsv"))
		if err == nil {
			scanner := bufio.NewScanner(file)
			for scanner.Scan() {
				parts := strings.Split(scanner.Text(), "\t")
				if len(parts) >= 2 {
					value, _ := strconv.ParseInt(parts[1], 10, 64)
					stats[protocol+":"+parts[0]] += value
				}
			}
			_ = file.Close()
			_ = os.WriteFile(filepath.Join(dir, "usage.tsv"), nil, 0o600)
		}
		for uid, value := range stats {
			addUserUsage(totals, uid, inboundTag, value)
		}
		if protocol == "anyconnect" && hasInbound && !vpnInboundUsesTProxy(matched.TunnelPort, matched.Settings) {
			addInboundUsage(inboundTotals, inboundTag, inboundUp, inboundDown)
		}
	}
	return userUsageStats(totals), inboundUsageStats(inboundTotals)
}

type ikev2Child struct {
	ID       string
	Bytes    int64
	InBytes  int64
	OutBytes int64
}

type ikev2Session struct {
	ID, Username, ClientIP, AssignedIP string
	Bytes                              int64
	Children                           []ikev2Child
}

var (
	ikev2SAStartRx   = regexp.MustCompile(`(?:^|[\s{])[^\s{}]+\s+\{uniqueid=([0-9]+)\s+version=`)
	ikev2RemoteIDRx  = regexp.MustCompile(`remote-id=([^\s}]+)`)
	ikev2RemoteIPRx  = regexp.MustCompile(`remote-host=([^\s}]+)`)
	ikev2BytesInRx   = regexp.MustCompile(`bytes-in=([0-9]+)`)
	ikev2BytesOutRx  = regexp.MustCompile(`bytes-out=([0-9]+)`)
	ikev2RemoteTSRx  = regexp.MustCompile(`remote-ts=\[([0-9a-fA-F:.]+)/[0-9]+\]`)
	ikev2RemoteVIPRx = regexp.MustCompile(`remote-vips=\[([0-9a-fA-F:.]+)`)
	ikev2ChildRx     = regexp.MustCompile(`\{name=[^\s{}]+\s+uniqueid=([0-9]+)`)
)

func parseIKEv2SAs(raw string) []ikev2Session {
	starts := ikev2SAStartRx.FindAllStringSubmatchIndex(raw, -1)
	result := make([]ikev2Session, 0, len(starts))
	for i, loc := range starts {
		end := len(raw)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		chunk := raw[loc[0]:end]
		session := ikev2Session{ID: raw[loc[2]:loc[3]]}
		if match := ikev2RemoteIDRx.FindStringSubmatch(chunk); match != nil {
			session.Username = strings.Trim(match[1], "'\"")
		}
		if match := ikev2RemoteIPRx.FindStringSubmatch(chunk); match != nil {
			session.ClientIP = match[1]
		}
		if match := ikev2RemoteTSRx.FindStringSubmatch(chunk); match != nil {
			session.AssignedIP = match[1]
		} else if match := ikev2RemoteVIPRx.FindStringSubmatch(chunk); match != nil {
			session.AssignedIP = match[1]
		}
		childStarts := ikev2ChildRx.FindAllStringSubmatchIndex(chunk, -1)
		for j, childLoc := range childStarts {
			childEnd := len(chunk)
			if j+1 < len(childStarts) {
				childEnd = childStarts[j+1][0]
			}
			childChunk := chunk[childLoc[0]:childEnd]
			child := ikev2Child{ID: chunk[childLoc[2]:childLoc[3]]}
			if match := ikev2BytesInRx.FindStringSubmatch(childChunk); match != nil {
				value, _ := strconv.ParseInt(match[1], 10, 64)
				child.InBytes += value
				child.Bytes += value
			}
			if match := ikev2BytesOutRx.FindStringSubmatch(childChunk); match != nil {
				value, _ := strconv.ParseInt(match[1], 10, 64)
				child.OutBytes += value
				child.Bytes += value
			}
			session.Children = append(session.Children, child)
			session.Bytes += child.Bytes
		}
		if len(childStarts) == 0 {
			child := ikev2Child{ID: "0"}
			if match := ikev2BytesInRx.FindStringSubmatch(chunk); match != nil {
				value, _ := strconv.ParseInt(match[1], 10, 64)
				child.InBytes += value
				child.Bytes += value
			}
			if match := ikev2BytesOutRx.FindStringSubmatch(chunk); match != nil {
				value, _ := strconv.ParseInt(match[1], 10, 64)
				child.OutBytes += value
				child.Bytes += value
			}
			session.Children = append(session.Children, child)
			session.Bytes += child.Bytes
		}
		if session.Username != "" {
			result = append(result, session)
		}
	}
	return result
}

func (m *remoteAccessManager) collectIKEv2Live(dir string, stats map[string]int64) (string, int64, int64) {
	users := readRemoteAccessUsers(filepath.Join(dir, "users.tsv"))
	if users == nil || !commandExists("swanctl") {
		return "", 0, 0
	}
	output, err := exec.Command("swanctl", "--list-sas", "--ike", "rebecca-ikev2", "--raw", "--noblock").Output()
	if err != nil {
		return "", 0, 0
	}
	accountingPath := filepath.Join(dir, "accounting.tsv")
	records := readOVAccounting(accountingPath)
	active := map[string]struct{}{}
	runtimeConfig := m.runtimeConfig("ikev2")
	callback, inboundTag, accounting := (*vpnSessionCallback)(nil), "ikev2", true
	emitInbound := false
	if runtimeConfig != nil {
		callback = runtimeConfig.SessionCallback
		if len(runtimeConfig.Inbounds) > 0 {
			inbound := runtimeConfig.Inbounds[0]
			inboundTag = inbound.Tag
			accounting = boolValue(inbound.Settings["accounting_enabled"], true)
			emitInbound = !vpnInboundUsesTProxy(inbound.TunnelPort, inbound.Settings)
		}
	}
	now := time.Now().Unix()
	var inboundUp, inboundDown int64
	for _, session := range parseIKEv2SAs(string(output)) {
		user, ok := users[session.Username]
		if !ok {
			_ = exec.Command("swanctl", "--terminate", "--ike-id", session.ID).Run()
			continue
		}
		record, existed := records[session.ID]
		if record.UserID == "" {
			record.UserID, record.Base = strconv.FormatInt(user.UserID, 10), user.Used
		}
		var counted int64
		for _, child := range session.Children {
			childKey := "c:" + session.ID + ":" + child.ID
			childRecord, childExisted := records[childKey]
			upDelta, downDelta, nextChild := advanceMonotonicAccountingRecord(childRecord, childExisted, child.InBytes, child.OutBytes)
			if delta := addUsageCounter(upDelta, downDelta); delta > 0 {
				counted = addUsageCounter(counted, delta)
				if accounting && emitInbound {
					inboundUp = addUsageCounter(inboundUp, upDelta)
					inboundDown = addUsageCounter(inboundDown, downDelta)
				}
			}
			nextChild.UserID, nextChild.Base = record.UserID, record.Base
			records[childKey], active[childKey] = nextChild, struct{}{}
		}
		if accounting && counted > 0 {
			stats["ikev2:"+record.UserID] += counted
		}
		record.Total += counted
		records[session.ID], active[session.ID] = record, struct{}{}
		if !remoteAccessSnapshotAvailable(user, now) {
			_ = exec.Command("swanctl", "--terminate", "--ike-id", session.ID).Run()
			continue
		}
		if !existed {
			event := vpnSessionEvent{UserID: user.UserID, Protocol: "ikev2", InboundTag: inboundTag, SessionID: session.ID, AssignedIP: session.AssignedIP, ClientIP: session.ClientIP, Event: "start"}
			if !vpnAdmitGoSession(m.sessionsPath(), callback, event, user.DeviceLimit) {
				_ = exec.Command("swanctl", "--terminate", "--ike-id", session.ID).Run()
				continue
			}
		}
		if user.Limit > 0 && record.Base+record.Total >= user.Limit {
			_ = exec.Command("swanctl", "--terminate", "--ike-id", session.ID).Run()
		}
	}
	for sessionID, record := range records {
		if _, ok := active[sessionID]; ok {
			continue
		}
		if !strings.HasPrefix(sessionID, "c:") {
			uid, _ := strconv.ParseInt(record.UserID, 10, 64)
			vpnReleaseGoSession(m.sessionsPath(), callback, vpnSessionEvent{UserID: uid, Protocol: "ikev2", InboundTag: inboundTag, SessionID: sessionID, Event: "stop"})
		}
		delete(records, sessionID)
	}
	writeOVAccounting(accountingPath, records)
	if !emitInbound {
		return "", 0, 0
	}
	return inboundTag, inboundUp, inboundDown
}

func (m *remoteAccessManager) runtimeConfig(protocol string) *remoteAccessRuntime {
	var runtimeConfig remoteAccessRuntime
	raw, err := os.ReadFile(filepath.Join(m.baseDir, protocol, "runtime.json"))
	if err != nil || json.Unmarshal(raw, &runtimeConfig) != nil {
		return nil
	}
	return &runtimeConfig
}

type remoteAccessUserSnapshot struct {
	UserID      int64
	Used        int64
	Limit       int64
	DeviceLimit int64
	AssignedIP  string
	Status      string
	Expire      int64
}

func readRemoteAccessUsers(path string) map[string]remoteAccessUserSnapshot {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	result := map[string]remoteAccessUserSnapshot{}
	for _, row := range strings.Split(string(raw), "\n") {
		parts := strings.Split(row, "\t")
		if len(parts) < 9 || parts[0] == "" || parts[1] == "" {
			continue
		}
		uid, _ := strconv.ParseInt(parts[0], 10, 64)
		used, _ := strconv.ParseInt(parts[4], 10, 64)
		limit, _ := strconv.ParseInt(parts[5], 10, 64)
		expire, _ := strconv.ParseInt(parts[7], 10, 64)
		deviceLimit, _ := strconv.ParseInt(parts[8], 10, 64)
		result[parts[1]] = remoteAccessUserSnapshot{UserID: uid, Used: used, Limit: limit, DeviceLimit: deviceLimit, AssignedIP: parts[3], Status: parts[6], Expire: expire}
	}
	return result
}

func remoteAccessRuntimeUserAvailable(user remoteAccessRuntimeUser, now int64) bool {
	return runtimeUserAvailable(user.Status, user.UsedTraffic, user.DataLimit, user.Expire, now)
}

func runtimeUserAvailable(status string, used int64, dataLimit, expiresAt *int64, now int64) bool {
	limit, expire := int64(0), int64(0)
	if dataLimit != nil {
		limit = *dataLimit
	}
	if expiresAt != nil {
		expire = *expiresAt
	}
	return remoteAccessUserAvailable(status, used, limit, expire, now)
}

func remoteAccessSnapshotAvailable(user remoteAccessUserSnapshot, now int64) bool {
	return remoteAccessUserAvailable(user.Status, user.Used, user.Limit, user.Expire, now)
}

func remoteAccessUserAvailable(status string, used, limit, expire, now int64) bool {
	status = strings.ToLower(strings.TrimSpace(status))
	if status != "" && status != "active" && status != "on_hold" {
		return false
	}
	if limit > 0 && used >= limit {
		return false
	}
	return expire <= 0 || now < expire
}

func (m *remoteAccessManager) collectAnyConnectLive(dir string, stats map[string]int64) (int64, int64) {
	users := readRemoteAccessUsers(filepath.Join(dir, "users.tsv"))
	if users == nil {
		return 0, 0
	}
	output, err := exec.Command("occtl", "--json", "--socket-file", anyConnectOcctlSocket(dir), "show", "users").Output()
	if err != nil {
		return 0, 0
	}
	var sessions []map[string]any
	if json.Unmarshal(output, &sessions) != nil {
		return 0, 0
	}
	links := interfaceByteDirections()
	accountingPath := filepath.Join(dir, "accounting.tsv")
	records := readOVAccounting(accountingPath)
	active := map[string]struct{}{}
	runtimeConfig := m.runtimeConfig("anyconnect")
	callback, accounting := (*vpnSessionCallback)(nil), true
	if runtimeConfig != nil {
		callback = runtimeConfig.SessionCallback
		for _, inbound := range runtimeConfig.Inbounds {
			if safeName(inbound.Tag) == filepath.Base(dir) {
				accounting = boolValue(inbound.Settings["accounting_enabled"], true)
				break
			}
		}
	}
	now := time.Now().Unix()
	var inboundUp, inboundDown int64
	for _, session := range sessions {
		username := firstString(session["Username"], session["username"])
		user, ok := users[username]
		if !ok {
			if username != "" {
				disconnectAnyConnectSession(dir, session)
			}
			continue
		}
		sessionID := firstString(session["ID"], session["Full session"], session["Session"])
		if sessionID == "" {
			continue
		}
		device := firstString(session["Device"], session["device"])
		counters := links[device]
		total := addUsageCounter(counters.Up, counters.Down)
		if total == 0 {
			counters = directionalCounters{
				Up:   parseHumanBytes(firstString(session["RX"])),
				Down: parseHumanBytes(firstString(session["TX"])),
			}
			total = addUsageCounter(counters.Up, counters.Down)
		}
		record, existed := records[sessionID]
		if record.UserID == "" {
			record.UserID = strconv.FormatInt(user.UserID, 10)
			record.Base = user.Used
		}
		upDelta, downDelta, nextRecord := advanceMonotonicAccountingRecord(record, existed, counters.Up, counters.Down)
		if accounting {
			if delta := addUsageCounter(upDelta, downDelta); delta > 0 {
				stats["anyconnect:"+nextRecord.UserID] += delta
				inboundUp = addUsageCounter(inboundUp, upDelta)
				inboundDown = addUsageCounter(inboundDown, downDelta)
			}
		}
		record = nextRecord
		records[sessionID], active[sessionID] = record, struct{}{}
		assignedIP := firstString(session["IPv4"], session["IP"], user.AssignedIP)
		clientIP := firstString(session["Remote IP"])
		if !remoteAccessSnapshotAvailable(user, now) {
			disconnectAnyConnectSession(dir, session)
			continue
		}
		if !existed {
			event := vpnSessionEvent{UserID: user.UserID, Protocol: "anyconnect", InboundTag: filepath.Base(dir), SessionID: sessionID, AssignedIP: assignedIP, ClientIP: clientIP, Event: "start"}
			if !vpnAdmitGoSession(m.sessionsPath(), callback, event, user.DeviceLimit) {
				disconnectAnyConnectSession(dir, session)
				continue
			}
		}
		if user.Limit > 0 && record.Base+record.Total >= user.Limit {
			_ = exec.Command("occtl", "--socket-file", anyConnectOcctlSocket(dir), "terminate", "user", username).Run()
		}
	}
	for sessionID, record := range records {
		if _, ok := active[sessionID]; ok {
			continue
		}
		uid, _ := strconv.ParseInt(record.UserID, 10, 64)
		vpnReleaseGoSession(m.sessionsPath(), callback, vpnSessionEvent{UserID: uid, Protocol: "anyconnect", InboundTag: filepath.Base(dir), SessionID: sessionID, Event: "stop"})
		delete(records, sessionID)
	}
	writeOVAccounting(accountingPath, records)
	return inboundUp, inboundDown
}

func interfaceByteTotals() map[string]int64 {
	dirs := interfaceByteDirections()
	if dirs == nil {
		return nil
	}
	result := make(map[string]int64, len(dirs))
	for name, counters := range dirs {
		result[name] = addUsageCounter(counters.Up, counters.Down)
	}
	return result
}

func interfaceByteDirections() map[string]directionalCounters {
	output, err := exec.Command("ip", "-s", "-j", "link", "show").Output()
	if err != nil {
		return nil
	}
	var links []struct {
		Name  string `json:"ifname"`
		Stats struct {
			RX struct {
				Bytes int64 `json:"bytes"`
			} `json:"rx"`
			TX struct {
				Bytes int64 `json:"bytes"`
			} `json:"tx"`
		} `json:"stats64"`
	}
	if json.Unmarshal(output, &links) != nil {
		return nil
	}
	result := make(map[string]directionalCounters, len(links))
	for _, link := range links {
		result[link.Name] = directionalCounters{Up: link.Stats.RX.Bytes, Down: link.Stats.TX.Bytes}
	}
	return result
}

func parseHumanBytes(value string) int64 {
	fields := strings.Fields(strings.TrimSpace(value))
	if len(fields) == 0 {
		return 0
	}
	number, _ := strconv.ParseFloat(fields[0], 64)
	multiplier := float64(1)
	if len(fields) > 1 {
		switch strings.ToUpper(strings.TrimSpace(fields[1])) {
		case "KB", "KIB":
			multiplier = 1024
		case "MB", "MIB":
			multiplier = 1024 * 1024
		case "GB", "GIB":
			multiplier = 1024 * 1024 * 1024
		case "TB", "TIB":
			multiplier = 1024 * 1024 * 1024 * 1024
		}
	}
	return int64(number * multiplier)
}

func ipsecYesNo(value bool) string {
	if value {
		return "yes"
	}
	return "no"
}

func allowCharonAppArmor(dir string) {
	const profile = "/etc/apparmor.d/usr.lib.ipsec.charon"
	if _, err := os.Stat(profile); err != nil {
		return
	}
	if err := os.MkdirAll("/etc/apparmor.d/local", 0o755); err != nil {
		return
	}
	if err := updateManagedBlock("/etc/apparmor.d/local/usr.lib.ipsec.charon", "# BEGIN REBECCA IKEV2", "# END REBECCA IKEV2", dir+"/** rwk,\n"+dir+"/updown.sh Ux,\n"); err != nil {
		return
	}
	if parser, err := exec.LookPath("apparmor_parser"); err == nil {
		_ = exec.Command(parser, "-r", profile).Run()
	}
}

func anyConnectOcctlSocket(dir string) string {
	return filepath.Join(dir, "occtl.sock")
}

func ikev2UpdownScript(usersPath string, usagePath string, accountingPath string) string {
	return fmt.Sprintf(`#!/bin/sh
USERS=%q
USAGE=%q
ACCOUNTING=%q
case "$PLUTO_VERB" in
  down-client*|down-host*) ;;
  *) exit 0 ;;
esac
sid="${PLUTO_UNIQUEID:-}"
[ -n "$sid" ] || exit 0
total=$(( ${PLUTO_BYTES_IN:-0} + ${PLUTO_BYTES_OUT:-0} ))
[ "$total" -gt 0 ] || exit 0
peer_ip="${PLUTO_PEER_CLIENT%%%%/*}"
uid=$(awk -F '\t' -v u="$PLUTO_PEER_ID" -v ip="$peer_ip" '($2 == u && u != "") || ($4 == ip && ip != "") { print $1; exit }' "$USERS")
[ -n "$uid" ] || exit 0
touch "$ACCOUNTING"
(
  flock -x 9 || exit 0
  previous=$(awk -F '\t' -v prefix="c:$sid:" 'index($1, prefix) == 1 && $3 + 0 > m { m = $3 + 0 } END { print m + 0 }' "$ACCOUNTING")
  case "$previous" in ''|*[!0-9]*) previous=0 ;; esac
  delta=$((total - previous))
  if [ "$delta" -gt 0 ]; then
    printf '%%s\t%%s\n' "$uid" "$delta" >> "$USAGE"
    tmp="${ACCOUNTING}.$$"
    awk -F '\t' -v OFS='\t' -v prefix="c:$sid:" -v total="$total" 'index($1, prefix) == 1 { $3 = total } { print }' "$ACCOUNTING" > "$tmp"
    if ! grep -q "^c:$sid:" "$tmp"; then
      printf 'c:%%s:d\t%%s\t%%s\t0\t0\n' "$sid" "$uid" "$total" >> "$tmp"
    fi
    mv "$tmp" "$ACCOUNTING"
    chmod 600 "$ACCOUNTING"
  fi
) 9>"${ACCOUNTING}.lock"
exit 0
`, usersPath, usagePath, accountingPath)
}
