package node

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRemoteAccessUsesNodeWideSessionLedger(t *testing.T) {
	dataDir := t.TempDir()
	manager := newRemoteAccessManager(dataDir, "binary")
	if got, want := manager.sessionsPath(), filepath.Join(dataDir, "vpn-sessions.tsv"); got != want {
		t.Fatalf("sessions path = %q, want %q", got, want)
	}
	if !vpnAdmitGoSession(manager.sessionsPath(), nil, vpnSessionEvent{UserID: 42, Protocol: "wg", InboundTag: "wg-main", SessionID: "wg:one", ClientIP: "198.51.100.10"}, 1) {
		t.Fatal("expected existing protocol session to be admitted")
	}
	if vpnAdmitGoSession(manager.sessionsPath(), nil, vpnSessionEvent{UserID: 42, Protocol: "ikev2", InboundTag: "ike-main", SessionID: "ike:two", ClientIP: "198.51.100.11"}, 1) {
		t.Fatal("expected IKEv2 session to share the node-wide device limit")
	}
	if vpnAdmitGoSession(manager.sessionsPath(), nil, vpnSessionEvent{UserID: 42, Protocol: "anyconnect", InboundTag: "ac-main", SessionID: "ac:three", ClientIP: "198.51.100.12"}, 1) {
		t.Fatal("expected AnyConnect session to share the node-wide device limit")
	}
}

func TestIKEv2ConfigAuthenticationModes(t *testing.T) {
	inbound := remoteAccessRuntimeInbound{Settings: map[string]any{
		"auth_mode": "password+certificate", "server_identity": "vpn.example.com",
		"ipv4_pool_cidr": "10.70.0.0/24", "ike_proposals": "aes256-sha256-modp2048",
		"esp_proposals": "aes256-sha256",
	}}
	config := ikev2IPSecConfig(inbound, "/cert.pem", "/ca.pem")
	pool := "rightsourceip=10.70.0.0/24"
	if ikev2SQLPoolSupported() {
		pool = "rightsourceip=%rebecca-ikev2"
	}
	for _, expected := range []string{"rightauth=pubkey", "rightauth2=eap-mschapv2", "leftid=vpn.example.com", pool} {
		if !strings.Contains(config, expected) {
			t.Fatalf("missing %q in:\n%s", expected, config)
		}
	}
}

func TestParseIKEv2SAs(t *testing.T) {
	raw := `list-sa event {rebecca-ikev2 {uniqueid=7 version=2 state=ESTABLISHED remote-id=alice remote-host=198.51.100.8 child-sas {rebecca-ikev2-1 {bytes-in=1048576 bytes-out=524288 remote-ts=[10.70.0.12/32]}}}}`
	sessions := parseIKEv2SAs(raw)
	if len(sessions) != 1 || sessions[0].Username != "alice" || sessions[0].AssignedIP != "10.70.0.12" || sessions[0].Bytes != 1572864 {
		t.Fatalf("unexpected sessions: %#v", sessions)
	}
}

func TestAnyConnectConfigIsStable(t *testing.T) {
	inbound := remoteAccessRuntimeInbound{Port: 443, Settings: map[string]any{
		"auth_mode": "password", "ipv4_pool_cidr": "10.71.0.0/24", "udp_enabled": true,
		"udp_port": 8443, "listen_host": "vpn.example.com", "udp_listen_host": "192.0.2.10",
		"max_clients": 100, "max_same_clients": 2, "mtu": 1400,
		"dns_servers": []any{"1.1.1.1"}, "nbns_servers": []any{"192.0.2.53"},
		"split_dns": []any{"corp.example.com"}, "routes": []any{"10.0.0.0/8"},
		"restrict_user_to_ports": "tcp(443), udp(53)", "rekey_method": "new-tunnel",
		"tls_priorities": "NORMAL:-VERS-TLS1.0", "dtls_psk": true,
		"persistent_cookies": true, "try_mtu_discovery": true,
	}}
	first := anyConnectConfig(inbound, "/tmp/ac", "edge")
	for i := 0; i < 20; i++ {
		if next := anyConnectConfig(inbound, "/tmp/ac", "edge"); next != first {
			t.Fatal("ocserv config order is unstable")
		}
	}
	if !strings.Contains(first, `auth = "pam"`) {
		t.Fatal("missing compatible PAM authentication")
	}
	if !strings.Contains(first, "device = rac443") || !strings.Contains(first, "connect-script = ") {
		t.Fatal("missing isolated device or active-user gate")
	}
	for _, expected := range []string{
		"tcp-port = 443", "udp-port = 8443", "listen-host = vpn.example.com",
		"udp-listen-host = 192.0.2.10", "dns = 1.1.1.1", "nbns = 192.0.2.53",
		"split-dns = corp.example.com", "route = 10.0.0.0/8",
		`restrict-user-to-ports = "tcp(443), udp(53)"`, "rekey-method = new-tunnel",
		`tls-priorities = "NORMAL:-VERS-TLS1.0"`,
		"persistent-cookies = true", "try-mtu-discovery = true",
	} {
		if !strings.Contains(first, expected) {
			t.Fatalf("missing %q in:\n%s", expected, first)
		}
	}
}

func TestAnyConnectConfigDisablesUDP(t *testing.T) {
	config := anyConnectConfig(remoteAccessRuntimeInbound{Port: 443, Settings: map[string]any{
		"auth_mode": "password", "udp_enabled": false,
	}}, "/tmp/ac", "tcp-only")
	if !strings.Contains(config, "tcp-port = 443") || !strings.Contains(config, "udp-port = 0") {
		t.Fatalf("unexpected TCP-only config:\n%s", config)
	}
}

func TestAnyConnectDisablesWorkerIsolationOnOcserv11(t *testing.T) {
	if anyConnectWorkerIsolationSafe("ocserv 1.1.3\n") {
		t.Fatal("ocserv 1.1 worker isolation is not safe with current distribution libc")
	}
	if !anyConnectWorkerIsolationSafe("ocserv 1.4.0\n") {
		t.Fatal("worker isolation should remain enabled on current ocserv")
	}
}

func TestParseHumanBytes(t *testing.T) {
	if got := parseHumanBytes("1.5 MB"); got != 1572864 {
		t.Fatalf("got %d", got)
	}
}

func TestRemoteAccessTProxyScriptMasqueradesPing(t *testing.T) {
	script := remoteAccessTProxyScript("rebecca_ikev2", "ip saddr 10.70.0.0/24", "10.70.0.0/24", 17020)
	for _, expected := range []string{
		"tproxy ip to 127.0.0.1:17020",
		"meta l4proto { tcp, udp }",
		"type nat hook postrouting priority srcnat",
		"ip saddr 10.70.0.0/24 meta l4proto icmp masquerade",
	} {
		if !strings.Contains(script, expected) {
			t.Fatalf("missing %q in:\n%s", expected, script)
		}
	}
}

func TestRemoteAccessRejectsExpiredAndLimitedUsers(t *testing.T) {
	now := time.Now().Unix()
	limit, expired := int64(100), now-1
	users := []remoteAccessRuntimeUser{
		{Username: "allowed", Password: "secret", Status: "active", UsedTraffic: 99, DataLimit: &limit},
		{Username: "limited", Password: "secret", Status: "active", UsedTraffic: 100, DataLimit: &limit},
		{Username: "expired", Password: "secret", Status: "active", Expire: &expired},
		{Username: "disabled", Password: "secret", Status: "disabled"},
	}
	secrets := ikev2Secrets(remoteAccessRuntimeInbound{Settings: map[string]any{"auth_mode": "password"}, Users: users}, "/server.key")
	if !strings.Contains(secrets, `"allowed" : EAP "secret"`) {
		t.Fatalf("eligible user missing from IKEv2 secrets:\n%s", secrets)
	}
	for _, username := range []string{"limited", "expired", "disabled"} {
		if strings.Contains(secrets, `"`+username+`"`) {
			t.Fatalf("ineligible user %s remained in IKEv2 secrets:\n%s", username, secrets)
		}
	}
}

func TestAnyConnectScriptsEnforceExpiryAndQuota(t *testing.T) {
	for _, script := range []string{anyConnectAuthScript("/tmp/users.tsv"), anyConnectConnectScript("/tmp/users.tsv")} {
		for _, expected := range []string{`$5 >= $6`, `now >= $8`, `active`, `on_hold`} {
			if !strings.Contains(script, expected) {
				t.Fatalf("script does not enforce %q:\n%s", expected, script)
			}
		}
	}
}

func TestIKEv2ConfigUsesIPsecBooleans(t *testing.T) {
	config := ikev2IPSecConfig(remoteAccessRuntimeInbound{Settings: map[string]any{"mobike": true, "reauth": false}}, "/c", "/ca")
	for _, want := range []string{"mobike=yes", "reauth=no"} {
		if !strings.Contains(config, want) {
			t.Fatalf("ipsec.conf must contain %q:\n%s", want, config)
		}
	}
}

func TestIKEv2UsesPlainPoolWhenSQLPluginsAreMissing(t *testing.T) {
	config := ikev2IPSecConfig(remoteAccessRuntimeInbound{Settings: map[string]any{"ipv4_pool_cidr": "10.70.0.0/16"}}, "/c", "/ca")
	if ikev2SQLPoolSupported() {
		t.Skip("strongSwan SQL pool plugins are installed here")
	}
	if !strings.Contains(config, "rightsourceip=10.70.0.0/16") || strings.Contains(config, "%rebecca-ikev2") {
		t.Fatalf("a plain pool is required without the SQL plugins:\n%s", config)
	}
}

func TestParseIKEv2SAsRealSwanctlOrder(t *testing.T) {
	raw := "list-sa event {rebecca-ikev2 {uniqueid=27 version=2 state=ESTABLISHED local-host=2.28.36.167 local-port=4500 local-id=2.28.36.167 remote-host=203.0.113.9 remote-port=4500 remote-id=user1 remote-vips=[10.70.0.1] child-sas {rebecca-ikev2-16 {name=rebecca-ikev2 uniqueid=16 reqid=1 state=INSTALLED bytes-in=1000 packets-in=4 bytes-out=2000 packets-out=3 local-ts=[0.0.0.0/0] remote-ts=[10.70.0.2/32]}}}}\nlist-sa event {rebecca-ikev2 {uniqueid=28 version=2 state=ESTABLISHED remote-host=203.0.113.10 remote-id=user2 child-sas {a {name=x uniqueid=1 bytes-in=1 bytes-out=2 remote-ts=[10.70.0.3/32]} b {name=x uniqueid=2 bytes-in=3 bytes-out=4 remote-ts=[10.70.0.3/32]}}}}"
	sessions := parseIKEv2SAs(raw)
	if len(sessions) != 2 {
		t.Fatalf("unexpected sessions: %#v", sessions)
	}
	if sessions[0].ID != "27" || sessions[0].Username != "user1" || sessions[0].ClientIP != "203.0.113.9" || sessions[0].AssignedIP != "10.70.0.2" || sessions[0].Bytes != 3000 {
		t.Fatalf("unexpected first session: %#v", sessions[0])
	}
	if sessions[1].Username != "user2" || sessions[1].Bytes != 10 {
		t.Fatalf("unexpected second session: %#v", sessions[1])
	}
}

func TestParseIKEv2SAsKeepsChildrenApart(t *testing.T) {
	raw := "list-sa event {rebecca-ikev2 {uniqueid=5 version=2 state=ESTABLISHED remote-host=203.0.113.9 remote-id=user1 child-sas {rebecca-ikev2-9 {name=rebecca-ikev2 uniqueid=9 state=INSTALLED bytes-in=10 bytes-out=20 remote-ts=[10.70.0.2/32]} rebecca-ikev2-10 {name=rebecca-ikev2 uniqueid=10 state=REKEYED bytes-in=1 bytes-out=2 remote-ts=[10.70.0.2/32]}}}}"
	sessions := parseIKEv2SAs(raw)
	if len(sessions) != 1 || len(sessions[0].Children) != 2 || sessions[0].Children[0].ID != "9" || sessions[0].Children[0].Bytes != 30 || sessions[0].Children[1].Bytes != 3 || sessions[0].Bytes != 33 {
		t.Fatalf("unexpected sessions: %#v", sessions)
	}
}
