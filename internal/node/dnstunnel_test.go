package node

import (
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDNSTunnelPlans(t *testing.T) {
	base := func(protocol, domain string, settings map[string]any) extraRuntimeInbound {
		settings["domain"] = domain
		return extraRuntimeInbound{Tag: protocol, Protocol: protocol, Port: 53, Settings: settings}
	}
	inbounds := []extraRuntimeInbound{
		base(masterDNSProtocol, "m.example.com", map[string]any{"encryption_key": "abcd", "encryption_method": float64(5)}),
		base(cottenDNSProtocol, "c.example.com", map[string]any{"encryption_key": "abcd", "encryption_method": float64(5), "max_sessions": float64(100), "zone_ns": []any{"ns.example.com"}}),
		base(slipstreamProtocol, "s.example.com", map[string]any{"username": "u", "password": "p", "max_connections": float64(10)}),
		base(soarProtocol, "r.example.com", map[string]any{"private_key": base64.StdEncoding.EncodeToString(make([]byte, 32))}),
	}
	plans, addresses := []dnsTunnelPlan{}, []string{}
	for _, inbound := range inbounds {
		plan, err := planDNSTunnel(inbound)
		if err != nil {
			t.Fatal(inbound.Protocol, err)
		}
		files, args := plan.render("dir", 5300, "127.0.0.1:1")
		all := strings.Join(args, " ")
		for _, body := range files {
			all += "\n" + string(body)
		}
		want := map[string]string{masterDNSProtocol: "UDP_PORT = 5300", cottenDNSProtocol: "MAX_ACTIVE_SESSIONS = 100", slipstreamProtocol: "--max-connections 10", soarProtocol: "-allow-ports 80,443"}[plan.protocol]
		if !strings.Contains(all, want) {
			t.Fatal(plan.protocol, all)
		}
		if plan.protocol == cottenDNSProtocol && (slices.Contains(args, "-nowait") || !plan.backendTCP) {
			t.Fatal(args)
		}
		plans, addresses = append(plans, plan), append(addresses, "192.0.2.1")
	}
	if err := checkDNSTunnelDomains(plans, addresses); err != nil {
		t.Fatal(err)
	}
	if err := checkDNSTunnelDomains(append(plans, plans[0]), append(addresses, "192.0.2.1")); err == nil {
		t.Fatal("duplicate domain accepted")
	}
	inbounds[1].Settings["extra_options"] = "DOH_LISTENER_ENABLED = true"
	if _, err := planDNSTunnel(inbounds[1]); err == nil {
		t.Fatal("managed option accepted")
	}
	inbounds[2].Settings["certificate"] = "x"
	if _, err := planDNSTunnel(inbounds[2]); err == nil {
		t.Fatal("certificate without key accepted")
	}
	inbounds[3].Settings["allow_ports"] = "80;rm"
	if _, err := planDNSTunnel(inbounds[3]); err == nil {
		t.Fatal("bad ports accepted")
	}
}

func TestDNSAccessPrefixSet(t *testing.T) {
	set := newPrefixSet([]string{"2.144.0.0/14", "2a01:5ec0::/29", "0.0.0.0/0", "broken"})
	for address, want := range map[string]bool{"2.145.1.1": true, "::ffff:2.145.1.1": true, "2a01:5ec0::1": true, "8.8.8.8": false} {
		if got := set.contains(net.ParseIP(address)); got != want {
			t.Fatalf("contains(%s) = %v, want %v", address, got, want)
		}
	}
}

func TestDNSFrontKeepsTCPOffForUDPOnlyTunnels(t *testing.T) {
	backend := dnsTestBackend(t, 'u')
	front, err := startDNSFront("127.0.0.1:0", []dnsRoute{{domain: "t.example.com", backend: backend}}, backend, "", true)
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	client, err := net.Dial("tcp", front.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	query := append([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}, "\x01t\x07example\x03com\x00\x00\x10\x00\x01"...)
	if _, err := client.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		t.Fatal(err)
	}
	if size, err := client.Read(make([]byte, 16)); err == nil {
		t.Fatalf("got %d bytes over TCP from a UDP-only tunnel", size)
	}
}

func TestDNSFrontBridgesTCPToUDPBackends(t *testing.T) {
	backend := dnsTestBackend(t, 'u')
	front, err := startDNSFront("127.0.0.1:0", []dnsRoute{{domain: "t.example.com", backend: backend, bridge: true}}, backend, "", true)
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	client, err := net.Dial("tcp", front.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	query := append([]byte{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}, "\x01t\x07example\x03com\x00\x00\x10\x00\x01"...)
	for range 2 {
		if _, err := client.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
			t.Fatal(err)
		}
		var length [2]byte
		if _, err := io.ReadFull(client, length[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(client, make([]byte, binary.BigEndian.Uint16(length[:]))); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDNSTunnelMethods(t *testing.T) {
	key := strings.Repeat("ab", 32)
	users := []any{map[string]any{"username": "alice", "password": "pw1"}, map[string]any{"username": "bob", "password": "pw2"}}
	for _, protocol := range []string{vayDNSProtocol, dnsttProtocol, slipstreamProtocol} {
		settings := func(extra map[string]any) extraRuntimeInbound {
			values := map[string]any{"domain": "t.example.com", "private_key": key}
			for name, value := range extra {
				values[name] = value
			}
			return extraRuntimeInbound{Tag: "x", Protocol: protocol, Port: 53, Settings: values}
		}
		plan, err := planDNSTunnel(settings(map[string]any{"method": "ssh", "users": users}))
		if err != nil || !plan.ssh || plan.proxy || len(plan.logins) != 2 {
			t.Fatal(protocol, plan.ssh, plan.proxy, err)
		}
		plan, err = planDNSTunnel(settings(map[string]any{"method": "socks5", "users": users}))
		if err != nil || !plan.proxy || plan.ssh {
			t.Fatal(protocol, err)
		}
		plan, err = planDNSTunnel(settings(map[string]any{"method": "xray", "upstream": "127.0.0.1:10808"}))
		if err != nil || plan.proxy || plan.ssh || plan.upstream != "127.0.0.1:10808" {
			t.Fatal(protocol, err)
		}
		for _, bad := range []map[string]any{
			{"method": "ssh"},
			{"method": "ssh", "users": []any{map[string]any{"username": "Root!", "password": "p"}}},
			{"method": "socks5", "users": []any{map[string]any{"username": "a", "password": "p"}, map[string]any{"username": "a", "password": "q"}}},
			{"method": "xray"},
		} {
			if _, err := planDNSTunnel(settings(bad)); err == nil {
				t.Fatal(protocol, "accepted", bad)
			}
		}
	}
	legacy, err := planDNSTunnel(extraRuntimeInbound{Tag: "x", Protocol: vayDNSProtocol, Port: 53, Settings: map[string]any{"domain": "t.example.com", "private_key": key, "username": "u", "password": "p"}})
	if err != nil || !legacy.proxy || len(legacy.logins) != 1 {
		t.Fatal("legacy login rejected", err)
	}
	master := map[string]any{"domain": "m.example.com", "encryption_key": strings.Repeat("a", 32), "encryption_method": float64(5), "method": "ssh", "users": users}
	plan, err := planDNSTunnel(extraRuntimeInbound{Tag: "m", Protocol: masterDNSProtocol, Port: 53, Settings: master})
	if err != nil || !plan.ssh {
		t.Fatal(err)
	}
	files, _ := plan.render("/tmp/x", 5000, "127.0.0.1:22")
	config := string(files["server_config.toml"])
	if !strings.Contains(config, `PROTOCOL_TYPE = "TCP"`) || !strings.Contains(config, `FORWARD_PORT = 22`) {
		t.Fatal(config)
	}
}
