package node

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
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
