package node

import (
	"strings"
	"testing"
)

func TestVPNDirectNATRulesUseTaggedMasqueradeAndPrivateDrops(t *testing.T) {
	rules := vpnDirectNATRules("openvpn-ov", "rbov12345678", "10.66.0.0/16", "eth0")
	joined := make([]string, 0, len(rules))
	for _, rule := range rules {
		joined = append(joined, rule.table+" "+rule.chain+" "+strings.Join(rule.spec, " "))
	}
	text := strings.Join(joined, "\n")
	for _, want := range []string{
		"-s 10.66.0.0/16 -o eth0 -j MASQUERADE",
		"-i rbov12345678 -d 10.0.0.0/8 -j REJECT",
		"--comment rebecca-vpn:openvpn-ov",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("direct NAT rules missing %q:\n%s", want, text)
		}
	}
}

func TestVPNDirectNATRulesWithoutInterfaceMatchByPool(t *testing.T) {
	rules := vpnDirectNATRules("ikev2", "", "10.70.0.0/16", "eth0")
	for _, rule := range rules {
		text := strings.Join(rule.spec, " ")
		if strings.Contains(text, "-i  ") || strings.HasPrefix(text, "-i -") || strings.Contains(text, "-o  ") {
			t.Fatalf("rule has an empty interface: %s", text)
		}
		for index, field := range rule.spec {
			if (field == "-i" || field == "-o") && (index+1 >= len(rule.spec) || rule.spec[index+1] == "") {
				t.Fatalf("rule has an empty interface: %s", text)
			}
		}
	}
	if len(rules) < 4 {
		t.Fatalf("expected the NAT and forward rules, got %d", len(rules))
	}
}
