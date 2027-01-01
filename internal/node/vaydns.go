package node

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	vayDNSProtocol = "vaydns"
	vayDNSVersion  = "v0.4.1"
	dnsttProtocol  = "dnstt"
	dnsttVersion   = "v1.20260501.0"
)

var vayDNSAssets = map[string]dnsAsset{
	"amd64": {"vaydns-server-linux-amd64", "2192ac845617a451a00f69a494cdc340e50bc81dab785b6884ccda1ec43dd25b"},
	"arm64": {"vaydns-server-linux-arm64", "6446285098c9af97e3fa398d50153db89835b2e94108ca3b3633d36ef6857eba"},
}

var (
	vayDNSOptionLine = regexp.MustCompile(`^([a-z][a-z0-9-]*)\s*=\s*([A-Za-z0-9]+)$`)
	vayDNSExtraFlags = []string{
		"clientid-size", "idle-timeout", "keepalive", "kcp-window-size",
		"max-silent-memory", "queue-overflow", "queue-size", "record-type",
	}
)

type vayDNSConfig struct {
	protocol                                     string
	listen, privateKey, upstream, user, password string
	domains, flags                               []string
	fallback                                     string
	noTCP                                        bool
}

func validFallback(address string) bool {
	host, port, err := net.SplitHostPort(address)
	number, _ := strconv.Atoi(port)
	return err == nil && host != "" && number >= 1 && number <= 65535 && number != masterDNSPort
}

func parseVayDNSInbound(inbound extraRuntimeInbound) (vayDNSConfig, error) {
	settings := inbound.Settings
	config := vayDNSConfig{
		protocol:   strings.ToLower(strings.TrimSpace(inbound.Protocol)),
		listen:     strings.TrimSpace(inbound.Listen),
		privateKey: strings.TrimSpace(asString(settings["private_key"])),
	}
	if inbound.Port != masterDNSPort {
		return config, fmt.Errorf("port must be %d", masterDNSPort)
	}
	for _, domain := range strings.Split(strings.ToLower(asString(settings["domain"])), ",") {
		domain = strings.TrimSpace(domain)
		if domain == "" || strings.HasPrefix(domain, "-") || strings.ContainsAny(domain, " \r\n") {
			return config, errors.New("a valid domain is required")
		}
		config.domains = append(config.domains, domain)
	}
	if key, err := hex.DecodeString(config.privateKey); config.protocol != slipstreamProtocol && (err != nil || len(key) != 32) {
		return config, errors.New("private key must contain 64 hexadecimal characters")
	}
	if asString(settings["upstream_mode"]) == "custom" {
		config.upstream = strings.TrimSpace(asString(settings["upstream"]))
		host, port, err := net.SplitHostPort(config.upstream)
		if number, _ := strconv.Atoi(port); err != nil || host == "" || number < 1 || number > 65535 {
			return config, errors.New("upstream must be host:port")
		}
	} else {
		config.user, config.password = asString(settings["username"]), asString(settings["password"])
		if config.user == "" || config.password == "" || len(config.user) > 255 || len(config.password) > 255 {
			return config, errors.New("the built-in proxy requires a username and password")
		}
	}
	if config.protocol == dnsttProtocol {
		if len(config.domains) != 1 {
			return config, errors.New("dnstt supports a single domain")
		}
		if mtu := intSetting(settings, "mtu", 0); mtu > 0 {
			config.flags = []string{"-mtu", strconv.Itoa(mtu)}
		}
		return config, nil
	}
	if config.protocol == slipstreamProtocol {
		if config.fallback = strings.TrimSpace(asString(settings["fallback"])); config.fallback != "" && !validFallback(config.fallback) {
			return config, errors.New("fallback must be host:port on a port other than 53")
		}
		if connections := intSetting(settings, "max_connections", 0); connections > 0 {
			config.flags = append(config.flags, "--max-connections", strconv.Itoa(connections))
		}
		if idle := intSetting(settings, "idle_timeout_seconds", 0); idle > 0 {
			config.flags = append(config.flags, "--idle-timeout-seconds", strconv.Itoa(idle))
		}
		return config, nil
	}
	config.noTCP, _ = settings["disable_tcp"].(bool)
	if config.fallback = strings.TrimSpace(asString(settings["fallback"])); config.fallback != "" && !validFallback(config.fallback) {
		return config, errors.New("fallback must be host:port on a port other than 53")
	}
	level := asString(settings["log_level"])
	if !slices.Contains([]string{"debug", "info", "warning", "error"}, level) {
		level = "warning"
	}
	config.flags = []string{"-log-level", level}
	if mtu := intSetting(settings, "mtu", 0); mtu > 0 {
		config.flags = append(config.flags, "-mtu", strconv.Itoa(mtu))
	}
	if compat, _ := settings["dnstt_compat"].(bool); compat {
		config.flags = append(config.flags, "-dnstt-compat")
	}
	for _, line := range strings.Split(asString(settings["extra_options"]), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		match := vayDNSOptionLine.FindStringSubmatch(line)
		if match == nil || !slices.Contains(vayDNSExtraFlags, match[1]) {
			return config, fmt.Errorf("invalid extra option %q", line)
		}
		config.flags = append(config.flags, "-"+match[1], match[2])
	}
	return config, nil
}

func (c vayDNSConfig) args(listen, keyFile, upstream string) []string {
	if c.protocol == dnsttProtocol {
		args := append([]string{"-udp", listen, "-privkey-file", keyFile}, c.flags...)
		return append(args, c.domains[0], upstream)
	}
	tcp := listen
	if c.noTCP {
		tcp = "none"
	}
	args := []string{"-udp", listen, "-tcp", tcp, "-privkey-file", keyFile, "-upstream", upstream}
	for _, domain := range c.domains {
		args = append(args, "-domain", domain)
	}
	return append(args, c.flags...)
}
