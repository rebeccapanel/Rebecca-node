package node

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	cottenDNSProtocol  = "cottendns"
	slipstreamProtocol = "slipstream"
	soarProtocol       = "soar"
	slipstreamVersion  = "v0.1.1"
	soarVersion        = "v0.2.7"
)

var dnsTunnelProtocols = []string{masterDNSProtocol, cottenDNSProtocol, vayDNSProtocol, dnsttProtocol, slipstreamProtocol, soarProtocol}

func isDNSTunnelProtocol(protocol string) bool {
	for _, candidate := range dnsTunnelProtocols {
		if protocol == candidate {
			return true
		}
	}
	return false
}

type dnsTunnelPlan struct {
	tag, protocol, listen    string
	domains                  []string
	upstream                 string
	logins                   []dnsLogin
	proxy, ssh, tcp          bool
	backendTCP               bool
	fallback                 string
	access                   string
	env                      []string
	render                   func(dir string, port int, upstream string) (map[string][]byte, []string)
}

func planDNSTunnel(inbound extraRuntimeInbound) (dnsTunnelPlan, error) {
	protocol := strings.ToLower(strings.TrimSpace(inbound.Protocol))
	switch protocol {
	case masterDNSProtocol, cottenDNSProtocol:
		return planMasterDNS(protocol, inbound)
	case vayDNSProtocol, dnsttProtocol, slipstreamProtocol:
		return planForwardTunnel(inbound)
	case soarProtocol:
		return planSoar(inbound)
	}
	return dnsTunnelPlan{}, fmt.Errorf("unsupported DNS tunnel %q", protocol)
}

func planMasterDNS(protocol string, inbound extraRuntimeInbound) (dnsTunnelPlan, error) {
	config, err := parseMasterDNSInbound(inbound)
	if err != nil {
		return dnsTunnelPlan{}, err
	}
	plan := dnsTunnelPlan{tag: inbound.Tag, protocol: protocol, listen: config.listen}
	method := dnsMethod(inbound.Settings, true)
	switch method {
	case dnsMethodSSH:
		if plan.logins, err = requireDNSLogins(method, inbound.Settings); err != nil {
			return dnsTunnelPlan{}, err
		}
		plan.ssh = true
	case dnsMethodCustom, dnsMethodXray:
		if mode := asString(inbound.Settings["protocol_type"]); mode != "TCP" && inbound.Settings["external_socks5"] != true {
			return dnsTunnelPlan{}, errors.New("this method needs a forward address: choose the TCP mode or an external SOCKS5 proxy")
		}
	}
	for _, domain := range strings.Split(config.domain, ",") {
		plan.domains = append(plan.domains, strings.TrimSpace(domain))
	}
	if protocol == cottenDNSProtocol {
		disabled, _ := inbound.Settings["disable_tcp"].(bool)
		plan.tcp, plan.backendTCP = !disabled, !disabled
	}
	plan.render = func(dir string, port int, upstream string) (map[string][]byte, []string) {
		path := filepath.Join(dir, "server_config.toml")
		current := config
		if plan.ssh {
			host, sshPort, _ := net.SplitHostPort(upstream)
			settings := map[string]any{}
			for key, value := range inbound.Settings {
				settings[key] = value
			}
			settings["protocol_type"], settings["external_socks5"] = "TCP", false
			settings["forward_ip"], settings["forward_port"] = host, func() float64 { number, _ := strconv.Atoi(sshPort); return float64(number) }()
			current.options, _ = masterDNSOptions(settings, protocol == cottenDNSProtocol)
		}
		files := map[string][]byte{"server_config.toml": []byte(current.toml("127.0.0.1", port)), "encrypt_key.txt": []byte(config.key)}
		if protocol == cottenDNSProtocol {
			return files, []string{"-config", path}
		}
		return files, []string{"-config", path, "-nowait"}
	}
	return plan, nil
}

func planForwardTunnel(inbound extraRuntimeInbound) (dnsTunnelPlan, error) {
	config, err := parseVayDNSInbound(inbound)
	if err != nil {
		return dnsTunnelPlan{}, err
	}
	plan := dnsTunnelPlan{
		tag: inbound.Tag, protocol: config.protocol, listen: config.listen, domains: config.domains,
		upstream: config.upstream, logins: config.logins,
		proxy: config.method == dnsMethodSocks5, ssh: config.method == dnsMethodSSH, tcp: !config.noTCP && config.protocol != slipstreamProtocol,
		backendTCP: !config.noTCP && config.protocol == vayDNSProtocol, fallback: config.fallback,
	}
	if config.protocol == slipstreamProtocol {
		certificate := strings.TrimSpace(asString(inbound.Settings["certificate"]))
		key := strings.TrimSpace(asString(inbound.Settings["certificate_key"]))
		if (certificate == "") != (key == "") {
			return plan, errors.New("set both the certificate and its key, or neither")
		}
		if certificate != "" {
			for _, value := range []string{certificate, key} {
				if block, _ := pem.Decode([]byte(value)); block == nil {
					return plan, errors.New("the certificate and key must be in PEM format")
				}
			}
		}
		plan.render = func(dir string, port int, upstream string) (map[string][]byte, []string) {
			files := map[string][]byte{}
			certificatePath, keyPath := filepath.Join(dir, "auto-cert.pem"), filepath.Join(dir, "auto-key.pem")
			if certificate != "" {
				certificatePath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
				files["cert.pem"], files["key.pem"] = []byte(certificate+"\n"), []byte(key+"\n")
			}
			args := []string{
				"--dns-listen-host", "127.0.0.1", "--dns-listen-port", strconv.Itoa(port),
				"--target-address", upstream, "--cert", certificatePath, "--key", keyPath,
				"--reset-seed", filepath.Join(dir, "reset-seed"),
			}
			for _, domain := range config.domains {
				args = append(args, "--domain", domain)
			}
			return files, append(args, config.flags...)
		}
		return plan, nil
	}
	plan.render = func(dir string, port int, upstream string) (map[string][]byte, []string) {
		files := map[string][]byte{"server.key": []byte(config.privateKey + "\n")}
		return files, config.args(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), filepath.Join(dir, "server.key"), upstream)
	}
	return plan, nil
}

func planSoar(inbound extraRuntimeInbound) (dnsTunnelPlan, error) {
	settings := inbound.Settings
	plan := dnsTunnelPlan{tag: inbound.Tag, protocol: soarProtocol, listen: strings.TrimSpace(inbound.Listen)}
	if inbound.Port != masterDNSPort {
		return plan, fmt.Errorf("port must be %d", masterDNSPort)
	}
	domain := strings.ToLower(strings.TrimSpace(asString(settings["domain"])))
	if domain == "" || strings.HasPrefix(domain, "-") || strings.ContainsAny(domain, ", \r\n") {
		return plan, errors.New("a single valid domain is required")
	}
	plan.domains = []string{domain}
	key := strings.TrimSpace(asString(settings["private_key"]))
	if seed, err := base64.StdEncoding.DecodeString(key); err != nil || len(seed) != 32 {
		return plan, errors.New("private key must be a base64 32-byte seed")
	}
	ports := strings.ReplaceAll(asString(settings["allow_ports"]), " ", "")
	if ports == "" {
		ports = "80,443"
	}
	if ports != "any" {
		for _, port := range strings.Split(ports, ",") {
			if number, err := strconv.Atoi(port); err != nil || number < 1 || number > 65535 {
				return plan, errors.New(`allowed ports must be "any" or a list of ports`)
			}
		}
	}
	flags := []string{"-allow-ports", ports}
	if sessions := intSetting(settings, "max_sessions", 0); sessions > 0 {
		if sessions > 1<<15 {
			return plan, errors.New("sessions must be at most 32768")
		}
		flags = append(flags, "-max-sessions", strconv.Itoa(sessions))
	}
	if verbose, _ := settings["verbose"].(bool); verbose {
		flags = append(flags, "-v")
	}
	disabled, _ := settings["disable_tcp"].(bool)
	plan.tcp = !disabled
	if limit := intSetting(settings, "memory_limit_mb", 0); limit > 0 {
		if limit < 64 {
			return plan, errors.New("memory limit must be at least 64 MB")
		}
		plan.env = []string{"GOMEMLIMIT=" + strconv.Itoa(limit) + "MiB"}
	}
	switch plan.access = asString(settings["access"]); plan.access {
	case "", dnsAccessIran, dnsAccessIranPublic:
	default:
		return plan, errors.New("access must be empty, iran or iran_public")
	}
	plan.render = func(dir string, port int, _ string) (map[string][]byte, []string) {
		args := []string{"-zone", domain, "-key-file", filepath.Join(dir, "server.key"), "-listen", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
		return map[string][]byte{"server.key": []byte(key + "\n")}, append(args, flags...)
	}
	return plan, nil
}

func (p dnsTunnelPlan) fingerprint(address string) (string, error) {
	files, args := p.render("", 0, p.upstream)
	encoded, err := json.Marshal([]any{p.protocol, address, p.domains, p.upstream, p.logins, p.ssh, p.tcp, p.fallback, p.access, p.env, files, args})
	return string(encoded), err
}

func checkDNSTunnelDomains(plans []dnsTunnelPlan, addresses []string) error {
	owners := map[string]string{}
	for index, plan := range plans {
		for _, domain := range plan.domains {
			key := addresses[index] + "|" + strings.ToLower(strings.TrimSuffix(domain, "."))
			if owner, exists := owners[key]; exists {
				return fmt.Errorf("domain %s is used by both %q and %q", domain, owner, plan.tag)
			}
			owners[key] = plan.tag
		}
	}
	return nil
}
