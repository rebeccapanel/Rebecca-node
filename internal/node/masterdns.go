package node

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	masterDNSProtocol   = "masterdns"
	masterDNSPort       = 53
	masterDNSVersion    = "v2026.11.18.210322-7198b45"
	masterDNSMaxArchive = 32 << 20
)

var masterDNSAssets = map[string]struct{ name, sha256 string }{
	"amd64": {"MasterDnsVPN_Server_Linux_AMD64.tar.gz", "3ee8168c101ad80a1cd3ef427228f3398c7e6a8a118d411b81eda94c8f8785e6"},
	"arm64": {"MasterDnsVPN_Server_Linux_ARM64.tar.gz", "f11d4db086e700edbed4597ab8882ff2e300974bbb22b1bc4b66218ce726f3ee"},
}

var (
	masterDNSOptionLine  = regexp.MustCompile(`^([A-Z][A-Z0-9_]*)\s*=\s*(\S.*)$`)
	masterDNSManagedKeys = []string{
		"CONFIG_VERSION", "DOMAIN", "PROTOCOL_TYPE", "UDP_HOST", "UDP_PORT", "DATA_ENCRYPTION_METHOD",
		"ENCRYPTION_KEY_FILE", "USE_EXTERNAL_SOCKS5", "SOCKS5_AUTH", "SOCKS5_USER", "SOCKS5_PASS",
		"FORWARD_IP", "FORWARD_PORT", "DNS_UPSTREAM_SERVERS", "SUPPORTED_UPLOAD_COMPRESSION_TYPES",
		"SUPPORTED_DOWNLOAD_COMPRESSION_TYPES", "MAX_ALLOWED_CLIENT_ACTIVE_SESSION",
		"MAX_ALLOWED_CLIENT_ACTIVE_STREAMS_PER_SESSION", "LOG_LEVEL",
	}
)

type masterDNSConfig struct {
	listen, domain, key string
	method              int
	options             string
}

func parseMasterDNSInbound(inbound extraRuntimeInbound) (masterDNSConfig, error) {
	config := masterDNSConfig{
		listen: strings.TrimSpace(inbound.Listen),
		domain: strings.ToLower(strings.TrimSpace(asString(inbound.Settings["domain"]))),
		key:    strings.TrimSpace(asString(inbound.Settings["encryption_key"])),
		method: intSetting(inbound.Settings, "encryption_method", 0),
	}
	if inbound.Port != masterDNSPort {
		return config, fmt.Errorf("port must be %d", masterDNSPort)
	}
	if config.domain == "" || strings.ContainsAny(config.domain, "\"\\\r\n") {
		return config, errors.New("a valid domain is required")
	}
	if config.method < 1 || config.method > 5 {
		return config, errors.New("encryption method must be between 1 and 5")
	}
	if _, err := hex.DecodeString(config.key); err != nil || config.key == "" {
		return config, errors.New("encryption key must be hexadecimal")
	}
	options, err := masterDNSOptions(inbound.Settings)
	config.options = options
	return config, err
}

func masterDNSOptions(settings map[string]any) (string, error) {
	var builder strings.Builder
	write := func(key string, value any) {
		encoded, _ := json.Marshal(value)
		fmt.Fprintf(&builder, "%s = %s\n", key, encoded)
	}
	mode := asString(settings["protocol_type"])
	if mode != "TCP" {
		mode = "SOCKS5"
	}
	write("PROTOCOL_TYPE", mode)
	external, _ := settings["external_socks5"].(bool)
	write("USE_EXTERNAL_SOCKS5", external)
	if mode == "TCP" || external {
		write("FORWARD_IP", strings.TrimSpace(asString(settings["forward_ip"])))
		write("FORWARD_PORT", intSetting(settings, "forward_port", 0))
	}
	if user := asString(settings["socks5_user"]); external && user != "" {
		write("SOCKS5_AUTH", true)
		write("SOCKS5_USER", user)
		write("SOCKS5_PASS", asString(settings["socks5_pass"]))
	}
	for setting, key := range map[string]string{
		"dns_upstreams":        "DNS_UPSTREAM_SERVERS",
		"upload_compression":   "SUPPORTED_UPLOAD_COMPRESSION_TYPES",
		"download_compression": "SUPPORTED_DOWNLOAD_COMPRESSION_TYPES",
	} {
		if values, _ := settings[setting].([]any); len(values) > 0 {
			write(key, values)
		}
	}
	for setting, key := range map[string]string{
		"max_sessions": "MAX_ALLOWED_CLIENT_ACTIVE_SESSION",
		"max_streams":  "MAX_ALLOWED_CLIENT_ACTIVE_STREAMS_PER_SESSION",
	} {
		if value := intSetting(settings, setting, 0); value > 0 {
			write(key, value)
		}
	}
	level := asString(settings["log_level"])
	if level == "" {
		level = "WARN"
	}
	write("LOG_LEVEL", level)
	for _, line := range strings.Split(asString(settings["extra_options"]), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		match := masterDNSOptionLine.FindStringSubmatch(line)
		if match == nil || !json.Valid([]byte(match[2])) || slices.Contains(masterDNSManagedKeys, match[1]) {
			return "", fmt.Errorf("invalid extra option %q", line)
		}
		fmt.Fprintf(&builder, "%s = %s\n", match[1], match[2])
	}
	return builder.String(), nil
}

func (c masterDNSConfig) toml(address string) string {
	domains := strings.Split(c.domain, ",")
	for i := range domains {
		domains[i] = strings.TrimSpace(domains[i])
	}
	encoded, _ := json.Marshal(domains)
	return fmt.Sprintf(`DOMAIN = %s
UDP_HOST = %q
UDP_PORT = %d
DATA_ENCRYPTION_METHOD = %d
ENCRYPTION_KEY_FILE = "encrypt_key.txt"
%s`, encoded, address, masterDNSPort, c.method, c.options)
}

func masterDNSListenAddress(configured string) (string, error) {
	if ip := net.ParseIP(configured); ip != nil && !ip.IsUnspecified() {
		return ip.String(), nil
	}
	connection, err := net.Dial("udp4", "1.1.1.1:53")
	if err != nil {
		return "", fmt.Errorf("detect the server address: %w", err)
	}
	defer connection.Close()
	return connection.LocalAddr().(*net.UDPAddr).IP.String(), nil
}

func extractMasterDNSBinary(archive []byte, checksum string) ([]byte, error) {
	sum := sha256.Sum256(archive)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), checksum) {
		return nil, errors.New("MasterDNS download checksum mismatch")
	}
	compressed, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer compressed.Close()
	reader := tar.NewReader(compressed)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("MasterDNS archive has no server binary")
		}
		if err != nil {
			return nil, err
		}
		if header.Typeflag != tar.TypeReg || !strings.HasPrefix(path.Base(header.Name), "MasterDnsVPN_Server") {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(reader, masterDNSMaxArchive))
		if err != nil {
			return nil, err
		}
		if bytes.HasPrefix(body, []byte("\x7fELF")) {
			return body, nil
		}
	}
}
