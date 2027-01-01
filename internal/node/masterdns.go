package node

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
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

type masterDNSConfig struct {
	listen, domain, key string
	method              int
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
	if config.domain == "" || strings.ContainsAny(config.domain, "\"\\\r\n ") {
		return config, errors.New("a valid domain is required")
	}
	if config.method < 1 || config.method > 5 {
		return config, errors.New("encryption method must be between 1 and 5")
	}
	if _, err := hex.DecodeString(config.key); err != nil || config.key == "" {
		return config, errors.New("encryption key must be hexadecimal")
	}
	return config, nil
}

func (c masterDNSConfig) toml(address string) string {
	return fmt.Sprintf(`DOMAIN = [%q]
PROTOCOL_TYPE = "SOCKS5"
UDP_HOST = %q
UDP_PORT = %d
DATA_ENCRYPTION_METHOD = %d
ENCRYPTION_KEY_FILE = "encrypt_key.txt"
USE_EXTERNAL_SOCKS5 = false
LOG_LEVEL = "WARN"
`, c.domain, address, masterDNSPort, c.method)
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
