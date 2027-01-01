package node

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestMasterDNSConfig(t *testing.T) {
	inbound := extraRuntimeInbound{Port: 53, Settings: map[string]any{"domain": "T.Example.com", "encryption_key": "abcd", "encryption_method": float64(5)}}
	config, err := parseMasterDNSInbound(inbound)
	if err != nil {
		t.Fatal(err)
	}
	if got := config.toml("192.0.2.1", 53); !strings.Contains(got, `DOMAIN = ["t.example.com"]`) || !strings.Contains(got, `UDP_HOST = "192.0.2.1"`) {
		t.Fatal(got)
	}
	inbound.Settings["domain"] = "a.example.com, b.example.com"
	inbound.Settings["protocol_type"] = "TCP"
	inbound.Settings["forward_ip"] = "192.0.2.9"
	inbound.Settings["forward_port"] = float64(443)
	inbound.Settings["upload_compression"] = []any{float64(0), float64(1)}
	inbound.Settings["extra_options"] = "SESSION_TIMEOUT_SECONDS = 600.0"
	config, err = parseMasterDNSInbound(inbound)
	if err != nil {
		t.Fatal(err)
	}
	got := config.toml("192.0.2.1", 53)
	for _, want := range []string{`DOMAIN = ["a.example.com","b.example.com"]`, `PROTOCOL_TYPE = "TCP"`, `FORWARD_PORT = 443`, `SUPPORTED_UPLOAD_COMPRESSION_TYPES = [0,1]`, `SESSION_TIMEOUT_SECONDS = 600.0`} {
		if !strings.Contains(got, want) {
			t.Fatal(want, got)
		}
	}
	inbound.Settings["extra_options"] = "UDP_PORT = 1"
	if _, err := parseMasterDNSInbound(inbound); err == nil {
		t.Fatal("managed option accepted")
	}
	inbound.Settings["extra_options"] = ""
	inbound.Settings["domain"] = "a\"\nUDP_PORT = 1"
	if _, err := parseMasterDNSInbound(inbound); err == nil {
		t.Fatal("injected domain accepted")
	}
}

func TestExtractMasterDNSBinary(t *testing.T) {
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(compressed)
	for name, body := range map[string]string{"server_config.toml": "x", "MasterDnsVPN_Server_Linux_AMD64_v1": "\x7fELFbinary"} {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0o700, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	_ = archive.Close()
	_ = compressed.Close()
	sum := sha256.Sum256(buffer.Bytes())
	body, err := extractDNSBinary(buffer.Bytes(), hex.EncodeToString(sum[:]), "MasterDnsVPN_Server")
	if err != nil || string(body) != "\x7fELFbinary" {
		t.Fatal(string(body), err)
	}
	if _, err := extractDNSBinary(buffer.Bytes(), strings.Repeat("0", 64), "MasterDnsVPN_Server"); err == nil {
		t.Fatal("wrong checksum accepted")
	}
}
