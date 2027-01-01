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
	if got := config.toml("192.0.2.1"); !strings.Contains(got, `DOMAIN = ["t.example.com"]`) || !strings.Contains(got, `UDP_HOST = "192.0.2.1"`) {
		t.Fatal(got)
	}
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
	body, err := extractMasterDNSBinary(buffer.Bytes(), hex.EncodeToString(sum[:]))
	if err != nil || string(body) != "\x7fELFbinary" {
		t.Fatal(string(body), err)
	}
	if _, err := extractMasterDNSBinary(buffer.Bytes(), strings.Repeat("0", 64)); err == nil {
		t.Fatal("wrong checksum accepted")
	}
}
