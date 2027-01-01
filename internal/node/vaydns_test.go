package node

import (
	"encoding/binary"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func dnsTestQuery(name string) []byte {
	query := []byte{0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		query = append(append(query, byte(len(label))), label...)
	}
	return append(query, 0, 0, 16, 0, 1)
}

func dnsTestBackend(t *testing.T, mark byte) string {
	t.Helper()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		buffer := make([]byte, 512)
		for {
			_, client, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = server.WriteTo([]byte{mark}, client)
		}
	}()
	return server.LocalAddr().String()
}

func TestDNSFrontRouting(t *testing.T) {
	tunnel := dnsTestBackend(t, 't')
	front, err := startDNSFront("127.0.0.1:0", []dnsRoute{{domain: "example.com", backend: dnsTestBackend(t, 'z')}, {domain: "t.example.com", backend: tunnel}}, dnsTestBackend(t, 'r'), dnsTestBackend(t, 'f'), true)
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	for name, want := range map[string]byte{"abc.T.Example.com": 't', "t.example.com": 't', "nott.example.com": 'z', "example.org": 'r'} {
		client, err := net.Dial("udp", front.packets.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = client.Write(dnsTestQuery(name))
		reply := make([]byte, 16)
		if _, err := client.Read(reply); err != nil || reply[0] != want {
			t.Fatal(name, reply[0], err)
		}
		_ = client.Close()
	}
	other, err := net.Dial("udp", front.packets.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	_ = other.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = other.Write([]byte("not dns"))
	answer := make([]byte, 16)
	if _, err := other.Read(answer); err != nil || answer[0] != 'f' {
		t.Fatal("fallback", err)
	}
	public := net.ParseIP("203.0.113.7")
	if front.route("example.org", public).backend != "" || front.route("a.t.example.com", public).backend != tunnel {
		t.Fatal("public sources must only reach the tunnel")
	}
	reply := dnsRefused(dnsTestQuery("example.org"))
	if reply[3]&0x0f != 5 || reply[2]&0x80 == 0 || binary.BigEndian.Uint16(reply) != 0x1234 {
		t.Fatal(reply)
	}
}

func TestLocalSocksRefusesLocalTargets(t *testing.T) {
	server, err := startLocalSocks([]dnsLogin{{"user", "secret"}})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	for password, want := range map[string]byte{"secret": 2, "wrong!": 1} {
		client, err := net.Dial("tcp", server.listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = client.Write([]byte{5, 1, 2})
		method := make([]byte, 2)
		if _, err := io.ReadFull(client, method); err != nil || method[1] != 2 {
			t.Fatal(method, err)
		}
		_, _ = client.Write(append(append([]byte{1, 4}, "user\x06"...), password...))
		status := make([]byte, 2)
		if _, err := io.ReadFull(client, status); err != nil {
			t.Fatal(err)
		}
		if password == "secret" {
			_, _ = client.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80})
			if _, err := io.ReadFull(client, status); err != nil {
				t.Fatal(err)
			}
		}
		if status[1] != want {
			t.Fatal(password, status)
		}
		_ = client.Close()
	}
	for _, address := range []string{"10.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "0.0.0.0"} {
		if isPublicTarget(net.ParseIP(address)) {
			t.Fatal(address)
		}
	}
}

func TestVayDNSConfig(t *testing.T) {
	inbound := extraRuntimeInbound{Port: 53, Settings: map[string]any{
		"domain": "t.example.com", "private_key": strings.Repeat("ab", 32), "username": "u", "password": "p", "extra_options": "queue-size = 1024",
	}}
	config, err := parseVayDNSInbound(inbound)
	if err != nil {
		t.Fatal(err)
	}
	args := config.args("127.0.0.1:1", "server.key", "127.0.0.1:2")
	if !slices.Contains(args, "-queue-size") || !slices.Contains(args, "t.example.com") {
		t.Fatal(args)
	}
	inbound.Settings["disable_tcp"] = true
	if config, err = parseVayDNSInbound(inbound); err != nil || !slices.Contains(config.args("a:1", "k", "b:2"), "none") {
		t.Fatal(config, err)
	}
	inbound.Settings["fallback"] = "127.0.0.1:53"
	if _, err := parseVayDNSInbound(inbound); err == nil {
		t.Fatal("looping fallback accepted")
	}
	delete(inbound.Settings, "fallback")
	inbound.Settings["extra_options"] = "upstream = x"
	if _, err := parseVayDNSInbound(inbound); err == nil {
		t.Fatal("managed flag accepted")
	}
	inbound.Settings["extra_options"] = ""
	inbound.Settings["upstream_mode"] = "custom"
	inbound.Settings["upstream"] = "127.0.0.1:1080"
	if config, err = parseVayDNSInbound(inbound); err != nil || config.upstream != "127.0.0.1:1080" || len(config.logins) != 0 {
		t.Fatal(config, err)
	}
}

func TestDNSTTConfig(t *testing.T) {
	inbound := extraRuntimeInbound{Port: 53, Protocol: "dnstt", Settings: map[string]any{
		"domain": "t.example.com", "private_key": strings.Repeat("ab", 32), "username": "u", "password": "p", "mtu": float64(512),
	}}
	config, err := parseVayDNSInbound(inbound)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-udp", "127.0.0.1:1", "-privkey-file", "server.key", "-mtu", "512", "t.example.com", "127.0.0.1:2"}
	if got := config.args("127.0.0.1:1", "server.key", "127.0.0.1:2"); !slices.Equal(got, want) {
		t.Fatal(got)
	}
	inbound.Settings["domain"] = "a.example.com,b.example.com"
	if _, err := parseVayDNSInbound(inbound); err == nil {
		t.Fatal("two domains accepted")
	}
}
