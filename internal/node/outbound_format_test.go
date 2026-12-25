package node

import "testing"

func TestLocalSocksDetailsAcceptsBothOutboundFormats(t *testing.T) {
	nested := map[string]any{"protocol": "socks", "settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": float64(9050), "users": []any{map[string]any{"user": "a", "pass": "b"}}}}}}
	flat := map[string]any{"protocol": "socks", "settings": map[string]any{"address": "127.0.0.1", "port": float64(9050), "user": "a", "pass": "b"}}
	for name, outbound := range map[string]map[string]any{"nested": nested, "flat": flat} {
		port, user, pass, ok := localSocksDetails(outbound)
		if !ok || port != 9050 || user != "a" || pass != "b" {
			t.Errorf("%s: %d %q %q %v", name, port, user, pass, ok)
		}
	}
}
