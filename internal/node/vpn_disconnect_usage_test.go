//go:build unix

package node

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVPNDisconnectsDuringCollection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "usage.tsv")
	if err := os.WriteFile(path, []byte("openvpn:7\t5\trb1_bWFpbg\n"), 0600); err != nil {
		t.Fatal(err)
	}
	collected := make(chan map[userUsageKey]int64, 1)
	if err := withVPNFileLock(filepath.Join(dir, "accounting.tsv.lock"), func() {
		go func() { collected <- drainVPNDisconnects(dir, true) }()
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString("openvpn:7\t8\tmain\n"); err != nil {
			t.Fatal(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	key := userUsageKey{UID: "openvpn:7", InboundTag: "main"}
	if got := (<-collected)[key]; got != 13 {
		t.Fatalf("got %d bytes, want 13", got)
	}
	if len(drainVPNDisconnects(dir, true)) != 0 {
		t.Fatal("consumed disconnect records twice")
	}
}

func TestVPNDisconnectReadFailurePreservesSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.tsv")
	raw := "pptp:7\t13\n" + strings.Repeat("x", 70000)
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if partial, err := consumeVPNDisconnects(path, false); err == nil || len(partial) != 0 {
		t.Fatal("returned partial records after a read failure")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != raw {
		t.Fatal("removed unprocessed records")
	}
}
