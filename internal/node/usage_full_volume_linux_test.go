//go:build linux

package node

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	nodev1 "github.com/rebeccapanel/rebecca-node/internal/proto/node/v1"
	"github.com/rebeccapanel/rebecca-node/internal/xray"
	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// REBECCA_TEST_USAGE_TMPFS names an empty, disposable Linux tmpfs of at most
// 4 MiB. The test only fills this mount, and removes its reservation on exit.
func TestUsageFullVolume(t *testing.T) {
	dir := os.Getenv("REBECCA_TEST_USAGE_TMPFS")
	if dir == "" {
		t.Skip("requires a disposable small tmpfs")
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fs.Type != unix.TMPFS_MAGIC || uint64(fs.Bsize)*fs.Blocks > 4<<20 || len(entries) != 0 {
		t.Fatal("requires an empty tmpfs of at most 4 MiB")
	}
	temp, err := os.MkdirTemp(dir, "usage-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(temp); err != nil {
			t.Error(err)
		}
	})
	filler := filepath.Join(temp, "reservation")
	file, err := os.OpenFile(filler, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	block := make([]byte, fs.Bsize)
	for {
		if _, err = file.Write(block); err != nil {
			break
		}
	}
	if closeErr := file.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !errors.Is(err, unix.ENOSPC) {
		t.Fatalf("expected a full tmpfs: %v", err)
	}
	b, err := newPersistentUsageBuffer(filepath.Join(temp, "usage-spool.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{core: &xray.Core{}, usage: b, ov: newOVManager(t.TempDir(), "binary")}
	rpc := &grpcAPI{server: s}
	if err = os.MkdirAll(s.ov.baseDir, 0700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(s.ov.baseDir, "usage.tsv")
	record := "openvpn:93761\t8193\n"
	if err = os.WriteFile(src, []byte(record), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = rpc.CollectUserUsage(t.Context(), &nodev1.CollectUsageRequest{Reset_: true}); status.Code(err) != codes.Unavailable {
		t.Fatalf("expected storage rejection: %v", err)
	}
	if _, err = rpc.CollectUserUsage(t.Context(), &nodev1.CollectUsageRequest{}); status.Code(err) != codes.Unavailable {
		t.Fatalf("preview cleared a current fault: %v", err)
	}
	data, err := os.ReadFile(src)
	if err != nil || string(data) != record {
		t.Fatalf("source was consumed: %q, %v", data, err)
	}
	health, err := rpc.Health(t.Context(), &nodev1.HealthRequest{})
	if err != nil || health.GetRuntime() == nil {
		t.Fatalf("health failed: %v", err)
	}
	diagnosed := false
	for _, s := range health.GetRuntime().GetProtocolStatuses() {
		if s.GetProtocol() == "usage-storage/configuration" && s.GetState() == "error" {
			diagnosed = true
		}
	}
	if !diagnosed {
		t.Fatalf("missing diagnostics: %v", health.GetRuntime().GetProtocolStatuses())
	}
	if err = os.Remove(filler); err != nil {
		t.Fatal(err)
	}
	batch, err := rpc.CollectUserUsage(t.Context(), &nodev1.CollectUsageRequest{Reset_: true})
	if err != nil || len(batch.GetStats()) != 1 || batch.Stats[0].Value != 8193 {
		t.Fatalf("recovery failed: %v, %v", batch, err)
	}
	ack, err := rpc.AckUserUsage(t.Context(), &nodev1.AckUsageRequest{BatchId: batch.BatchId})
	if err != nil || !ack.GetAcknowledged() {
		t.Fatalf("receipt failed: %v, %v", ack, err)
	}
	next, err := rpc.CollectUserUsage(t.Context(), &nodev1.CollectUsageRequest{Reset_: true})
	if err != nil || len(next.GetStats()) != 0 {
		t.Fatalf("second delivery: %v, %v", next, err)
	}
}
