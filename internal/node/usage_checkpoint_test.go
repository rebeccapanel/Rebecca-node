package node

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	nodev1 "github.com/rebeccapanel/rebecca-node/internal/proto/node/v1"
	"github.com/rebeccapanel/rebecca-node/internal/xray"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestUsageRecoveredAfterDestinationFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage-spool.json")
	b, err := newPersistentUsageBuffer(path)
	if err != nil {
		t.Fatal(err)
	}
	// An old temp pathname must never be followed or clobbered.
	if err = os.Mkdir(path+".tmp", 0700); err != nil {
		t.Fatal(err)
	}
	if err = b.appendUsage([]xray.UserStat{{UID: "1", Value: 100}}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(path, path+".previous"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if id, _, err := b.userBatch([]xray.UserStat{{UID: "1", Value: 50}}); err == nil || id != "" {
		t.Fatal("uncommitted batch escaped")
	}
	if err = b.prepare(true); err == nil {
		t.Fatal("permitted further counter resets while storage unavailable")
	}
	// Simulate process loss with the original canonical file restored by the operator.
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(path+".previous", path); err != nil {
		t.Fatal(err)
	}
	restored, err := newPersistentUsageBuffer(path)
	if err != nil {
		t.Fatal(err)
	}
	id, stats, err := restored.userBatch(nil)
	if err != nil || id == "" || len(stats) != 1 || stats[0].Value != 150 {
		t.Fatalf("restored batch = %q %+v, %v", id, stats, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("spool is not private")
	}
}

func TestUsageFailedBundledAckCanRetryWithoutDoubleSubtraction(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spool")
	b, err := newPersistentUsageBuffer(path)
	if err != nil {
		t.Fatal(err)
	}
	user, _, err := b.userBatch([]xray.UserStat{{UID: "1", Value: 100}})
	if err != nil {
		t.Fatal(err)
	}
	traffic, _, _, err := b.outboundBatch([]xray.OutboundStat{{Tag: "out", Up: 50}}, []xray.InboundStat{{Tag: "in", Down: 60}})
	if err != nil {
		t.Fatal(err)
	}
	if err = b.appendUsage([]xray.UserStat{{UID: "1", Value: 25}}, []xray.OutboundStat{{Tag: "out", Down: 5}}, nil); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if u, o, err := b.acknowledge(user, traffic); err == nil || u || o {
		t.Fatal("acknowledged without committing")
	}
	if b.activeUserBatch != user || b.activeOutboundBatch != traffic || b.users["1"] != 125 || b.inbounds["in"].Down != 60 {
		t.Fatal("failed ACK altered pending data")
	}
	if err = os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err = b.prepare(true); err != nil {
		t.Fatal(err)
	}
	defer b.discardStage()
	if u, o, err := b.acknowledge(user, traffic); err != nil || !u || !o {
		t.Fatalf("retry failed: %v", err)
	}
	restored, err := newPersistentUsageBuffer(path)
	if err != nil {
		t.Fatal(err)
	}
	if restored.users["1"] != 25 || restored.pending["out"].Down != 5 || len(restored.inbounds) != 0 || restored.activeUserBatch != "" {
		t.Fatal("durable state lost new traffic or replayed old data")
	}
}

func TestUsageCorruptionReportedAndRecoveredWithoutRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "spool")
	if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	b, err := newPersistentUsageBuffer(path)
	if !errors.Is(err, errUsageSpoolUnknownFmt) {
		t.Fatal(err)
	}
	s := &Server{usage: b, core: &xray.Core{}}
	api := grpcAPI{server: s}
	if _, err := api.CollectAllUsage(t.Context(), &nodev1.CollectAllUsageRequest{Reset_: true}); status.Code(err) != codes.Unavailable {
		t.Fatal(err)
	}
	if s.nativeErrors["usage-storage"] == "" {
		t.Fatal("storage failure missing from diagnostics")
	}
	if data, _ := os.ReadFile(path); string(data) != "damaged" {
		t.Fatal("overwrote unreadable spool")
	}
	if err := os.WriteFile(path, []byte(`{"users":{"1":42}}`), 0600); err != nil {
		t.Fatal(err)
	}
	batch, err := api.CollectUserUsage(t.Context(), &nodev1.CollectUsageRequest{})
	if err != nil || len(batch.Stats) != 1 || batch.Stats[0].Value != 42 || s.nativeErrors["usage-storage"] != "" {
		t.Fatalf("recovery failed: %v %v", batch, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	repeat, err := api.CollectUserUsage(t.Context(), &nodev1.CollectUsageRequest{})
	if err != nil || repeat.BatchId != batch.BatchId {
		t.Fatal("unstable retry")
	}
	again, err := os.Stat(path)
	if err != nil || !os.SameFile(info, again) {
		t.Fatal("unchanged batch rewrote spool")
	}
}
