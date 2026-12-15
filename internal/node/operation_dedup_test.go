package node

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	appconfig "github.com/rebeccapanel/rebecca-node/internal/config"
	nodev1 "github.com/rebeccapanel/rebecca-node/internal/proto/node/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestOperationDeduperKeepsBoundedRecentReceiptWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	deduper := newOperationDeduper(path)
	info := &grpc.UnaryServerInfo{FullMethod: nodev1.NodeRuntimeService_RestartRuntime_FullMethodName}
	handler := func(context.Context, any) (any, error) {
		return &nodev1.RuntimeActionResponse{Accepted: true}, nil
	}
	for i := 0; i < maxOperationReceipts+52; i++ {
		req := &nodev1.RuntimeConfigRequest{OperationId: fmt.Sprintf("operation-%d", i)}
		if _, err := deduper.unaryServerInterceptor(context.Background(), req, info, handler); err != nil {
			t.Fatal(err)
		}
	}

	reloaded := newOperationDeduper(path)
	if len(reloaded.receipts) != maxOperationReceipts {
		t.Fatalf("loaded receipts = %d, want %d", len(reloaded.receipts), maxOperationReceipts)
	}
	if _, ok := reloaded.receipts[info.FullMethod+"\x00operation-"+fmt.Sprint(maxOperationReceipts+51)]; !ok {
		t.Fatal("newest operation receipt was not retained")
	}
}

func TestOperationDeduperPersistsSuccessfulMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.json")
	info := &grpc.UnaryServerInfo{FullMethod: "/rebecca.node.v1.NodeRuntimeService/RestartService"}
	req := &nodev1.ServiceRestartRequest{OperationId: "operation-1"}
	var calls atomic.Int32
	handler := func(context.Context, any) (any, error) {
		calls.Add(1)
		return &nodev1.RuntimeActionResponse{OperationId: "operation-1", Accepted: true}, nil
	}

	if _, err := newOperationDeduper(path).unaryServerInterceptor(context.Background(), req, info, handler); err != nil {
		t.Fatal(err)
	}
	response, err := newOperationDeduper(path).unaryServerInterceptor(context.Background(), req, info, handler)
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 || !response.(*nodev1.RuntimeActionResponse).GetAccepted() {
		t.Fatalf("duplicate operation executed again: calls=%d response=%v", calls.Load(), response)
	}
}

func TestOperationDeduperCoalescesConcurrentMutation(t *testing.T) {
	deduper := newOperationDeduper(filepath.Join(t.TempDir(), "receipts.json"))
	info := &grpc.UnaryServerInfo{FullMethod: "/rebecca.node.v1.NodeRuntimeService/RebootHost"}
	req := &nodev1.HostRebootRequest{OperationId: "operation-2"}
	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	handler := func(context.Context, any) (any, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		return &nodev1.RuntimeActionResponse{OperationId: "operation-2", Accepted: true}, nil
	}
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := deduper.unaryServerInterceptor(context.Background(), req, info, handler); err != nil {
				t.Errorf("mutation failed: %v", err)
			}
		}()
	}
	<-started
	close(release)
	wait.Wait()
	if calls.Load() != 1 {
		t.Fatalf("concurrent duplicate executed %d times", calls.Load())
	}
}

func TestRevisionInterceptorRejectsStaleConfig(t *testing.T) {
	server := &Server{settings: appconfig.Settings{RebeccaDataDir: t.TempDir()}}
	server.saveConfigCache(`{"inbounds":[]}`, "127.0.0.1", nil, nil, nil, nil)
	server.setAppliedRevision(7)
	err := server.validateDesiredRevision(&nodev1.RuntimeConfigRequest{DesiredRevision: 6})
	if err == nil {
		t.Fatal("stale revision was accepted")
	}
}

func TestHostOperationUncertainIntentSurvivesProcessExit(t *testing.T) {
	dir := os.Getenv("REBECCA_RECEIPT_CRASH_FIXTURE")
	if dir == "" {
		dir = t.TempDir()
		child := exec.Command(os.Args[0], "-test.run", "^TestHostOperationUncertainIntentSurvivesProcessExit$")
		child.Env = append(os.Environ(), "REBECCA_RECEIPT_CRASH_FIXTURE="+dir)
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("crash fixture: %v %s", err, output)
		}
	}
	receipt := newOperationDeduper(filepath.Join(dir, "receipts"))
	info := &grpc.UnaryServerInfo{FullMethod: nodev1.NodeRuntimeService_RestartService_FullMethodName}
	handler := func(context.Context, any) (any, error) {
		file, err := os.OpenFile(filepath.Join(dir, "effects"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.WriteString("effect\n"); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		if os.Getenv("REBECCA_RECEIPT_CRASH_FIXTURE") != "" {
			os.Exit(0)
		}
		return &nodev1.RuntimeActionResponse{Accepted: true}, nil
	}
	_, err := receipt.unaryServerInterceptor(t.Context(), &nodev1.ServiceRestartRequest{OperationId: "same-id"}, info, handler)
	if status.Code(err) != codes.Aborted {
		t.Fatalf("receiver should require reconciliation, got %v", err)
	}
	output, err := os.ReadFile(filepath.Join(dir, "effects"))
	if err != nil || string(output) != "effect\n" {
		t.Fatalf("effect repeated after crash: %q, %v", output, err)
	}
}
