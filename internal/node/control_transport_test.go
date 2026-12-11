package node

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rebeccapanel/rebecca-node/internal/controltransport"
	nodev1 "github.com/rebeccapanel/rebecca-node/internal/proto/node/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func TestControlActivationDrainsOldCommandsAndSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	service, err := openControlTransport(ctx, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	certFile, _ := writeSelfSignedCert(t, dir, "fixture", []string{"master.test"})
	cert, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	profile := &nodev1.TransportProfile{
		Generation: 1, Direction: controltransport.Reverse, MasterEndpoint: "127.0.0.1:1", MasterTrustPem: string(cert),
	}
	if response, err := service.Prepare(ctx, profile); err != nil || response.GetCertificatePem() == "" {
		t.Fatalf("prepare without affecting the active direction: %v", err)
	}
	gateway := peer.NewContext(ctx, &peer.Peer{Addr: reverseAddress{Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}, generation: 1}})
	info := &grpc.UnaryServerInfo{FullMethod: nodev1.NodeRuntimeService_SyncConfig_FullMethodName}
	passed := func(context.Context, any) (any, error) { return &nodev1.RuntimeActionResponse{}, nil }
	if _, err := service.unary(gateway, nil, info, passed); status.Code(err) != codes.Unavailable {
		t.Fatalf("prepared path accepted a command: %v", err)
	}

	running := make(chan struct{})
	release := make(chan struct{})
	operation := make(chan error, 1)
	go func() {
		_, err := service.unary(ctx, nil, info, func(context.Context, any) (any, error) {
			close(running)
			<-release
			return &nodev1.RuntimeActionResponse{}, nil
		})
		operation <- err
	}()
	<-running
	activate := &nodev1.TransportActivation{Direction: controltransport.Reverse, Generation: 1}
	activated := make(chan error, 1)
	go func() {
		_, err := service.Activate(gateway, activate)
		activated <- err
	}()
	select {
	case err := <-activated:
		close(release)
		t.Fatalf("activation overtook an active command: %v", err)
	case <-time.After(100 * time.Millisecond):
		close(release)
	}
	if err := <-operation; err != nil {
		t.Fatal(err)
	}
	if err := <-activated; err != nil {
		t.Fatal(err)
	}
	if _, err := service.unary(ctx, nil, info, passed); status.Code(err) != codes.Unavailable {
		t.Fatalf("old path accepted a command: %v", err)
	}
	if _, err := service.unary(gateway, nil, info, passed); err != nil {
		t.Fatal(err)
	}

	restarted, err := openControlTransport(ctx, dir, "")
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := restarted.Activate(gateway, activate)
	if err != nil || confirmed.GetAppliedGeneration() != 1 {
		t.Fatalf("retry after a lost activation response: %v %v", confirmed, err)
	}
	if _, err := restarted.Prepare(gateway, &nodev1.TransportProfile{Direction: controltransport.Direct, Generation: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.Activate(ctx, &nodev1.TransportActivation{Direction: controltransport.Direct, Generation: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.unary(ctx, nil, info, passed); status.Code(err) != codes.Unavailable {
		t.Fatalf("the old direct socket regained access after switching back: %v", err)
	}
	fresh := peer.NewContext(ctx, &peer.Peer{Addr: directControlAddress{Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}, generation: 2}})
	if _, err := restarted.unary(fresh, nil, info, passed); err != nil {
		t.Fatal(err)
	}

	infoOnDisk, err := os.Stat(filepath.Join(dir, "control-transport.json"))
	if err != nil || infoOnDisk.Mode().Perm() != 0600 {
		t.Fatalf("transport state file is missing or not private: %v", err)
	}
	if grpcPeerIP(gateway) != "127.0.0.1" {
		t.Fatal("proxy peer address leaked into the runtime API rule")
	}
}

func TestCancelReverseTunnelWhileAwaitingAdmission(t *testing.T) {
	certFile, keyFile := writeSelfSignedCert(t, t.TempDir(), "master", []string{"master.test"})
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{pair}, NextProtos: []string{controltransport.ALPN},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	received := make(chan error, 1)
	go func() {
		conn, err := server.Accept()
		if err != nil {
			received <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		var generation [8]byte
		_, err = io.ReadFull(conn, generation[:])
		received <- err
		_, _ = io.Copy(io.Discard, conn)
	}()
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	profile := &nodev1.TransportProfile{MasterEndpoint: server.Addr().String(), Generation: 1}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	finished := make(chan error, 1)
	go func() {
		conn, err := dialReverseTunnel(ctx, profile, &tls.Config{
			RootCAs: roots, ServerName: "master.test", NextProtos: []string{controltransport.ALPN},
		})
		if conn != nil {
			_ = conn.Close()
		}
		finished <- err
	}()
	select {
	case err := <-received:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("master did not receive generation")
	}
	cancel()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected canceled admission, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("canceled tunnel still waiting for the admission reply")
	}
}
