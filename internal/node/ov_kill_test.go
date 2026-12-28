package node

import (
	"bufio"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestKillOVClientWaitsForManagementGreeting(t *testing.T) {
	dir := t.TempDir()
	listener, err := net.Listen("unix", filepath.Join(dir, "management.sock"))
	if err != nil {
		t.Skipf("unix sockets are unavailable: %v", err)
	}
	defer listener.Close()

	received := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		time.Sleep(100 * time.Millisecond)
		if _, err := fmt.Fprint(conn, ">INFO:OpenVPN Management Interface Version 5\r\n"); err != nil {
			received <- ""
			return
		}
		reader := bufio.NewReader(conn)
		command, _ := reader.ReadString('\n')
		fmt.Fprint(conn, ">LOG:noise\r\nSUCCESS: common name 'alice' found, 1 client(s) killed\r\n")
		_, _ = reader.ReadString('\n')
		received <- command
	}()

	killOVClient(dir, "alice")

	select {
	case command := <-received:
		if command != "kill alice\n" {
			t.Fatalf("management command = %q", command)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("kill command never reached the management socket")
	}
}
