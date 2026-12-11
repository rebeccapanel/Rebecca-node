package node

import (
	"context"
	"testing"
	"time"
)

func TestXrayWatchdogCancelsRecoveryDelay(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	exits, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		(&Server{}).watchXray(ctx, exits, []time.Duration{time.Hour})
	}()
	select {
	case exits <- struct{}{}:
	case <-time.After(time.Second):
		t.Fatal("watchdog did not observe the stopped Xray process")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watchdog did not cancel its recovery delay")
	}
}
