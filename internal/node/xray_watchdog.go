package node

import (
	"context"
	"log"
	"time"
)

var xrayRecoveryDelays = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 60 * time.Second}

const xrayStableAfter = 2 * time.Minute

func (s *Server) startXrayWatchdog() (func(), <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	exits := make(chan struct{}, 1)
	s.core.SetUnexpectedExitHandler(func() {
		select {
		case exits <- struct{}{}:
		default:
		}
	})
	go func() {
		defer close(done)
		s.watchXray(ctx, exits, xrayRecoveryDelays)
	}()
	return func() {
		cancel()
		s.core.SetUnexpectedExitHandler(nil)
	}, done
}

func (s *Server) watchXray(ctx context.Context, exits <-chan struct{}, delays []time.Duration) {
	failures := 0
	var recoveredAt time.Time
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-exits:
			if !ok {
				return
			}
		}
		log.Print("xray exited unexpectedly; scheduling recovery")
		if !recoveredAt.IsZero() && time.Since(recoveredAt) > xrayStableAfter {
			failures = 0
		}
		recovered := false
		for failures < len(delays) {
			timer := time.NewTimer(delays[failures])
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			failures++
			if s.recoverXray(ctx) {
				recovered, recoveredAt = true, time.Now()
				break
			}
		}
		if !recovered {
			log.Print("xray recovery gave up; it stays down until the next config sync")
		}
	}
}

func (s *Server) recoverXray(ctx context.Context) bool {
	s.runtimeMu.Lock()
	defer s.runtimeMu.Unlock()
	if ctx.Err() != nil || s.core.Started() {
		return true
	}
	s.mu.Lock()
	stopped := s.runtimeStopped
	s.mu.Unlock()
	if stopped {
		return true
	}
	if err := s.startCachedConfig(false); err != nil {
		log.Printf("xray recovery failed: %v", err)
		return false
	}
	if !s.core.Started() {
		return false
	}
	log.Print("xray recovered from the cached config")
	return true
}
