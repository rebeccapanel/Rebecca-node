package node

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/rebeccapanel/rebecca-node/internal/xray"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const usageStorageMessage = "Usage storage is unavailable. Check the node data directory, free space and usage spool."
const usageCheckpointInterval = time.Minute

func (s *Server) checkUsageStorage(err error) error {
	s.usageStorageFailed = err != nil
	if err != nil {
		log.Printf("usage storage: %v", err)
		s.recordNativeIssue("usage-storage", usageStorageMessage)
		return status.Error(codes.Unavailable, usageStorageMessage)
	}
	s.recordNativeIssue("usage-storage", "")
	return nil
}

func (s *Server) prepareUsage(reserve bool) error {
	if err := s.usage.prepare(reserve || s.usageStorageFailed); err != nil {
		return s.checkUsageStorage(err)
	}
	return nil
}

func (s *Server) ackUsage(users, traffic string) (bool, bool, error) {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	if err := s.prepareUsage(false); err != nil {
		return false, false, err
	}
	defer s.usage.discardStage()
	u, o, err := s.usage.acknowledge(users, traffic)
	return u, o, s.checkUsageStorage(err)
}

func (s *Server) snapshotRunningUsage() error {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	return s.checkpointUsage(true, true)
}

// Collection RPCs already checkpoint active nodes. Only harvest streams which
// have gone a full interval without one; no extra online/IP probes are needed.
func (s *Server) runUsageCheckpoints(ctx context.Context) {
	timer := time.NewTicker(usageCheckpointInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if !s.usageMu.TryLock() {
				continue
			}
			users := time.Since(s.lastUserHarvest) >= usageCheckpointInterval
			traffic := time.Since(s.lastOutboundHarvest) >= usageCheckpointInterval
			if ctx.Err() == nil && (users || traffic) {
				if err := s.checkpointUsage(users, traffic); err != nil {
					log.Printf("usage checkpoint: %v", err)
				}
			}
			s.usageMu.Unlock()
		}
	}
}

func (s *Server) checkpointUsage(users, traffic bool) error {
	started := s.core.Started()
	if err := s.prepareUsage(users || started); err != nil {
		return err
	}
	defer s.usage.discardStage()
	var us []xray.UserStat
	var out []xray.OutboundStat
	var in []xray.InboundStat
	var userErr, outErr, inErr error
	if users {
		if started {
			us, _, userErr = s.collectXrayUserStats(5*time.Second, true)
		}
		vpnUsers, vpnInbounds := s.collectVPNUsage()
		us = append(us, vpnUsers...)
		in = append(in, vpnInbounds...)
	}
	if traffic && started {
		out, outErr = xray.QueryOutboundStats(s.settings.XrayAPIHost, s.settings.XrayAPIPort, 5*time.Second, true)
		var xrayIn []xray.InboundStat
		xrayIn, inErr = xray.QueryInboundStats(s.settings.XrayAPIHost, s.settings.XrayAPIPort, 5*time.Second, true)
		in = append(in, normalizeInboundStats(xrayIn)...)
	}
	if err := s.checkUsageStorage(s.usage.appendUsage(us, out, in)); err != nil {
		return err
	}
	if users && userErr == nil {
		s.lastUserHarvest = time.Now()
	}
	if traffic && outErr == nil && inErr == nil {
		s.lastOutboundHarvest = time.Now()
	}
	return errors.Join(userErr, outErr, inErr)
}
