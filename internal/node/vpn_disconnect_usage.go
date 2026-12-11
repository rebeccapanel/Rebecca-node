package node

import (
	"bufio"
	"encoding/base64"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The OpenVPN and PPP disconnect hooks append under accounting.tsv.lock. Take
// the same lock through truncation so an arriving disconnect survives the poll.
func drainVPNDisconnects(dir string, readInboundTag bool) map[userUsageKey]int64 {
	path := filepath.Join(dir, "usage.tsv")
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) || (err == nil && info.Size() == 0) {
		return nil
	}
	var result map[userUsageKey]int64
	var readErr error
	if err == nil {
		err = withVPNFileLock(filepath.Join(dir, "accounting.tsv.lock"), func() {
			result, readErr = consumeVPNDisconnects(path, readInboundTag)
		})
	}
	if err = errors.Join(err, readErr); err != nil {
		log.Printf("failed to collect VPN disconnect records: %v", err)
	}
	return result
}

func consumeVPNDisconnects(path string, readInboundTag bool) (map[userUsageKey]int64, error) {
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	totals := make(map[userUsageKey]int64)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		parts := strings.SplitN(scanner.Text(), "\t", 4)
		if len(parts) < 2 {
			continue
		}
		value, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		if err != nil || value <= 0 {
			continue
		}
		tag := ""
		if readInboundTag && len(parts) >= 3 {
			tag = strings.TrimSpace(parts[2])
			if encoded, ok := strings.CutPrefix(tag, "rb1_"); ok {
				raw, err := base64.RawURLEncoding.DecodeString(encoded)
				tag = ""
				if err == nil {
					tag = string(raw)
				}
			}
		}
		addUserUsage(totals, strings.TrimSpace(parts[0]), tag, value)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if err := file.Truncate(0); err != nil {
		return nil, err
	}
	return totals, nil
}
