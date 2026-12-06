//go:build !linux

package node

import "os"

func reserveUsageSpace(_ *os.File, _ int64) error { return nil }
