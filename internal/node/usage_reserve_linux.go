package node

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Reserve real blocks before asking sources to reset counters. KEEP_SIZE
// leaves the encoded spool length exact. Some filesystems lack fallocate.
func reserveUsageSpace(f *os.File, size int64) error {
	err := unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, size)
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
		return nil
	}
	return err
}
