package node

import (
	"bytes"
	"encoding/base64"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/rebeccapanel/rebecca-node/internal/xray"
)

type usageBuffer struct {
	mu                     sync.Mutex
	batchNamespace         string
	spoolPath              string
	spoolBuf               []byte
	dirty                  bool
	needsLoad              bool
	recoveryPending        bool
	lastSpoolSize          int64
	stage                  *os.File
	nextBatch              uint64
	pending                map[string]xray.OutboundStat
	inbounds               map[string]xray.InboundStat
	users                  map[string]int64
	activeOutboundBatch    string
	activeOutboundSnapshot map[string]xray.OutboundStat
	activeInboundSnapshot  map[string]xray.InboundStat
	activeUserBatch        string
	activeUserSnapshot     map[string]int64
}

type usageBufferSpool struct {
	NextBatch              uint64                       `json:"next_batch"`
	Pending                map[string]xray.OutboundStat `json:"pending,omitempty"`
	Inbounds               map[string]xray.InboundStat  `json:"inbounds,omitempty"`
	Users                  map[string]int64             `json:"users,omitempty"`
	ActiveOutboundBatch    string                       `json:"active_outbound_batch,omitempty"`
	ActiveOutboundSnapshot map[string]xray.OutboundStat `json:"active_outbound_snapshot,omitempty"`
	ActiveInboundSnapshot  map[string]xray.InboundStat  `json:"active_inbound_snapshot,omitempty"`
	ActiveUserBatch        string                       `json:"active_user_batch,omitempty"`
	ActiveUserSnapshot     map[string]int64             `json:"active_user_snapshot,omitempty"`
}

func newUsageBuffer() *usageBuffer {
	return &usageBuffer{
		pending:  map[string]xray.OutboundStat{},
		inbounds: map[string]xray.InboundStat{},
		users:    map[string]int64{},
	}
}

func newPersistentUsageBuffer(spoolPath string) (*usageBuffer, error) {
	buffer := newUsageBuffer()
	buffer.spoolPath = spoolPath
	err := buffer.load()
	buffer.needsLoad = err != nil
	return buffer, err
}

// Reloading an unreadable spool is restricted to the accounting worker. Other
// node services stay available, and no new counters overwrite the old file.
func (buffer *usageBuffer) load() error {
	namespace, err := newUUID()
	if err != nil {
		return err
	}
	buffer.batchNamespace = namespace
	if buffer.spoolPath == "" {
		return nil
	}

	// A fully written recovery copy can remain if installing it at the
	// canonical path failed. Validate it before replacing anything.
	ready := buffer.spoolPath + ".ready"
	if data, err := readUsageSpool(ready); err == nil {
		if !bytes.HasPrefix(data, []byte(usageSpoolMagic)) {
			return errUsageSpoolCorrupt
		}
		if _, err := decodeUsageSpool(data); err != nil {
			return err
		}
		if err := os.Rename(ready, buffer.spoolPath); err != nil {
			return err
		}
		if err := syncUsageDirectory(buffer.spoolPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	data, err := readUsageSpool(buffer.spoolPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return errUsageSpoolCorrupt
	}

	state, err := decodeUsageSpool(data)
	if err != nil {
		return err
	}
	buffer.lastSpoolSize = int64(len(data))
	buffer.nextBatch = state.NextBatch
	buffer.pending = state.Pending
	if buffer.pending == nil {
		buffer.pending = map[string]xray.OutboundStat{}
	}
	buffer.inbounds = state.Inbounds
	if buffer.inbounds == nil {
		buffer.inbounds = map[string]xray.InboundStat{}
	}
	buffer.users = state.Users
	if buffer.users == nil {
		buffer.users = map[string]int64{}
	}
	buffer.activeOutboundBatch = state.ActiveOutboundBatch
	buffer.activeOutboundSnapshot = state.ActiveOutboundSnapshot
	buffer.activeInboundSnapshot = state.ActiveInboundSnapshot
	buffer.activeUserBatch = state.ActiveUserBatch
	buffer.activeUserSnapshot = state.ActiveUserSnapshot
	return nil
}

func readUsageSpool(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("usage spool must be a regular file")
	}
	return os.ReadFile(path)
}

// prepare is called before consuming runtime counters. A new private staging
// file also avoids collisions with old temp files or following temp symlinks.
func (b *usageBuffer) prepare(reserve bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.needsLoad {
		if err := b.load(); err != nil {
			return err
		}
		b.needsLoad = false
	}
	if b.dirty {
		if err := b.persistLocked(); err != nil {
			return err
		}
	}
	if !reserve {
		return nil
	}
	if err := b.openStage(); err != nil {
		return err
	}
	if b.stage != nil {
		if err := reserveUsageSpace(b.stage, max(4096, b.lastSpoolSize)); err != nil {
			b.discardStage()
			return err
		}
	}
	return nil
}

func (b *usageBuffer) openStage() error {
	if b.spoolPath == "" || b.stage != nil {
		return nil
	}
	dir := filepath.Dir(b.spoolPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if b.recoveryPending {
		if err := os.Rename(b.spoolPath+".ready", b.spoolPath); err != nil {
			return err
		}
		b.recoveryPending = false
		if err := syncUsageDirectory(b.spoolPath); err != nil {
			return err
		}
	}
	f, err := os.CreateTemp(dir, ".usage-spool-*")
	if err == nil {
		b.stage = f
	}
	return err
}

func (b *usageBuffer) discardStage() {
	if b.stage != nil {
		_ = b.stage.Close()
		_ = os.Remove(b.stage.Name())
		b.stage = nil
	}
}

func (b *usageBuffer) persistLocked() error {
	if !b.dirty {
		return nil
	}
	if b.needsLoad {
		return errors.New("usage spool must be restored before writing")
	}
	if b.spoolPath == "" {
		b.dirty = false
		return nil
	}
	state := usageBufferSpool{
		NextBatch:              b.nextBatch,
		Pending:                b.pending,
		Inbounds:               b.inbounds,
		Users:                  b.users,
		ActiveOutboundBatch:    b.activeOutboundBatch,
		ActiveOutboundSnapshot: b.activeOutboundSnapshot,
		ActiveInboundSnapshot:  b.activeInboundSnapshot,
		ActiveUserBatch:        b.activeUserBatch,
		ActiveUserSnapshot:     b.activeUserSnapshot,
	}
	b.spoolBuf = encodeUsageSpool(state, b.spoolBuf)
	if err := b.openStage(); err != nil {
		return err
	}
	defer b.discardStage()
	if _, err := b.stage.Write(b.spoolBuf); err != nil {
		return err
	}
	if err := b.stage.Sync(); err != nil {
		return err
	}
	if err := b.stage.Close(); err != nil {
		return err
	}
	if err := os.Rename(b.stage.Name(), b.spoolPath); err != nil {
		if rescueErr := os.Rename(b.stage.Name(), b.spoolPath+".ready"); rescueErr != nil {
			return errors.Join(err, rescueErr)
		}
		b.stage = nil
		b.recoveryPending = true
		return errors.Join(err, syncUsageDirectory(b.spoolPath))
	}
	b.stage = nil
	if err := syncUsageDirectory(b.spoolPath); err != nil {
		return err
	}
	b.lastSpoolSize = int64(len(b.spoolBuf))
	b.dirty = false
	return nil
}

func syncUsageDirectory(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// writeFileSync writes data to path and fsyncs the file before closing, so the
// bytes are on stable storage before the spool is renamed into place. A plain
// os.WriteFile only guarantees the write reached the OS cache, which a power
// loss can still drop.
func writeFileSync(path string, data []byte, perm os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// syncDir fsyncs a directory so a rename inside it is durable. Best-effort:
// some platforms (notably Windows) do not support syncing a directory handle,
// where the rename is durable enough on its own.
func syncDir(dir string) {
	handle, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = handle.Sync()
	_ = handle.Close()
}

func replaceFile(sourcePath, targetPath string) error {
	if runtime.GOOS == "windows" {
		_ = os.Remove(targetPath)
	}
	return os.Rename(sourcePath, targetPath)
}

func (b *usageBuffer) addOutboundLocked(samples []xray.OutboundStat) {
	for _, sample := range samples {
		if sample.Tag == "" || (sample.Up <= 0 && sample.Down <= 0) {
			continue
		}
		b.dirty = true
		current := b.pending[sample.Tag]
		current.Tag = sample.Tag
		current.Up = addUsageCounter(current.Up, sample.Up)
		current.Down = addUsageCounter(current.Down, sample.Down)
		b.pending[sample.Tag] = current
	}
}

func (b *usageBuffer) addInboundLocked(samples []xray.InboundStat) {
	for _, sample := range samples {
		if sample.Tag == "" || (sample.Up <= 0 && sample.Down <= 0) {
			continue
		}
		b.dirty = true
		current := b.inbounds[sample.Tag]
		current.Tag = sample.Tag
		current.Up = addUsageCounter(current.Up, sample.Up)
		current.Down = addUsageCounter(current.Down, sample.Down)
		b.inbounds[sample.Tag] = current
	}
}

func addUsageCounter(current, delta int64) int64 {
	if delta <= 0 {
		return current
	}
	if current < 0 {
		current = 0
	}
	if current > math.MaxInt64-delta {
		return math.MaxInt64
	}
	return current + delta
}

func (b *usageBuffer) appendUsage(users []xray.UserStat, out []xray.OutboundStat, in []xray.InboundStat) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.addUsersLocked(users)
	b.addOutboundLocked(out)
	b.addInboundLocked(in)
	return b.persistLocked()
}

func (b *usageBuffer) outboundBatch(outbounds []xray.OutboundStat, inbounds []xray.InboundStat) (string, []xray.OutboundStat, []xray.InboundStat, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.addOutboundLocked(outbounds)
	b.addInboundLocked(inbounds)
	if b.activeOutboundBatch != "" {
		if err := b.persistLocked(); err != nil {
			return "", nil, nil, err
		}
		return b.activeOutboundBatch, outboundSnapshotResult(b.activeOutboundSnapshot), inboundSnapshotResult(b.activeInboundSnapshot), nil
	}

	snapshot := make(map[string]xray.OutboundStat, len(b.pending))
	for tag, item := range b.pending {
		if item.Up == 0 && item.Down == 0 {
			continue
		}
		snapshot[tag] = item
	}
	inboundSnapshot := make(map[string]xray.InboundStat, len(b.inbounds))
	for tag, item := range b.inbounds {
		if item.Up == 0 && item.Down == 0 {
			continue
		}
		inboundSnapshot[tag] = item
	}
	if len(snapshot) == 0 && len(inboundSnapshot) == 0 {
		return "", nil, nil, b.persistLocked()
	}
	b.dirty = true
	b.nextBatch++
	batchID := b.batchID()
	b.activeOutboundBatch = batchID
	b.activeOutboundSnapshot = snapshot
	b.activeInboundSnapshot = inboundSnapshot
	if err := b.persistLocked(); err != nil {
		return "", nil, nil, err
	}
	return batchID, outboundSnapshotResult(snapshot), inboundSnapshotResult(inboundSnapshot), nil
}

func (b *usageBuffer) addUsersLocked(samples []xray.UserStat) {
	for _, sample := range samples {
		if sample.UID == "" || sample.Value == 0 {
			continue
		}
		b.dirty = true
		key := userUsageBufferKey(sample.UID, sample.InboundTag)
		b.users[key] = addUsageCounter(b.users[key], sample.Value)
	}
}

func (b *usageBuffer) userBatch(samples []xray.UserStat) (string, []xray.UserStat, error) {
	return b.userBatchWithInbounds(samples, nil)
}

func (b *usageBuffer) userBatchWithInbounds(samples []xray.UserStat, inbounds []xray.InboundStat) (string, []xray.UserStat, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.addUsersLocked(samples)
	b.addInboundLocked(inbounds)
	if b.activeUserBatch != "" {
		if err := b.persistLocked(); err != nil {
			return "", nil, err
		}
		return b.activeUserBatch, userSnapshotResult(b.activeUserSnapshot), nil
	}

	snapshot := make(map[string]int64, len(b.users))
	for uid, value := range b.users {
		if value == 0 {
			continue
		}
		snapshot[uid] = value
	}
	if len(snapshot) == 0 {
		return "", nil, b.persistLocked()
	}
	b.dirty = true
	b.nextBatch++
	batchID := b.batchID()
	b.activeUserBatch = batchID
	b.activeUserSnapshot = snapshot
	if err := b.persistLocked(); err != nil {
		return "", nil, err
	}
	return batchID, userSnapshotResult(snapshot), nil
}

func (b *usageBuffer) subtractUsers() {
	for uid, value := range b.activeUserSnapshot {
		current, exists := b.users[uid]
		if !exists {
			continue
		}
		current -= value
		if current <= 0 {
			delete(b.users, uid)
			continue
		}
		b.users[uid] = current
	}
	b.activeUserBatch = ""
	b.activeUserSnapshot = nil
}

func (b *usageBuffer) subtractTraffic() {
	for tag, item := range b.activeOutboundSnapshot {
		current, exists := b.pending[tag]
		if !exists {
			continue
		}
		current.Up -= item.Up
		current.Down -= item.Down
		if current.Up <= 0 && current.Down <= 0 {
			delete(b.pending, tag)
			continue
		}
		current.Tag = tag
		b.pending[tag] = current
	}
	for tag, item := range b.activeInboundSnapshot {
		current, exists := b.inbounds[tag]
		if !exists {
			continue
		}
		current.Up -= item.Up
		current.Down -= item.Down
		if current.Up <= 0 && current.Down <= 0 {
			delete(b.inbounds, tag)
			continue
		}
		current.Tag = tag
		b.inbounds[tag] = current
	}
	b.activeOutboundBatch = ""
	b.activeOutboundSnapshot = nil
	b.activeInboundSnapshot = nil
}

// Keep the receipt and outstanding snapshot retryable if the ACK cannot be
// committed. Both halves of a bundled ACK share one disk write.
func (b *usageBuffer) acknowledge(users, traffic string) (bool, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ackUsers := users != "" && users == b.activeUserBatch
	ackTraffic := traffic != "" && traffic == b.activeOutboundBatch
	if !ackUsers && !ackTraffic {
		return false, false, nil
	}
	userSnapshot, outboundSnapshot, inboundSnapshot := b.activeUserSnapshot, b.activeOutboundSnapshot, b.activeInboundSnapshot
	if ackUsers {
		b.subtractUsers()
	}
	if ackTraffic {
		b.subtractTraffic()
	}
	b.dirty = true
	if err := b.persistLocked(); err != nil {
		if ackUsers {
			b.activeUserBatch, b.activeUserSnapshot = users, userSnapshot
			for key, v := range userSnapshot {
				b.users[key] = addUsageCounter(b.users[key], v)
			}
		}
		if ackTraffic {
			b.activeOutboundBatch, b.activeOutboundSnapshot, b.activeInboundSnapshot = traffic, outboundSnapshot, inboundSnapshot
			for _, v := range outboundSnapshot {
				b.addOutboundLocked([]xray.OutboundStat{v})
			}
			for _, v := range inboundSnapshot {
				b.addInboundLocked([]xray.InboundStat{v})
			}
		}
		return false, false, err
	}
	return ackUsers, ackTraffic, nil
}

func outboundSnapshotResult(snapshot map[string]xray.OutboundStat) []xray.OutboundStat {
	result := make([]xray.OutboundStat, 0, len(snapshot))
	for _, item := range snapshot {
		if item.Up != 0 || item.Down != 0 {
			result = append(result, item)
		}
	}
	return result
}

func inboundSnapshotResult(snapshot map[string]xray.InboundStat) []xray.InboundStat {
	result := make([]xray.InboundStat, 0, len(snapshot))
	for _, item := range snapshot {
		if item.Up != 0 || item.Down != 0 {
			result = append(result, item)
		}
	}
	return result
}

func userSnapshotResult(snapshot map[string]int64) []xray.UserStat {
	result := make([]xray.UserStat, 0, len(snapshot))
	for key, value := range snapshot {
		if value != 0 {
			uid, inboundTag := parseUserUsageBufferKey(key)
			result = append(result, xray.UserStat{UID: uid, Value: value, InboundTag: inboundTag})
		}
	}
	return result
}

func userUsageBufferKey(uid, inboundTag string) string {
	if inboundTag == "" {
		return uid
	}
	return uid + "\x00" + base64.RawURLEncoding.EncodeToString([]byte(inboundTag))
}

func parseUserUsageBufferKey(key string) (string, string) {
	uid, encodedTag, found := strings.Cut(key, "\x00")
	if !found {
		return key, ""
	}
	decoded, err := base64.RawURLEncoding.DecodeString(encodedTag)
	if err != nil {
		return uid, ""
	}
	return uid, string(decoded)
}

func (b *usageBuffer) batchID() string {
	sequence := strconv.FormatUint(b.nextBatch, 10)
	if b.batchNamespace == "" {
		return sequence
	}
	return "v2." + b.batchNamespace + "." + sequence
}
