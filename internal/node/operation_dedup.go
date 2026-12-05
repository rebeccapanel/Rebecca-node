package node

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	nodev1 "github.com/rebeccapanel/rebecca-node/internal/proto/node/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	maxOperationReceipts    = 2048
	maxOperationJournalSize = 8 << 20
)

type operationReceipt struct {
	Method     string `json:"method"`
	Response   []byte `json:"response"`
	RecordedAt int64  `json:"recorded_at"`
	Pending    bool   `json:"pending,omitempty"`
}

type operationDeduper struct {
	path         string
	mu           sync.Mutex
	receipts     map[string]operationReceipt
	inflight     map[string]chan struct{}
	journalBytes int64
}

type operationJournalEntry struct {
	Key     string           `json:"key"`
	Receipt operationReceipt `json:"receipt"`
}

func newOperationDeduper(path string) *operationDeduper {
	d := &operationDeduper{
		path:     path,
		receipts: make(map[string]operationReceipt),
		inflight: make(map[string]chan struct{}),
	}
	d.load()
	return d
}

func (d *operationDeduper) load() {
	raw, err := os.ReadFile(d.path)
	if err != nil {
		return
	}
	legacy := map[string]operationReceipt{}
	if json.Unmarshal(raw, &legacy) == nil {
		d.receipts = legacy
		d.trimLocked()
		d.compactLocked()
		return
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 4096), maxOperationJournalSize)
	for scanner.Scan() {
		var entry operationJournalEntry
		if json.Unmarshal(scanner.Bytes(), &entry) == nil && entry.Key != "" {
			d.receipts[entry.Key] = entry.Receipt
		}
	}
	if err := scanner.Err(); err != nil {
		log.Printf("failed to load operation receipts: %v", err)
	}
	d.trimLocked()
	d.journalBytes = int64(len(raw))
}

func (d *operationDeduper) unaryServerInterceptor(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	operationID := requestOperationID(req)
	newResponse := mutationResponse(info.FullMethod)
	protected := requiresOperationIntent(info.FullMethod)
	if operationID == "" && protected {
		return nil, status.Error(codes.InvalidArgument, "operation_id is required for host operations")
	}
	if operationID == "" || newResponse == nil {
		return handler(ctx, req)
	}
	key := info.FullMethod + "\x00" + operationID
	for {
		d.mu.Lock()
		if done, ok := d.inflight[key]; ok {
			d.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-done:
				continue
			}
		}
		if receipt, ok := d.receipts[key]; ok {
			if receipt.Pending {
				d.mu.Unlock()
				return nil, status.Error(codes.Aborted, "host operation outcome is unknown; verify the node before retrying")
			}
			response := newResponse()
			if err := proto.Unmarshal(receipt.Response, response); err == nil {
				d.mu.Unlock()
				return response, nil
			}
			if protected {
				d.mu.Unlock()
				return nil, status.Error(codes.Aborted, "host operation receipt is unreadable; verify the node before retrying")
			}
			delete(d.receipts, key)
		}
		if protected {
			intent := operationReceipt{Method: info.FullMethod, Pending: true, RecordedAt: time.Now().UnixNano()}
			if err := d.appendLocked(key, intent); err != nil {
				d.mu.Unlock()
				return nil, status.Error(codes.Unavailable, "host operation intent could not be persisted")
			}
			d.receipts[key] = intent
		}
		done := make(chan struct{})
		d.inflight[key] = done
		d.mu.Unlock()

		response, err := handler(ctx, req)
		d.mu.Lock()
		if err == nil {
			if message, ok := response.(proto.Message); ok {
				if raw, marshalErr := proto.Marshal(message); marshalErr == nil {
					receipt := operationReceipt{Method: info.FullMethod, Response: raw, RecordedAt: time.Now().UnixNano()}
					if persistErr := d.appendLocked(key, receipt); persistErr != nil && protected {
						err = status.Error(codes.Aborted, "host operation outcome could not be persisted; verify the node before retrying")
					} else {
						d.receipts[key] = receipt
						d.trimLocked()
					}
				}
			}
		}
		if d.journalBytes >= maxOperationJournalSize {
			d.compactLocked()
		}
		delete(d.inflight, key)
		close(done)
		d.mu.Unlock()
		return response, err
	}
}

func requestOperationID(request any) string {
	type operationRequest interface{ GetOperationId() string }
	if value, ok := request.(operationRequest); ok {
		return strings.TrimSpace(value.GetOperationId())
	}
	return ""
}

func mutationResponse(method string) func() proto.Message {
	switch {
	case strings.HasSuffix(method, "/ConfigureWindscribe"):
		return func() proto.Message { return &nodev1.WindscribeProxyResponse{} }
	case strings.HasSuffix(method, "/ConfigurePsiphon"):
		return func() proto.Message { return &nodev1.PsiphonProxyResponse{} }
	case strings.HasSuffix(method, "/StartRuntime"),
		strings.HasSuffix(method, "/RestartRuntime"),
		strings.HasSuffix(method, "/StopRuntime"),
		strings.HasSuffix(method, "/SyncConfig"),
		strings.HasSuffix(method, "/AddUser"),
		strings.HasSuffix(method, "/UpdateUser"),
		strings.HasSuffix(method, "/RemoveUser"),
		strings.HasSuffix(method, "/UpdateRuntime"),
		strings.HasSuffix(method, "/UpdateGeo"),
		strings.HasSuffix(method, "/RestartService"),
		strings.HasSuffix(method, "/UpdateService"),
		strings.HasSuffix(method, "/RebootHost"),
		strings.HasSuffix(method, "/ApplyIPBlocks"),
		strings.HasSuffix(method, "/ApplyTorProxy"):
		return func() proto.Message { return &nodev1.RuntimeActionResponse{} }
	default:
		return nil
	}
}

func requiresOperationIntent(method string) bool {
	switch method {
	case nodev1.NodeRuntimeService_UpdateRuntime_FullMethodName,
		nodev1.NodeRuntimeService_UpdateGeo_FullMethodName,
		nodev1.NodeRuntimeService_RestartService_FullMethodName,
		nodev1.NodeRuntimeService_UpdateService_FullMethodName,
		nodev1.NodeRuntimeService_RebootHost_FullMethodName,
		nodev1.NodeRuntimeService_ApplyTorProxy_FullMethodName,
		nodev1.NodeRuntimeService_ConfigureWindscribe_FullMethodName,
		nodev1.NodeRuntimeService_ConfigurePsiphon_FullMethodName:
		return true
	}
	return false
}

func (d *operationDeduper) trimLocked() {
	if len(d.receipts) <= maxOperationReceipts {
		return
	}
	keys := make([]string, 0, len(d.receipts))
	for key, receipt := range d.receipts {
		if !requiresOperationIntent(receipt.Method) {
			keys = append(keys, key)
		}
	}
	if len(keys) <= maxOperationReceipts {
		return
	}
	sort.Slice(keys, func(i, j int) bool { return d.receipts[keys[i]].RecordedAt < d.receipts[keys[j]].RecordedAt })
	for _, key := range keys[:len(keys)-maxOperationReceipts] {
		delete(d.receipts, key)
	}
}

func (d *operationDeduper) appendLocked(key string, receipt operationReceipt) error {
	raw, err := json.Marshal(operationJournalEntry{Key: key, Receipt: receipt})
	if err != nil {
		return err
	}
	dir := filepath.Dir(d.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(d.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(append(raw, '\n'))
	if err == nil && requiresOperationIntent(receipt.Method) {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		log.Printf("failed to append operation receipt: %v", err)
		return err
	}
	if receipt.Pending {
		syncDir(dir)
	}
	d.journalBytes += int64(len(raw) + 1)
	return nil
}

func (d *operationDeduper) compactLocked() {
	if err := os.MkdirAll(filepath.Dir(d.path), 0o700); err != nil {
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(d.path), ".operation-receipts-*")
	if err != nil {
		return
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	var size int64
	if err := tmp.Chmod(0o600); err == nil {
		keys := make([]string, 0, len(d.receipts))
		for key := range d.receipts {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		writer := bufio.NewWriter(tmp)
		encoder := json.NewEncoder(writer)
		for _, key := range keys {
			if err = encoder.Encode(operationJournalEntry{Key: key, Receipt: d.receipts[key]}); err != nil {
				break
			}
		}
		if err == nil {
			err = writer.Flush()
		}
		if err == nil {
			if offset, seekErr := tmp.Seek(0, 1); seekErr == nil {
				size = offset
			}
		}
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmpPath, d.path)
	}
	if err != nil {
		log.Printf("failed to compact operation receipts: %v", err)
		return
	}
	syncDir(filepath.Dir(d.path))
	d.journalBytes = size
}
