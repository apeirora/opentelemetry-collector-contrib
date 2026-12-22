// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package verifyprocessor // import "github.com/open-telemetry/opentelemetry-collector-contrib/processor/verifyprocessor"

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/extension/xextension/storage"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pipeline"
	"go.opentelemetry.io/collector/processor"
	"go.uber.org/zap"
)

const (
	deadLetterStorageClient = "dead_letter"
	deadLetterIndexSegment  = "index/"
	deadLetterIDKeyPart     = "id-"
	deadLetterHashBytes     = 16
)

var (
	errDeadLetterClient   = errors.New("dead letter storage client is not started")
	errDeadLetterTooLarge = errors.New("dead letter entry exceeds max_entry_size_bytes")
)

type deadLetterEntry struct {
	Reason        string          `json:"reason"`
	Error         string          `json:"error,omitempty"`
	FailureMode   string          `json:"failure_mode"`
	Profile       string          `json:"profile"`
	LogID         string          `json:"log_id,omitempty"`
	ResourceIndex int             `json:"resource_index"`
	ScopeIndex    int             `json:"scope_index"`
	RecordIndex   int             `json:"record_index"`
	Algorithm     string          `json:"algorithm,omitempty"`
	RecordedAt    string          `json:"recorded_at"`
	Truncated     bool            `json:"truncated,omitempty"`
	Logs          json.RawMessage `json:"logs,omitempty"`
}

type deadLetterIndexEntry struct {
	RecordedAt  string `json:"recorded_at"`
	Key         string `json:"key"`
	Reason      string `json:"reason"`
	FailureMode string `json:"failure_mode"`
	LogID       string `json:"log_id,omitempty"`
	Stream      string `json:"stream,omitempty"`
	SizeBytes   int    `json:"size_bytes"`
}

func deadLetterStorageName(pipelineID pipeline.ID) string {
	if pipelineID.String() == "" {
		return deadLetterStorageClient
	}
	return deadLetterStorageClient + "-" + pipelineID.String()
}

func getStorageClient(ctx context.Context, host component.Host, storageID component.ID, settings processor.Settings) (storage.Client, error) {
	if host == nil {
		return nil, fmt.Errorf("storage extension %q not found", storageID)
	}
	ext, ok := host.GetExtensions()[storageID]
	if !ok {
		return nil, fmt.Errorf("storage extension %q not found", storageID)
	}
	storageExt, ok := ext.(storage.Extension)
	if !ok {
		return nil, fmt.Errorf("extension %q is not a storage extension", storageID)
	}
	return storageExt.GetClient(ctx, component.KindProcessor, settings.ID, deadLetterStorageName(settings.PipelineID))
}

func (dl DeadLetterConfig) includeRecord() bool {
	if dl.IncludeRecord == nil {
		return true
	}
	return *dl.IncludeRecord
}

func (dl DeadLetterConfig) includeResource() bool {
	if dl.IncludeResource == nil {
		return false
	}
	return *dl.IncludeResource
}

func (dl DeadLetterConfig) failOnStorageError() bool {
	if dl.FailOnStorageError == nil {
		return false
	}
	return *dl.FailOnStorageError
}

func (dl DeadLetterConfig) matchesFailure(mode, reason string) bool {
	if len(dl.FailureModes) > 0 && !slices.Contains(dl.FailureModes, mode) {
		return false
	}
	if len(dl.Reasons) > 0 && !slices.Contains(dl.Reasons, reason) {
		return false
	}
	return true
}

func (p *verifyProcessor) writeDeadLetter(
	ctx context.Context,
	rl plog.ResourceLogs,
	sl plog.ScopeLogs,
	lr plog.LogRecord,
	resourceIdx, scopeIdx, recordIdx int,
	algorithm, logID string,
	fail *verifyFailure,
) error {
	dl := p.config.DeadLetter
	if !dl.Enabled || !dl.matchesFailure(p.config.FailureMode, fail.reason) {
		return nil
	}
	if p.storageClient == nil {
		return errDeadLetterClient
	}
	now := time.Now().UTC()
	payload, err := buildDeadLetterPayload(dl, p.config.FailureMode, p.config.VerificationProfile, rl, sl, lr, resourceIdx, scopeIdx, recordIdx, algorithm, logID, fail, now)
	if err != nil {
		return err
	}
	seq := p.dlqSeq.Add(1)
	stream := ""
	if dl.PartitionByStream {
		stream = deadLetterStreamID(rl.Resource())
	}
	suffix := dl.keySuffix(p.dlqInstance, now, seq, stream, logID)
	key := dl.KeyPrefix + suffix
	if !dl.MaintainIndex {
		return p.storageClient.Set(ctx, key, payload)
	}
	index, err := json.Marshal(deadLetterIndexEntry{
		RecordedAt:  now.Format(time.RFC3339Nano),
		Key:         key,
		Reason:      fail.reason,
		FailureMode: p.config.FailureMode,
		LogID:       logID,
		Stream:      stream,
		SizeBytes:   len(payload),
	})
	if err != nil {
		return consumererror.NewPermanent(fmt.Errorf("marshal dead letter index entry: %w", err))
	}
	return p.storageClient.Batch(ctx,
		storage.SetOperation(key, payload),
		storage.SetOperation(dl.KeyPrefix+deadLetterIndexSegment+suffix, index),
	)
}

func (dl DeadLetterConfig) keySuffix(instance string, now time.Time, seq uint64, stream, logID string) string {
	name := fmt.Sprintf("%s-%020d-%08d", instance, now.UnixNano(), seq)
	if dl.DeduplicateByRecordID && logID != "" {
		name = deadLetterIDKeyPart + shortHash([]byte(logID))
	}
	if dl.PartitionByStream {
		return stream + "/" + name
	}
	return name
}

func shortHash(data []byte) string {
	return hex.EncodeToString(sha256Sum(data)[:deadLetterHashBytes])
}

func deadLetterStreamID(res pcommon.Resource) string {
	attrs := res.Attributes()
	keys := make([]string, 0, attrs.Len())
	attrs.Range(func(k string, _ pcommon.Value) bool {
		if !strings.HasPrefix(k, attrVerificationPrefix) {
			keys = append(keys, k)
		}
		return true
	})
	slices.Sort(keys)
	var buf []byte
	for _, k := range keys {
		v, _ := attrs.Get(k)
		value := v.AsString()
		buf = fmt.Appendf(buf, "%d:%s|%s|%d:%s|", len(k), k, v.Type(), len(value), value)
	}
	return shortHash(buf)
}

// deadLetterWriteErrors collects dead letter write failures for one batch so
// they are logged once instead of once per record.
type deadLetterWriteErrors struct {
	count       int
	first       error
	firstReason string
	tooLarge    int
	firstLarge  error
}

func (d *deadLetterWriteErrors) add(reason string, err error) {
	d.count++
	if d.first == nil {
		d.first = err
		d.firstReason = reason
	}
	if errors.Is(err, errDeadLetterTooLarge) {
		d.tooLarge++
		if d.firstLarge == nil {
			d.firstLarge = err
		}
	}
}

func (d *deadLetterWriteErrors) log(logger *zap.Logger) {
	if d.count == 0 {
		return
	}
	logger.Error("failed to write verification failures to dead letter storage",
		zap.Int("failed_entries", d.count),
		zap.String("first_reason", d.firstReason),
		zap.Error(d.first),
	)
}

func newDeadLetterInstance() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func deadLetterEntryTooLarge(size, maxBytes int) error {
	return fmt.Errorf("%w: entry is %d bytes, max_entry_size_bytes is %d", errDeadLetterTooLarge, size, maxBytes)
}

func buildDeadLetterPayload(
	dl DeadLetterConfig,
	failureMode, profile string,
	rl plog.ResourceLogs,
	sl plog.ScopeLogs,
	lr plog.LogRecord,
	resourceIdx, scopeIdx, recordIdx int,
	algorithm, logID string,
	fail *verifyFailure,
	recordedAt time.Time,
) ([]byte, error) {
	maxBytes := dl.MaxEntrySizeBytes
	entry := deadLetterEntry{
		Reason:        fail.reason,
		FailureMode:   failureMode,
		Profile:       profile,
		LogID:         logID,
		ResourceIndex: resourceIdx,
		ScopeIndex:    scopeIdx,
		RecordIndex:   recordIdx,
		Algorithm:     algorithm,
		RecordedAt:    recordedAt.Format(time.RFC3339Nano),
	}
	if fail.err != nil {
		entry.Error = fail.err.Error()
	}
	includeRecord := dl.includeRecord()
	includeResource := dl.includeResource()
	snapshotTooLarge := (includeRecord || includeResource) && snapshotLogsTooLarge(rl, sl, lr, includeResource, includeRecord, maxBytes)
	if snapshotTooLarge {
		entry.Truncated = true
	} else if includeRecord || includeResource {
		logsJSON, err := snapshotLogs(rl, sl, lr, includeResource, includeRecord)
		if err != nil {
			return nil, consumererror.NewPermanent(fmt.Errorf("marshal dead letter logs: %w", err))
		}
		entry.Logs = logsJSON
	}
	payload, err := json.Marshal(entry)
	if err != nil {
		return nil, consumererror.NewPermanent(fmt.Errorf("marshal dead letter entry: %w", err))
	}
	if len(payload) <= maxBytes {
		return payload, nil
	}
	if len(entry.Logs) == 0 {
		return nil, deadLetterEntryTooLarge(len(payload), maxBytes)
	}
	entry.Logs = nil
	entry.Truncated = true
	payload, err = json.Marshal(entry)
	if err != nil {
		return nil, consumererror.NewPermanent(fmt.Errorf("marshal dead letter entry: %w", err))
	}
	if len(payload) > maxBytes {
		return nil, deadLetterEntryTooLarge(len(payload), maxBytes)
	}
	return payload, nil
}

func snapshotLogsTooLarge(rl plog.ResourceLogs, sl plog.ScopeLogs, lr plog.LogRecord, includeResource, includeRecord bool, maxBytes int) bool {
	size := 0
	if includeResource {
		size += len(rl.SchemaUrl())
		if size > maxBytes || mapSizeExceeds(rl.Resource().Attributes(), maxBytes, &size) {
			return true
		}
	}
	if includeRecord {
		scope := sl.Scope()
		size += len(sl.SchemaUrl()) + len(scope.Name()) + len(scope.Version())
		if size > maxBytes || mapSizeExceeds(scope.Attributes(), maxBytes, &size) {
			return true
		}
		size += (&plog.ProtoMarshaler{}).LogRecordSize(lr)
	}
	return size > maxBytes
}

func mapSizeExceeds(attrs pcommon.Map, maxBytes int, size *int) bool {
	exceeded := false
	attrs.Range(func(k string, v pcommon.Value) bool {
		*size += len(k) + valueSize(v)
		if *size > maxBytes {
			exceeded = true
			return false
		}
		return true
	})
	return exceeded
}

func valueSize(v pcommon.Value) int {
	switch v.Type() {
	case pcommon.ValueTypeStr:
		return len(v.Str())
	case pcommon.ValueTypeBytes:
		return v.Bytes().Len()
	case pcommon.ValueTypeMap:
		size := 0
		v.Map().Range(func(k string, nested pcommon.Value) bool {
			size += len(k) + valueSize(nested)
			return true
		})
		return size
	case pcommon.ValueTypeSlice:
		size := 0
		vals := v.Slice()
		for i := 0; i < vals.Len(); i++ {
			size += valueSize(vals.At(i))
		}
		return size
	default:
		return 1
	}
}

func snapshotLogs(rl plog.ResourceLogs, sl plog.ScopeLogs, lr plog.LogRecord, includeResource, includeRecord bool) ([]byte, error) {
	out := plog.NewLogs()
	dstRL := out.ResourceLogs().AppendEmpty()
	if includeResource {
		rl.Resource().CopyTo(dstRL.Resource())
		dstRL.SetSchemaUrl(rl.SchemaUrl())
	}
	if includeRecord {
		dstSL := dstRL.ScopeLogs().AppendEmpty()
		sl.Scope().CopyTo(dstSL.Scope())
		dstSL.SetSchemaUrl(sl.SchemaUrl())
		lr.CopyTo(dstSL.LogRecords().AppendEmpty())
	}
	return (&plog.JSONMarshaler{}).MarshalLogs(out)
}
