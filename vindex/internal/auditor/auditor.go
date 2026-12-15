// Copyright 2026 The Transparency Authors. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package auditor implements the lightweight VIndex Independent Auditor engine.
// It verifies published OutputLogs against InputLogs using a provided MapFn,
// maintaining only per-key RFC 6962 compact ranges and an adaptive bit-prefix
// top-of-tree MPT over a single Pebble store, and halts atomically on divergence.
package auditor

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"net"
	"net/http"
	"net/http/pprof"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/incubator/vindex/internal/ingest"
	"github.com/transparency-dev/incubator/vindex/internal/metrics"
	"github.com/transparency-dev/incubator/vindex/internal/server"
	"github.com/transparency-dev/incubator/vindex/internal/wasmhost"
	"github.com/transparency-dev/incubator/vindex/internal/wire"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/sync/errgroup"
	"k8s.io/klog/v2"
)

// ErrRootMismatch is returned when the calculated local MPT root hash diverges from the root hash committed in the OutputLog leaf.
var ErrRootMismatch = errors.New("auditor root hash mismatch")

var (
	errInclusionFailed    = errors.New("output log inclusion proof invalid")
	errConsistencyFailed  = errors.New("log consistency proof invalid")
	errCheckpointFailed   = errors.New("checkpoint verification failed")
	errMonotonicityBroken = errors.New("input log size non-monotonic")
	errOutputLogRegressed = errors.New("output log tree size regressed")

	keyVerifierKVSize            = []byte("verifier:kv_size")
	keyVerifierKVCompactRange    = []byte("verifier:kv_compact_range")
	keyVerifierOutputWatermark   = []byte("verifier:output_watermark")
	keyVerifierInputWatermark    = []byte("verifier:input_watermark")
	keyVerifierInputHash         = []byte("verifier:input_hash")
	keyVerifierLastRoot          = []byte("verifier:last_root")
	keyVerifierLastOutCP         = []byte("verifier:last_out_cp")
	keyVerifierLastInCP          = []byte("verifier:last_in_cp")
	keyVerifierFrom              = []byte("verifier:from")
	keyVerifierInputOrigin       = []byte("verifier:input_origin")
	keyVerifierInputCompactRange = []byte("verifier:input_compact_range")
)

const (
	defaultCommitBatchSize          uint64 = 16384
	defaultCoarseCheckpointInterval uint64 = 1_000_000
	auditPersistInterval                   = 10 * time.Second
	auditProgressInterval                  = 5 * time.Second
	auditSmallStepMaxInput                 = 256
	auditPrefetchWindow                    = 16384
	auditOutputWindow               uint64 = 16384
)

// RootMismatchError provides structured diagnostic details when a local MPT root calculation
// diverges from the state commitment in an OutputLog leaf.
type RootMismatchError struct {
	OutputIndex      uint64
	InputSize        uint64
	LocalMPTRoot     [sha256.Size]byte
	CommittedMPTRoot [sha256.Size]byte
}

func (e *RootMismatchError) Error() string {
	return fmt.Sprintf("%v: output leaf %d (input size %d): calculated local MPT root %x != committed MPT root %x",
		ErrRootMismatch, e.OutputIndex, e.InputSize, e.LocalMPTRoot, e.CommittedMPTRoot)
}

func (e *RootMismatchError) Unwrap() error { return ErrRootMismatch }

// JSONDiagnostics formats the root mismatch details as JSON for structured diagnostic reporting.
func (e *RootMismatchError) JSONDiagnostics() []byte {
	return fmt.Appendf(nil,
		"{\"status\":\"degraded\",\"error\":\"auditor root hash mismatch\",\"output_index\":%d,\"input_size\":%d,\"local_root\":\"%x\",\"committed_root\":\"%x\"}\n",
		e.OutputIndex, e.InputSize, e.LocalMPTRoot, e.CommittedMPTRoot,
	)
}

type logSource interface {
	ingest.TileFetcher
	ConsistencyProof(ctx context.Context, smaller, larger uint64) ([][]byte, error)
}

type compactRangeSource interface {
	CompactRangeAt(ctx context.Context, size, treeSize uint64, treeHash [sha256.Size]byte) ([][sha256.Size]byte, error)
	SetSkipTileAuth(skip bool)
}

type consistencyVerifier interface {
	VerifyConsistency(ctx context.Context, smaller uint64, smallerHash [sha256.Size]byte, larger uint64, largerHash [sha256.Size]byte) error
}

// inputCompactRange maintains an incremental RFC 6962 compact Merkle tree range over Input Log leaf hashes.
type inputCompactRange struct {
	size   uint64
	hashes [][sha256.Size]byte
}

func (r *inputCompactRange) clone() *inputCompactRange {
	if r == nil {
		return &inputCompactRange{}
	}
	return &inputCompactRange{
		size:   r.size,
		hashes: slices.Clone(r.hashes),
	}
}

func (r *inputCompactRange) appendHash(leafHash [sha256.Size]byte) {
	h := leafHash
	trailingOnes := bits.TrailingZeros64(^r.size)
	for range trailingOnes {
		idx := len(r.hashes) - 1
		left := r.hashes[idx]
		r.hashes = r.hashes[:idx]
		h = wire.InteriorHash(left, h)
	}
	r.hashes = append(r.hashes, h)
	r.size++
}

func (r *inputCompactRange) root() [sha256.Size]byte {
	if r == nil || r.size == 0 || len(r.hashes) == 0 {
		return wire.EmptyRoot()
	}
	ln := len(r.hashes)
	mth := r.hashes[ln-1]
	for i := ln - 2; i >= 0; i-- {
		mth = wire.InteriorHash(r.hashes[i], mth)
	}
	return mth
}

func (r *inputCompactRange) marshal() []byte {
	if r == nil {
		var zero [8]byte
		return zero[:]
	}
	buf := make([]byte, 8+len(r.hashes)*sha256.Size)
	binary.BigEndian.PutUint64(buf[0:8], r.size)
	off := 8
	for _, h := range r.hashes {
		copy(buf[off:off+sha256.Size], h[:])
		off += sha256.Size
	}
	return buf
}

func unmarshalInputCompactRange(b []byte) (*inputCompactRange, error) {
	if len(b) < 8 {
		return nil, fmt.Errorf("input compact range too short: %d bytes", len(b))
	}
	sz := binary.BigEndian.Uint64(b[0:8])
	wantHashes := bits.OnesCount64(sz)
	wantLen := 8 + wantHashes*sha256.Size
	if len(b) != wantLen {
		return nil, fmt.Errorf("input compact range length %d != expected %d for size %d", len(b), wantLen, sz)
	}
	hashes := make([][sha256.Size]byte, wantHashes)
	off := 8
	for i := range wantHashes {
		copy(hashes[i][:], b[off:off+sha256.Size])
		off += sha256.Size
	}
	return &inputCompactRange{size: sz, hashes: hashes}, nil
}

// Config defines the runtime configuration for the lightweight VIndex Auditor.
type Config struct {
	InputLogURL     string
	InputLogOrigin  string
	InputLogPolicy  wire.Policy
	InputLogType    string
	OutputLogURL    string
	OutputLogOrigin string
	OutputLogPolicy wire.Policy

	WASMHost     *wasmhost.WASMHost
	ExpectedFrom *uint64

	DBPath       string
	TileCacheDir string

	MetricsAddr              string
	PollInterval             time.Duration
	CommitBatchSize          uint64
	CoarseCheckpointInterval uint64
	WASMWorkers              int
	FetchWorkers             int
	DBCacheSizeMB            int
	DBMaxOpenFiles           int
	MaxBucketKeys            int

	outputFetcher logSource
	inputFetcher  logSource
}

// Status represents an instantaneous snapshot of the auditor's operational state.
type Status struct {
	IsHalted           bool
	HaltError          error
	VerifiedOutputSize uint64
	VerifiedInputSize  uint64
	LastVerifiedRoot   [sha256.Size]byte
}

// Verifier implements the lightweight independent audit engine for VIndex.
type Verifier struct {
	cfg           Config
	outputFetcher logSource
	inputFetcher  logSource

	store     *auditorStore
	tileCache ingest.TileCache
	pipeline  *ingest.IngestionPipeline

	syncMu               sync.Mutex
	closed               bool
	verifiedOutputCPSize uint64
	verifiedOutputCPHash [sha256.Size]byte
	verifiedInputCPSize  uint64
	verifiedInputCPHash  [sha256.Size]byte
	verifiedInputHash    [sha256.Size]byte
	hasFrom              bool
	verifiedFrom         uint64
	hasOrigin            bool
	verifiedInputOrigin  string
	useInputCR           bool
	inputCRSource        compactRangeSource
	inputCR              *inputCompactRange
	lastStreamedLeafIdx  uint64

	stateMu            sync.RWMutex
	isHalted           bool
	haltErr            error
	metricsAddr        string
	verifiedOutputSize uint64
	verifiedInputSize  uint64
	lastVerifiedRoot   [sha256.Size]byte
}

func newTiledLogSource(rawURL, origin, logType string, forceTessera bool) (logSource, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid log URL %q: %w", rawURL, err)
	}
	tf, err := ingest.NewTiledFetcher(u, nil, origin, nil)
	if err != nil {
		return nil, err
	}
	// Policy verification is executed explicitly by Verifier so cryptographic checkpoint failures
	// deterministically trigger forensic halt while network errors remain retryable.
	tf.SetAllowUnverifiedCheckpoints(true)
	if forceTessera {
		tf.SetStaticCT(false)
		return tf, nil
	}
	switch strings.ToLower(strings.TrimSpace(logType)) {
	case "static-ct", "ct":
		tf.SetStaticCT(true)
	case "tessera":
		tf.SetStaticCT(false)
	}
	return tf, nil
}

// New initializes and returns a new lightweight Auditor (Verifier) instance.
func New(cfg Config) (*Verifier, error) {
	if cfg.WASMHost == nil {
		return nil, errors.New("auditor requires non-nil WASMHost")
	}
	if cfg.OutputLogPolicy == nil {
		return nil, errors.New("auditor requires non-nil OutputLogPolicy")
	}
	if cfg.InputLogPolicy == nil {
		return nil, errors.New("auditor requires non-nil InputLogPolicy")
	}
	if cfg.OutputLogOrigin == "" {
		if op, ok := any(cfg.OutputLogPolicy).(interface{ Origin() string }); ok {
			cfg.OutputLogOrigin = op.Origin()
		}
	}
	if cfg.InputLogOrigin == "" {
		if op, ok := any(cfg.InputLogPolicy).(interface{ Origin() string }); ok {
			cfg.InputLogOrigin = op.Origin()
		}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 10 * time.Second
	}
	if cfg.CommitBatchSize == 0 {
		cfg.CommitBatchSize = defaultCommitBatchSize
	}
	if cfg.CoarseCheckpointInterval == 0 {
		cfg.CoarseCheckpointInterval = defaultCoarseCheckpointInterval
	}
	switch strings.ToLower(strings.TrimSpace(cfg.InputLogType)) {
	case "", "auto", "tessera", "static-ct", "ct":
	default:
		return nil, fmt.Errorf("unknown InputLogType %q: expected 'auto', 'tessera', or 'static-ct'", cfg.InputLogType)
	}

	st, err := openAuditorStore(cfg.DBPath, auditorStoreOptions{
		CacheSizeMB:   cfg.DBCacheSizeMB,
		MaxOpenFiles:  cfg.DBMaxOpenFiles,
		MaxBucketKeys: cfg.MaxBucketKeys,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to open auditor store: %w", err)
	}

	v := &Verifier{
		cfg:   cfg,
		store: st,
	}
	failInit := func(err error) (*Verifier, error) {
		_ = v.Close()
		return nil, err
	}

	// Recover persisted watermarks (fail closed on any metadata corruption or I/O error).
	outSz, err := v.store.GetUint64(keyVerifierOutputWatermark)
	if err != nil {
		return failInit(fmt.Errorf("failed to read output watermark: %w", err))
	}
	v.verifiedOutputSize = outSz

	inSz, err := v.store.GetUint64(keyVerifierInputWatermark)
	if err != nil {
		return failInit(fmt.Errorf("failed to read input watermark: %w", err))
	}
	v.verifiedInputSize = inSz
	if v.verifiedOutputSize == 0 && v.verifiedInputSize != 0 {
		return failInit(fmt.Errorf("corrupt state: output watermark is 0 while input watermark is %d", v.verifiedInputSize))
	}

	if inHash, err := v.store.GetMetadata(keyVerifierInputHash); err != nil {
		return failInit(fmt.Errorf("failed to read input hash metadata: %w", err))
	} else if len(inHash) > 0 {
		if len(inHash) != sha256.Size {
			return failInit(fmt.Errorf("corrupt input hash metadata length %d, want 32", len(inHash)))
		}
		copy(v.verifiedInputHash[:], inHash)
	}

	if lastRoot, err := v.store.GetMetadata(keyVerifierLastRoot); err != nil {
		return failInit(fmt.Errorf("failed to read last verified root metadata: %w", err))
	} else if len(lastRoot) > 0 {
		if len(lastRoot) != sha256.Size {
			return failInit(fmt.Errorf("corrupt last verified root length %d, want 32", len(lastRoot)))
		}
		copy(v.lastVerifiedRoot[:], lastRoot)
	} else if v.verifiedOutputSize > 0 {
		return failInit(fmt.Errorf("corrupt state: output watermark is %d while last verified root metadata is missing", v.verifiedOutputSize))
	}
	if v.verifiedOutputSize > 0 && v.store.Root() != v.lastVerifiedRoot {
		return failInit(fmt.Errorf("corrupt state: loaded top-of-tree MPT root %x != persisted verified root %x at output watermark %d", v.store.Root(), v.lastVerifiedRoot, v.verifiedOutputSize))
	}

	if rawOutCP, err := v.store.GetMetadata(keyVerifierLastOutCP); err != nil {
		return failInit(fmt.Errorf("failed to read last output checkpoint metadata: %w", err))
	} else if len(rawOutCP) > 0 {
		cp, pErr := wire.ParseCheckpointHeader(rawOutCP)
		if pErr != nil || len(cp.Hash) != sha256.Size {
			return failInit(fmt.Errorf("corrupt last output checkpoint metadata: %w", pErr))
		}
		if cfg.OutputLogOrigin != "" && cp.Origin != cfg.OutputLogOrigin {
			return failInit(fmt.Errorf("persisted output log origin %q != configured %q", cp.Origin, cfg.OutputLogOrigin))
		}
		v.verifiedOutputCPSize = cp.Size
		copy(v.verifiedOutputCPHash[:], cp.Hash)
	}

	if rawInCP, err := v.store.GetMetadata(keyVerifierLastInCP); err != nil {
		return failInit(fmt.Errorf("failed to read last input checkpoint metadata: %w", err))
	} else if len(rawInCP) > 0 {
		cp, pErr := wire.ParseCheckpointHeader(rawInCP)
		if pErr != nil || len(cp.Hash) != sha256.Size {
			return failInit(fmt.Errorf("corrupt last input checkpoint metadata: %w", pErr))
		}
		if cfg.InputLogOrigin != "" && cp.Origin != cfg.InputLogOrigin {
			return failInit(fmt.Errorf("persisted input log origin %q != configured %q", cp.Origin, cfg.InputLogOrigin))
		}
		v.verifiedInputCPSize = cp.Size
		copy(v.verifiedInputCPHash[:], cp.Hash)
	}

	if fromRaw, err := v.store.GetMetadata(keyVerifierFrom); err != nil {
		return failInit(fmt.Errorf("failed to read persisted from metadata: %w", err))
	} else if len(fromRaw) > 0 {
		if len(fromRaw) != 8 {
			return failInit(fmt.Errorf("corrupt persisted from metadata length %d, want 8", len(fromRaw)))
		}
		fromVal := binary.BigEndian.Uint64(fromRaw)
		if cfg.ExpectedFrom != nil && fromVal != *cfg.ExpectedFrom {
			return failInit(fmt.Errorf("persisted from (%d) != configured ExpectedFrom (%d)", fromVal, *cfg.ExpectedFrom))
		}
		v.verifiedFrom = fromVal
		v.hasFrom = true
	}

	if originRaw, err := v.store.GetMetadata(keyVerifierInputOrigin); err != nil {
		return failInit(fmt.Errorf("failed to read persisted input-origin metadata: %w", err))
	} else if len(originRaw) > 0 {
		v.verifiedInputOrigin = string(originRaw)
		if cfg.InputLogOrigin != "" && v.verifiedInputOrigin != cfg.InputLogOrigin {
			return failInit(fmt.Errorf("persisted input-origin %q != configured %q", v.verifiedInputOrigin, cfg.InputLogOrigin))
		}
		v.hasOrigin = true
	}

	if v.verifiedOutputSize > 0 {
		if !v.hasFrom {
			return failInit(fmt.Errorf("corrupt state: output watermark is %d while persisted from metadata is missing", v.verifiedOutputSize))
		}
		if !v.hasOrigin {
			return failInit(fmt.Errorf("corrupt state: output watermark is %d while persisted input-origin metadata is missing", v.verifiedOutputSize))
		}
		if v.verifiedInputSize > 0 && v.verifiedInputHash == ([sha256.Size]byte{}) {
			return failInit(fmt.Errorf("corrupt state: output watermark is %d (input %d) while persisted input-hash metadata is missing", v.verifiedOutputSize, v.verifiedInputSize))
		}
	}

	if crRaw, err := v.store.GetMetadata(keyVerifierInputCompactRange); err != nil {
		return failInit(fmt.Errorf("failed to read persisted input compact range: %w", err))
	} else if len(crRaw) > 0 {
		cr, uErr := unmarshalInputCompactRange(crRaw)
		if uErr != nil {
			return failInit(fmt.Errorf("corrupt persisted input compact range: %w", uErr))
		}
		if cr.size != v.verifiedInputSize {
			return failInit(fmt.Errorf("persisted input compact range size (%d) != verified input watermark (%d)", cr.size, v.verifiedInputSize))
		}
		if v.verifiedInputSize > 0 && v.verifiedInputHash != ([sha256.Size]byte{}) && cr.root() != v.verifiedInputHash {
			return failInit(fmt.Errorf("persisted input compact range root %x != verified input hash %x at size %d", cr.root(), v.verifiedInputHash, v.verifiedInputSize))
		}
		v.inputCR = cr
	}

	if cfg.outputFetcher != nil {
		v.outputFetcher = cfg.outputFetcher
	} else if cfg.OutputLogURL != "" {
		src, err := newTiledLogSource(cfg.OutputLogURL, cfg.OutputLogOrigin, "", true)
		if err != nil {
			return failInit(fmt.Errorf("failed to create output log fetcher: %w", err))
		}
		v.outputFetcher = src
	} else {
		return failInit(errors.New("auditor requires OutputLogURL"))
	}

	if cfg.inputFetcher != nil {
		v.inputFetcher = cfg.inputFetcher
	} else if cfg.InputLogURL != "" {
		src, err := newTiledLogSource(cfg.InputLogURL, cfg.InputLogOrigin, cfg.InputLogType, false)
		if err != nil {
			return failInit(fmt.Errorf("failed to create input log fetcher: %w", err))
		}
		v.inputFetcher = src
	} else {
		return failInit(errors.New("auditor requires InputLogURL"))
	}

	if crs, ok := v.inputFetcher.(compactRangeSource); ok {
		v.useInputCR = true
		v.inputCRSource = crs
		crs.SetSkipTileAuth(true)
	}
	if cfg.TileCacheDir != "" {
		if v.useInputCR {
			klog.Warningf("Ignoring --tile_cache_dir %q in compact-range bundle-only mode (tiles are authenticated via running compact range rather than cached on disk)", cfg.TileCacheDir)
		} else {
			tc, err := ingest.NewManagedTileCache(cfg.TileCacheDir, 0)
			if err != nil {
				return failInit(fmt.Errorf("failed to initialize tile cache at %q: %w", cfg.TileCacheDir, err))
			}
			v.tileCache = tc
		}
	}
	v.pipeline = ingest.NewPipeline(v.inputFetcher, v.tileCache, cfg.WASMHost, cfg.WASMWorkers)
	v.pipeline.SetChannelCapacity(256)
	if cfg.FetchWorkers > 0 {
		v.pipeline.SetFetchWorkers(cfg.FetchWorkers)
	}
	if v.useInputCR {
		v.pipeline.SetComputeLeafHashes(true)
	}

	recordAuditorProgress := func() {
		metrics.AuditorLastProgressTimestamp.Set(float64(time.Now().Unix()))
	}
	v.store.onProgress = recordAuditorProgress

	kvCommitted := v.verifiedInputSize
	if kvSz, kvErr := v.store.GetUint64(keyVerifierKVSize); kvErr != nil {
		return failInit(fmt.Errorf("failed to read persisted kv size metadata: %w", kvErr))
	} else if kvSz > kvCommitted {
		kvCommitted = kvSz
	}
	v.lastStreamedLeafIdx = kvCommitted

	metrics.ResetAuditorRootMismatch()
	metrics.ResetAuditorHalted()
	metrics.AuditorLastProgressTimestamp.Set(0)
	if v.verifiedOutputCPSize >= v.verifiedOutputSize {
		metrics.AuditorOutputLag.Set(float64(v.verifiedOutputCPSize - v.verifiedOutputSize))
	} else {
		metrics.AuditorOutputLag.Set(0)
	}
	metrics.OutputTreeSize.Set(float64(v.verifiedOutputSize))
	metrics.ServingTreeSize.Set(float64(v.verifiedInputSize))
	metrics.KVCommittedSize.Set(float64(kvCommitted))
	metrics.InputTreeSize.Set(float64(v.verifiedInputCPSize))
	return v, nil
}

func (v *Verifier) halt(err error) error {
	metrics.SetAuditorHalted(1)
	v.stateMu.Lock()
	v.isHalted = true
	v.haltErr = err
	v.stateMu.Unlock()
	return err
}

func (v *Verifier) haltError() error {
	v.stateMu.RLock()
	defer v.stateMu.RUnlock()
	if v.isHalted {
		return v.haltErr
	}
	return nil
}

func (v *Verifier) handleRootMismatch(leafIdx, targetInputSize uint64, localRoot, committedRoot [sha256.Size]byte) error {
	metrics.RecordAuditorRootMismatch()
	klog.Errorf(
		"CRITICAL ROOT MISMATCH DETECTED: output_leaf_index=%d target_input_size=%d local_mpt_root=%x committed_mpt_root=%x output_log_url=%q input_log_url=%q. Halting auditor sync engine immediately.",
		leafIdx, targetInputSize, localRoot, committedRoot, v.cfg.OutputLogURL, v.cfg.InputLogURL,
	)
	return v.halt(&RootMismatchError{
		OutputIndex:      leafIdx,
		InputSize:        targetInputSize,
		LocalMPTRoot:     localRoot,
		CommittedMPTRoot: committedRoot,
	})
}

func setFetcherTreeState(f ingest.TileFetcher, size uint64, hash [sha256.Size]byte) {
	if stater, ok := f.(interface{ SetTreeState(uint64, [32]byte) }); ok {
		stater.SetTreeState(size, hash)
	}
}

func isFatalWASMError(err error) bool {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	return errors.Is(err, wasmhost.ErrWasmHalt) ||
		errors.Is(err, wasmhost.ErrInvalidMemory) ||
		errors.Is(err, wasmhost.ErrMalformedOutput)
}

func isBundleAuthError(err error) bool {
	var rmErr proof.RootMismatchError
	return errors.Is(err, errInclusionFailed) ||
		errors.Is(err, ingest.ErrBundleAuthFailed) ||
		errors.As(err, &rmErr)
}

func (v *Verifier) verifyCheckpointWithPolicy(rawCP []byte, pol wire.Policy, expectedOrigin, logName string) (*log.Checkpoint, [sha256.Size]byte, error) {
	if len(rawCP) == 0 {
		return nil, [sha256.Size]byte{}, v.halt(fmt.Errorf("%w: %s checkpoint missing raw signed note bytes", errCheckpointFailed, logName))
	}
	cp, err := pol.Verify(rawCP)
	if err != nil || cp == nil || len(cp.Hash) != sha256.Size {
		return nil, [sha256.Size]byte{}, v.halt(fmt.Errorf("%w: %s checkpoint policy verification failed: %v", errCheckpointFailed, logName, err))
	}
	if expectedOrigin != "" && cp.Origin != expectedOrigin {
		return nil, [sha256.Size]byte{}, v.halt(fmt.Errorf("%w: %s checkpoint origin mismatch: got %q, expected %q", errCheckpointFailed, logName, cp.Origin, expectedOrigin))
	}
	var root [sha256.Size]byte
	copy(root[:], cp.Hash)
	if cp.Size == 0 && root != wire.EmptyRoot() {
		return nil, [sha256.Size]byte{}, v.halt(fmt.Errorf("%w: %s checkpoint size 0 has non-empty root %x", errCheckpointFailed, logName, root))
	}
	return cp, root, nil
}

func (v *Verifier) verifyProofConsistency(
	ctx context.Context,
	src logSource,
	smallerSize uint64,
	smallerHash [sha256.Size]byte,
	largerSize uint64,
	largerHash [sha256.Size]byte,
	desc string,
) (proofInvalid bool, err error) {
	if smallerSize == 0 {
		return false, nil
	}
	if smallerSize > largerSize {
		return true, fmt.Errorf("%s smaller size %d exceeds larger size %d", desc, smallerSize, largerSize)
	}
	if smallerSize == largerSize {
		if smallerHash != largerHash {
			return true, fmt.Errorf("%s hash mismatch at size %d: got %x, expected %x", desc, smallerSize, largerHash, smallerHash)
		}
		return false, nil
	}
	setFetcherTreeState(src, largerSize, largerHash)
	if cv, ok := src.(consistencyVerifier); ok {
		if err := cv.VerifyConsistency(ctx, smallerSize, smallerHash, largerSize, largerHash); err != nil {
			if errors.Is(err, ingest.ErrInvalidConsistencyProof) {
				return true, fmt.Errorf("%s consistency proof (%d -> %d) invalid: %w", desc, smallerSize, largerSize, err)
			}
			return false, fmt.Errorf("failed to fetch %s consistency proof (%d -> %d): %w", desc, smallerSize, largerSize, err)
		}
		return false, nil
	}
	consProof, err := src.ConsistencyProof(ctx, smallerSize, largerSize)
	if err != nil {
		return false, fmt.Errorf("failed to fetch %s consistency proof (%d -> %d): %w", desc, smallerSize, largerSize, err)
	}
	if err := proof.VerifyConsistency(rfc6962.DefaultHasher, smallerSize, largerSize, consProof, smallerHash[:], largerHash[:]); err != nil {
		return true, fmt.Errorf("%s consistency proof (%d -> %d) invalid: %v", desc, smallerSize, largerSize, err)
	}
	return false, nil
}

func (v *Verifier) verifyLogConsistency(
	ctx context.Context,
	src logSource,
	smallerSize uint64,
	smallerHash [sha256.Size]byte,
	largerSize uint64,
	largerHash [sha256.Size]byte,
	desc string,
) error {
	proofInvalid, err := v.verifyProofConsistency(ctx, src, smallerSize, smallerHash, largerSize, largerHash, desc)
	if err != nil {
		if proofInvalid {
			return v.halt(fmt.Errorf("%w: %v", errConsistencyFailed, err))
		}
		return err
	}
	return nil
}

// authenticateStreamedInputRoot proves that streamedRoot (computed over unauthenticated
// entry bundles under SetSkipTileAuth(true)) is a consistent prefix of the signed
// Input Log checkpoint (latestInCP.Size, latestInHash). Any failure is returned as a
// retryable transit error without halting or mutating persisted state.
func (v *Verifier) authenticateStreamedInputRoot(
	ctx context.Context,
	size uint64,
	streamedRoot [sha256.Size]byte,
	latestInCP *log.Checkpoint,
	latestInHash [sha256.Size]byte,
	desc string,
) error {
	proofInvalid, err := v.verifyProofConsistency(ctx, v.inputFetcher, size, streamedRoot, latestInCP.Size, latestInHash, desc)
	if err != nil {
		if proofInvalid {
			return fmt.Errorf("unauthenticated input bundle mismatch (%s): %w", desc, err)
		}
		return err
	}
	return nil
}

// confirmWASMErrorAuthenticated re-streams [startIdx, endIdx) with full tile inclusion
// verification enabled before permanently halting on a deterministic WASM fault.
// Under SetSkipTileAuth(true), this prevents a corrupted transit bundle from causing a
// false-positive permanent forensic halt.
func (v *Verifier) confirmWASMErrorAuthenticated(
	ctx context.Context,
	startIdx, endIdx uint64,
	latestInCP *log.Checkpoint,
	latestInHash [sha256.Size]byte,
	leafDesc string,
	wasmErr error,
) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !v.useInputCR {
		return v.halt(fmt.Errorf("deterministic WASM fault for %s: %w", leafDesc, wasmErr))
	}
	// Narrow authenticated re-stream to the exact failing 256-leaf bundle when available,
	// avoiding multi-hour full-range re-streams during large Genesis Backfills.
	authStart, authEnd := startIdx, endIdx
	var bme *ingest.BundleMapError
	if errors.As(wasmErr, &bme) {
		bStart := bme.BundleIdx * ingest.DefaultBundleSize
		bEnd := bStart + ingest.DefaultBundleSize
		if clampedStart, clampedEnd := max(startIdx, bStart), min(endIdx, bEnd); clampedStart < clampedEnd {
			authStart, authEnd = clampedStart, clampedEnd
		}
	}
	v.inputCRSource.SetSkipTileAuth(false)
	defer v.inputCRSource.SetSkipTileAuth(true)
	setFetcherTreeState(v.inputFetcher, latestInCP.Size, latestInHash)

	authCtx, cancelAuth := context.WithCancel(ctx)
	defer cancelAuth()
	batchChan, errChan := v.pipeline.StreamBatches(authCtx, authStart, authEnd)
	for range batchChan {
	}
	authErr := <-errChan
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if authErr == nil {
		return fmt.Errorf("transient WASM fault healed on authenticated re-stream for %s: %w", leafDesc, wasmErr)
	}
	if isFatalWASMError(authErr) {
		return v.halt(fmt.Errorf("deterministic WASM fault for %s: %w", leafDesc, authErr))
	}
	return fmt.Errorf("input bundle failed tile authentication while confirming WASM error for %s: %w", leafDesc, authErr)
}

func (v *Verifier) fetchLatestInputCheckpoint(ctx context.Context) (*log.Checkpoint, [sha256.Size]byte, error) {
	inCP, err := v.inputFetcher.Checkpoint(ctx)
	if err != nil {
		return nil, [sha256.Size]byte{}, fmt.Errorf("failed to fetch input log checkpoint: %w", err)
	}
	if inCP == nil {
		return nil, [sha256.Size]byte{}, errors.New("input log returned nil checkpoint")
	}
	verifiedCP, root, err := v.verifyCheckpointWithPolicy(inCP.Raw, v.cfg.InputLogPolicy, v.cfg.InputLogOrigin, "input log")
	if err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	minExpected := max(v.verifiedInputSize, v.verifiedInputCPSize)
	if verifiedCP.Size < minExpected {
		return nil, [sha256.Size]byte{}, v.halt(fmt.Errorf("%w: input log checkpoint regressed from %d to %d", errMonotonicityBroken, minExpected, verifiedCP.Size))
	}
	if err := v.verifyLogConsistency(ctx, v.inputFetcher, v.verifiedInputCPSize, v.verifiedInputCPHash, verifiedCP.Size, root, "input log checkpoint"); err != nil {
		return nil, [sha256.Size]byte{}, err
	}
	if verifiedCP.Size != v.verifiedInputCPSize || root != v.verifiedInputCPHash {
		if err := v.store.SetMetadata(keyVerifierLastInCP, inCP.Raw); err != nil {
			return nil, [sha256.Size]byte{}, fmt.Errorf("failed to persist latest input checkpoint: %w", err)
		}
		v.verifiedInputCPSize = verifiedCP.Size
		v.verifiedInputCPHash = root
	}
	return verifiedCP, root, nil
}

func (v *Verifier) ensureInputCRSeeded(ctx context.Context, startSize, latestInSize uint64, latestInHash [sha256.Size]byte) (*inputCompactRange, error) {
	if v.inputCR != nil && v.inputCR.size == startSize {
		return v.inputCR.clone(), nil
	}
	if startSize == 0 {
		v.inputCR = &inputCompactRange{}
		return &inputCompactRange{}, nil
	}
	hashes, err := v.inputCRSource.CompactRangeAt(ctx, startSize, latestInSize, latestInHash)
	if err != nil {
		return nil, fmt.Errorf("failed to seed input compact range at size %d: %w", startSize, err)
	}
	cr := &inputCompactRange{size: startSize, hashes: hashes}
	if startSize == v.verifiedInputSize {
		v.inputCR = cr.clone()
	}
	return cr, nil
}

func (v *Verifier) verifyLeafMetadata(leafIdx uint64, outLeaf *wire.OutputLogLeaf, latestInOrigin string) error {
	if v.cfg.InputLogOrigin != "" && outLeaf.InputOrigin != v.cfg.InputLogOrigin {
		return v.halt(fmt.Errorf("%w: leaf %d input-origin mismatch: got %q, expected %q", errCheckpointFailed, leafIdx, outLeaf.InputOrigin, v.cfg.InputLogOrigin))
	}
	if latestInOrigin != "" && outLeaf.InputOrigin != latestInOrigin {
		return v.halt(fmt.Errorf("%w: leaf %d input-origin %q != input log checkpoint origin %q", errCheckpointFailed, leafIdx, outLeaf.InputOrigin, latestInOrigin))
	}
	if v.hasOrigin && outLeaf.InputOrigin != v.verifiedInputOrigin {
		return v.halt(fmt.Errorf("%w: leaf %d input-origin drifted from %q to %q", errCheckpointFailed, leafIdx, v.verifiedInputOrigin, outLeaf.InputOrigin))
	}
	if outLeaf.From > outLeaf.InCP.Size {
		return v.halt(fmt.Errorf("leaf %d invalid from %d > input log size %d", leafIdx, outLeaf.From, outLeaf.InCP.Size))
	}
	if v.cfg.ExpectedFrom != nil && outLeaf.From != *v.cfg.ExpectedFrom {
		return v.halt(fmt.Errorf("leaf %d from mismatch: got %d, expected %d", leafIdx, outLeaf.From, *v.cfg.ExpectedFrom))
	}
	if v.hasFrom && v.verifiedFrom != outLeaf.From {
		return v.halt(fmt.Errorf("leaf %d from drifted from %d to %d", leafIdx, v.verifiedFrom, outLeaf.From))
	}
	return nil
}

// VerifyOnce executes a single audit pass over newly published OutputLog leaves.
func (v *Verifier) VerifyOnce(ctx context.Context) (retErr error) {
	if err := v.haltError(); err != nil {
		return fmt.Errorf("auditor halted: %w", err)
	}

	v.syncMu.Lock()
	defer v.syncMu.Unlock()

	if v.closed {
		return errors.New("auditor is closed")
	}
	if err := v.haltError(); err != nil {
		return fmt.Errorf("auditor halted: %w", err)
	}
	defer func() {
		if retErr == nil {
			metrics.AuditorLastProgressTimestamp.Set(float64(time.Now().Unix()))
			if v.verifiedOutputCPSize >= v.verifiedOutputSize {
				metrics.AuditorOutputLag.Set(float64(v.verifiedOutputCPSize - v.verifiedOutputSize))
			} else {
				metrics.AuditorOutputLag.Set(0)
			}
			return
		}
		if ctx.Err() == nil && v.haltError() == nil && !errors.Is(retErr, ErrRootMismatch) {
			metrics.AuditorPollErrorsTotal.Inc()
		}
	}()

	outFetchCP, err := v.outputFetcher.Checkpoint(ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch output log checkpoint: %w", err)
	}
	if outFetchCP == nil || len(outFetchCP.Raw) == 0 {
		if v.verifiedOutputSize > 0 || v.verifiedOutputCPSize > 0 {
			return v.halt(fmt.Errorf("%w: output log checkpoint empty after reaching size %d", errOutputLogRegressed, max(v.verifiedOutputSize, v.verifiedOutputCPSize)))
		}
		return errors.New("output log checkpoint is empty")
	}

	outCP, outHash, err := v.verifyCheckpointWithPolicy(outFetchCP.Raw, v.cfg.OutputLogPolicy, v.cfg.OutputLogOrigin, "output log")
	if err != nil {
		return err
	}

	if outCP.Size < v.verifiedOutputSize || outCP.Size < v.verifiedOutputCPSize {
		return v.halt(fmt.Errorf("%w: published size %d < verified size %d", errOutputLogRegressed, outCP.Size, max(v.verifiedOutputSize, v.verifiedOutputCPSize)))
	}

	if err := v.verifyLogConsistency(ctx, v.outputFetcher, v.verifiedOutputCPSize, v.verifiedOutputCPHash, outCP.Size, outHash, "output log"); err != nil {
		return err
	}
	if outCP.Size != v.verifiedOutputCPSize || outHash != v.verifiedOutputCPHash {
		if err := v.store.SetMetadata(keyVerifierLastOutCP, outFetchCP.Raw); err != nil {
			return fmt.Errorf("failed to persist latest output checkpoint: %w", err)
		}
		v.verifiedOutputCPSize = outCP.Size
		v.verifiedOutputCPHash = outHash
	}
	if outCP.Size >= v.verifiedOutputSize {
		metrics.AuditorOutputLag.Set(float64(outCP.Size - v.verifiedOutputSize))
	}

	if outCP.Size == v.verifiedOutputSize {
		if v.verifiedOutputSize > 0 && v.lastVerifiedRoot != ([sha256.Size]byte{}) && v.store.Root() != v.lastVerifiedRoot {
			return v.halt(fmt.Errorf("%w: recovered MPT root %x != persisted verified root %x at input size %d", ErrRootMismatch, v.store.Root(), v.lastVerifiedRoot, v.verifiedInputSize))
		}
		return nil
	}

	latestInCP, latestInHash, err := v.fetchLatestInputCheckpoint(ctx)
	if err != nil {
		return err
	}
	if v.verifiedInputSize > 0 {
		if err := v.verifyLogConsistency(ctx, v.inputFetcher, v.verifiedInputSize, v.verifiedInputHash, latestInCP.Size, latestInHash, "verified -> latest input log"); err != nil {
			return err
		}
	}
	if v.verifiedOutputSize > 0 && v.lastVerifiedRoot != ([sha256.Size]byte{}) && v.store.Root() != v.lastVerifiedRoot {
		return v.halt(fmt.Errorf("%w: recovered MPT root %x != persisted verified root %x at input size %d", ErrRootMismatch, v.store.Root(), v.lastVerifiedRoot, v.verifiedInputSize))
	}

	type auditPassState struct {
		startOutIdx  uint64
		startTime    time.Time
		lastProgress time.Time
		lastPersist  time.Time
		dirtyDurable bool
		dirtyInput   uint64
		lastTargetIn uint64

		prefetchStart  uint64
		prefetchEnd    uint64
		prefetchByLeaf map[uint64][]string
		prefetchHashes [][sha256.Size]byte
	}
	now := time.Now()
	pass := &auditPassState{
		startOutIdx:  v.verifiedOutputSize,
		startTime:    now,
		lastProgress: now,
		lastPersist:  now,
	}

	flushDurable := func() error {
		if !pass.dirtyDurable {
			return nil
		}
		if err := v.store.Sync(); err != nil {
			return fmt.Errorf("failed to sync verified auditor state: %w", err)
		}
		if v.tileCache != nil && pass.lastTargetIn >= ingest.DefaultBundleSize {
			_, _ = v.tileCache.PruneBefore(pass.lastTargetIn)
		}
		pass.dirtyDurable = false
		pass.dirtyInput = 0
		pass.lastPersist = time.Now()
		return nil
	}

	consumePrefetched := func(startIdx, endIdx uint64) (map[string][]uint64, [][sha256.Size]byte, bool) {
		if pass.prefetchByLeaf == nil || startIdx < pass.prefetchStart || endIdx > pass.prefetchEnd {
			return nil, nil, false
		}
		keyIndices := make(map[string][]uint64)
		for i := startIdx; i < endIdx; i++ {
			if keys, ok := pass.prefetchByLeaf[i]; ok {
				for _, k := range keys {
					keyIndices[k] = append(keyIndices[k], i)
				}
				delete(pass.prefetchByLeaf, i)
			}
		}
		var hashes [][sha256.Size]byte
		if len(pass.prefetchHashes) > 0 {
			base := pass.prefetchEnd - uint64(len(pass.prefetchHashes))
			hashes = pass.prefetchHashes[startIdx-base : endIdx-base]
		}
		pass.prefetchStart = endIdx
		return keyIndices, hashes, true
	}

	prefetchRange := func(startIdx, minEndIdx, limitEndIdx uint64) error {
		windowEnd := min(startIdx+auditPrefetchWindow, limitEndIdx)
		if windowEnd < minEndIdx {
			windowEnd = minEndIdx
		}
		var startCR *inputCompactRange
		if v.useInputCR {
			var sErr error
			startCR, sErr = v.ensureInputCRSeeded(ctx, startIdx, latestInCP.Size, latestInHash)
			if sErr != nil {
				return sErr
			}
		}
		setFetcherTreeState(v.inputFetcher, latestInCP.Size, latestInHash)
		batchChan, errChan := v.pipeline.StreamBatches(ctx, startIdx, windowEnd)
		byLeaf := make(map[uint64][]string, windowEnd-startIdx)
		var hashes [][sha256.Size]byte
		if v.useInputCR {
			hashes = make([][sha256.Size]byte, 0, windowEnd-startIdx)
		}
		for batch := range batchChan {
			for k, idxs := range batch.KeyIndices {
				for _, li := range idxs {
					byLeaf[li] = append(byLeaf[li], k)
				}
			}
			if v.useInputCR {
				hashes = append(hashes, batch.LeafHashes...)
			}
		}
		if err := <-errChan; err != nil {
			return err
		}
		if v.useInputCR {
			if uint64(len(hashes)) != windowEnd-startIdx {
				return fmt.Errorf("prefetch leaf hash count mismatch [%d, %d): got %d, want %d", startIdx, windowEnd, len(hashes), windowEnd-startIdx)
			}
			windowCR := startCR.clone()
			for _, h := range hashes {
				windowCR.appendHash(h)
			}
			// Cryptographically authenticate the entire prefetched window against signed latestInCP
			// before exposing any leaves to verifyLeaf.
			if err := v.authenticateStreamedInputRoot(ctx, windowEnd, windowCR.root(), latestInCP, latestInHash, fmt.Sprintf("prefetch [%d, %d)", startIdx, windowEnd)); err != nil {
				return err
			}
		}
		pass.prefetchStart = startIdx
		pass.prefetchEnd = windowEnd
		pass.prefetchByLeaf = byLeaf
		pass.prefetchHashes = hashes
		return nil
	}

	nextIdx := v.verifiedOutputSize
	for nextIdx < outCP.Size {
		winCount := min(outCP.Size-nextIdx, auditOutputWindow)
		winEnd := nextIdx + winCount
		if err := func() error {
			setFetcherTreeState(v.outputFetcher, outCP.Size, outHash)
			outBundles, err := v.outputFetcher.FetchTiles(ctx, nextIdx, winCount)
			if err != nil {
				if ctx.Err() == nil && isBundleAuthError(err) {
					return v.halt(fmt.Errorf("%w: %v", errInclusionFailed, err))
				}
				return fmt.Errorf("failed to fetch output log entry bundles [%d, %d): %w", nextIdx, winEnd, err)
			}
			defer func() {
				for _, b := range outBundles {
					if b != nil {
						b.Release()
					}
				}
			}()

			// Bound small-step prefetching to the max target input-size visible in this output window.
			var maxWindowInputSize uint64
			for bi := len(outBundles) - 1; bi >= 0; bi-- {
				b := outBundles[bi]
				if b == nil {
					continue
				}
				for off := len(b.Leaves) - 1; off >= 0; off-- {
					idx := b.StartLeafIdx + uint64(off)
					if idx >= winEnd {
						continue
					}
					if idx < nextIdx {
						break
					}
					if parsed, pErr := wire.ParseOutputLogLeafFull(b.Leaves[off]); pErr == nil {
						maxWindowInputSize = parsed.InCP.Size
					}
					break
				}
				if maxWindowInputSize > 0 {
					break
				}
			}

			for _, b := range outBundles {
				if b == nil {
					continue
				}
				for offset, leafData := range b.Leaves {
					idx := b.StartLeafIdx + uint64(offset)
					if idx < nextIdx {
						continue
					}
					if idx >= winEnd {
						break
					}
					if idx != nextIdx {
						_ = flushDurable()
						return fmt.Errorf("unexpected gap in output log bundles: got index %d, want %d", idx, nextIdx)
					}
					deferSync := idx+1 < outCP.Size
					var fetchSmallStep func(startIdx, endIdx uint64) (map[string][]uint64, [][sha256.Size]byte, bool, error)
					if deferSync && maxWindowInputSize > 0 {
						fetchSmallStep = func(startIdx, endIdx uint64) (map[string][]uint64, [][sha256.Size]byte, bool, error) {
							if endIdx-startIdx > auditSmallStepMaxInput {
								return nil, nil, false, nil
							}
							if ki, hs, ok := consumePrefetched(startIdx, endIdx); ok {
								return ki, hs, true, nil
							}
							limitEnd := min(maxWindowInputSize, latestInCP.Size)
							if limitEnd <= endIdx {
								return nil, nil, false, nil
							}
							if err := prefetchRange(startIdx, endIdx, limitEnd); err != nil {
								// If prefetch encounters a WASM error ahead of endIdx, fall back to
								// streaming [startIdx, endIdx) directly for exact leaf attribution.
								if isFatalWASMError(err) {
									return nil, nil, false, nil
								}
								return nil, nil, false, err
							}
							ki, hs, ok := consumePrefetched(startIdx, endIdx)
							return ki, hs, ok, nil
						}
					}
					deltaIn, err := v.verifyLeaf(ctx, idx, leafData, &latestInCP, &latestInHash, deferSync, fetchSmallStep)
					if err != nil {
						// Preserve exact forensic state of all previously verified leaves (0..idx-1) on disk.
						_ = flushDurable()
						return err
					}
					if deferSync {
						pass.dirtyDurable = true
						pass.dirtyInput += deltaIn
						pass.lastTargetIn = v.verifiedInputSize
						if pass.dirtyInput >= v.cfg.CoarseCheckpointInterval || time.Since(pass.lastPersist) >= auditPersistInterval {
							if err := flushDurable(); err != nil {
								return err
							}
						}
					} else {
						pass.dirtyDurable = false
						pass.dirtyInput = 0
						pass.lastTargetIn = v.verifiedInputSize
					}
					nextIdx++
					if time.Since(pass.lastProgress) >= auditProgressInterval {
						elapsed := time.Since(pass.startTime).Seconds()
						doneOut := nextIdx - pass.startOutIdx
						klog.Infof("Audit progress: output_leaf=%d/%d input_size=%d (%.1f out_leaves/s)", nextIdx, outCP.Size, v.verifiedInputSize, float64(doneOut)/elapsed)
						pass.lastProgress = time.Now()
					}
				}
			}
			if nextIdx != winEnd {
				_ = flushDurable()
				return fmt.Errorf("incomplete output log bundle window: reached %d, want %d", nextIdx, winEnd)
			}
			return nil
		}(); err != nil {
			return err
		}
	}
	if err := flushDurable(); err != nil {
		return err
	}
	if nextIdx != outCP.Size {
		return fmt.Errorf("incomplete output log bundle stream: reached %d, want %d", nextIdx, outCP.Size)
	}
	return nil
}

func (v *Verifier) verifyLeaf(
	ctx context.Context,
	leafIdx uint64,
	leafData []byte,
	latestInCP **log.Checkpoint,
	latestInHash *[sha256.Size]byte,
	deferSync bool,
	fetchSmallStep func(startIdx, endIdx uint64) (map[string][]uint64, [][sha256.Size]byte, bool, error),
) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	outLeaf, err := wire.ParseOutputLogLeafFull(leafData)
	if err != nil {
		return 0, v.halt(fmt.Errorf("leaf %d format corrupted: %w", leafIdx, err))
	}
	targetInputSize := outLeaf.InCP.Size
	if targetInputSize > math.MaxInt64 {
		return 0, v.halt(fmt.Errorf("leaf %d target input size %d overflows int64", leafIdx, targetInputSize))
	}
	if targetInputSize < v.verifiedInputSize {
		return 0, v.halt(fmt.Errorf("%w: leaf %d target size %d < verified size %d", errMonotonicityBroken, leafIdx, targetInputSize, v.verifiedInputSize))
	}

	if *latestInCP == nil || targetInputSize > (*latestInCP).Size {
		newInCP, newInHash, err := v.fetchLatestInputCheckpoint(ctx)
		if err != nil {
			return 0, err
		}
		*latestInCP = newInCP
		*latestInHash = newInHash
		if targetInputSize > (*latestInCP).Size {
			// Input Log checkpoint propagation can transiently lag an Output Log leaf;
			// retry on the next poll rather than permanently halting.
			return 0, fmt.Errorf("leaf %d target input size %d exceeds latest signed input log checkpoint size %d (waiting for input log checkpoint)", leafIdx, targetInputSize, (*latestInCP).Size)
		}
	}

	if err := v.verifyLeafMetadata(leafIdx, outLeaf, (*latestInCP).Origin); err != nil {
		return 0, err
	}
	if targetInputSize == 0 && outLeaf.InputRoot != wire.EmptyRoot() {
		return 0, v.halt(fmt.Errorf("%w: leaf %d input-size 0 has non-empty input-root %x", errConsistencyFailed, leafIdx, outLeaf.InputRoot))
	}
	if targetInputSize == outLeaf.From && outLeaf.MPTRoot != wire.EmptyRoot() {
		return 0, v.halt(fmt.Errorf("%w: leaf %d empty range [from=%d, input-size=%d) has non-empty mpt-root %x", errConsistencyFailed, leafIdx, outLeaf.From, targetInputSize, outLeaf.MPTRoot))
	}

	if !v.useInputCR {
		if err := v.verifyLogConsistency(ctx, v.inputFetcher, targetInputSize, outLeaf.InputRoot, (*latestInCP).Size, *latestInHash, fmt.Sprintf("leaf %d -> latest input log", leafIdx)); err != nil {
			return 0, err
		}
	}
	if v.verifiedInputSize > 0 && targetInputSize == v.verifiedInputSize && outLeaf.InputRoot != v.verifiedInputHash {
		return 0, v.halt(fmt.Errorf("%w: leaf %d input-root %x != verified input-root %x at size %d", errConsistencyFailed, leafIdx, outLeaf.InputRoot, v.verifiedInputHash, targetInputSize))
	}

	startInputSize := max(v.verifiedInputSize, outLeaf.From)
	isFreshStore := v.verifiedOutputSize == 0 || v.verifiedInputSize == outLeaf.From
	if isFreshStore {
		kvSize, err := v.store.GetUint64(keyVerifierKVSize)
		if err != nil {
			return 0, fmt.Errorf("failed to read kv watermark: %w", err)
		}
		if targetInputSize-startInputSize > v.cfg.CoarseCheckpointInterval || kvSize > startInputSize {
			if err := v.verifyGenesisBackfillLeaf(ctx, leafIdx, outLeaf, targetInputSize, *latestInCP, *latestInHash); err != nil {
				return 0, err
			}
			return targetInputSize - startInputSize, nil
		}
	}

	var workingCR *inputCompactRange
	if v.useInputCR {
		var sErr error
		workingCR, sErr = v.ensureInputCRSeeded(ctx, startInputSize, (*latestInCP).Size, *latestInHash)
		if sErr != nil {
			return 0, sErr
		}
	}

	var keyIndices map[string][]uint64
	if targetInputSize > startInputSize {
		var leafHashes [][sha256.Size]byte
		var gotSmall bool
		if fetchSmallStep != nil {
			ki, hs, ok, fErr := fetchSmallStep(startInputSize, targetInputSize)
			if fErr != nil {
				return 0, fmt.Errorf("input streaming failed for leaf %d [%d, %d): %w", leafIdx, startInputSize, targetInputSize, fErr)
			}
			if ok {
				keyIndices = ki
				leafHashes = hs
				gotSmall = true
			}
		}
		if !gotSmall {
			setFetcherTreeState(v.inputFetcher, (*latestInCP).Size, *latestInHash)
			batchChan, errChan := v.pipeline.StreamBatches(ctx, startInputSize, targetInputSize)
			var merged *ingest.MappedBatch
			for batch := range batchChan {
				if merged == nil {
					merged = batch
				} else {
					merged.Merge(batch)
				}
				if batch.EndLeafIdx > v.lastStreamedLeafIdx {
					v.lastStreamedLeafIdx = batch.EndLeafIdx
					metrics.AuditorLastProgressTimestamp.Set(float64(time.Now().Unix()))
				}
			}
			if err := <-errChan; err != nil {
				if ctx.Err() == nil && isFatalWASMError(err) {
					return 0, v.confirmWASMErrorAuthenticated(ctx, startInputSize, targetInputSize, *latestInCP, *latestInHash, fmt.Sprintf("leaf %d", leafIdx), err)
				}
				return 0, fmt.Errorf("input streaming failed for leaf %d [%d, %d): %w", leafIdx, startInputSize, targetInputSize, err)
			}
			if merged != nil && merged.EndLeafIdx > merged.StartLeafIdx {
				keyIndices = merged.KeyIndices
				leafHashes = merged.LeafHashes
			}
		}
		if v.useInputCR {
			if uint64(len(leafHashes)) != targetInputSize-startInputSize {
				return 0, fmt.Errorf("input leaf hash count mismatch at leaf %d [%d, %d): got %d, want %d", leafIdx, startInputSize, targetInputSize, len(leafHashes), targetInputSize-startInputSize)
			}
			for _, h := range leafHashes {
				workingCR.appendHash(h)
			}
			if !gotSmall {
				// Authenticate streamed leaves against signed latestInCP before comparing with outLeaf.InputRoot.
				if err := v.authenticateStreamedInputRoot(ctx, targetInputSize, workingCR.root(), *latestInCP, *latestInHash, fmt.Sprintf("leaf %d [%d, %d)", leafIdx, startInputSize, targetInputSize)); err != nil {
					return 0, err
				}
			}
		}
	}
	if v.useInputCR {
		// workingCR.root() is now cryptographically authenticated against signed latestInCP
		// (via CompactRangeAt/persisted CR, authenticated prefetch window, or direct VerifyConsistency).
		if workingCR.size != targetInputSize {
			return 0, fmt.Errorf("input compact range size mismatch at leaf %d: got %d, want %d", leafIdx, workingCR.size, targetInputSize)
		}
		if localRoot := workingCR.root(); localRoot != outLeaf.InputRoot {
			return 0, v.halt(fmt.Errorf("%w: leaf %d input-root %x != authenticated input log root %x at size %d", errConsistencyFailed, leafIdx, outLeaf.InputRoot, localRoot, targetInputSize))
		}
	}

	staged, err := v.store.StageAndPredict(ctx, keyIndices, targetInputSize)
	if err != nil {
		return 0, fmt.Errorf("stage/predict failed at leaf %d: %w", leafIdx, err)
	}
	defer func() { _ = staged.Close() }()

	if staged.candidateRoot != outLeaf.MPTRoot {
		return 0, v.handleRootMismatch(leafIdx, targetInputSize, staged.candidateRoot, outLeaf.MPTRoot)
	}

	nextOutputSize := leafIdx + 1
	if err := v.stageWatermarkMetadata(staged, nextOutputSize, targetInputSize, outLeaf, staged.candidateRoot, workingCR); err != nil {
		return 0, err
	}
	if err := staged.Commit(!deferSync); err != nil {
		return 0, fmt.Errorf("failed to commit verified leaf %d: %w", leafIdx, err)
	}
	v.commitInMemoryWatermarks(nextOutputSize, targetInputSize, outLeaf, staged.candidateRoot, workingCR)

	if !deferSync && v.tileCache != nil && targetInputSize >= ingest.DefaultBundleSize {
		_, _ = v.tileCache.PruneBefore(targetInputSize)
	}
	v.updateMetrics(nextOutputSize, targetInputSize, *latestInCP)
	return targetInputSize - startInputSize, nil
}

// verifyGenesisBackfillLeaf executes two-phase streaming Genesis Backfill:
//   - Phase 1: bulk-ingest authenticated slabs ('k' || canonicalKey -> compactRange + mptLeafHash)
//     into Pebble with zero MPT work; every slab is authenticated against latestInCP before commit.
//   - Phase 2: single sequential Pebble scan computing mpt_root via treehash while building the adaptive top-of-tree.
func (v *Verifier) verifyGenesisBackfillLeaf(
	ctx context.Context,
	leafIdx uint64,
	outLeaf *wire.OutputLogLeaf,
	targetInputSize uint64,
	latestInCP *log.Checkpoint,
	latestInHash [sha256.Size]byte,
) error {
	kvSize, err := v.store.GetUint64(keyVerifierKVSize)
	if err != nil {
		return err
	}
	if kvSize > targetInputSize {
		return fmt.Errorf("corrupt Phase 1 state: kv_size (%d) exceeds target input size (%d)", kvSize, targetInputSize)
	}
	// Pre-verify outLeaf.InputRoot against signed latestInCP before spending hours streaming
	// Phase 1 leaves (uses only unpruned upper tiles with end_index > targetInputSize >= from).
	if v.useInputCR {
		if err := v.verifyLogConsistency(ctx, v.inputFetcher, targetInputSize, outLeaf.InputRoot, latestInCP.Size, latestInHash, fmt.Sprintf("genesis leaf %d -> latest input log", leafIdx)); err != nil {
			return err
		}
	}
	startInputSize := max(kvSize, outLeaf.From)

	var workingCR *inputCompactRange
	if v.useInputCR {
		if kvSize > outLeaf.From {
			// Resuming a partial Phase 1 backfill: require the authenticated compact range
			// persisted atomically with keyVerifierKVSize rather than re-seeding past from.
			crRaw, cErr := v.store.GetMetadata(keyVerifierKVCompactRange)
			if cErr != nil {
				return fmt.Errorf("failed to read Phase 1 compact range metadata: %w", cErr)
			}
			if len(crRaw) == 0 {
				return fmt.Errorf("corrupt Phase 1 state: kv_size=%d > from=%d without persisted Phase 1 compact range", kvSize, outLeaf.From)
			}
			kvCR, uErr := unmarshalInputCompactRange(crRaw)
			if uErr != nil {
				return fmt.Errorf("corrupt Phase 1 compact range metadata: %w", uErr)
			}
			if kvCR.size != kvSize {
				return fmt.Errorf("corrupt Phase 1 state: compact range size %d != kv_size %d", kvCR.size, kvSize)
			}
			if err := v.verifyLogConsistency(ctx, v.inputFetcher, kvCR.size, kvCR.root(), latestInCP.Size, latestInHash, fmt.Sprintf("resumed Phase 1 kv_size %d -> latest input log", kvSize)); err != nil {
				return err
			}
			workingCR = kvCR
		} else {
			var sErr error
			workingCR, sErr = v.ensureInputCRSeeded(ctx, startInputSize, latestInCP.Size, latestInHash)
			if sErr != nil {
				return sErr
			}
		}
	}

	// Phase 1: Bulk ingest keys into Pebble without touching the MPT.
	if targetInputSize > startInputSize {
		setFetcherTreeState(v.inputFetcher, latestInCP.Size, latestInHash)
		streamCtx, cancelStream := context.WithCancel(ctx)
		batchChan, errChan := v.pipeline.StreamBatches(streamCtx, startInputSize, targetInputSize)
		streamDrained := false
		defer func() {
			cancelStream()
			if !streamDrained {
				for range batchChan {
				}
				for range errChan {
				}
			}
		}()

		var pending *ingest.MappedBatch
		lastCommittedSlabEnd := startInputSize
		genesisStart := time.Now()
		lastGenesisLog := genesisStart

		flushSlab := func() error {
			if pending == nil || pending.EndLeafIdx <= pending.StartLeafIdx {
				return nil
			}
			slabEnd := min(pending.EndLeafIdx, targetInputSize)
			var nextCR *inputCompactRange
			var extraMeta map[string][]byte
			if v.useInputCR {
				wantHashes := slabEnd - lastCommittedSlabEnd
				if uint64(len(pending.LeafHashes)) != wantHashes {
					return fmt.Errorf("genesis slab leaf hash count mismatch [%d, %d): got %d, want %d", lastCommittedSlabEnd, slabEnd, len(pending.LeafHashes), wantHashes)
				}
				nextCR = workingCR.clone()
				for _, h := range pending.LeafHashes {
					nextCR.appendHash(h)
				}
				if nextCR.size != slabEnd {
					return fmt.Errorf("genesis slab compact range size %d != slabEnd %d", nextCR.size, slabEnd)
				}
				// Authenticate the slab against signed latestInCP BEFORE committing any keys to Pebble.
				if err := v.authenticateStreamedInputRoot(ctx, slabEnd, nextCR.root(), latestInCP, latestInHash, fmt.Sprintf("genesis slab [%d, %d)", lastCommittedSlabEnd, slabEnd)); err != nil {
					pending = nil
					return err
				}
				extraMeta = map[string][]byte{
					string(keyVerifierKVCompactRange): nextCR.marshal(),
				}
			}
			if err := v.store.IngestKeysBulk(ctx, pending.KeyIndices, targetInputSize, slabEnd, keyVerifierKVSize, extraMeta); err != nil {
				return err
			}
			if nextCR != nil {
				workingCR = nextCR
			}
			lastCommittedSlabEnd = slabEnd
			if slabEnd > v.lastStreamedLeafIdx {
				v.lastStreamedLeafIdx = slabEnd
			}
			metrics.KVCommittedSize.Set(float64(slabEnd))
			if latestInCP != nil {
				metrics.InputTreeSize.Set(float64(latestInCP.Size))
			}
			metrics.AuditorLastProgressTimestamp.Set(float64(time.Now().Unix()))
			pending = nil
			if time.Since(lastGenesisLog) >= auditProgressInterval {
				elapsed := time.Since(genesisStart).Seconds()
				done := slabEnd - startInputSize
				klog.Infof("Genesis backfill Phase 1 (ingest): input_size=%d/%d (%.1f%%, %.0f leaves/s)", slabEnd, targetInputSize, 100*float64(done)/float64(targetInputSize-startInputSize), float64(done)/elapsed)
				lastGenesisLog = time.Now()
			}
			return nil
		}

		for batch := range batchChan {
			if pending == nil {
				pending = batch
			} else {
				pending.Merge(batch)
			}
			if pending.EndLeafIdx-pending.StartLeafIdx >= v.cfg.CommitBatchSize {
				if err := flushSlab(); err != nil {
					return err
				}
			}
		}
		streamErr := <-errChan
		streamDrained = true
		if streamErr != nil {
			if ctx.Err() == nil && isFatalWASMError(streamErr) {
				return v.confirmWASMErrorAuthenticated(ctx, lastCommittedSlabEnd, targetInputSize, latestInCP, latestInHash, fmt.Sprintf("genesis leaf %d", leafIdx), streamErr)
			}
			return fmt.Errorf("genesis input streaming failed for leaf %d [%d, %d): %w", leafIdx, startInputSize, targetInputSize, streamErr)
		}
		if err := flushSlab(); err != nil {
			return err
		}
	}
	if err := v.store.Sync(); err != nil {
		return err
	}
	if v.useInputCR {
		if workingCR.size != targetInputSize {
			return fmt.Errorf("genesis input compact range size mismatch at leaf %d: got %d, want %d", leafIdx, workingCR.size, targetInputSize)
		}
		if localRoot := workingCR.root(); localRoot != outLeaf.InputRoot {
			return v.halt(fmt.Errorf("%w: genesis leaf %d input-root %x != authenticated input log root %x at size %d", errConsistencyFailed, leafIdx, outLeaf.InputRoot, localRoot, targetInputSize))
		}
	}

	// Phase 2: Adaptive parallel Pebble scan building top-of-tree buckets and exact mpt_root.
	phase2Start := time.Now()
	localMPTRoot, newRoot, leaves, err := v.store.RebuildTopTreeFromDB(ctx)
	if err != nil {
		return fmt.Errorf("genesis Phase 2 treehash failed at leaf %d: %w", leafIdx, err)
	}
	klog.Infof("Genesis backfill Phase 2 (treehash): computed mpt_root in %s (%d buckets)", time.Since(phase2Start).Round(time.Millisecond), len(leaves))
	if localMPTRoot != outLeaf.MPTRoot {
		return v.handleRootMismatch(leafIdx, targetInputSize, localMPTRoot, outLeaf.MPTRoot)
	}

	nextOutputSize := leafIdx + 1
	extraMeta := make(map[string][]byte, 9)
	putU64 := func(k []byte, val uint64) {
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], val)
		extraMeta[string(k)] = buf[:]
	}
	putU64(keyVerifierKVSize, targetInputSize)
	putU64(keyVerifierOutputWatermark, nextOutputSize)
	putU64(keyVerifierInputWatermark, targetInputSize)
	extraMeta[string(keyVerifierInputHash)] = slices.Clone(outLeaf.InputRoot[:])
	extraMeta[string(keyVerifierLastRoot)] = slices.Clone(localMPTRoot[:])
	putU64(keyVerifierFrom, outLeaf.From)
	extraMeta[string(keyVerifierInputOrigin)] = []byte(outLeaf.InputOrigin)
	extraMeta[string(keyVerifierKVCompactRange)] = nil
	if workingCR != nil {
		extraMeta[string(keyVerifierInputCompactRange)] = workingCR.marshal()
	}

	if err := v.store.PersistRebuiltTopTree(newRoot, leaves, extraMeta); err != nil {
		return fmt.Errorf("failed to commit genesis top-of-tree and watermarks: %w", err)
	}
	v.commitInMemoryWatermarks(nextOutputSize, targetInputSize, outLeaf, localMPTRoot, workingCR)

	if v.tileCache != nil && targetInputSize >= ingest.DefaultBundleSize {
		_, _ = v.tileCache.PruneBefore(targetInputSize)
	}
	v.updateMetrics(nextOutputSize, targetInputSize, latestInCP)
	return nil
}

func (v *Verifier) stageWatermarkMetadata(
	staged *stagedAuditCommit,
	nextOutputSize, targetInputSize uint64,
	outLeaf *wire.OutputLogLeaf,
	localMPTRoot [sha256.Size]byte,
	inputCR *inputCompactRange,
) error {
	if targetInputSize > v.verifiedInputSize {
		if err := staged.SetMetaUint64(keyVerifierKVSize, targetInputSize); err != nil {
			return err
		}
	}
	if err := staged.SetMetaUint64(keyVerifierOutputWatermark, nextOutputSize); err != nil {
		return err
	}
	if err := staged.SetMetaUint64(keyVerifierInputWatermark, targetInputSize); err != nil {
		return err
	}
	if err := staged.SetMeta(keyVerifierInputHash, outLeaf.InputRoot[:]); err != nil {
		return err
	}
	if err := staged.SetMeta(keyVerifierLastRoot, localMPTRoot[:]); err != nil {
		return err
	}
	if err := staged.SetMetaUint64(keyVerifierFrom, outLeaf.From); err != nil {
		return err
	}
	if inputCR != nil {
		if err := staged.SetMeta(keyVerifierInputCompactRange, inputCR.marshal()); err != nil {
			return err
		}
	}
	return staged.SetMeta(keyVerifierInputOrigin, []byte(outLeaf.InputOrigin))
}

func (v *Verifier) commitInMemoryWatermarks(
	nextOutputSize, targetInputSize uint64,
	outLeaf *wire.OutputLogLeaf,
	localMPTRoot [sha256.Size]byte,
	inputCR *inputCompactRange,
) {
	v.verifiedInputHash = outLeaf.InputRoot
	v.hasFrom = true
	v.verifiedFrom = outLeaf.From
	v.hasOrigin = true
	v.verifiedInputOrigin = outLeaf.InputOrigin
	if inputCR != nil {
		v.inputCR = inputCR
	}
	if targetInputSize > v.lastStreamedLeafIdx {
		v.lastStreamedLeafIdx = targetInputSize
	}

	v.stateMu.Lock()
	v.verifiedInputSize = targetInputSize
	v.verifiedOutputSize = nextOutputSize
	v.lastVerifiedRoot = localMPTRoot
	v.stateMu.Unlock()
}

func (v *Verifier) updateMetrics(nextOutputSize, targetInputSize uint64, latestInCP *log.Checkpoint) {
	metrics.ResetAuditorRootMismatch()
	metrics.ResetAuditorHalted()
	metrics.OutputTreeSize.Set(float64(nextOutputSize))
	metrics.ServingTreeSize.Set(float64(targetInputSize))
	metrics.KVCommittedSize.Set(float64(targetInputSize))
	if v.verifiedOutputCPSize >= nextOutputSize {
		metrics.AuditorOutputLag.Set(float64(v.verifiedOutputCPSize - nextOutputSize))
	} else {
		metrics.AuditorOutputLag.Set(0)
	}
	if latestInCP != nil {
		metrics.InputTreeSize.Set(float64(latestInCP.Size))
	}
	metrics.AuditorLastProgressTimestamp.Set(float64(time.Now().Unix()))
}

// MetricsAddr returns the bound operational TCP address once Run has opened MetricsAddr.
func (v *Verifier) MetricsAddr() string {
	v.stateMu.RLock()
	defer v.stateMu.RUnlock()
	return v.metricsAddr
}

// Run executes the periodic polling loop and optionally serves operational endpoints on MetricsAddr.
func (v *Verifier) Run(ctx context.Context) error {
	g, ctx := errgroup.WithContext(ctx)

	if v.cfg.MetricsAddr != "" {
		ln, err := net.Listen("tcp", v.cfg.MetricsAddr)
		if err != nil {
			return fmt.Errorf("auditor admin listener failed on %s: %w", v.cfg.MetricsAddr, err)
		}
		actualAddr := ln.Addr().String()
		v.stateMu.Lock()
		v.metricsAddr = actualAddr
		v.stateMu.Unlock()
		mServer := server.NewHTTPServer(actualAddr, v.AdminHandler())
		g.Go(func() error {
			klog.Infof("Serving auditor metrics at http://%s/metrics", actualAddr)
			errCh := make(chan error, 1)
			go func() {
				if sErr := mServer.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
					errCh <- sErr
				}
				close(errCh)
			}()
			select {
			case <-ctx.Done():
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				sErr := mServer.Shutdown(shutdownCtx)
				if sErr != nil {
					_ = mServer.Close()
				}
				for range errCh {
				}
				return sErr
			case sErr := <-errCh:
				return sErr
			}
		})
	}

	g.Go(func() error {
		runPass := func() error {
			if err := v.VerifyOnce(ctx); err != nil {
				if v.haltError() != nil || errors.Is(err, ErrRootMismatch) {
					klog.Errorf("Auditor sync engine permanently halted: %v", err)
					<-ctx.Done()
					return err
				}
				if ctx.Err() == nil {
					klog.Warningf("Auditor transient poll warning: %v", err)
				}
			}
			return nil
		}
		if err := runPass(); err != nil {
			return err
		}

		ticker := time.NewTicker(v.cfg.PollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
				if err := runPass(); err != nil {
					return err
				}
			}
		}
	})

	return g.Wait()
}

func (v *Verifier) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte("ok\n"))
	}
}

func (v *Verifier) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	st := v.Status()
	if st.IsHalted {
		w.Header().Set("Retry-After", "30")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		if r.Method == http.MethodGet {
			var rmErr *RootMismatchError
			if errors.As(st.HaltError, &rmErr) {
				_, _ = w.Write(rmErr.JSONDiagnostics())
			} else {
				errMsg := "auditor halted"
				if st.HaltError != nil {
					errMsg = st.HaltError.Error()
				}
				b, _ := json.Marshal(struct {
					Status string `json:"status"`
					Error  string `json:"error"`
				}{Status: "halted", Error: errMsg})
				_, _ = w.Write(append(b, '\n'))
			}
		}
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte("ok\n"))
	}
}

// AdminHandler returns an http.Handler serving /metrics, /healthz, /readyz, and /debug/pprof/*.
func (v *Verifier) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/healthz", v.handleHealthz)
	mux.HandleFunc("/readyz", v.handleReadyz)
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	return mux
}

// Status returns a thread-safe snapshot of the auditor's operational status.
func (v *Verifier) Status() Status {
	v.stateMu.RLock()
	defer v.stateMu.RUnlock()
	return Status{
		IsHalted:           v.isHalted,
		HaltError:          v.haltErr,
		VerifiedOutputSize: v.verifiedOutputSize,
		VerifiedInputSize:  v.verifiedInputSize,
		LastVerifiedRoot:   v.lastVerifiedRoot,
	}
}

// Close closes owned storage resources.
func (v *Verifier) Close() error {
	v.syncMu.Lock()
	defer v.syncMu.Unlock()

	if v.closed {
		return nil
	}
	v.closed = true

	if v.store != nil {
		return v.store.Close()
	}
	return nil
}
