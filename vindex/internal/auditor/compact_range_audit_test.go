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

package auditor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/pebble"
	"github.com/transparency-dev/formats/log"
	"github.com/transparency-dev/incubator/vindex/internal/ingest"
	"github.com/transparency-dev/incubator/vindex/internal/kvstore"
	"github.com/transparency-dev/incubator/vindex/internal/mpt"
	"github.com/transparency-dev/incubator/vindex/internal/wasmhost"
	"github.com/transparency-dev/incubator/vindex/internal/wasmhost/wasmhosttest"
	"github.com/transparency-dev/incubator/vindex/internal/wire"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api/layout"
	"golang.org/x/mod/sumdb/note"
)

type prunedTiledInputReader struct {
	mu            sync.Mutex
	origin        string
	signer        note.Signer
	leaves        [][]byte
	leafHashes    [][sha256.Size]byte
	tiles         map[string][]byte
	bundles       map[string][]byte
	rawCP         []byte
	cpFn          func() []byte
	bundleMutator func(bundleIdx uint64, raw []byte) []byte
	minIdx        uint64
	corruptBundl  int64 // if >= 0, flip a byte in this entry bundle

	tileReads   atomic.Int64
	bundleReads atomic.Int64
}

func foldPowerOfTwoHashes(hashes [][sha256.Size]byte) [sha256.Size]byte {
	layer := append([][sha256.Size]byte(nil), hashes...)
	for len(layer) > 1 {
		next := make([][sha256.Size]byte, len(layer)/2)
		for i := range next {
			h := rfc6962.DefaultHasher.HashChildren(layer[2*i][:], layer[2*i+1][:])
			copy(next[i][:], h)
		}
		layer = next
	}
	return layer[0]
}

func newPrunedTiledInputReader(t *testing.T, origin string, signer note.Signer, leaves [][]byte, minIdx uint64) *prunedTiledInputReader {
	t.Helper()
	treeSize := uint64(len(leaves))
	leafHashes := make([][sha256.Size]byte, len(leaves))
	for i, l := range leaves {
		leafHashes[i] = wire.LeafHash(l)
	}
	root := testBatchRoot(leaves)
	cp := log.Checkpoint{Origin: origin, Size: treeSize, Hash: root[:]}
	signed, err := note.Sign(&note.Note{Text: string(cp.Marshal())}, signer)
	if err != nil {
		t.Fatalf("sign input cp: %v", err)
	}

	tiles := make(map[string][]byte)
	bundles := make(map[string][]byte)
	numBundles := (treeSize + 255) / 256
	for b := range numBundles {
		start := b * 256
		end := min(start+256, treeSize)
		p := layout.PartialTileSize(0, b, treeSize)
		var rawB bytes.Buffer
		for _, entry := range leaves[start:end] {
			var lenBuf [2]byte
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(entry)))
			rawB.Write(lenBuf[:])
			rawB.Write(entry)
		}
		bundles[layout.EntriesPath(b, p)] = rawB.Bytes()

		t0 := make([]byte, 0, (end-start)*32)
		for i := start; i < end; i++ {
			t0 = append(t0, leafHashes[i][:]...)
		}
		tiles[layout.TilePath(0, b, p)] = t0
	}

	curHashes := make([][sha256.Size]byte, 0, treeSize/256)
	for b := range treeSize / 256 {
		curHashes = append(curHashes, foldPowerOfTwoHashes(leafHashes[b*256:(b+1)*256]))
	}
	for lvl := uint64(1); len(curHashes) > 0; lvl++ {
		nTiles := (uint64(len(curHashes)) + 255) / 256
		var nextHashes [][sha256.Size]byte
		for ti := range nTiles {
			start := ti * 256
			end := min(start+256, uint64(len(curHashes)))
			p := layout.PartialTileSize(lvl, ti, treeSize)
			buf := make([]byte, 0, (end-start)*32)
			for i := start; i < end; i++ {
				buf = append(buf, curHashes[i][:]...)
			}
			tiles[layout.TilePath(lvl, ti, p)] = buf
			if p == 0 {
				nextHashes = append(nextHashes, foldPowerOfTwoHashes(curHashes[start:end]))
			}
		}
		curHashes = nextHashes
	}

	return &prunedTiledInputReader{
		origin:       origin,
		signer:       signer,
		leaves:       leaves,
		leafHashes:   leafHashes,
		tiles:        tiles,
		bundles:      bundles,
		rawCP:        signed,
		minIdx:       minIdx,
		corruptBundl: -1,
	}
}

func (r *prunedTiledInputReader) ReadCheckpoint(_ context.Context) ([]byte, error) {
	r.mu.Lock()
	cpFn := r.cpFn
	raw := r.rawCP
	r.mu.Unlock()
	if cpFn != nil {
		return bytes.Clone(cpFn()), nil
	}
	return bytes.Clone(raw), nil
}

func (r *prunedTiledInputReader) ReadTile(_ context.Context, l, i uint64, p uint8) ([]byte, error) {
	r.tileReads.Add(1)
	endIdx := (i + 1) * (uint64(1) << ((l + 1) * 8))
	if p == 0 && r.minIdx > 0 && endIdx <= r.minIdx {
		return nil, fmt.Errorf("HTTP 410 Gone: tile (%d, %d) pruned below %d", l, i, r.minIdx)
	}
	data, ok := r.tiles[layout.TilePath(l, i, p)]
	if !ok {
		return nil, fmt.Errorf("tile not found: %s", layout.TilePath(l, i, p))
	}
	return bytes.Clone(data), nil
}

func (r *prunedTiledInputReader) ReadEntryBundle(_ context.Context, i uint64, p uint8) ([]byte, error) {
	r.bundleReads.Add(1)
	if p == 0 && r.minIdx > 0 && (i+1)*256 <= r.minIdx {
		return nil, fmt.Errorf("HTTP 410 Gone: bundle %d pruned below %d", i, r.minIdx)
	}
	data, ok := r.bundles[layout.EntriesPath(i, p)]
	if !ok {
		return nil, fmt.Errorf("bundle not found: %s", layout.EntriesPath(i, p))
	}
	out := bytes.Clone(data)
	r.mu.Lock()
	corruptIdx := r.corruptBundl
	mutator := r.bundleMutator
	r.mu.Unlock()
	if mutator != nil {
		return mutator(i, out), nil
	}
	if corruptIdx >= 0 && uint64(corruptIdx) == i && len(out) > 4 {
		out[len(out)-2] ^= 0x01
	}
	return out, nil
}

func makeTestKeysAndPolicies(t *testing.T, inOrigin, outOrigin string) (note.Signer, wire.Policy, note.Signer, wire.Policy) {
	t.Helper()
	rng := mathrand.NewChaCha8(sha256.Sum256([]byte(t.Name())))
	inSKey, inVKey, err := note.GenerateKey(rng, inOrigin)
	if err != nil {
		t.Fatalf("GenerateKey(in): %v", err)
	}
	inSigner, _ := note.NewSigner(inSKey)
	inVerifier, _ := note.NewVerifier(inVKey)
	inPolicy, _ := wire.BuildPolicy(inOrigin, inVerifier, nil, 0)

	outSKey, outVKey, err := note.GenerateKey(rng, outOrigin)
	if err != nil {
		t.Fatalf("GenerateKey(out): %v", err)
	}
	outSigner, _ := note.NewSigner(outSKey)
	outVerifier, _ := note.NewVerifier(outVKey)
	outPolicy, _ := wire.BuildPolicy(outOrigin, outVerifier, nil, 0)
	return inSigner, inPolicy, outSigner, outPolicy
}

func TestInputCompactRangeMarshalRoundTrip(t *testing.T) {
	leaves := make([][]byte, 300)
	cr := &inputCompactRange{}
	for i := range leaves {
		leaves[i] = fmt.Appendf(nil, "entry-%d", i)
		cr.appendHash(wire.LeafHash(leaves[i]))
	}
	if got, want := cr.root(), testBatchRoot(leaves); got != want {
		t.Fatalf("root mismatch: got %x want %x", got, want)
	}
	raw := cr.marshal()
	decoded, err := unmarshalInputCompactRange(raw)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.size != cr.size || decoded.root() != cr.root() {
		t.Fatalf("round-trip mismatch: got size=%d root=%x, want size=%d root=%x", decoded.size, decoded.root(), cr.size, cr.root())
	}
}

func TestAuditorPrunedInputCompactRangeAndRestart(t *testing.T) {
	ctx := context.Background()
	const (
		totalInput = 600
		fromIdx    = 300
		inOrigin   = "test.example/in"
		outOrigin  = "test.example/out"
	)

	inSigner, inPol, outSigner, outPol := makeTestKeysAndPolicies(t, inOrigin, outOrigin)

	leaves := make([][]byte, totalInput)
	for i := range totalInput {
		leaves[i] = fmt.Appendf(nil, "k%03d", i%50)
	}
	inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, fromIdx)
	inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
	inFetcher.SetAllowUnverifiedCheckpoints(true)

	// Compute genuine MPT roots at sizes 350, 400, 600 starting from fromIdx=300.
	refDB, err := kvstore.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("refDB: %v", err)
	}
	defer func() { _ = refDB.Close() }()
	refIdx := kvstore.NewKVIndexer(refDB)
	refMPT, err := mpt.Open(diskMPTDir(t))
	if err != nil {
		t.Fatalf("refMPT: %v", err)
	}
	defer func() { _ = refMPT.Close() }()

	outLog := &memoryLog{origin: outOrigin, signer: outSigner}
	prev := uint64(fromIdx)
	for _, target := range []uint64{350, 400, 600} {
		ki := make(map[string][]uint64)
		for i := prev; i < target; i++ {
			k := string(leaves[i])
			ki[k] = append(ki[k], i)
		}
		res, err := refIdx.IndexMappedBatch(ctx, &kvstore.MappedBatch{
			StartLeafIdx: prev,
			EndLeafIdx:   target,
			KeyIndices:   ki,
		}, nil, target)
		if err != nil {
			t.Fatalf("ref index %d: %v", target, err)
		}
		mptRoot, err := refMPT.CommitKeysWithVersion(res.ModifiedKeyValueRoots, int64(target))
		if err != nil {
			t.Fatalf("ref mpt %d: %v", target, err)
		}
		inRoot := testBatchRoot(leaves[:target])
		inCP := &log.Checkpoint{Origin: inOrigin, Size: target, Hash: inRoot[:]}
		outLog.Append(wire.FormatOutputLogLeafFull(mptRoot, fromIdx, inCP))
		prev = target
	}

	dbDir := t.TempDir()
	fromVal := uint64(fromIdx)

	v, err := New(Config{
		InputLogOrigin:  inOrigin,
		InputLogPolicy:  inPol,
		OutputLogOrigin: outOrigin,
		OutputLogPolicy: outPol,
		WASMHost:        wasmhosttest.Host(),
		ExpectedFrom:    &fromVal,
		DBPath:          dbDir,
		inputFetcher:    inFetcher,
		outputFetcher:   outLog,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := v.VerifyOnce(ctx); err != nil {
		t.Fatalf("VerifyOnce on pruned log failed: %v", err)
	}
	if st := v.Status(); st.VerifiedOutputSize != 3 || st.VerifiedInputSize != 600 {
		t.Fatalf("unexpected status: %+v", st)
	}
	if err := v.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Restart auditor and confirm persisted compact range reloads cleanly without re-seeding.
	tileReadsBeforeRestart := inReader.tileReads.Load()
	v2, err := New(Config{
		InputLogOrigin:  inOrigin,
		InputLogPolicy:  inPol,
		OutputLogOrigin: outOrigin,
		OutputLogPolicy: outPol,
		WASMHost:        wasmhosttest.Host(),
		ExpectedFrom:    &fromVal,
		DBPath:          dbDir,
		inputFetcher:    inFetcher,
		outputFetcher:   outLog,
	})
	if err != nil {
		t.Fatalf("New (restart): %v", err)
	}
	defer func() { _ = v2.Close() }()
	if v2.inputCR == nil || v2.inputCR.size != 600 {
		t.Fatalf("expected persisted inputCR at size 600 after restart, got %+v", v2.inputCR)
	}
	if err := v2.VerifyOnce(ctx); err != nil {
		t.Fatalf("VerifyOnce after restart: %v", err)
	}
	if delta := inReader.tileReads.Load() - tileReadsBeforeRestart; delta != 0 {
		t.Fatalf("expected 0 tile reads on no-op restart, got %d", delta)
	}
}

func TestAuditorCompactRangeFaultAttribution(t *testing.T) {
	ctx := context.Background()
	const (
		totalInput = 300
		inOrigin   = "test.example/in"
		outOrigin  = "test.example/out"
	)

	inSigner, inPol, outSigner, outPol := makeTestKeysAndPolicies(t, inOrigin, outOrigin)

	leaves := make([][]byte, totalInput)
	for i := range totalInput {
		leaves[i] = fmt.Appendf(nil, "k%03d", i)
	}

	refDB, _ := kvstore.Open(t.TempDir(), nil)
	defer func() { _ = refDB.Close() }()
	refIdx := kvstore.NewKVIndexer(refDB)
	refMPT, _ := mpt.Open(diskMPTDir(t))
	defer func() { _ = refMPT.Close() }()
	ki := make(map[string][]uint64)
	for i := range uint64(totalInput) {
		ki[string(leaves[i])] = []uint64{i}
	}
	res, err := refIdx.IndexMappedBatch(ctx, &kvstore.MappedBatch{StartLeafIdx: 0, EndLeafIdx: totalInput, KeyIndices: ki}, nil, totalInput)
	if err != nil {
		t.Fatalf("ref index: %v", err)
	}
	mptRoot, err := refMPT.CommitKeysWithVersion(res.ModifiedKeyValueRoots, totalInput)
	if err != nil {
		t.Fatalf("ref mpt: %v", err)
	}
	realInRoot := testBatchRoot(leaves)

	t.Run("corrupted_bundle_is_retryable", func(t *testing.T) {
		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, 0)
		inReader.corruptBundl = 1 // mutate bundle 1 in transit while outLeaf.InputRoot is authentic
		inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)

		outLog := &memoryLog{origin: outOrigin, signer: outSigner}
		inCP := &log.Checkpoint{Origin: inOrigin, Size: totalInput, Hash: realInRoot[:]}
		outLog.Append(wire.FormatOutputLogLeafFull(mptRoot, 0, inCP))

		v, err := New(Config{
			InputLogOrigin:  inOrigin,
			InputLogPolicy:  inPol,
			OutputLogOrigin: outOrigin,
			OutputLogPolicy: outPol,
			WASMHost:        wasmhosttest.Host(),
			DBPath:          t.TempDir(),
			inputFetcher:    inFetcher,
			outputFetcher:   outLog,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = v.Close() }()

		err = v.VerifyOnce(ctx)
		if err == nil {
			t.Fatal("expected error on corrupted entry bundle, got nil")
		}
		if st := v.Status(); st.IsHalted {
			t.Fatalf("corrupted input bundle in transit must remain retryable (not halt), got halt: %v", st.HaltError)
		}
	})

	t.Run("forged_input_root_halts", func(t *testing.T) {
		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, 0)
		inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)

		forgedInRoot := realInRoot
		forgedInRoot[0] ^= 0xFF
		outLog := &memoryLog{origin: outOrigin, signer: outSigner}
		inCP := &log.Checkpoint{Origin: inOrigin, Size: totalInput, Hash: forgedInRoot[:]}
		outLog.Append(wire.FormatOutputLogLeafFull(mptRoot, 0, inCP))

		v, err := New(Config{
			InputLogOrigin:  inOrigin,
			InputLogPolicy:  inPol,
			OutputLogOrigin: outOrigin,
			OutputLogPolicy: outPol,
			WASMHost:        wasmhosttest.Host(),
			DBPath:          t.TempDir(),
			inputFetcher:    inFetcher,
			outputFetcher:   outLog,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = v.Close() }()

		err = v.VerifyOnce(ctx)
		if !errors.Is(err, errConsistencyFailed) {
			t.Fatalf("expected errConsistencyFailed on forged input-root, got: %v", err)
		}
		if st := v.Status(); !st.IsHalted {
			t.Fatal("forged input-root must trigger permanent forensic halt")
		}
	})
}

func encodeEntryBundle(entries [][]byte) []byte {
	var buf bytes.Buffer
	for _, e := range entries {
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(e)))
		buf.Write(lenBuf[:])
		buf.Write(e)
	}
	return buf.Bytes()
}

func computeRefMPTRootForLeaves(t *testing.T, leaves [][]byte, from uint64) [sha256.Size]byte {
	t.Helper()
	ctx := context.Background()
	refDB, err := kvstore.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatalf("refDB: %v", err)
	}
	defer func() { _ = refDB.Close() }()
	refIdx := kvstore.NewKVIndexer(refDB)
	refMPT, err := mpt.Open(diskMPTDir(t))
	if err != nil {
		t.Fatalf("refMPT: %v", err)
	}
	defer func() { _ = refMPT.Close() }()
	if uint64(len(leaves)) <= from {
		return wire.EmptyRoot()
	}
	ki := make(map[string][]uint64)
	for i := from; i < uint64(len(leaves)); i++ {
		k := string(leaves[i])
		ki[k] = append(ki[k], i)
	}
	res, err := refIdx.IndexMappedBatch(ctx, &kvstore.MappedBatch{
		StartLeafIdx: from,
		EndLeafIdx:   uint64(len(leaves)),
		KeyIndices:   ki,
	}, nil, uint64(len(leaves)))
	if err != nil {
		t.Fatalf("refIdx: %v", err)
	}
	root, err := refMPT.CommitKeysWithVersion(res.ModifiedKeyValueRoots, int64(len(leaves)))
	if err != nil {
		t.Fatalf("refMPT: %v", err)
	}
	return root
}

// Regression test for P0-1: stale latestInCP at pass start (< maxPassInputSize) plus
// forged InputRoot and MITM'd bundles MUST NOT bypass Input Log authentication.
func TestAuditorCompactRange_StaleInitialCheckpointCannotBypassAuth(t *testing.T) {
	ctx := context.Background()
	const (
		inOrigin  = "test.example/in"
		outOrigin = "test.example/out"
	)
	inSigner, inPol, outSigner, outPol := makeTestKeysAndPolicies(t, inOrigin, outOrigin)

	honestLeaves := make([][]byte, 300)
	for i := range honestLeaves {
		honestLeaves[i] = fmt.Appendf(nil, "honest-%03d", i)
	}
	forgedLeaves := make([][]byte, 300)
	copy(forgedLeaves, honestLeaves)
	for i := 256; i < 300; i++ {
		forgedLeaves[i] = fmt.Appendf(nil, "evil-%03d", i)
	}
	forgedInRoot := testBatchRoot(forgedLeaves)
	forgedMPTRoot := computeRefMPTRootForLeaves(t, forgedLeaves, 0)

	inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, honestLeaves, 0)
	// Signed CP at size 100 returned on first Checkpoint() call; size 300 on subsequent calls.
	root100 := testBatchRoot(honestLeaves[:100])
	cp100Raw, err := note.Sign(&note.Note{Text: string((&log.Checkpoint{Origin: inOrigin, Size: 100, Hash: root100[:]}).Marshal())}, inSigner)
	if err != nil {
		t.Fatalf("sign cp100: %v", err)
	}
	var cpCalls atomic.Int64
	inReader.cpFn = func() []byte {
		if cpCalls.Add(1) == 1 {
			return cp100Raw
		}
		return inReader.rawCP
	}
	// MITM bundle 1 with forgedLeaves[256:300] so unauthenticated workingCR.root() == forgedInRoot.
	inReader.bundleMutator = func(bIdx uint64, raw []byte) []byte {
		if bIdx == 1 {
			return encodeEntryBundle(forgedLeaves[256:300])
		}
		return raw
	}

	inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
	inFetcher.SetAllowUnverifiedCheckpoints(true)

	outLog := &memoryLog{origin: outOrigin, signer: outSigner}
	outLog.Append(wire.FormatOutputLogLeafFull(forgedMPTRoot, 0, &log.Checkpoint{
		Origin: inOrigin,
		Size:   300,
		Hash:   forgedInRoot[:],
	}))

	dbDir := t.TempDir()
	v, err := New(Config{
		InputLogOrigin:  inOrigin,
		InputLogPolicy:  inPol,
		OutputLogOrigin: outOrigin,
		OutputLogPolicy: outPol,
		WASMHost:        wasmhosttest.Host(),
		DBPath:          dbDir,
		inputFetcher:    inFetcher,
		outputFetcher:   outLog,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = v.Close() }()

	if err := v.VerifyOnce(ctx); err == nil {
		t.Fatal("VerifyOnce unexpectedly accepted forged bundle+InputRoot when initial latestInCP lagged maxPassInputSize")
	}
	if st := v.Status(); st.VerifiedOutputSize != 0 {
		t.Fatalf("forged state was committed: VerifiedOutputSize=%d", st.VerifiedOutputSize)
	}
}

// Regression test for P0-2: forged intermediate leaf 0 with honest tip leaf 1 MUST NOT
// commit forged leaf 0 to Pebble (either via prefetch or direct streaming).
func TestAuditorCompactRange_ForgedIntermediateLeafNeverCommitted(t *testing.T) {
	ctx := context.Background()
	const (
		inOrigin  = "test.example/in"
		outOrigin = "test.example/out"
	)
	inSigner, inPol, outSigner, outPol := makeTestKeysAndPolicies(t, inOrigin, outOrigin)

	honestLeaves := make([][]byte, 300)
	for i := range honestLeaves {
		honestLeaves[i] = fmt.Appendf(nil, "h-%03d", i)
	}
	forgedPrefix := make([][]byte, 100)
	for i := range forgedPrefix {
		forgedPrefix[i] = fmt.Appendf(nil, "f-%03d", i)
	}
	forgedRoot100 := testBatchRoot(forgedPrefix)
	forgedMPT100 := computeRefMPTRootForLeaves(t, forgedPrefix, 0)
	honestRoot300 := testBatchRoot(honestLeaves)
	honestMPT300 := computeRefMPTRootForLeaves(t, honestLeaves, 0)

	inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, honestLeaves, 0)
	inReader.bundleMutator = func(bIdx uint64, raw []byte) []byte {
		if bIdx == 0 {
			evil := make([][]byte, 256)
			copy(evil[:100], forgedPrefix)
			copy(evil[100:], honestLeaves[100:256])
			return encodeEntryBundle(evil)
		}
		return raw
	}
	inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
	inFetcher.SetAllowUnverifiedCheckpoints(true)

	outLog := &memoryLog{origin: outOrigin, signer: outSigner}
	outLog.Append(wire.FormatOutputLogLeafFull(forgedMPT100, 0, &log.Checkpoint{Origin: inOrigin, Size: 100, Hash: forgedRoot100[:]}))
	outLog.Append(wire.FormatOutputLogLeafFull(honestMPT300, 0, &log.Checkpoint{Origin: inOrigin, Size: 300, Hash: honestRoot300[:]}))

	dbDir := t.TempDir()
	v, err := New(Config{
		InputLogOrigin:  inOrigin,
		InputLogPolicy:  inPol,
		OutputLogOrigin: outOrigin,
		OutputLogPolicy: outPol,
		WASMHost:        wasmhosttest.Host(),
		DBPath:          dbDir,
		inputFetcher:    inFetcher,
		outputFetcher:   outLog,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := v.VerifyOnce(ctx); err == nil {
		t.Fatal("expected VerifyOnce to reject forged intermediate leaf 0")
	}
	if st := v.Status(); st.VerifiedOutputSize != 0 || st.VerifiedInputSize != 0 {
		t.Fatalf("forged leaf 0 leaked into auditor state: %+v", st)
	}
	_ = v.Close()

	st, err := openAuditorStore(dbDir, auditorStoreOptions{CacheSizeMB: 8})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = st.Close() }()
	if outSz, err := st.GetUint64(keyVerifierOutputWatermark); err != nil || outSz != 0 {
		t.Fatalf("persisted output watermark = %d (err=%v), want 0", outSz, err)
	}
	if cr, err := st.loadKeyCR("f-000"); err != nil || cr.count != 0 {
		t.Fatalf("forged key f-000 persisted in Pebble: count=%d err=%v", cr.count, err)
	}
}

// Regression test for P0-3 and P1-5: Genesis Phase 1 must authenticate every slab before
// persisting to Pebble, cleanly resume from persisted Phase 1 compact range, fail closed if
// Phase 1 compact range is missing, and cancel/drain StreamBatches without leaking goroutines.
func TestAuditorCompactRange_GenesisPhase1AuthAndRecovery(t *testing.T) {
	ctx := context.Background()
	const (
		totalInput = 600
		inOrigin   = "test.example/in"
		outOrigin  = "test.example/out"
	)
	inSigner, inPol, outSigner, outPol := makeTestKeysAndPolicies(t, inOrigin, outOrigin)

	leaves := make([][]byte, totalInput)
	for i := range leaves {
		leaves[i] = fmt.Appendf(nil, "g-%04d", i)
	}
	honestInRoot := testBatchRoot(leaves)
	honestMPTRoot := computeRefMPTRootForLeaves(t, leaves, 0)

	t.Run("corrupt_first_slab_leaves_pebble_clean_and_no_goroutine_leak", func(t *testing.T) {
		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, 0)
		inReader.corruptBundl = 0 // corrupt slab 0 [0, 256)
		inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)

		outLog := &memoryLog{origin: outOrigin, signer: outSigner}
		outLog.Append(wire.FormatOutputLogLeafFull(honestMPTRoot, 0, &log.Checkpoint{Origin: inOrigin, Size: totalInput, Hash: honestInRoot[:]}))

		dbDir := t.TempDir()
		v, err := New(Config{
			InputLogOrigin:           inOrigin,
			InputLogPolicy:           inPol,
			OutputLogOrigin:          outOrigin,
			OutputLogPolicy:          outPol,
			WASMHost:                 wasmhosttest.Host(),
			DBPath:                   dbDir,
			CommitBatchSize:          256,
			CoarseCheckpointInterval: 128,
			inputFetcher:             inFetcher,
			outputFetcher:            outLog,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = v.Close() }()

		goroutinesBefore := runtime.NumGoroutine()
		if err := v.VerifyOnce(ctx); err == nil {
			t.Fatal("expected retryable error on corrupted Phase 1 slab 0")
		}
		if v.Status().IsHalted {
			t.Fatalf("corrupted Phase 1 slab must not permanently halt, got: %v", v.Status().HaltError)
		}
		// Ensure Pebble remained completely clean (zero unauthenticated keys, kv_size=0, no from).
		if kvSz, err := v.store.GetUint64(keyVerifierKVSize); err != nil || kvSz != 0 {
			t.Fatalf("unauthenticated Phase 1 slab advanced kv_size to %d (err=%v)", kvSz, err)
		}
		if fromRaw, err := v.store.GetMetadata(keyVerifierFrom); err != nil || len(fromRaw) != 0 {
			t.Fatalf("keyVerifierFrom should not be persisted on failed slab 0, got len=%d err=%v", len(fromRaw), err)
		}
		// Wait briefly for any exiting pipeline workers and check for goroutine leaks.
		time.Sleep(50 * time.Millisecond)
		if after := runtime.NumGoroutine(); after > goroutinesBefore+8 {
			t.Fatalf("potential goroutine leak after early Phase 1 flushSlab error: before=%d after=%d", goroutinesBefore, after)
		}

		// Heal bundle 0 -> retry must succeed cleanly without permanent DB corruption.
		inReader.mu.Lock()
		inReader.corruptBundl = -1
		inReader.mu.Unlock()
		if err := v.VerifyOnce(ctx); err != nil {
			t.Fatalf("VerifyOnce retry after healing slab 0 failed: %v", err)
		}
		if st := v.Status(); st.VerifiedOutputSize != 1 || st.LastVerifiedRoot != honestMPTRoot {
			t.Fatalf("unexpected status after recovery: %+v", st)
		}
	})

	t.Run("partial_phase1_resumes_from_authenticated_kv_cr_and_rejects_missing_kv_cr", func(t *testing.T) {
		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, 0)
		inReader.corruptBundl = 1 // slab 0 [0,256) succeeds and commits; slab 1 [256,512) fails auth
		inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)

		outLog := &memoryLog{origin: outOrigin, signer: outSigner}
		outLog.Append(wire.FormatOutputLogLeafFull(honestMPTRoot, 0, &log.Checkpoint{Origin: inOrigin, Size: totalInput, Hash: honestInRoot[:]}))

		dbDir := t.TempDir()
		v1, err := New(Config{
			InputLogOrigin:           inOrigin,
			InputLogPolicy:           inPol,
			OutputLogOrigin:          outOrigin,
			OutputLogPolicy:          outPol,
			WASMHost:                 wasmhosttest.Host(),
			DBPath:                   dbDir,
			CommitBatchSize:          256,
			CoarseCheckpointInterval: 128,
			inputFetcher:             inFetcher,
			outputFetcher:            outLog,
		})
		if err != nil {
			t.Fatalf("New(v1): %v", err)
		}
		if err := v1.VerifyOnce(ctx); err == nil {
			t.Fatal("expected error on corrupted slab 1")
		}
		if kvSz, err := v1.store.GetUint64(keyVerifierKVSize); err != nil || kvSz != 256 {
			t.Fatalf("expected authenticated slab 0 committed at kv_size=256, got %d (err=%v)", kvSz, err)
		}
		if kvCR, err := v1.store.GetMetadata(keyVerifierKVCompactRange); err != nil || len(kvCR) == 0 {
			t.Fatalf("expected persisted Phase 1 kv_compact_range, got len=%d err=%v", len(kvCR), err)
		}
		_ = v1.Close()

		// Heal bundle 1 and resume on a fresh Verifier even with a higher CoarseCheckpointInterval.
		inReader.mu.Lock()
		inReader.corruptBundl = -1
		inReader.mu.Unlock()
		v2, err := New(Config{
			InputLogOrigin:           inOrigin,
			InputLogPolicy:           inPol,
			OutputLogOrigin:          outOrigin,
			OutputLogPolicy:          outPol,
			WASMHost:                 wasmhosttest.Host(),
			DBPath:                   dbDir,
			CommitBatchSize:          256,
			CoarseCheckpointInterval: 10000, // higher than totalInput: kvSize > start must still resume Phase 1/2!
			inputFetcher:             inFetcher,
			outputFetcher:            outLog,
		})
		if err != nil {
			t.Fatalf("New(v2): %v", err)
		}
		if err := v2.VerifyOnce(ctx); err != nil {
			t.Fatalf("v2 VerifyOnce resume failed: %v", err)
		}
		if st := v2.Status(); st.VerifiedOutputSize != 1 || st.LastVerifiedRoot != honestMPTRoot {
			t.Fatalf("unexpected v2 status: %+v", st)
		}
		if kvCR, err := v2.store.GetMetadata(keyVerifierKVCompactRange); err != nil || len(kvCR) != 0 {
			t.Fatalf("expected keyVerifierKVCompactRange deleted after Phase 2, got len=%d err=%v", len(kvCR), err)
		}
		_ = v2.Close()

		// Separate check: corrupt Phase 1 DB with kv_size > from but missing keyVerifierKVCompactRange must fail closed.
		badDir := t.TempDir()
		badSt, err := openAuditorStore(badDir, auditorStoreOptions{CacheSizeMB: 8})
		if err != nil {
			t.Fatalf("open badSt: %v", err)
		}
		if err := badSt.SetUint64(keyVerifierKVSize, 256); err != nil {
			t.Fatal(err)
		}
		_ = badSt.Close()

		vBad, err := New(Config{
			InputLogOrigin:           inOrigin,
			InputLogPolicy:           inPol,
			OutputLogOrigin:          outOrigin,
			OutputLogPolicy:          outPol,
			WASMHost:                 wasmhosttest.Host(),
			DBPath:                   badDir,
			CoarseCheckpointInterval: 128,
			inputFetcher:             inFetcher,
			outputFetcher:            outLog,
		})
		if err != nil {
			t.Fatalf("New(vBad): %v", err)
		}
		defer func() { _ = vBad.Close() }()
		if err := vBad.VerifyOnce(ctx); err == nil {
			t.Fatal("expected VerifyOnce to fail closed when kv_size > from without Phase 1 compact range")
		}
	})

	t.Run("genesis_with_from_gt_0_and_forged_mpt_root_halts", func(t *testing.T) {
		const fromVal uint64 = 100
		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, fromVal)
		inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)

		forgedMPT := computeRefMPTRootForLeaves(t, leaves, fromVal)
		forgedMPT[0] ^= 0xff
		outLog := &memoryLog{origin: outOrigin, signer: outSigner}
		outLog.Append(wire.FormatOutputLogLeafFull(forgedMPT, fromVal, &log.Checkpoint{Origin: inOrigin, Size: totalInput, Hash: honestInRoot[:]}))

		fromCopy := fromVal
		v, err := New(Config{
			InputLogOrigin:           inOrigin,
			InputLogPolicy:           inPol,
			OutputLogOrigin:          outOrigin,
			OutputLogPolicy:          outPol,
			WASMHost:                 wasmhosttest.Host(),
			ExpectedFrom:             &fromCopy,
			DBPath:                   t.TempDir(),
			CommitBatchSize:          256,
			CoarseCheckpointInterval: 128,
			inputFetcher:             inFetcher,
			outputFetcher:            outLog,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = v.Close() }()

		if err := v.VerifyOnce(ctx); !errors.Is(err, ErrRootMismatch) || !v.Status().IsHalted {
			t.Fatalf("expected permanent ErrRootMismatch halt, got err=%v status=%+v", err, v.Status())
		}
	})
}

// Regression test for P0-5: corrupted unauthenticated input bundle triggering WASM ErrWasmHalt
// MUST return a retryable error (not permanently halt) in both direct and prefetch paths;
// genuine authenticated WASM traps MUST still permanently halt.
func TestAuditorCompactRange_UnauthenticatedCorruptWASMErrorDoesNotHalt(t *testing.T) {
	ctx := context.Background()
	const (
		totalInput = 300
		inOrigin   = "test.example/in"
		outOrigin  = "test.example/out"
	)
	inSigner, inPol, outSigner, outPol := makeTestKeysAndPolicies(t, inOrigin, outOrigin)

	leaves := make([][]byte, totalInput)
	for i := range leaves {
		leaves[i] = fmt.Appendf(nil, "ok-%03d", i)
	}
	root10 := testBatchRoot(leaves[:10])
	mpt10 := computeRefMPTRootForLeaves(t, leaves[:10], 0)
	root300 := testBatchRoot(leaves)
	mpt300 := computeRefMPTRootForLeaves(t, leaves, 0)

	// 1. Direct path + Prefetch path with MITM'd WASM trap byte in unauthenticated bundle.
	for _, tc := range []struct {
		name      string
		multiLeaf bool
		trapIdx   uint64 // bundle index to inject \x00trap
	}{
		{name: "direct_stream_corrupt_wasm_bundle", multiLeaf: false, trapIdx: 0},
		{name: "prefetch_window_corrupt_wasm_bundle", multiLeaf: true, trapIdx: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, 0)
			var injectTrap atomic.Bool
			injectTrap.Store(true)
			inReader.bundleMutator = func(bIdx uint64, raw []byte) []byte {
				if injectTrap.Load() && bIdx == tc.trapIdx {
					start := bIdx * 256
					end := min(start+256, uint64(len(leaves)))
					mut := make([][]byte, end-start)
					copy(mut, leaves[start:end])
					mut[0] = []byte("\x00trap_corrupted_in_transit")
					return encodeEntryBundle(mut)
				}
				return raw
			}
			inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
			inFetcher.SetAllowUnverifiedCheckpoints(true)

			outLog := &memoryLog{origin: outOrigin, signer: outSigner}
			if tc.multiLeaf {
				outLog.Append(wire.FormatOutputLogLeafFull(mpt10, 0, &log.Checkpoint{Origin: inOrigin, Size: 10, Hash: root10[:]}))
			}
			outLog.Append(wire.FormatOutputLogLeafFull(mpt300, 0, &log.Checkpoint{Origin: inOrigin, Size: totalInput, Hash: root300[:]}))

			v, err := New(Config{
				InputLogOrigin:  inOrigin,
				InputLogPolicy:  inPol,
				OutputLogOrigin: outOrigin,
				OutputLogPolicy: outPol,
				WASMHost:        wasmhosttest.Host(),
				DBPath:          t.TempDir(),
				inputFetcher:    inFetcher,
				outputFetcher:   outLog,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			defer func() { _ = v.Close() }()

			if err := v.VerifyOnce(ctx); err == nil {
				t.Fatal("expected error when unauthenticated bundle injects WASM trap")
			}
			if st := v.Status(); st.IsHalted {
				t.Fatalf("unauthenticated corrupt bundle causing WASM error must NOT permanently halt: %v", st.HaltError)
			}

			// Heal transit corruption -> retry succeeds cleanly.
			injectTrap.Store(false)
			if err := v.VerifyOnce(ctx); err != nil {
				t.Fatalf("VerifyOnce retry after healing corrupt bundle failed: %v", err)
			}
			if st := v.Status(); st.LastVerifiedRoot != mpt300 {
				t.Fatalf("unexpected final status: %+v", st)
			}
		})
	}

	// 2. Genuine authenticated WASM trap committed in the signed Input Log MUST still halt.
	t.Run("authenticated_wasm_trap_halts", func(t *testing.T) {
		trapLeaves := make([][]byte, 10)
		for i := range trapLeaves {
			trapLeaves[i] = fmt.Appendf(nil, "ok-%02d", i)
		}
		trapLeaves[3] = []byte("\x00real_signed_trap")
		trapRoot := testBatchRoot(trapLeaves)
		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, trapLeaves, 0)
		inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)

		outLog := &memoryLog{origin: outOrigin, signer: outSigner}
		outLog.Append(wire.FormatOutputLogLeafFull(wire.EmptyRoot(), 0, &log.Checkpoint{Origin: inOrigin, Size: 10, Hash: trapRoot[:]}))

		v, err := New(Config{
			InputLogOrigin:  inOrigin,
			InputLogPolicy:  inPol,
			OutputLogOrigin: outOrigin,
			OutputLogPolicy: outPol,
			WASMHost:        wasmhosttest.Host(),
			DBPath:          t.TempDir(),
			inputFetcher:    inFetcher,
			outputFetcher:   outLog,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = v.Close() }()

		if err := v.VerifyOnce(ctx); !errors.Is(err, wasmhost.ErrWasmHalt) || !v.Status().IsHalted {
			t.Fatalf("expected permanent ErrWasmHalt on authenticated trap leaf, got err=%v status=%+v", err, v.Status())
		}
	})
}

// Regression test for P1-2: lagging Input Log checkpoint propagation (targetInputSize > latestInCP.Size)
// MUST return a retryable error rather than permanently halting.
func TestAuditorCompactRange_LaggingInputCheckpointIsRetryable(t *testing.T) {
	ctx := context.Background()
	const (
		inOrigin  = "test.example/in"
		outOrigin = "test.example/out"
	)
	inSigner, inPol, outSigner, outPol := makeTestKeysAndPolicies(t, inOrigin, outOrigin)

	leaves := make([][]byte, 300)
	for i := range leaves {
		leaves[i] = fmt.Appendf(nil, "lag-%03d", i)
	}
	inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, 0)
	root100 := testBatchRoot(leaves[:100])
	cp100Raw, err := note.Sign(&note.Note{Text: string((&log.Checkpoint{Origin: inOrigin, Size: 100, Hash: root100[:]}).Marshal())}, inSigner)
	if err != nil {
		t.Fatalf("sign cp100: %v", err)
	}
	var serveLag atomic.Bool
	serveLag.Store(true)
	inReader.cpFn = func() []byte {
		if serveLag.Load() {
			return cp100Raw
		}
		return inReader.rawCP
	}
	inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
	inFetcher.SetAllowUnverifiedCheckpoints(true)

	root300 := testBatchRoot(leaves)
	mpt300 := computeRefMPTRootForLeaves(t, leaves, 0)
	outLog := &memoryLog{origin: outOrigin, signer: outSigner}
	outLog.Append(wire.FormatOutputLogLeafFull(mpt300, 0, &log.Checkpoint{Origin: inOrigin, Size: 300, Hash: root300[:]}))

	v, err := New(Config{
		InputLogOrigin:  inOrigin,
		InputLogPolicy:  inPol,
		OutputLogOrigin: outOrigin,
		OutputLogPolicy: outPol,
		WASMHost:        wasmhosttest.Host(),
		DBPath:          t.TempDir(),
		inputFetcher:    inFetcher,
		outputFetcher:   outLog,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = v.Close() }()

	if err := v.VerifyOnce(ctx); err == nil {
		t.Fatal("expected retryable error while Input Log checkpoint lags Output Log leaf")
	}
	if v.Status().IsHalted {
		t.Fatalf("Input Log checkpoint propagation lag must NOT permanently halt, got: %v", v.Status().HaltError)
	}

	serveLag.Store(false)
	if err := v.VerifyOnce(ctx); err != nil {
		t.Fatalf("VerifyOnce after Input Log checkpoint caught up failed: %v", err)
	}
	if st := v.Status(); st.VerifiedOutputSize != 1 || st.LastVerifiedRoot != mpt300 {
		t.Fatalf("unexpected status: %+v", st)
	}
}

// Regression test for P1-4 and P2-5: empty leaf 0 (from == input_size) followed by a large
// leaf 1 triggers two-phase genesis backfill cleanly, and New() rejects corrupted/missing root metadata.
func TestAuditorCompactRange_EmptyLeaf0ThenGenesisBackfillAndStartupRootCheck(t *testing.T) {
	ctx := context.Background()
	const (
		totalInput = 600
		fromVal    = 100
		inOrigin   = "test.example/in"
		outOrigin  = "test.example/out"
	)
	inSigner, inPol, outSigner, outPol := makeTestKeysAndPolicies(t, inOrigin, outOrigin)

	leaves := make([][]byte, totalInput)
	for i := range leaves {
		leaves[i] = fmt.Appendf(nil, "e0-%04d", i)
	}
	inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, fromVal)
	inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
	inFetcher.SetAllowUnverifiedCheckpoints(true)

	root100 := testBatchRoot(leaves[:fromVal])
	root600 := testBatchRoot(leaves)
	mpt600 := computeRefMPTRootForLeaves(t, leaves, fromVal)

	outLog := &memoryLog{origin: outOrigin, signer: outSigner}
	// Leaf 0: empty range [100, 100)
	outLog.Append(wire.FormatOutputLogLeafFull(wire.EmptyRoot(), fromVal, &log.Checkpoint{Origin: inOrigin, Size: fromVal, Hash: root100[:]}))
	// Leaf 1: large genesis range [100, 600) exceeding CoarseCheckpointInterval=128
	outLog.Append(wire.FormatOutputLogLeafFull(mpt600, fromVal, &log.Checkpoint{Origin: inOrigin, Size: totalInput, Hash: root600[:]}))

	dbDir := t.TempDir()
	fromCopy := uint64(fromVal)
	v, err := New(Config{
		InputLogOrigin:           inOrigin,
		InputLogPolicy:           inPol,
		OutputLogOrigin:          outOrigin,
		OutputLogPolicy:          outPol,
		WASMHost:                 wasmhosttest.Host(),
		ExpectedFrom:             &fromCopy,
		DBPath:                   dbDir,
		TileCacheDir:             t.TempDir(), // verifies P1-7: ignored safely in compact-range mode
		CommitBatchSize:          256,
		CoarseCheckpointInterval: 128,
		inputFetcher:             inFetcher,
		outputFetcher:            outLog,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if v.tileCache != nil {
		t.Fatal("expected tileCache to be nil in compact-range bundle-only mode")
	}
	if err := v.VerifyOnce(ctx); err != nil {
		t.Fatalf("VerifyOnce(empty leaf 0 + large leaf 1) failed: %v", err)
	}
	if st := v.Status(); st.VerifiedOutputSize != 2 || st.VerifiedInputSize != totalInput || st.LastVerifiedRoot != mpt600 {
		t.Fatalf("unexpected status: %+v", st)
	}
	_ = v.Close()

	// Tamper persisted last_root metadata -> New() must fail closed immediately on startup (P2-5).
	st, err := openAuditorStore(dbDir, auditorStoreOptions{CacheSizeMB: 8})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	tamperedRoot := mpt600
	tamperedRoot[0] ^= 0xaa
	if err := st.SetMetadata(keyVerifierLastRoot, tamperedRoot[:]); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	if _, err := New(Config{
		InputLogOrigin:  inOrigin,
		InputLogPolicy:  inPol,
		OutputLogOrigin: outOrigin,
		OutputLogPolicy: outPol,
		WASMHost:        wasmhosttest.Host(),
		ExpectedFrom:    &fromCopy,
		DBPath:          dbDir,
		inputFetcher:    inFetcher,
		outputFetcher:   outLog,
	}); err == nil {
		t.Fatal("expected New() to fail closed when persisted last_root disagrees with loaded top-of-tree root")
	}

	// Delete persisted last_root while verifiedOutputSize > 0 -> New() must also fail closed.
	st2, err := openAuditorStore(dbDir, auditorStoreOptions{CacheSizeMB: 8})
	if err != nil {
		t.Fatalf("reopen store2: %v", err)
	}
	if err := st2.db.Delete(metaKey(keyVerifierLastRoot), pebble.Sync); err != nil {
		t.Fatal(err)
	}
	_ = st2.Close()

	if _, err := New(Config{
		InputLogOrigin:  inOrigin,
		InputLogPolicy:  inPol,
		OutputLogOrigin: outOrigin,
		OutputLogPolicy: outPol,
		WASMHost:        wasmhosttest.Host(),
		ExpectedFrom:    &fromCopy,
		DBPath:          dbDir,
		inputFetcher:    inFetcher,
		outputFetcher:   outLog,
	}); err == nil {
		t.Fatal("expected New() to fail closed when last_root is missing with verifiedOutputSize > 0")
	}
}

// Regression tests for Round 2 P0-2, P1-1, P1-2, P1-3:
// - Transient Output Log upper-tile fetch error must NOT permanently halt.
// - Forged Genesis InputRoot must halt BEFORE downloading any Input Log bundles.
// - WASM fault re-authentication in Genesis Backfill narrows to the single failing 256-leaf bundle.
// - Caller context.DeadlineExceeded during WASM execution must NOT permanently halt.
func TestAuditorCompactRange_Round2ResilienceAndFailFast(t *testing.T) {
	ctx := context.Background()
	const (
		totalInput = 600
		inOrigin   = "test.example/in"
		outOrigin  = "test.example/out"
	)
	inSigner, inPol, outSigner, outPol := makeTestKeysAndPolicies(t, inOrigin, outOrigin)

	leaves := make([][]byte, totalInput)
	for i := range leaves {
		leaves[i] = fmt.Appendf(nil, "r2-%04d", i)
	}
	honestInRoot := testBatchRoot(leaves)
	honestMPTRoot := computeRefMPTRootForLeaves(t, leaves, 0)

	t.Run("genesis_forged_input_root_halts_before_downloading_bundles", func(t *testing.T) {
		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, 0)
		inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)

		forgedInRoot := honestInRoot
		forgedInRoot[0] ^= 0xff
		outLog := &memoryLog{origin: outOrigin, signer: outSigner}
		outLog.Append(wire.FormatOutputLogLeafFull(honestMPTRoot, 0, &log.Checkpoint{Origin: inOrigin, Size: totalInput, Hash: forgedInRoot[:]}))

		v, err := New(Config{
			InputLogOrigin:           inOrigin,
			InputLogPolicy:           inPol,
			OutputLogOrigin:          outOrigin,
			OutputLogPolicy:          outPol,
			WASMHost:                 wasmhosttest.Host(),
			DBPath:                   t.TempDir(),
			CommitBatchSize:          256,
			CoarseCheckpointInterval: 128,
			inputFetcher:             inFetcher,
			outputFetcher:            outLog,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = v.Close() }()

		if err := v.VerifyOnce(ctx); !errors.Is(err, errConsistencyFailed) || !v.Status().IsHalted {
			t.Fatalf("expected permanent errConsistencyFailed halt, got err=%v status=%+v", err, v.Status())
		}
		if got := inReader.bundleReads.Load(); got != 0 {
			t.Fatalf("expected 0 bundle downloads when genesis InputRoot fails pre-check, got %d", got)
		}
	})

	t.Run("genesis_wasm_reauth_narrows_to_single_bundle", func(t *testing.T) {
		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, 0)
		var injectOnce atomic.Bool
		injectOnce.Store(true)
		inReader.bundleMutator = func(bIdx uint64, raw []byte) []byte {
			if bIdx == 0 && injectOnce.CompareAndSwap(true, false) {
				mut := make([][]byte, 256)
				copy(mut, leaves[:256])
				mut[5] = []byte("\x00transient_trap")
				return encodeEntryBundle(mut)
			}
			return raw
		}
		var readBundle1Tile atomic.Bool
		wrappedInReader := &flakyTileReader{
			base: inReader,
			readTileFn: func(ctx context.Context, l, i uint64, p uint8) ([]byte, error) {
				if l == 0 && i == 1 {
					readBundle1Tile.Store(true)
				}
				return inReader.ReadTile(ctx, l, i, p)
			},
		}
		inFetcher := ingest.NewTiledFetcherWithReader(wrappedInReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)

		outLog := &memoryLog{origin: outOrigin, signer: outSigner}
		outLog.Append(wire.FormatOutputLogLeafFull(honestMPTRoot, 0, &log.Checkpoint{Origin: inOrigin, Size: totalInput, Hash: honestInRoot[:]}))

		v, err := New(Config{
			InputLogOrigin:           inOrigin,
			InputLogPolicy:           inPol,
			OutputLogOrigin:          outOrigin,
			OutputLogPolicy:          outPol,
			WASMHost:                 wasmhosttest.Host(),
			DBPath:                   t.TempDir(),
			CommitBatchSize:          256,
			CoarseCheckpointInterval: 128,
			FetchWorkers:             1,
			WASMWorkers:              1,
			inputFetcher:             inFetcher,
			outputFetcher:            outLog,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = v.Close() }()

		if err := v.VerifyOnce(ctx); err == nil {
			t.Fatal("expected retryable error on transient WASM fault")
		}
		if v.Status().IsHalted {
			t.Fatalf("transient WASM fault must not halt, got: %v", v.Status().HaltError)
		}
		// Narrowed single-bundle re-auth must only authenticate bundle 0, never fetching
		// bundle 1's level-0 tile (0, 1).
		if readBundle1Tile.Load() {
			t.Fatal("re-authentication unexpectedly fetched level-0 tile for bundle 1 instead of narrowing to bundle 0")
		}
	})

	t.Run("transient_output_upper_tile_fetch_error_does_not_halt", func(t *testing.T) {
		// Build a 300-leaf Output Log so verifying bundle 0 requires reading level-1 upper tile (1, 0).
		outLeaves := make([][]byte, 300)
		for i := range outLeaves {
			inSz := uint64(i + 1)
			r := testBatchRoot(leaves[:inSz])
			outLeaves[i] = wire.FormatOutputLogLeafFull(wire.EmptyRoot(), 0, &log.Checkpoint{Origin: inOrigin, Size: inSz, Hash: r[:]})
		}
		outReader := newPrunedTiledInputReader(t, outOrigin, outSigner, outLeaves, 0)
		var failUpper atomic.Bool
		failUpper.Store(true)
		flakyOutReader := &flakyTileReader{
			base: outReader,
			readTileFn: func(ctx context.Context, l, i uint64, p uint8) ([]byte, error) {
				if failUpper.Load() && l > 0 {
					return nil, errors.New("HTTP 503 transient upstream error")
				}
				return outReader.ReadTile(ctx, l, i, p)
			},
		}
		outFetcher := ingest.NewTiledFetcherWithReader(flakyOutReader, nil, outOrigin)
		outFetcher.SetAllowUnverifiedCheckpoints(true)

		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves, 0)
		inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)

		v, err := New(Config{
			InputLogOrigin:  inOrigin,
			InputLogPolicy:  inPol,
			OutputLogOrigin: outOrigin,
			OutputLogPolicy: outPol,
			WASMHost:        wasmhosttest.Host(),
			DBPath:          t.TempDir(),
			inputFetcher:    inFetcher,
			outputFetcher:   outFetcher,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = v.Close() }()

		if err := v.VerifyOnce(ctx); err == nil {
			t.Fatal("expected error when Output Log upper tile returns HTTP 503")
		}
		if v.Status().IsHalted {
			t.Fatalf("transient Output Log upper-tile fetch error must NOT permanently halt, got: %v", v.Status().HaltError)
		}
	})

	t.Run("caller_deadline_exceeded_does_not_halt", func(t *testing.T) {
		expiredCtx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
		defer cancel()

		inReader := newPrunedTiledInputReader(t, inOrigin, inSigner, leaves[:10], 0)
		inFetcher := ingest.NewTiledFetcherWithReader(inReader, nil, inOrigin)
		inFetcher.SetAllowUnverifiedCheckpoints(true)
		outLog := &memoryLog{origin: outOrigin, signer: outSigner}

		v, err := New(Config{
			InputLogOrigin:  inOrigin,
			InputLogPolicy:  inPol,
			OutputLogOrigin: outOrigin,
			OutputLogPolicy: outPol,
			WASMHost:        wasmhosttest.Host(),
			DBPath:          t.TempDir(),
			inputFetcher:    inFetcher,
			outputFetcher:   outLog,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		defer func() { _ = v.Close() }()

		if err := v.confirmWASMErrorAuthenticated(expiredCtx, 0, 10, &log.Checkpoint{Size: 10}, testBatchRoot(leaves[:10]), "leaf 0", wasmhost.ErrWasmHalt); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if v.Status().IsHalted {
			t.Fatalf("caller DeadlineExceeded must NOT permanently halt, got: %v", v.Status().HaltError)
		}
	})
}

type flakyTileReader struct {
	base       *prunedTiledInputReader
	readTileFn func(ctx context.Context, l, i uint64, p uint8) ([]byte, error)
}

func (f *flakyTileReader) ReadCheckpoint(ctx context.Context) ([]byte, error) {
	return f.base.ReadCheckpoint(ctx)
}

func (f *flakyTileReader) ReadTile(ctx context.Context, l, i uint64, p uint8) ([]byte, error) {
	if f.readTileFn != nil {
		return f.readTileFn(ctx, l, i, p)
	}
	return f.base.ReadTile(ctx, l, i, p)
}

func (f *flakyTileReader) ReadEntryBundle(ctx context.Context, i uint64, p uint8) ([]byte, error) {
	return f.base.ReadEntryBundle(ctx, i, p)
}
