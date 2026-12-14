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
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/cockroachdb/pebble"
	"github.com/transparency-dev/incubator/vindex/internal/kvstore"
	"github.com/transparency-dev/incubator/vindex/internal/mpt"
)

func TestAuditorStoreMatchesTorchwoodMPT(t *testing.T) {
	ctx := context.Background()

	// Reference vindexd stack: full kvstore + torchwood/mpt.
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

	// Lightweight Stage 2 auditorStore with tiny MaxBucketKeys=8 to force deep recursive splits.
	storeDir := t.TempDir()
	st, err := openAuditorStore(storeDir, auditorStoreOptions{MaxBucketKeys: 8})
	if err != nil {
		t.Fatalf("openAuditorStore: %v", err)
	}
	defer func() { _ = st.Close() }()

	if got, want := st.Root(), refMPT.Root(); got != want {
		t.Fatalf("empty root mismatch: got %x want %x", got, want)
	}

	rng := rand.New(rand.NewPCG(42, 99))
	// Include tricky prefix-sharing keys ("a", "ab", "abc", reversed-DNS skew, ASCII boundaries).
	keyPool := []string{
		"!", "~", "a", "ab", "abc", "abcd", "abce",
		"com.google.", "com.google.a.", "com.google.mail.", "com.google.maps.",
		"com.google.maps.deep.", "com.google.*.",
		"golang.org/x/mod", "golang.org/x/net", "golang.org/x/sys",
	}
	for i := range 600 {
		keyPool = append(keyPool, fmt.Sprintf("com.example.sub%02d.host%04d.", i%11, i))
	}

	// 1. Incremental batches with StageAndPredict + rollback check + Commit.
	var nextEntry uint64
	for round := range 25 {
		batchSize := uint64(20 + rng.IntN(40))
		start := nextEntry
		end := start + batchSize
		ki := make(map[string][]uint64)
		for idx := start; idx < end; idx++ {
			k := keyPool[rng.IntN(len(keyPool))]
			ki[k] = append(ki[k], idx)
		}

		// Test uncommitted rollback first: stage a bogus extra key and close without committing.
		bogus := map[string][]uint64{"zz.rollback.only.": {end - 1}}
		discarded, err := st.StageAndPredict(ctx, bogus, end)
		if err != nil {
			t.Fatalf("round %d bogus StageAndPredict: %v", round, err)
		}
		_ = discarded.Close()

		// Real batch against reference stack.
		refRes, err := refIdx.IndexMappedBatch(ctx, &kvstore.MappedBatch{
			StartLeafIdx: start,
			EndLeafIdx:   end,
			KeyIndices:   ki,
		}, nil, end)
		if err != nil {
			t.Fatalf("round %d refIdx: %v", round, err)
		}
		wantRoot, err := refMPT.CommitKeysWithVersion(refRes.ModifiedKeyValueRoots, int64(end))
		if err != nil {
			t.Fatalf("round %d refMPT: %v", round, err)
		}

		staged, err := st.StageAndPredict(ctx, ki, end)
		if err != nil {
			t.Fatalf("round %d StageAndPredict: %v", round, err)
		}
		if staged.candidateRoot != wantRoot {
			_ = staged.Close()
			t.Fatalf("round %d candidateRoot %x != torchwood/mpt %x", round, staged.candidateRoot, wantRoot)
		}
		if err := staged.Commit(round%5 == 0); err != nil {
			t.Fatalf("round %d Commit: %v", round, err)
		}
		if st.Root() != wantRoot {
			t.Fatalf("round %d post-Commit Root %x != %x", round, st.Root(), wantRoot)
		}
		nextEntry = end
	}

	// 2. Verify reopen from disk reconstructs identical top-of-tree and root.
	wantFinalRoot := refMPT.Root()
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st2, err := openAuditorStore(storeDir, auditorStoreOptions{MaxBucketKeys: 8})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if st2.Root() != wantFinalRoot {
		t.Fatalf("reopened root %x != %x", st2.Root(), wantFinalRoot)
	}

	// 3. Verify two-phase Genesis Backfill (IngestKeysBulk + RebuildTopTreeFromDB) matches bit-for-bit.
	bulkStore, err := openAuditorStore(t.TempDir(), auditorStoreOptions{MaxBucketKeys: 8})
	if err != nil {
		t.Fatalf("open bulkStore: %v", err)
	}
	defer func() { _ = bulkStore.Close() }()

	// Replay the exact same deterministic key stream using bulk ingest.
	rng2 := rand.New(rand.NewPCG(42, 99))
	var bulkEntry uint64
	for range 25 {
		batchSize := uint64(20 + rng2.IntN(40))
		start := bulkEntry
		end := start + batchSize
		ki := make(map[string][]uint64)
		for idx := start; idx < end; idx++ {
			k := keyPool[rng2.IntN(len(keyPool))]
			ki[k] = append(ki[k], idx)
		}
		if err := bulkStore.IngestKeysBulk(ctx, ki, end, end, []byte("kv_size"), nil); err != nil {
			t.Fatalf("IngestKeysBulk: %v", err)
		}
		bulkEntry = end
	}
	rebuiltRoot, newRoot, leaves, err := bulkStore.RebuildTopTreeFromDB(ctx)
	if err != nil {
		t.Fatalf("RebuildTopTreeFromDB: %v", err)
	}
	if rebuiltRoot != wantFinalRoot {
		t.Fatalf("RebuildTopTreeFromDB root %x != torchwood/mpt %x", rebuiltRoot, wantFinalRoot)
	}
	if err := bulkStore.PersistRebuiltTopTree(newRoot, leaves, nil); err != nil {
		t.Fatalf("PersistRebuiltTopTree: %v", err)
	}
	if bulkStore.Root() != wantFinalRoot {
		t.Fatalf("post-PersistRebuiltTopTree root %x != %x", bulkStore.Root(), wantFinalRoot)
	}
}

func TestAuditorStore_SharedPrefixExtremeAndBoundaryKeys(t *testing.T) {
	ctx := context.Background()

	// Build extreme keys: 600 keys sharing a 200-byte prefix, plus 1-byte min/max keys,
	// 1024-byte max canonical keys, and all-0x7E keys exercising pebbleBounds carry truncation.
	sharedPrefix := strings.Repeat("com.example.deep.shared.prefix.", 6) + "x/" // 188 bytes
	keys := make([]string, 0, 620)
	for i := range 600 {
		keys = append(keys, fmt.Sprintf("%s%04d", sharedPrefix, i))
	}
	keys = append(keys,
		"!",
		"~",
		"~~",
		strings.Repeat("~", 16),
		strings.Repeat("a", 1024),
		strings.Repeat("a", 1023)+"b",
		"a",
		"aa",
		"aaa",
	)

	// Reference vindexd stack: kvstore + torchwood/mpt.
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

	ki := make(map[string][]uint64, len(keys))
	for i, k := range keys {
		ki[k] = []uint64{uint64(i)}
	}
	res, err := refIdx.IndexMappedBatch(ctx, &kvstore.MappedBatch{
		StartLeafIdx: 0,
		EndLeafIdx:   uint64(len(keys)),
		KeyIndices:   ki,
	}, nil, uint64(len(keys)))
	if err != nil {
		t.Fatalf("refIdx: %v", err)
	}
	wantRoot, err := refMPT.CommitKeysWithVersion(res.ModifiedKeyValueRoots, int64(len(keys)))
	if err != nil {
		t.Fatalf("refMPT: %v", err)
	}

	// 1. Two-phase Genesis Backfill with small MaxBucketKeys=32 forcing deep splits (>1500 bits).
	bulkDir := t.TempDir()
	bulkStore, err := openAuditorStore(bulkDir, auditorStoreOptions{CacheSizeMB: 8, MaxBucketKeys: 32})
	if err != nil {
		t.Fatalf("openAuditorStore(bulk): %v", err)
	}
	if err := bulkStore.IngestKeysBulk(ctx, ki, uint64(len(keys)), uint64(len(keys)), []byte("kv_size"), nil); err != nil {
		t.Fatalf("IngestKeysBulk: %v", err)
	}
	rebuiltRoot, newRoot, leaves, err := bulkStore.RebuildTopTreeFromDB(ctx)
	if err != nil {
		t.Fatalf("RebuildTopTreeFromDB: %v", err)
	}
	if rebuiltRoot != wantRoot {
		t.Fatalf("RebuildTopTreeFromDB root %x != torchwood/mpt %x", rebuiltRoot, wantRoot)
	}
	if err := bulkStore.PersistRebuiltTopTree(newRoot, leaves, nil); err != nil {
		t.Fatalf("PersistRebuiltTopTree: %v", err)
	}

	// Verify zero empty 'b' buckets were persisted on disk.
	iter, err := bulkStore.db.NewIter(&pebble.IterOptions{
		LowerBound: []byte{prefixBucketByte},
		UpperBound: []byte{prefixBucketByte + 1},
	})
	if err != nil {
		t.Fatalf("NewIter('b'): %v", err)
	}
	var bucketCount int
	for iter.First(); iter.Valid(); iter.Next() {
		empty, _, _, uErr := unmarshalBucketVal(iter.Value())
		if uErr != nil {
			t.Fatalf("unmarshalBucketVal: %v", uErr)
		}
		if empty {
			t.Fatalf("unexpected empty bucket persisted in Pebble: %x", iter.Key())
		}
		bucketCount++
	}
	_ = iter.Close()
	if bucketCount == 0 {
		t.Fatal("expected persisted non-empty buckets")
	}
	if err := bulkStore.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 2. Reopen and insert new keys into previously omitted empty sibling subtrees.
	reopened, err := openAuditorStore(bulkDir, auditorStoreOptions{CacheSizeMB: 8, MaxBucketKeys: 32})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if reopened.Root() != wantRoot {
		t.Fatalf("reopened root %x != want %x", reopened.Root(), wantRoot)
	}

	extraKeys := map[string][]uint64{
		"0000-empty-sibling": {uint64(len(keys))},
		"zzzz-empty-sibling": {uint64(len(keys) + 1)},
	}
	res2, err := refIdx.IndexMappedBatch(ctx, &kvstore.MappedBatch{
		StartLeafIdx: uint64(len(keys)),
		EndLeafIdx:   uint64(len(keys) + 2),
		KeyIndices:   extraKeys,
	}, nil, uint64(len(keys)+2))
	if err != nil {
		t.Fatalf("refIdx2: %v", err)
	}
	wantRoot2, err := refMPT.CommitKeysWithVersion(res2.ModifiedKeyValueRoots, int64(len(keys)+2))
	if err != nil {
		t.Fatalf("refMPT2: %v", err)
	}
	staged, err := reopened.StageAndPredict(ctx, extraKeys, uint64(len(keys)+2))
	if err != nil {
		t.Fatalf("StageAndPredict: %v", err)
	}
	if staged.candidateRoot != wantRoot2 {
		_ = staged.Close()
		t.Fatalf("StageAndPredict after reopen root %x != torchwood/mpt %x", staged.candidateRoot, wantRoot2)
	}
	if err := staged.Commit(true); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if reopened.Root() != wantRoot2 {
		t.Fatalf("post-commit root %x != want %x", reopened.Root(), wantRoot2)
	}
}

func TestAuditorStore_LoadTopTreeRejectsCorruptBuckets(t *testing.T) {
	t.Run("depth_exceeds_8192", func(t *testing.T) {
		k := make([]byte, 3+1025)
		k[0] = prefixBucketByte
		binary.BigEndian.PutUint16(k[1:3], 8193)
		if _, err := decodeBucketKey(k); err == nil {
			t.Fatal("expected decodeBucketKey to reject depth > 8192")
		}
	})

	t.Run("nonzero_trailing_bits", func(t *testing.T) {
		k := []byte{prefixBucketByte, 0, 1, 0x01} // depth 1 only allows MSB (0x80)
		if _, err := decodeBucketKey(k); err == nil {
			t.Fatal("expected decodeBucketKey to reject non-zero trailing bits")
		}
	})

	t.Run("overlapping_ancestor_and_descendant", func(t *testing.T) {
		dir := t.TempDir()
		st, err := openAuditorStore(dir, auditorStoreOptions{CacheSizeMB: 8})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		p1 := bitPrefix{depth: 1, bytes: []byte{0x00}}
		p2 := bitPrefix{depth: 2, bytes: []byte{0x00}}
		val := marshalBucketVal(false, 1, sha256.Sum256([]byte("h")))
		if err := st.db.Set(encodeBucketKey(p1), val, pebble.Sync); err != nil {
			t.Fatal(err)
		}
		if err := st.db.Set(encodeBucketKey(p2), val, pebble.Sync); err != nil {
			t.Fatal(err)
		}
		_ = st.Close()

		if _, err := openAuditorStore(dir, auditorStoreOptions{CacheSizeMB: 8}); err == nil {
			t.Fatal("expected openAuditorStore to reject overlapping ancestor/descendant buckets")
		}
	})
}

func TestAuditorStore_PromoteHotBounded(t *testing.T) {
	ctx := context.Background()
	st, err := openAuditorStore(t.TempDir(), auditorStoreOptions{CacheSizeMB: 4})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()
	st.hotCap = 32

	// Batch 1: commit 20 keys (index 1) into Pebble and hotCur.
	b1 := make(map[string][]uint64, 20)
	for i := range 20 {
		b1[fmt.Sprintf("k%03d", i)] = []uint64{1}
	}
	if err := st.IngestKeysBulk(ctx, b1, 2, 2, []byte("kv_size"), nil); err != nil {
		t.Fatalf("IngestKeysBulk(b1): %v", err)
	}

	// Batch 2: update all 20 existing keys + 80 new keys (> hotCap=32).
	// Previously, breaking early left stale copies of the 20 keys in hotPrev.
	b2 := make(map[string][]uint64, 100)
	for i := range 100 {
		b2[fmt.Sprintf("k%03d", i)] = []uint64{50}
	}
	if err := st.IngestKeysBulk(ctx, b2, 51, 51, []byte("kv_size"), nil); err != nil {
		t.Fatalf("IngestKeysBulk(b2): %v", err)
	}
	if len(st.hotCur) > st.hotCap {
		t.Fatalf("hotCur len %d exceeds hotCap %d", len(st.hotCur), st.hotCap)
	}
	// Every overlapping key from Batch 1 must load count=2, lastIdx=50 (never stale hotPrev count=1).
	for i := range 20 {
		k := fmt.Sprintf("k%03d", i)
		cr, err := st.loadKeyCR(k)
		if err != nil {
			t.Fatalf("loadKeyCR(%s): %v", k, err)
		}
		if cr.count != 2 || cr.lastIdx != 50 {
			t.Fatalf("stale hotPrev returned for %s: got count=%d lastIdx=%d, want count=2 lastIdx=50", k, cr.count, cr.lastIdx)
		}
	}

	st.clearHot()
	if len(st.hotCur) != 0 || st.hotPrev != nil {
		t.Fatalf("clearHot did not reset caches: cur=%d prev=%v", len(st.hotCur), st.hotPrev)
	}
}

func TestBitPrefixMatchesAndPebbleBounds(t *testing.T) {
	// Verify fast bitPrefix.matches matches bit-by-bit semantics across short/long keys.
	slowMatches := func(k []byte, p bitPrefix) bool {
		for d := range int(p.depth) {
			want := (p.bytes[d>>3] >> uint(7-(d&7))) & 1
			if bitAt(k, d) != want {
				return false
			}
		}
		return true
	}
	keys := [][]byte{[]byte("!"), []byte("a"), []byte("ab"), []byte("abc"), []byte("~~~")}
	prefixes := []bitPrefix{
		{depth: 0},
		{depth: 1, bytes: []byte{0x00}},
		{depth: 7, bytes: []byte{'a' & 0xFE}},
		{depth: 8, bytes: []byte{'a'}},
		{depth: 16, bytes: []byte{'a', 0x00}},
		{depth: 24, bytes: []byte{'a', 0x00, 0xFF}},
		{depth: 20, bytes: []byte{'a', 0x00, 0xF0}},
		{depth: 16, bytes: []byte{0xFF, 0xFF}},
	}
	for _, p := range prefixes {
		for _, k := range keys {
			if got, want := p.matches(k), slowMatches(k, p); got != want {
				t.Fatalf("matches(key=%q, depth=%d bytes=%x) = %v, want %v", k, p.depth, p.bytes, got, want)
			}
		}
	}
	// Verify carry truncation in pebbleBounds when trailing prefix byte is 0xFF.
	pFF := bitPrefix{depth: 16, bytes: []byte{'a', 0xFF}}
	_, upper := pFF.pebbleBounds(prefixKeyByte)
	if want := []byte{prefixKeyByte, 'b'}; !bytes.Equal(upper, want) {
		t.Fatalf("pebbleBounds upper = %x, want %x", upper, want)
	}
}

func validateTrieInvariants(t *testing.T, root *trieNode, leaves []*trieNode, wantTotalKeys uint32) {
	t.Helper()
	if root == nil {
		t.Fatal("nil trie root")
	}
	if root.parent != nil {
		t.Fatal("root.parent must be nil")
	}
	var walkedLeaves []*trieNode
	var walk func(n *trieNode, expectedParent *trieNode)
	walk = func(n *trieNode, expectedParent *trieNode) {
		if n.parent != expectedParent {
			t.Fatalf("node at depth %d has wrong parent pointer", n.prefix.depth)
		}
		if n.isLeaf {
			if n.left != nil || n.right != nil {
				t.Fatalf("leaf at depth %d has children", n.prefix.depth)
			}
			if !n.empty {
				walkedLeaves = append(walkedLeaves, n)
			}
			return
		}
		if n.left == nil || n.right == nil {
			t.Fatalf("internal node at depth %d missing child", n.prefix.depth)
		}
		walk(n.left, n)
		walk(n.right, n)
	}
	walk(root, nil)

	if len(walkedLeaves) != len(leaves) {
		t.Fatalf("returned leaves count %d != non-empty tree leaves %d", len(leaves), len(walkedLeaves))
	}
	var sumKeys uint32
	var prevUpper []byte
	for i, lf := range leaves {
		if lf != walkedLeaves[i] {
			t.Fatalf("leaf %d ordering mismatch between returned slice and in-order trie walk", i)
		}
		if lf.empty || lf.count == 0 {
			t.Fatalf("leaf %d returned empty/zero-count bucket", i)
		}
		sumKeys += lf.count
		lower, upper := lf.prefix.pebbleBounds(prefixKeyByte)
		if prevUpper != nil && bytes.Compare(prevUpper, lower) > 0 {
			t.Fatalf("overlapping/out-of-order leaf %d bounds: prevUpper=%x > lower=%x", i, prevUpper, lower)
		}
		prevUpper = upper
	}
	if sumKeys != wantTotalKeys {
		t.Fatalf("sum of bucket counts %d != wantTotalKeys %d", sumKeys, wantTotalKeys)
	}
}

func TestAuditorStore_RebuildTopTreeParallelParity(t *testing.T) {
	ctx := context.Background()

	runCase := func(t *testing.T, keys []string, maxBucketKeys int, flushSST bool, checkAdaptiveComShards bool) {
		t.Helper()

		// Compute reference root via torchwood/mpt (emptyMPTHash for 0 keys).
		wantRoot := emptyMPTHash
		var refIdx *kvstore.KVIndexer
		var refMPT *mpt.Manager
		if len(keys) > 0 {
			refDB, err := kvstore.Open(t.TempDir(), nil)
			if err != nil {
				t.Fatalf("refDB: %v", err)
			}
			defer func() { _ = refDB.Close() }()
			refIdx = kvstore.NewKVIndexer(refDB)
			refMPT, err = mpt.Open(diskMPTDir(t))
			if err != nil {
				t.Fatalf("refMPT: %v", err)
			}
			defer func() { _ = refMPT.Close() }()

			ki := make(map[string][]uint64, len(keys))
			for i, k := range keys {
				ki[k] = []uint64{uint64(i)}
			}
			res, err := refIdx.IndexMappedBatch(ctx, &kvstore.MappedBatch{
				StartLeafIdx: 0,
				EndLeafIdx:   uint64(len(keys)),
				KeyIndices:   ki,
			}, nil, uint64(len(keys)))
			if err != nil {
				t.Fatalf("refIdx: %v", err)
			}
			wantRoot, err = refMPT.CommitKeysWithVersion(res.ModifiedKeyValueRoots, int64(len(keys)))
			if err != nil {
				t.Fatalf("refMPT: %v", err)
			}
		}

		dir := t.TempDir()
		st, err := openAuditorStore(dir, auditorStoreOptions{CacheSizeMB: 16, MaxBucketKeys: maxBucketKeys})
		if err != nil {
			t.Fatalf("openAuditorStore: %v", err)
		}
		if len(keys) > 0 {
			ki := make(map[string][]uint64, len(keys))
			for i, k := range keys {
				ki[k] = []uint64{uint64(i)}
			}
			if err := st.IngestKeysBulk(ctx, ki, uint64(len(keys)), uint64(len(keys)), []byte("kv_size"), nil); err != nil {
				_ = st.Close()
				t.Fatalf("IngestKeysBulk: %v", err)
			}
			if flushSST {
				if err := st.db.Flush(); err != nil {
					_ = st.Close()
					t.Fatalf("db.Flush: %v", err)
				}
			}
		}

		if checkAdaptiveComShards {
			snap := st.db.NewSnapshot()
			_, shards, err := st.planRebuildShards(ctx, snap, 64)
			_ = snap.Close()
			if err != nil {
				_ = st.Close()
				t.Fatalf("planRebuildShards: %v", err)
			}
			comShards := 0
			for _, sh := range shards {
				if bytes.HasPrefix(sh.firstKey, []byte("com.")) && bytes.HasPrefix(sh.lastKey, []byte("com.")) {
					comShards++
				}
			}
			if len(shards) < 32 || comShards < 16 {
				_ = st.Close()
				t.Fatalf("expected adaptive sharding to split com.* skew across many shards, got total=%d comShards=%d", len(shards), comShards)
			}
		}

		var finalRoot *trieNode
		var finalLeaves []*trieNode
		for _, w := range []int{1, 4, 16} {
			gotHash, rootNode, leaves, err := st.rebuildTopTreeWithWorkers(ctx, w)
			if err != nil {
				_ = st.Close()
				t.Fatalf("rebuildTopTreeWithWorkers(%d): %v", w, err)
			}
			if gotHash != wantRoot {
				_ = st.Close()
				t.Fatalf("workers=%d root %x != want %x", w, gotHash, wantRoot)
			}
			validateTrieInvariants(t, rootNode, leaves, uint32(len(keys)))
			if w == 16 {
				finalRoot = rootNode
				finalLeaves = leaves
			}
		}

		if err := st.PersistRebuiltTopTree(finalRoot, finalLeaves, nil); err != nil {
			_ = st.Close()
			t.Fatalf("PersistRebuiltTopTree: %v", err)
		}
		if st.Root() != wantRoot {
			_ = st.Close()
			t.Fatalf("post-persist Root %x != want %x", st.Root(), wantRoot)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		// Reopen and verify loaded root + incremental StageAndPredict parity.
		reopened, err := openAuditorStore(dir, auditorStoreOptions{CacheSizeMB: 16, MaxBucketKeys: maxBucketKeys})
		if err != nil {
			t.Fatalf("reopen: %v", err)
		}
		defer func() { _ = reopened.Close() }()
		if reopened.Root() != wantRoot {
			t.Fatalf("reopened Root %x != want %x", reopened.Root(), wantRoot)
		}

		if refIdx != nil {
			extra := map[string][]uint64{
				"00.new.prefix":     {uint64(len(keys))},
				"com.new.inserted.": {uint64(len(keys) + 1)},
				"zz.tail.inserted":  {uint64(len(keys) + 2)},
			}
			nextEnd := uint64(len(keys) + 3)
			res2, err := refIdx.IndexMappedBatch(ctx, &kvstore.MappedBatch{
				StartLeafIdx: uint64(len(keys)),
				EndLeafIdx:   nextEnd,
				KeyIndices:   extra,
			}, nil, nextEnd)
			if err != nil {
				t.Fatalf("refIdx extra: %v", err)
			}
			wantRoot2, err := refMPT.CommitKeysWithVersion(res2.ModifiedKeyValueRoots, int64(nextEnd))
			if err != nil {
				t.Fatalf("refMPT extra: %v", err)
			}
			staged, err := reopened.StageAndPredict(ctx, extra, nextEnd)
			if err != nil {
				t.Fatalf("StageAndPredict after parallel rebuild: %v", err)
			}
			if staged.candidateRoot != wantRoot2 {
				_ = staged.Close()
				t.Fatalf("StageAndPredict root %x != want %x", staged.candidateRoot, wantRoot2)
			}
			if err := staged.Commit(true); err != nil {
				t.Fatalf("Commit: %v", err)
			}
			if reopened.Root() != wantRoot2 {
				t.Fatalf("post-commit Root %x != want %x", reopened.Root(), wantRoot2)
			}
		}
	}

	t.Run("empty_db", func(t *testing.T) {
		runCase(t, nil, 16, false, false)
	})

	t.Run("single_key", func(t *testing.T) {
		runCase(t, []string{"only.key"}, 16, false, false)
	})

	t.Run("two_keys_strict_prefix", func(t *testing.T) {
		runCase(t, []string{"a", "aa"}, 16, false, false)
	})

	t.Run("two_keys_tight_prefix_0x21", func(t *testing.T) {
		runCase(t, []string{"a", "a!"}, 16, false, false)
	})

	t.Run("memtable_extreme_prefixes_and_boundaries", func(t *testing.T) {
		shared := strings.Repeat("com.example.deep.shared.prefix.", 6) + "x/"
		keys := make([]string, 0, 1220)
		for i := range 600 {
			keys = append(keys, fmt.Sprintf("%s%04d", shared, i))
		}
		for i := range 600 {
			keys = append(keys, fmt.Sprintf("org.example.sub%02d.item%04d", i%17, i))
		}
		keys = append(keys,
			"!", "~", "~~", strings.Repeat("~", 16),
			"a", "a!", "aa", "aaa",
			strings.Repeat("a", 1024),
			strings.Repeat("a", 1023)+"b",
		)
		runCase(t, keys, 32, false, false)
	})

	t.Run("flushed_skewed_ct_sstables", func(t *testing.T) {
		const n = 15000
		tlds := []string{"io", "dev", "de", "uk"}
		keys := make([]string, 0, n)
		for i := range n {
			switch p := i % 10; {
			case p < 7: // 70% com.* skew
				keys = append(keys, fmt.Sprintf("com.tenant%03d.svc%02d.host%05d.", i%250, i%29, i))
			case p < 9: // 20% net.*
				keys = append(keys, fmt.Sprintf("net.provider%03d.node%05d.", i%120, i))
			default: // 10% other TLDs
				keys = append(keys, fmt.Sprintf("%s.domain%03d.item%05d.", tlds[i%len(tlds)], i%80, i))
			}
		}
		runCase(t, keys, 128, true, true)
	})
}

func TestAuditorStore_RebuildTopTree_ContextCanceled(t *testing.T) {
	ctx := context.Background()
	st, err := openAuditorStore(t.TempDir(), auditorStoreOptions{CacheSizeMB: 8, MaxBucketKeys: 32})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ki := make(map[string][]uint64, 500)
	for i := range 500 {
		ki[fmt.Sprintf("com.example.cancel.%04d", i)] = []uint64{uint64(i)}
	}
	if err := st.IngestKeysBulk(ctx, ki, 500, 500, []byte("kv_size"), nil); err != nil {
		t.Fatalf("IngestKeysBulk: %v", err)
	}

	cCtx, cancel := context.WithCancel(ctx)
	cancel()
	// Empty DB must also respect pre-canceled context consistently across worker counts.
	emptyStore, err := openAuditorStore(t.TempDir(), auditorStoreOptions{CacheSizeMB: 4})
	if err != nil {
		t.Fatalf("open empty: %v", err)
	}
	defer func() { _ = emptyStore.Close() }()
	if _, _, _, err := emptyStore.rebuildTopTreeWithWorkers(cCtx, 1); err == nil {
		t.Fatal("expected context.Canceled on empty DB (1 worker), got nil")
	}
	if _, _, _, err := emptyStore.rebuildTopTreeWithWorkers(cCtx, 16); err == nil {
		t.Fatal("expected context.Canceled on empty DB (16 workers), got nil")
	}

	if _, _, _, err := st.RebuildTopTreeFromDB(cCtx); err == nil {
		t.Fatal("expected context.Canceled error, got nil")
	}
}

func BenchmarkTreeHashStack(b *testing.B) {
	const n = 10000
	keys := make([][]byte, n)
	hashes := make([][sha256.Size]byte, n)
	for i := range n {
		keys[i] = fmt.Appendf(nil, "com.example.service.node.%06d", i)
		hashes[i] = sha256.Sum256(keys[i])
	}
	slices.SortFunc(keys, bytes.Compare)

	b.ReportAllocs()
	for b.Loop() {
		var st treeHashStack
		for i := range n {
			st.push(keys[i], hashes[i])
		}
		_, _ = st.finish()
	}
}

func BenchmarkAuditorStore_StageAndPredict(b *testing.B) {
	ctx := context.Background()
	st, err := openAuditorStore(b.TempDir(), auditorStoreOptions{CacheSizeMB: 32, MaxBucketKeys: 512})
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	const initKeys = 10000
	initKI := make(map[string][]uint64, initKeys)
	for i := range initKeys {
		initKI[fmt.Sprintf("org.transparency.key.%06d", i)] = []uint64{uint64(i)}
	}
	if err := st.IngestKeysBulk(ctx, initKI, initKeys, initKeys, []byte("kv_size"), nil); err != nil {
		b.Fatalf("IngestKeysBulk: %v", err)
	}
	_, root, leaves, err := st.RebuildTopTreeFromDB(ctx)
	if err != nil {
		b.Fatalf("RebuildTopTreeFromDB: %v", err)
	}
	if err := st.PersistRebuiltTopTree(root, leaves, nil); err != nil {
		b.Fatalf("PersistRebuiltTopTree: %v", err)
	}

	var seq uint64 = initKeys
	b.ReportAllocs()
	for b.Loop() {
		ki := make(map[string][]uint64, 64)
		for j := range 64 {
			k := fmt.Sprintf("org.transparency.key.%06d", (int(seq)+j*131)%initKeys)
			ki[k] = append(ki[k], seq)
			seq++
		}
		staged, err := st.StageAndPredict(ctx, ki, seq)
		if err != nil {
			b.Fatalf("StageAndPredict: %v", err)
		}
		if err := staged.Commit(false); err != nil {
			b.Fatalf("Commit: %v", err)
		}
	}
}

func BenchmarkAuditorStore_IngestKeysBulk(b *testing.B) {
	ctx := context.Background()
	st, err := openAuditorStore(b.TempDir(), auditorStoreOptions{CacheSizeMB: 32})
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	const batchKeys = 4096
	var seq uint64
	b.ReportAllocs()
	for b.Loop() {
		ki := make(map[string][]uint64, batchKeys)
		for range batchKeys {
			k := fmt.Sprintf("com.example.ct.domain.%06d", seq%20000)
			ki[k] = append(ki[k], seq)
			seq++
		}
		if err := st.IngestKeysBulk(ctx, ki, seq, seq, []byte("kv_size"), nil); err != nil {
			b.Fatalf("IngestKeysBulk: %v", err)
		}
	}
}

func BenchmarkAuditorStore_RebuildTopTreeFromDB(b *testing.B) {
	ctx := context.Background()
	st, err := openAuditorStore(b.TempDir(), auditorStoreOptions{CacheSizeMB: 32, MaxBucketKeys: 256})
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	const totalKeys = 20000
	shared := strings.Repeat("com.example.shared.", 5)
	ki := make(map[string][]uint64, totalKeys)
	for i := range totalKeys {
		if i < 2000 {
			ki[fmt.Sprintf("%s%06d", shared, i)] = []uint64{uint64(i)}
		} else {
			ki[fmt.Sprintf("org.example.%02x.key.%06d", i%256, i)] = []uint64{uint64(i)}
		}
	}
	if err := st.IngestKeysBulk(ctx, ki, totalKeys, totalKeys, []byte("kv_size"), nil); err != nil {
		b.Fatalf("IngestKeysBulk: %v", err)
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, _, _, err := st.RebuildTopTreeFromDB(ctx); err != nil {
			b.Fatalf("RebuildTopTreeFromDB: %v", err)
		}
	}
}

func BenchmarkAuditorStore_RebuildTopTreeFromDB_Skewed100k(b *testing.B) {
	ctx := context.Background()
	st, err := openAuditorStore(b.TempDir(), auditorStoreOptions{CacheSizeMB: 64, MaxBucketKeys: 512})
	if err != nil {
		b.Fatalf("open: %v", err)
	}
	defer func() { _ = st.Close() }()

	// Realistic CT reversed-DNS distribution (~65% com.*, ~15% net.*, ~10% org.*, ~10% other TLDs)
	// flushed to on-disk SSTables so Pebble EstimateDiskUsage reflects production Phase 2 layout.
	const totalKeys = 100000
	const batchSize = 20000
	tlds := []string{"io", "dev", "co.uk", "de", "app", "xyz", "edu", "gov"}
	for start := 0; start < totalKeys; start += batchSize {
		ki := make(map[string][]uint64, batchSize)
		for i := start; i < start+batchSize; i++ {
			var k string
			switch p := i % 20; {
			case p < 13: // 65% com.*
				k = fmt.Sprintf("com.tenant%03d.svc%02d.host%06d.", i%400, i%37, i)
			case p < 16: // 15% net.*
				k = fmt.Sprintf("net.provider%03d.node%06d.", i%200, i)
			case p < 18: // 10% org.*
				k = fmt.Sprintf("org.project%03d.leaf%06d.", i%150, i)
			default: // 10% other TLDs
				k = fmt.Sprintf("%s.domain%03d.item%06d.", tlds[i%len(tlds)], i%100, i)
			}
			ki[k] = []uint64{uint64(i)}
		}
		end := uint64(start + batchSize)
		if err := st.IngestKeysBulk(ctx, ki, end, end, []byte("kv_size"), nil); err != nil {
			b.Fatalf("IngestKeysBulk: %v", err)
		}
	}
	if err := st.db.Flush(); err != nil {
		b.Fatalf("db.Flush: %v", err)
	}

	b.ReportAllocs()
	for b.Loop() {
		if _, _, _, err := st.RebuildTopTreeFromDB(ctx); err != nil {
			b.Fatalf("RebuildTopTreeFromDB: %v", err)
		}
	}
}
