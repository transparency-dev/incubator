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

package ingest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"filippo.io/sunlight"
	"github.com/transparency-dev/incubator/vindex/internal/wasmhost"
	"github.com/transparency-dev/incubator/vindex/internal/wasmhost/wasmhosttest"
	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api/layout"
)

// prunedMemTiledReader serves a synthetic tlog-tiles tree and denies (simulating HTTP 410 Gone)
// any tile or entry bundle whose end_index <= minIdx, per c2sp.org/tlog-tiles pruning rules.
type prunedMemTiledReader struct {
	leaves     [][]byte
	leafHashes [][sha256.Size]byte
	tiles      map[string][]byte
	bundles    map[string][]byte
	minIdx     uint64
	root       [sha256.Size]byte

	tileReads   atomic.Int64
	bundleReads atomic.Int64
}

func newPrunedMemTiledReader(t *testing.T, numLeaves int, minIdx uint64) *prunedMemTiledReader {
	t.Helper()
	leaves := make([][]byte, numLeaves)
	leafHashes := make([][sha256.Size]byte, numLeaves)
	rf := compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}
	cr := rf.NewEmptyRange(0)

	for i := range numLeaves {
		leaves[i] = fmt.Appendf(nil, "leaf-%06d", i)
		h := rfc6962.DefaultHasher.HashLeaf(leaves[i])
		copy(leafHashes[i][:], h)
		if err := cr.Append(h, nil); err != nil {
			t.Fatalf("append leaf %d: %v", i, err)
		}
	}
	rootBytes, err := cr.GetRootHash(nil)
	if err != nil {
		t.Fatalf("root hash: %v", err)
	}
	var root [sha256.Size]byte
	copy(root[:], rootBytes)

	tiles := make(map[string][]byte)
	bundles := make(map[string][]byte)
	treeSize := uint64(numLeaves)

	// Build entry bundles and level-0 tiles.
	numBundles := (treeSize + 255) / 256
	for b := range numBundles {
		start := b * 256
		end := min(start+256, treeSize)
		p := layout.PartialTileSize(0, b, treeSize)
		var rawBundle bytes.Buffer
		for _, entry := range leaves[start:end] {
			var lenBuf [2]byte
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(entry)))
			rawBundle.Write(lenBuf[:])
			rawBundle.Write(entry)
		}
		bundles[layout.EntriesPath(b, p)] = rawBundle.Bytes()

		t0 := make([]byte, 0, (end-start)*32)
		for i := start; i < end; i++ {
			t0 = append(t0, leafHashes[i][:]...)
		}
		tiles[layout.TilePath(0, b, p)] = t0
	}

	// Build upper tiles (level 1+).
	curHashes := make([][sha256.Size]byte, 0, treeSize/256)
	for b := range treeSize / 256 {
		full := tiles[layout.TilePath(0, b, 0)]
		h, err := foldTileSubtree(full)
		if err != nil {
			t.Fatalf("fold level-0 tile %d: %v", b, err)
		}
		curHashes = append(curHashes, h)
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
				h, err := foldTileSubtree(buf)
				if err != nil {
					t.Fatalf("fold level-%d tile %d: %v", lvl, ti, err)
				}
				nextHashes = append(nextHashes, h)
			}
		}
		curHashes = nextHashes
	}

	return &prunedMemTiledReader{
		leaves:     leaves,
		leafHashes: leafHashes,
		tiles:      tiles,
		bundles:    bundles,
		minIdx:     minIdx,
		root:       root,
	}
}

func (r *prunedMemTiledReader) ReadCheckpoint(_ context.Context) ([]byte, error) {
	return nil, errors.New("not implemented")
}

func tileEndIndex(level, index uint64) uint64 {
	span := uint64(1) << ((level + 1) * 8)
	return (index + 1) * span
}

func (r *prunedMemTiledReader) ReadTile(_ context.Context, l, i uint64, p uint8) ([]byte, error) {
	r.tileReads.Add(1)
	if p == 0 && r.minIdx > 0 && tileEndIndex(l, i) <= r.minIdx {
		return nil, fmt.Errorf("HTTP 410 Gone: tile (%d, %d) end_index=%d <= minIdx=%d", l, i, tileEndIndex(l, i), r.minIdx)
	}
	data, ok := r.tiles[layout.TilePath(l, i, p)]
	if !ok {
		return nil, fmt.Errorf("tile not found: %s", layout.TilePath(l, i, p))
	}
	return bytes.Clone(data), nil
}

func (r *prunedMemTiledReader) ReadEntryBundle(_ context.Context, i uint64, p uint8) ([]byte, error) {
	r.bundleReads.Add(1)
	if p == 0 && r.minIdx > 0 && (i+1)*256 <= r.minIdx {
		return nil, fmt.Errorf("HTTP 410 Gone: bundle %d end_index=%d <= minIdx=%d", i, (i+1)*256, r.minIdx)
	}
	data, ok := r.bundles[layout.EntriesPath(i, p)]
	if !ok {
		return nil, fmt.Errorf("bundle not found: %s", layout.EntriesPath(i, p))
	}
	return bytes.Clone(data), nil
}

func TestCompactRangeAtPrunedLogAndSkipTileAuth(t *testing.T) {
	ctx := context.Background()
	const totalLeaves = 600

	for _, minIdx := range []uint64{0, 256, 300, 512, 599, 600} {
		t.Run(fmt.Sprintf("minIdx=%d", minIdx), func(t *testing.T) {
			reader := newPrunedMemTiledReader(t, totalLeaves, minIdx)
			tf := NewTiledFetcherWithReader(reader, nil, "test-log")
			tf.SetAllowUnverifiedCheckpoints(true)
			tf.SetTreeState(totalLeaves, reader.root)

			// 1. Seed compact range at minIdx using ONLY unpruned upper tiles.
			seedHashes, err := tf.CompactRangeAt(ctx, minIdx, totalLeaves, reader.root)
			if err != nil {
				t.Fatalf("CompactRangeAt(%d) failed on pruned log: %v", minIdx, err)
			}

			// 2. Enable skipTileAuth and stream remaining bundles [minIdx, totalLeaves) with ZERO tile reads.
			tileReadsBeforeStream := reader.tileReads.Load()
			tf.SetSkipTileAuth(true)

			rf := compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}
			rawSeed := make([][]byte, len(seedHashes))
			for i := range seedHashes {
				rawSeed[i] = seedHashes[i][:]
			}
			cr, err := rf.NewRange(0, minIdx, rawSeed)
			if err != nil {
				t.Fatalf("NewRange(%d): %v", minIdx, err)
			}

			if minIdx < totalLeaves {
				bundles, err := tf.FetchTiles(ctx, minIdx, totalLeaves-minIdx)
				if err != nil {
					t.Fatalf("FetchTiles(%d..%d): %v", minIdx, totalLeaves, err)
				}
				if got := reader.tileReads.Load() - tileReadsBeforeStream; got != 0 {
					t.Fatalf("expected 0 hash tile reads during skipTileAuth FetchTiles, got %d", got)
				}
				for _, b := range bundles {
					defer b.Release()
					for off, h := range b.LeafHashes {
						idx := b.StartLeafIdx + uint64(off)
						if idx < minIdx || idx >= totalLeaves {
							continue
						}
						if err := cr.Append(h[:], nil); err != nil {
							t.Fatalf("Append(%d): %v", idx, err)
						}
					}
				}
			}

			gotRoot, err := cr.GetRootHash(nil)
			if err != nil {
				t.Fatalf("GetRootHash: %v", err)
			}
			if !bytes.Equal(gotRoot, reader.root[:]) {
				t.Fatalf("reconstructed root %x != expected root %x", gotRoot, reader.root)
			}
		})
	}
}

func TestCompactRangeAt_MultiLevelPrunedTree(t *testing.T) {
	ctx := context.Background()
	// 66,000 leaves spans 258 level-0 bundles, 1 full level-1 tile (tile/1/000 covering [0, 65536)),
	// 1 partial level-1 tile (tile/1/001.p/1), and 1 partial level-2 tile (tile/2/000.p/1).
	const totalLeaves = 66000
	baseReader := newPrunedMemTiledReader(t, totalLeaves, 0)

	for _, minIdx := range []uint64{65536, 65792, 65836, 66000} {
		t.Run(fmt.Sprintf("minIdx=%d", minIdx), func(t *testing.T) {
			reader := &prunedMemTiledReader{
				leaves:     baseReader.leaves,
				leafHashes: baseReader.leafHashes,
				tiles:      baseReader.tiles,
				bundles:    baseReader.bundles,
				minIdx:     minIdx,
				root:       baseReader.root,
			}
			tf := NewTiledFetcherWithReader(reader, nil, "test-log")
			tf.SetAllowUnverifiedCheckpoints(true)
			sentinelHash := sha256.Sum256([]byte("sentinel"))
			tf.SetTreeState(999999, sentinelHash)

			seedHashes, err := tf.CompactRangeAt(ctx, minIdx, totalLeaves, reader.root)
			if err != nil {
				t.Fatalf("CompactRangeAt(%d, %d) failed on multi-level pruned log: %v", minIdx, totalLeaves, err)
			}

			// CompactRangeAt must not mutate the fetcher's treeSize / treeHash.
			tf.mu.Lock()
			gotSize, gotHash := tf.treeSize, tf.treeHash
			tf.mu.Unlock()
			if gotSize != 999999 || gotHash != sentinelHash {
				t.Fatalf("CompactRangeAt mutated fetcher state: got (%d, %x), want (999999, %x)", gotSize, gotHash, sentinelHash)
			}

			tf.SetTreeState(totalLeaves, reader.root)
			tileReadsBeforeStream := reader.tileReads.Load()
			tf.SetSkipTileAuth(true)

			rf := compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}
			rawSeed := make([][]byte, len(seedHashes))
			for i := range seedHashes {
				rawSeed[i] = seedHashes[i][:]
			}
			cr, err := rf.NewRange(0, minIdx, rawSeed)
			if err != nil {
				t.Fatalf("NewRange(%d): %v", minIdx, err)
			}

			if minIdx < totalLeaves {
				bundles, err := tf.FetchTiles(ctx, minIdx, totalLeaves-minIdx)
				if err != nil {
					t.Fatalf("FetchTiles(%d..%d): %v", minIdx, totalLeaves, err)
				}
				if got := reader.tileReads.Load() - tileReadsBeforeStream; got != 0 {
					t.Fatalf("expected 0 hash tile reads during skipTileAuth FetchTiles, got %d", got)
				}
				for _, b := range bundles {
					defer b.Release()
					for off, h := range b.LeafHashes {
						idx := b.StartLeafIdx + uint64(off)
						if idx < minIdx || idx >= totalLeaves {
							continue
						}
						if err := cr.Append(h[:], nil); err != nil {
							t.Fatalf("Append(%d): %v", idx, err)
						}
					}
				}
			}

			gotRoot, err := cr.GetRootHash(nil)
			if err != nil {
				t.Fatalf("GetRootHash: %v", err)
			}
			if !bytes.Equal(gotRoot, reader.root[:]) {
				t.Fatalf("reconstructed root %x != expected root %x", gotRoot, reader.root)
			}
		})
	}
}

func TestCompactRangeAt_ErrorsTamperAndCacheEviction(t *testing.T) {
	ctx := context.Background()
	const totalLeaves = 600
	base := newPrunedMemTiledReader(t, totalLeaves, 0)

	t.Run("size_exceeds_treeSize", func(t *testing.T) {
		tf := NewTiledFetcherWithReader(base, nil, "test-log")
		if _, err := tf.CompactRangeAt(ctx, totalLeaves+1, totalLeaves, base.root); err == nil {
			t.Fatal("expected error for size > treeSize, got nil")
		}
	})

	t.Run("zero_treeHash_rejected_without_reads", func(t *testing.T) {
		reader := newPrunedMemTiledReader(t, totalLeaves, 0)
		tf := NewTiledFetcherWithReader(reader, nil, "test-log")
		if _, err := tf.CompactRangeAt(ctx, 256, totalLeaves, [sha256.Size]byte{}); err == nil {
			t.Fatal("expected error for zero treeHash, got nil")
		}
		if reads := reader.tileReads.Load(); reads != 0 {
			t.Fatalf("expected 0 tile reads on zero treeHash, got %d", reads)
		}
	})

	t.Run("tampered_tile_at_size_eq_treeSize_evicts_cache", func(t *testing.T) {
		var corrupt atomic.Bool
		corrupt.Store(true)
		reader := &mockTiledReader{
			readTileFn: func(ctx context.Context, l, i uint64, p uint8) ([]byte, error) {
				data, err := base.ReadTile(ctx, l, i, p)
				if err != nil {
					return nil, err
				}
				if corrupt.Load() && l == 1 && i == 0 {
					data[0] ^= 0xff
				}
				return data, nil
			},
		}
		tf := NewTiledFetcherWithReader(reader, nil, "test-log")
		if _, err := tf.CompactRangeAt(ctx, totalLeaves, totalLeaves, base.root); err == nil {
			t.Fatal("expected root mismatch error on tampered tile, got nil")
		}
		// Once the transient corruption clears, retry must succeed (corrupted tile was evicted).
		corrupt.Store(false)
		if _, err := tf.CompactRangeAt(ctx, totalLeaves, totalLeaves, base.root); err != nil {
			t.Fatalf("CompactRangeAt retry after transient tamper failed: %v", err)
		}
	})

	t.Run("tampered_full_tile_at_size_lt_treeSize_evicts_cache", func(t *testing.T) {
		var corrupt atomic.Bool
		corrupt.Store(true)
		reader := &mockTiledReader{
			readTileFn: func(ctx context.Context, l, i uint64, p uint8) ([]byte, error) {
				data, err := base.ReadTile(ctx, l, i, p)
				if err != nil {
					return nil, err
				}
				// Corrupt full level-0 tile (0, 1, p=0), which would otherwise remain pinned across checkpoints.
				if corrupt.Load() && l == 0 && i == 1 && p == 0 {
					data[0] ^= 0xff
				}
				return data, nil
			},
		}
		tf := NewTiledFetcherWithReader(reader, nil, "test-log")
		if _, err := tf.CompactRangeAt(ctx, 300, totalLeaves, base.root); err == nil {
			t.Fatal("expected consistency verification error on tampered full tile, got nil")
		}
		corrupt.Store(false)
		if _, err := tf.CompactRangeAt(ctx, 300, totalLeaves, base.root); err != nil {
			t.Fatalf("CompactRangeAt retry after full-tile tamper failed: %v", err)
		}
	})

	t.Run("short_tile_rejected_and_evicted", func(t *testing.T) {
		var truncate atomic.Bool
		truncate.Store(true)
		reader := &mockTiledReader{
			readTileFn: func(ctx context.Context, l, i uint64, p uint8) ([]byte, error) {
				data, err := base.ReadTile(ctx, l, i, p)
				if err != nil {
					return nil, err
				}
				if truncate.Load() && l == 0 && i == 1 && p == 0 {
					return data[:32], nil
				}
				return data, nil
			},
		}
		tf := NewTiledFetcherWithReader(reader, nil, "test-log")
		if _, err := tf.CompactRangeAt(ctx, 300, totalLeaves, base.root); err == nil {
			t.Fatal("expected short tile error, got nil")
		}
		truncate.Store(false)
		if _, err := tf.CompactRangeAt(ctx, 300, totalLeaves, base.root); err != nil {
			t.Fatalf("CompactRangeAt retry after short tile failed: %v", err)
		}
	})
}

func makeStaticCTPrecertLeaf(t *testing.T, seq uint64) ([]byte, []byte, [sha256.Size]byte) {
	t.Helper()
	// Valid Static-CT precert_entry TileLeaf with unauthenticated PreCertificate and chain fingerprint:
	// timestamp (8B) | entry_type=1 (2B) | issuer_key_hash (32B) | tbs_len=4 (3B) | tbs (4B) |
	// ext_len=8 (2B) | leaf_index ext (8B) | precert_len=5 (3B) | precert (5B) | fp_len=32 (2B) | fp (32B)
	raw := []byte{
		0x00, 0x00, 0x01, 0x8b, 0xcf, 0xee, 0x58, byte(seq),
		0x00, 0x01, // entry_type = 1 (precert_entry)
	}
	raw = append(raw, bytes.Repeat([]byte{0x11}, 32)...) // issuer_key_hash
	raw = append(raw,
		0x00, 0x00, 0x04, 0x30, 0x02, 0x01, byte(seq), // tbs_certificate
		0x00, 0x08, 0x00, 0x00, 0x05,
		byte(seq >> 32), byte(seq >> 24), byte(seq >> 16), byte(seq >> 8), byte(seq),
		0x00, 0x00, 0x05, 0xde, 0xad, 0xbe, 0xef, byte(seq), // unauthenticated pre_certificate
		0x00, 0x20,
	)
	raw = append(raw, bytes.Repeat([]byte{0xef}, 32)...) // unauthenticated chain fingerprint
	parsed, rem, err := sunlight.ReadTileLeaf(raw)
	if err != nil || len(rem) != 0 {
		t.Fatalf("sunlight.ReadTileLeaf(precert %d) failed: %v (rem=%d)", seq, err, len(rem))
	}
	mtl := parsed.MerkleTreeLeaf()
	if bytes.Equal(raw, mtl) {
		t.Fatalf("expected precert MerkleTreeLeaf to differ from raw Static-CT TileLeaf")
	}
	var leafHash [sha256.Size]byte
	copy(leafHash[:], rfc6962.DefaultHasher.HashLeaf(mtl))
	return raw, mtl, leafHash
}

func makeStaticCTLeaf(t *testing.T, seq uint64) ([]byte, []byte, [sha256.Size]byte) {
	t.Helper()
	// Valid Static-CT x509_entry TileLeaf with 1 unauthenticated 32-byte chain fingerprint:
	// timestamp (8B) | entry_type=0 (2B) | cert_len=3 (3B) | cert (3B) | ext_len=8 (2B) | leaf_index ext (8B) | fp_len=32 (2B) | fp (32B)
	raw := []byte{
		0x00, 0x00, 0x01, 0x8b, 0xcf, 0xee, 0x58, byte(seq),
		0x00, 0x00,
		0x00, 0x00, 0x03, 0x30, 0x01, byte(seq),
		0x00, 0x08, 0x00, 0x00, 0x05,
		byte(seq >> 32), byte(seq >> 24), byte(seq >> 16), byte(seq >> 8), byte(seq),
		0x00, 0x20,
	}
	raw = append(raw, bytes.Repeat([]byte{0xab}, 32)...)
	parsed, rem, err := sunlight.ReadTileLeaf(raw)
	if err != nil || len(rem) != 0 {
		t.Fatalf("sunlight.ReadTileLeaf(%d) failed: %v (rem=%d)", seq, err, len(rem))
	}
	mtl := parsed.MerkleTreeLeaf()
	if bytes.Equal(raw, mtl) {
		t.Fatalf("expected MerkleTreeLeaf to differ from raw Static-CT TileLeaf")
	}
	var leafHash [sha256.Size]byte
	copy(leafHash[:], rfc6962.DefaultHasher.HashLeaf(mtl))
	return raw, mtl, leafHash
}

func TestTiledFetcher_SkipTileAuth_EntryCountValidation(t *testing.T) {
	ctx := context.Background()

	encodeEntries := func(n int) []byte {
		var buf []byte
		for i := range n {
			e := fmt.Appendf(nil, "leaf-%03d", i)
			buf = binary.BigEndian.AppendUint16(buf, uint16(len(e)))
			buf = append(buf, e...)
		}
		return buf
	}

	t.Run("standard_truncated_full_bundle_rejected", func(t *testing.T) {
		reader := &mockTiledReader{
			readEntryBundleFn: func(_ context.Context, _ uint64, _ uint8) ([]byte, error) {
				return encodeEntries(100), nil
			},
		}
		tf := NewTiledFetcherWithReader(reader, nil, "test-log")
		tf.SetTreeState(512, sha256.Sum256([]byte("r")))
		tf.SetSkipTileAuth(true)
		if _, err := tf.FetchTiles(ctx, 0, 256); err == nil {
			t.Fatal("expected error for truncated full bundle under skipTileAuth, got nil")
		}
	})

	t.Run("standard_oversized_full_bundle_rejected", func(t *testing.T) {
		reader := &mockTiledReader{
			readEntryBundleFn: func(_ context.Context, _ uint64, _ uint8) ([]byte, error) {
				return encodeEntries(257), nil
			},
		}
		tf := NewTiledFetcherWithReader(reader, nil, "test-log")
		tf.SetTreeState(512, sha256.Sum256([]byte("r")))
		tf.SetSkipTileAuth(true)
		if _, err := tf.FetchTiles(ctx, 0, 256); err == nil {
			t.Fatal("expected error for oversized full bundle under skipTileAuth, got nil")
		}
	})

	t.Run("standard_partial_fallback_truncates_to_p", func(t *testing.T) {
		reader := &mockTiledReader{
			readEntryBundleFn: func(_ context.Context, _ uint64, _ uint8) ([]byte, error) {
				return encodeEntries(256), nil
			},
		}
		tf := NewTiledFetcherWithReader(reader, nil, "test-log")
		tf.SetTreeState(10, sha256.Sum256([]byte("r")))
		tf.SetSkipTileAuth(true)
		bundles, err := tf.FetchTiles(ctx, 0, 10)
		if err != nil {
			t.Fatalf("FetchTiles partial fallback failed: %v", err)
		}
		if len(bundles) != 1 || len(bundles[0].Leaves) != 10 || len(bundles[0].LeafHashes) != 10 || !bundles[0].unauthenticated {
			t.Fatalf("unexpected partial fallback bundle: count=%d leaves=%d hashes=%d unauth=%v",
				len(bundles), len(bundles[0].Leaves), len(bundles[0].LeafHashes), bundles[0].unauthenticated)
		}
	})

	t.Run("static_ct_unverified_and_verified_parsing", func(t *testing.T) {
		var tile3 []byte
		var treeTile3 []byte
		rawLeaves := make([][]byte, 3)
		wantMTLs := make([][]byte, 3)
		wantHashes := make([][sha256.Size]byte, 3)
		for i := range uint64(3) {
			var raw, mtl []byte
			var hh [sha256.Size]byte
			if i == 1 {
				raw, mtl, hh = makeStaticCTPrecertLeaf(t, i)
			} else {
				raw, mtl, hh = makeStaticCTLeaf(t, i)
			}
			rawLeaves[i] = raw
			wantMTLs[i] = mtl
			tile3 = append(tile3, raw...)
			treeTile3 = append(treeTile3, hh[:]...)
			wantHashes[i] = hh
		}

		// Verified parseAndVerifyStaticCTBundle must emit RFC 6962 MerkleTreeLeaf preimages
		// (excluding unauthenticated chain fingerprints) and matching LeafHashes.
		verified, err := parseAndVerifyStaticCTBundle(tile3, treeTile3, 0, 3)
		if err != nil {
			t.Fatalf("parseAndVerifyStaticCTBundle failed: %v", err)
		}
		if len(verified.Leaves) != 3 || len(verified.LeafHashes) != 3 {
			t.Fatalf("verified Static-CT bundle counts = (%d, %d), want (3, 3)", len(verified.Leaves), len(verified.LeafHashes))
		}
		for i := range 3 {
			if !bytes.Equal(verified.Leaves[i], wantMTLs[i]) {
				t.Fatalf("verified Leaves[%d] = %x, want MerkleTreeLeaf %x", i, verified.Leaves[i], wantMTLs[i])
			}
			if verified.LeafHashes[i] != wantHashes[i] {
				t.Fatalf("verified LeafHashes[%d] = %x, want %x", i, verified.LeafHashes[i], wantHashes[i])
			}
			if stdHash := hashStandardLeaves([][]byte{verified.Leaves[i]})[0]; stdHash != wantHashes[i] {
				t.Fatalf("hashStandardLeaves(verified.Leaves[%d]) = %x, want %x", i, stdHash, wantHashes[i])
			}
		}

		// Unverified partial tile emits exact MerkleTreeLeaf preimages and hashes (!= HashLeaf(raw)).
		unver, err := parseStaticCTBundleUnverified(tile3, 0, 3, 3)
		if err != nil {
			t.Fatalf("parseStaticCTBundleUnverified(p=3) failed: %v", err)
		}
		if len(unver.Leaves) != 3 || len(unver.LeafHashes) != 3 {
			t.Fatalf("unexpected counts: leaves=%d hashes=%d", len(unver.Leaves), len(unver.LeafHashes))
		}
		for i := range 3 {
			if !bytes.Equal(unver.Leaves[i], wantMTLs[i]) {
				t.Fatalf("unverified Leaves[%d] = %x, want MerkleTreeLeaf %x", i, unver.Leaves[i], wantMTLs[i])
			}
			if unver.LeafHashes[i] != wantHashes[i] {
				t.Fatalf("unverified LeafHashes[%d] = %x, want %x", i, unver.LeafHashes[i], wantHashes[i])
			}
			if stdHash := hashStandardLeaves([][]byte{unver.Leaves[i]})[0]; stdHash != unver.LeafHashes[i] {
				t.Fatalf("hashStandardLeaves(unver.Leaves[%d]) = %x, want %x", i, stdHash, unver.LeafHashes[i])
			}
			if rawHash := hashStandardLeaves([][]byte{rawLeaves[i]})[0]; rawHash == unver.LeafHashes[i] {
				t.Fatalf("expected Static-CT MerkleTreeLeaf hash to differ from raw TileLeaf hash for leaf %d", i)
			}
		}

		// Partial fallback (3-leaf tile truncated to p=2) succeeds.
		fb, err := parseStaticCTBundleUnverified(tile3, 0, 2, 2)
		if err != nil || len(fb.Leaves) != 2 || len(fb.LeafHashes) != 2 {
			t.Fatalf("partial fallback (p=2) = (%v, %v), want 2 leaves", fb, err)
		}

		// Truncated partial tile (2 leaves when p=3) rejected.
		if _, err := parseStaticCTBundleUnverified(tile3[:len(tile3)-len(rawLeaves[2])], 0, 3, 3); err == nil {
			t.Fatal("expected error for truncated partial Static-CT bundle, got nil")
		}

		// Empty tile rejected.
		if _, err := parseStaticCTBundleUnverified(nil, 0, 0, 0); err == nil {
			t.Fatal("expected error for empty Static-CT bundle, got nil")
		}

		// Full 256-leaf tile succeeds; truncated (3 leaves) and oversized (257 leaves) rejected.
		var tile256 []byte
		for i := range uint64(layout.EntryBundleWidth) {
			raw, _, _ := makeStaticCTLeaf(t, i)
			tile256 = append(tile256, raw...)
		}
		fullLB, err := parseStaticCTBundleUnverified(tile256, 0, 0, 256)
		if err != nil || len(fullLB.Leaves) != int(layout.EntryBundleWidth) || len(fullLB.LeafHashes) != int(layout.EntryBundleWidth) {
			t.Fatalf("full 256-leaf Static-CT bundle failed: lb=%v err=%v", fullLB, err)
		}
		if _, err := parseStaticCTBundleUnverified(tile3, 0, 0, 256); err == nil {
			t.Fatal("expected error for truncated full Static-CT bundle, got nil")
		}
		extraRaw, _, _ := makeStaticCTLeaf(t, 256)
		tile257 := append(bytes.Clone(tile256), extraRaw...)
		if _, err := parseStaticCTBundleUnverified(tile257, 0, 0, 256); err == nil {
			t.Fatal("expected error for oversized 257-leaf Static-CT bundle, got nil")
		}
	})
}

// noopBinaryWASM returns a minimal WebAssembly module conforming to wasmhost's ABI
// that accepts arbitrary binary leaf bytes (including 0x00) and emits 0 keys per leaf.
func noopBinaryWASM() []byte {
	return []byte{
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version 1
		// Type section (id=1): 0: ()->(), 1: ()->i32, 2: (i32,i32)->i64
		0x01, 0x0e, 0x03,
		0x60, 0x00, 0x00,
		0x60, 0x00, 0x01, 0x7f,
		0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e,
		// Function section (id=3): funcs 0, 1, 2
		0x03, 0x04, 0x03, 0x00, 0x01, 0x02,
		// Memory section (id=5): 1 memory, min=66 pages (> 4 MiB + 64 KiB)
		0x05, 0x03, 0x01, 0x00, 0x42,
		// Export section (id=7): memory, _initialize, input_buffer, map_bundle
		0x07, 0x34, 0x04,
		0x06, 'm', 'e', 'm', 'o', 'r', 'y', 0x02, 0x00,
		0x0b, '_', 'i', 'n', 'i', 't', 'i', 'a', 'l', 'i', 'z', 'e', 0x00, 0x00,
		0x0c, 'i', 'n', 'p', 'u', 't', '_', 'b', 'u', 'f', 'f', 'e', 'r', 0x00, 0x01,
		0x0a, 'm', 'a', 'p', '_', 'b', 'u', 'n', 'd', 'l', 'e', 0x00, 0x02,
		// Code section (id=10):
		0x0a, 0x2d, 0x03,
		// func 0 (_initialize): nop
		0x02, 0x00, 0x0b,
		// func 1 (input_buffer): i32.const 65536
		0x06, 0x00, 0x41, 0x80, 0x80, 0x04, 0x0b,
		// func 2 (map_bundle): store leafCount at mem[4096], return (4096<<32) | (4*(leafCount+1))
		0x21, 0x01, 0x01, 0x7f, // 1 local: (local 2 i32)
		0x41, 0x80, 0x20, // i32.const 4096
		0x20, 0x00, // local.get 0 (inPtr)
		0x28, 0x02, 0x00, // i32.load
		0x22, 0x02, // local.tee 2 (n)
		0x36, 0x02, 0x00, // i32.store (mem[4096] = n; mem[4100..] stays 0)
		0x42, 0x80, 0x20, // i64.const 4096
		0x42, 0x20, // i64.const 32
		0x86,       // i64.shl
		0x20, 0x02, // local.get 2 (n)
		0x41, 0x01, // i32.const 1
		0x6a,       // i32.add
		0x41, 0x02, // i32.const 2
		0x74, // i32.shl -> 4*(n+1)
		0xad, // i64.extend_i32_u
		0x84, // i64.or
		0x0b, // end
	}
}

func TestIngestionPipeline_ComputeLeafHashesAndCacheSafety(t *testing.T) {
	ctx := context.Background()

	t.Run("standard_skipTileAuth_unaligned_and_no_cache_poisoning", func(t *testing.T) {
		const totalLeaves = 600
		reader := newPrunedMemTiledReader(t, totalLeaves, 0)
		tf := NewTiledFetcherWithReader(reader, nil, "test-log")
		tf.SetTreeState(totalLeaves, reader.root)
		tf.SetSkipTileAuth(true)

		diskCache, err := NewManagedTileCache(t.TempDir(), DefaultBundleSize)
		if err != nil {
			t.Fatalf("NewManagedTileCache failed: %v", err)
		}

		p := NewPipeline(tf, diskCache, wasmhosttest.Host(), 2)
		p.SetComputeLeafHashes(true)

		const fromIdx = 100
		batchCh, errCh := p.StreamBatches(ctx, fromIdx, totalLeaves)
		var gotHashes [][sha256.Size]byte
		for b := range batchCh {
			if len(b.LeafHashes) != int(b.Count) {
				t.Fatalf("batch [%d, %d): len(LeafHashes)=%d != Count=%d", b.StartLeafIdx, b.EndLeafIdx, len(b.LeafHashes), b.Count)
			}
			gotHashes = append(gotHashes, b.LeafHashes...)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("StreamBatches failed: %v", err)
		}
		if len(gotHashes) != totalLeaves-fromIdx {
			t.Fatalf("got %d hashes, want %d", len(gotHashes), totalLeaves-fromIdx)
		}
		for i, h := range gotHashes {
			if h != reader.leafHashes[fromIdx+i] {
				t.Fatalf("leaf %d hash mismatch: got %x, want %x", fromIdx+i, h, reader.leafHashes[fromIdx+i])
			}
		}

		// Unauthenticated bundles must NOT be persisted in TileCache.
		for bIdx := range uint64(3) {
			if _, err := diskCache.GetBundle(bIdx); !errors.Is(err, ErrBundleNotFound) {
				t.Fatalf("expected unauthenticated bundle %d not to be cached, got err=%v", bIdx, err)
			}
		}

		// Direct PutBundle with unauthenticated=true must also be a no-op (disk and in-memory).
		memCache, err := NewManagedTileCache("", DefaultBundleSize)
		if err != nil {
			t.Fatalf("NewManagedTileCache(mem) failed: %v", err)
		}
		unauthBundle := &LeafBundle{
			BundleIdx:       0,
			StartLeafIdx:    0,
			Leaves:          [][]byte{[]byte("tampered")},
			unauthenticated: true,
		}
		if err := diskCache.PutBundle(unauthBundle); err != nil {
			t.Fatalf("diskCache.PutBundle failed: %v", err)
		}
		if err := memCache.PutBundle(unauthBundle); err != nil {
			t.Fatalf("memCache.PutBundle failed: %v", err)
		}
		if _, err := diskCache.GetBundle(0); !errors.Is(err, ErrBundleNotFound) {
			t.Fatalf("expected diskCache to reject unauthenticated bundle, got err=%v", err)
		}
		if _, err := memCache.GetBundle(0); !errors.Is(err, ErrBundleNotFound) {
			t.Fatalf("expected memCache to reject unauthenticated bundle, got err=%v", err)
		}
	})

	t.Run("standard_verified_fallback_hashing", func(t *testing.T) {
		const totalLeaves = 300
		reader := newPrunedMemTiledReader(t, totalLeaves, 0)
		tf := NewTiledFetcherWithReader(reader, nil, "test-log")
		tf.SetTreeState(totalLeaves, reader.root)
		// skipTileAuth=false so LeafBundle.LeafHashes is empty; pipeline falls back to hashStandardLeaves.

		p := NewPipeline(tf, nil, wasmhosttest.Host(), 2)
		p.SetComputeLeafHashes(true)

		batchCh, errCh := p.StreamBatches(ctx, 50, totalLeaves)
		var gotHashes [][sha256.Size]byte
		for b := range batchCh {
			gotHashes = append(gotHashes, b.LeafHashes...)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("StreamBatches failed: %v", err)
		}
		if len(gotHashes) != totalLeaves-50 {
			t.Fatalf("got %d hashes, want %d", len(gotHashes), totalLeaves-50)
		}
		for i, h := range gotHashes {
			if h != reader.leafHashes[50+i] {
				t.Fatalf("leaf %d hash mismatch: got %x, want %x", 50+i, h, reader.leafHashes[50+i])
			}
		}
	})

	t.Run("static_ct_skipTileAuth_verified_and_cache_hits", func(t *testing.T) {
		binaryHost, err := wasmhost.NewWASMHost(ctx, noopBinaryWASM(), 2)
		if err != nil {
			t.Fatalf("NewWASMHost(noopBinaryWASM) failed: %v", err)
		}
		defer func() { _ = binaryHost.Close(ctx) }()

		const totalLeaves = 5
		var dataTile, treeTile []byte
		rf := compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}
		cr := rf.NewEmptyRange(0)
		wantMTLs := make([][]byte, totalLeaves)
		wantHashes := make([][sha256.Size]byte, totalLeaves)
		for i := range uint64(totalLeaves) {
			raw, mtl, hh := makeStaticCTLeaf(t, i)
			wantMTLs[i] = mtl
			dataTile = append(dataTile, raw...)
			treeTile = append(treeTile, hh[:]...)
			wantHashes[i] = hh
			if err := cr.Append(hh[:], nil); err != nil {
				t.Fatalf("cr.Append(%d): %v", i, err)
			}
		}
		rootBytes, err := cr.GetRootHash(nil)
		if err != nil {
			t.Fatalf("GetRootHash: %v", err)
		}
		var root [sha256.Size]byte
		copy(root[:], rootBytes)

		var dataHits, tileHits atomic.Int64
		mux := http.NewServeMux()
		mux.HandleFunc("/tile/data/000.p/5", func(w http.ResponseWriter, _ *http.Request) {
			dataHits.Add(1)
			_, _ = w.Write(dataTile)
		})
		mux.HandleFunc("/tile/0/000.p/5", func(w http.ResponseWriter, _ *http.Request) {
			tileHits.Add(1)
			_, _ = w.Write(treeTile)
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()
		srvURL, _ := url.Parse(srv.URL)

		// 1. skipTileAuth=true: 0 hash tile hits, exact MerkleTreeLeaf hashes, nothing written to cache.
		skipCache, err := NewManagedTileCache(t.TempDir(), DefaultBundleSize)
		if err != nil {
			t.Fatalf("NewManagedTileCache failed: %v", err)
		}
		tfSkip, err := NewTiledFetcher(srvURL, nil, "static-ct.example/log", srv.Client())
		if err != nil {
			t.Fatalf("NewTiledFetcher failed: %v", err)
		}
		tfSkip.SetStaticCT(true)
		tfSkip.SetTreeState(totalLeaves, root)
		tfSkip.SetSkipTileAuth(true)

		pSkip := NewPipeline(tfSkip, skipCache, binaryHost, 1)
		pSkip.SetComputeLeafHashes(true)
		batchCh, errCh := pSkip.StreamBatches(ctx, 1, totalLeaves)
		var skipHashes [][sha256.Size]byte
		for b := range batchCh {
			skipHashes = append(skipHashes, b.LeafHashes...)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("Static-CT skipTileAuth StreamBatches failed: %v", err)
		}
		if tileHits.Load() != 0 {
			t.Fatalf("expected 0 Static-CT hash tile reads under skipTileAuth, got %d", tileHits.Load())
		}
		if len(skipHashes) != totalLeaves-1 {
			t.Fatalf("got %d hashes, want %d", len(skipHashes), totalLeaves-1)
		}
		for i, h := range skipHashes {
			if h != wantHashes[1+i] {
				t.Fatalf("skipTileAuth Static-CT leaf %d hash = %x, want %x", 1+i, h, wantHashes[1+i])
			}
		}
		if _, err := skipCache.GetBundle(0); !errors.Is(err, ErrBundleNotFound) {
			t.Fatalf("expected unauthenticated Static-CT bundle not to be cached, got err=%v", err)
		}

		// 2. Verified fetch populates disk cache with authenticated MerkleTreeLeaf preimages;
		// subsequent run hits disk cache (which omits LeafHashes) and recomputes exact leaf hashes
		// via hashStandardLeaves.
		diskCache, err := NewManagedTileCache(t.TempDir(), DefaultBundleSize)
		if err != nil {
			t.Fatalf("NewManagedTileCache failed: %v", err)
		}
		tfVerified, err := NewTiledFetcher(srvURL, nil, "static-ct.example/log", srv.Client())
		if err != nil {
			t.Fatalf("NewTiledFetcher failed: %v", err)
		}
		tfVerified.SetStaticCT(true)
		tfVerified.SetTreeState(totalLeaves, root)

		pVerified := NewPipeline(tfVerified, diskCache, binaryHost, 1)
		pVerified.SetComputeLeafHashes(true)

		for pass := range 2 {
			hitsBefore := dataHits.Load()
			bCh, eCh := pVerified.StreamBatches(ctx, 0, totalLeaves)
			var passHashes [][sha256.Size]byte
			for b := range bCh {
				passHashes = append(passHashes, b.LeafHashes...)
			}
			if err := <-eCh; err != nil {
				t.Fatalf("Static-CT pass %d StreamBatches failed: %v", pass, err)
			}
			if pass == 1 && dataHits.Load() != hitsBefore {
				t.Fatalf("expected pass 1 to serve Static-CT bundle from disk cache, got %d network fetches", dataHits.Load()-hitsBefore)
			}
			if len(passHashes) != totalLeaves {
				t.Fatalf("pass %d: got %d hashes, want %d", pass, len(passHashes), totalLeaves)
			}
			for i, h := range passHashes {
				if h != wantHashes[i] {
					t.Fatalf("pass %d Static-CT leaf %d hash = %x, want %x", pass, i, h, wantHashes[i])
				}
			}
			if pass == 0 {
				cachedBundle, err := diskCache.GetBundle(0)
				if err != nil {
					t.Fatalf("diskCache.GetBundle(0) after pass 0 failed: %v", err)
				}
				if len(cachedBundle.Leaves) != totalLeaves {
					t.Fatalf("cachedBundle.Leaves len = %d, want %d", len(cachedBundle.Leaves), totalLeaves)
				}
				for i := range totalLeaves {
					if !bytes.Equal(cachedBundle.Leaves[i], wantMTLs[i]) {
						t.Fatalf("cachedBundle.Leaves[%d] = %x, want MerkleTreeLeaf %x", i, cachedBundle.Leaves[i], wantMTLs[i])
					}
				}
			}
		}

		// 3. In-memory ManagedTileCache preserves LeafHashes across PutBundle/GetBundle.
		memCache, err := NewManagedTileCache("", DefaultBundleSize)
		if err != nil {
			t.Fatalf("NewManagedTileCache(mem) failed: %v", err)
		}
		cachedIn := &LeafBundle{
			BundleIdx:    0,
			StartLeafIdx: 0,
			Leaves:       [][]byte{[]byte("a"), []byte("b")},
			LeafHashes:   wantHashes[:2],
		}
		if err := memCache.PutBundle(cachedIn); err != nil {
			t.Fatalf("memCache.PutBundle failed: %v", err)
		}
		cachedOut, err := memCache.GetBundle(0)
		if err != nil {
			t.Fatalf("memCache.GetBundle failed: %v", err)
		}
		if len(cachedOut.LeafHashes) != 2 || cachedOut.LeafHashes[0] != wantHashes[0] || cachedOut.LeafHashes[1] != wantHashes[1] {
			t.Fatalf("memCache did not preserve LeafHashes: got %+v, want %+v", cachedOut.LeafHashes, wantHashes[:2])
		}
	})
}

func TestMappedBatch_Merge_LeafHashes(t *testing.T) {
	h0 := sha256.Sum256([]byte("h0"))
	h1 := sha256.Sum256([]byte("h1"))
	h2 := sha256.Sum256([]byte("h2"))

	b1 := &MappedBatch{
		BundleIdx:    0,
		StartLeafIdx: 10,
		EndLeafIdx:   12,
		Count:        2,
		KeyIndices:   map[string][]uint64{"k": {10, 11}},
		LeafHashes:   [][sha256.Size]byte{h0, h1},
	}
	b2 := &MappedBatch{
		BundleIdx:    1,
		StartLeafIdx: 12,
		EndLeafIdx:   13,
		Count:        1,
		KeyIndices:   map[string][]uint64{"k": {12}},
		LeafHashes:   [][sha256.Size]byte{h2},
	}

	b1.Merge(b2)

	if b1.StartLeafIdx != 10 || b1.EndLeafIdx != 13 || b1.Count != 3 {
		t.Fatalf("unexpected merged range: [%d, %d) count=%d", b1.StartLeafIdx, b1.EndLeafIdx, b1.Count)
	}
	wantHashes := [][sha256.Size]byte{h0, h1, h2}
	if len(b1.LeafHashes) != len(wantHashes) {
		t.Fatalf("merged LeafHashes len = %d, want %d", len(b1.LeafHashes), len(wantHashes))
	}
	for i := range wantHashes {
		if b1.LeafHashes[i] != wantHashes[i] {
			t.Fatalf("merged LeafHashes[%d] = %x, want %x", i, b1.LeafHashes[i], wantHashes[i])
		}
	}
}

func TestTiledFetcher_ConsistencyProof_TileCaching(t *testing.T) {
	ctx := context.Background()
	const totalLeaves = 600
	base := newPrunedMemTiledReader(t, totalLeaves, 0)

	var level1Reads atomic.Int64
	reader := &mockTiledReader{
		readTileFn: func(ctx context.Context, l, i uint64, p uint8) ([]byte, error) {
			if l == 1 {
				level1Reads.Add(1)
			}
			return base.ReadTile(ctx, l, i, p)
		},
	}

	tf := NewTiledFetcherWithReader(reader, nil, "test-log")
	tf.SetTreeState(totalLeaves, base.root)

	// Repeated ConsistencyProof calls targeting treeSize must reuse cached upper tiles.
	for _, smaller := range []uint64{10, 100, 256, 300, 512, 550} {
		p, err := tf.ConsistencyProof(ctx, smaller, totalLeaves)
		if err != nil {
			t.Fatalf("ConsistencyProof(%d, %d) failed: %v", smaller, totalLeaves, err)
		}
		rf := compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}
		cr := rf.NewEmptyRange(0)
		for i := range smaller {
			if err := cr.Append(base.leafHashes[i][:], nil); err != nil {
				t.Fatalf("cr.Append(%d): %v", i, err)
			}
		}
		smallerRoot, err := cr.GetRootHash(nil)
		if err != nil {
			t.Fatalf("GetRootHash(%d): %v", smaller, err)
		}
		if err := proof.VerifyConsistency(rfc6962.DefaultHasher, smaller, totalLeaves, p, smallerRoot, base.root[:]); err != nil {
			t.Fatalf("VerifyConsistency(%d, %d) failed: %v", smaller, totalLeaves, err)
		}
	}
	if got := level1Reads.Load(); got != 1 {
		t.Fatalf("expected 1 cached level-1 tile read across 6 consistency proofs, got %d", got)
	}

	// When larger != f.treeSize, ConsistencyProof must bypass cache and read directly.
	readsBefore := level1Reads.Load()
	if _, err := tf.ConsistencyProof(ctx, 100, 512); err != nil {
		t.Fatalf("ConsistencyProof(100, 512) failed: %v", err)
	}
	if level1Reads.Load() == readsBefore {
		t.Fatal("expected cache bypass when larger != f.treeSize")
	}

	// When f.treeHash is zero, ConsistencyProof must also bypass cache.
	tf.SetTreeState(totalLeaves, [sha256.Size]byte{})
	readsBefore = level1Reads.Load()
	if _, err := tf.ConsistencyProof(ctx, 100, totalLeaves); err != nil {
		t.Fatalf("ConsistencyProof(100, %d) with zero treeHash failed: %v", totalLeaves, err)
	}
	if level1Reads.Load() == readsBefore {
		t.Fatal("expected cache bypass when f.treeHash is zero")
	}

	// Level-0 tiles are evicted before upper tiles when the cache reaches its 4096-entry cap.
	tf.upperTileMu.Lock()
	tf.upperTiles = make(map[upperTileKey][]byte, 4096)
	tf.upperTileSize = totalLeaves
	tf.upperTileHash = base.root
	upperKey := upperTileKey{level: 1, index: 0, p: 0}
	tf.upperTiles[upperKey] = []byte("keep-upper")
	for i := range uint64(4095) {
		tf.upperTiles[upperTileKey{level: 0, index: i, p: 0}] = []byte("evict-l0")
	}
	tf.upperTileMu.Unlock()

	if _, err := tf.readCachedTile(ctx, totalLeaves, base.root, 0, 2, layout.PartialTileSize(0, 2, totalLeaves)); err != nil {
		t.Fatalf("readCachedTile at eviction boundary failed: %v", err)
	}
	tf.upperTileMu.Lock()
	_, upperKept := tf.upperTiles[upperKey]
	cacheLen := len(tf.upperTiles)
	tf.upperTileMu.Unlock()
	if !upperKept {
		t.Fatal("expected level-1 upper tile to be retained when level-0 tiles are evicted")
	}
	if cacheLen != 2 {
		t.Fatalf("expected cache len=2 (retained upper tile + newly inserted tile), got %d", cacheLen)
	}
}

func TestTiledFetcher_VerifyConsistency_EvictsPoisonedUpperTile(t *testing.T) {
	ctx := context.Background()
	const totalLeaves = 600
	base := newPrunedMemTiledReader(t, totalLeaves, 0)

	rf := compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}
	cr := rf.NewEmptyRange(0)
	for i := range uint64(300) {
		if err := cr.Append(base.leafHashes[i][:], nil); err != nil {
			t.Fatalf("cr.Append(%d): %v", i, err)
		}
	}
	r300Bytes, err := cr.GetRootHash(nil)
	if err != nil {
		t.Fatalf("GetRootHash(300): %v", err)
	}
	var root300 [sha256.Size]byte
	copy(root300[:], r300Bytes)

	var corruptOnce atomic.Bool
	var corruptAlways atomic.Bool
	var tileReads atomic.Int64
	reader := &mockTiledReader{
		readTileFn: func(ctx context.Context, l, i uint64, p uint8) ([]byte, error) {
			tileReads.Add(1)
			data, err := base.ReadTile(ctx, l, i, p)
			if err != nil {
				return nil, err
			}
			if corruptAlways.Load() || (corruptOnce.CompareAndSwap(true, false)) {
				tampered := bytes.Clone(data)
				tampered[0] ^= 0xff
				return tampered, nil
			}
			return data, nil
		},
	}

	tf := NewTiledFetcherWithReader(reader, nil, "test-log")
	tf.SetTreeState(totalLeaves, base.root)

	// 1. Transient corrupted tile on first read must be evicted and retried once cleanly.
	corruptOnce.Store(true)
	if err := tf.VerifyConsistency(ctx, 300, root300, totalLeaves, base.root); err != nil {
		t.Fatalf("VerifyConsistency failed to recover from transient corrupt tile: %v", err)
	}

	// 2. Persistent corrupt tile must fail with ErrInvalidConsistencyProof and leave cache evicted.
	tf.upperTileMu.Lock()
	tf.upperTiles = nil
	tf.upperTileMu.Unlock()
	corruptAlways.Store(true)
	if err := tf.VerifyConsistency(ctx, 300, root300, totalLeaves, base.root); !errors.Is(err, ErrInvalidConsistencyProof) {
		t.Fatalf("VerifyConsistency(persistent corrupt) err = %v, want ErrInvalidConsistencyProof", err)
	}
	corruptAlways.Store(false)
	if err := tf.VerifyConsistency(ctx, 300, root300, totalLeaves, base.root); err != nil {
		t.Fatalf("VerifyConsistency after healing corrupt tile failed (stale poisoned tile remained cached): %v", err)
	}

	// 3. Root mismatch at equal size must return ErrInvalidConsistencyProof.
	badRoot := base.root
	badRoot[0] ^= 0x01
	if err := tf.VerifyConsistency(ctx, totalLeaves, badRoot, totalLeaves, base.root); !errors.Is(err, ErrInvalidConsistencyProof) {
		t.Fatalf("VerifyConsistency(equal size mismatch) err = %v, want ErrInvalidConsistencyProof", err)
	}
	if err := tf.VerifyConsistency(ctx, 0, badRoot, totalLeaves, base.root); err != nil {
		t.Fatalf("VerifyConsistency(smaller=0) err = %v, want nil", err)
	}

	// 4. Malformed non-32B-aligned tile bytes must NEVER be cached in upperTiles (R2-P1-4).
	tf.upperTileMu.Lock()
	tf.upperTiles = nil
	tf.upperTileMu.Unlock()
	var serveTruncated atomic.Bool
	serveTruncated.Store(true)
	truncReader := &mockTiledReader{
		readTileFn: func(ctx context.Context, l, i uint64, p uint8) ([]byte, error) {
			if serveTruncated.Load() && l == 1 {
				return []byte("short-corrupt"), nil
			}
			return base.ReadTile(ctx, l, i, p)
		},
	}
	tfTrunc := NewTiledFetcherWithReader(truncReader, nil, "test-log")
	tfTrunc.SetTreeState(totalLeaves, base.root)
	if _, err := tfTrunc.CompactRangeAt(ctx, 300, totalLeaves, base.root); err == nil {
		t.Fatal("expected CompactRangeAt error on truncated upper tile")
	}
	serveTruncated.Store(false)
	if _, err := tfTrunc.CompactRangeAt(ctx, 300, totalLeaves, base.root); err != nil {
		t.Fatalf("CompactRangeAt retry after healing truncated upper tile failed: %v", err)
	}
}
