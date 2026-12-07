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
	"sync/atomic"
	"testing"

	"github.com/transparency-dev/merkle/compact"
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
