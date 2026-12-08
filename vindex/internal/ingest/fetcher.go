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
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"filippo.io/sunlight"
	"github.com/transparency-dev/incubator/vindex/internal/metrics"
	"github.com/transparency-dev/incubator/vindex/internal/wire"
	"github.com/transparency-dev/merkle/compact"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/transparency-dev/tessera/api"
	"github.com/transparency-dev/tessera/api/layout"
	tclient "github.com/transparency-dev/tessera/client"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/sync/errgroup"
)

// ErrInvalidConsistencyProof indicates that a fetched consistency proof failed cryptographic verification
// against the supplied smaller and larger roots (distinct from transient tile fetch errors).
var ErrInvalidConsistencyProof = errors.New("invalid consistency proof")

// ErrBundleAuthFailed indicates that a fetched entry bundle or level-0 tree tile failed
// cryptographic hash/inclusion or structural verification against the checkpoint root
// (distinct from transient tile fetch or context cancellation errors).
var ErrBundleAuthFailed = errors.New("entry bundle failed cryptographic authentication")

// LeafAdapter adapts any leaf-by-leaf fetcher to the TileFetcher interface.
type LeafAdapter struct {
	CheckpointFn func(ctx context.Context) (*Checkpoint, error)
	LeafFn       func(ctx context.Context, idx uint64) ([]byte, error)
	BundleSize   uint64
}

// Checkpoint calls CheckpointFn.
func (a *LeafAdapter) Checkpoint(ctx context.Context) (*Checkpoint, error) {
	return a.CheckpointFn(ctx)
}

// FetchTiles fetches bundle-aligned chunks of leaves by calling LeafFn.
func (a *LeafAdapter) FetchTiles(ctx context.Context, startLeafIdx, count uint64) ([]*LeafBundle, error) {
	if count == 0 {
		return nil, nil
	}
	bundleSz := a.BundleSize
	if bundleSz == 0 {
		bundleSz = DefaultBundleSize
	}

	startBundle := startLeafIdx / bundleSz
	endIdx := startLeafIdx + count
	endBundle := (endIdx + bundleSz - 1) / bundleSz

	bundles := make([]*LeafBundle, 0, endBundle-startBundle)
	var totalLeaves int
	for bIdx := startBundle; bIdx < endBundle; bIdx++ {
		bStart := bIdx * bundleSz
		bEnd := min(bStart+bundleSz, endIdx)
		bCount := bEnd - bStart
		leaves := make([][]byte, 0, bCount)
		for i := uint64(0); i < bCount; i++ {
			leaf, err := a.LeafFn(ctx, bStart+i)
			if err != nil {
				metrics.InputFetchErrorsTotal.Inc()
				return nil, fmt.Errorf("failed to fetch leaf %d: %w", bStart+i, err)
			}
			leaves = append(leaves, leaf)
		}
		bundles = append(bundles, &LeafBundle{
			BundleIdx:    bIdx,
			StartLeafIdx: bStart,
			Leaves:       leaves,
		})
		totalLeaves += len(leaves)
	}

	metrics.LeavesDownloadedTotal.Add(float64(totalLeaves))
	return bundles, nil
}

// TiledReader defines the low-level tile and entry bundle retrieval methods.
type TiledReader interface {
	ReadCheckpoint(ctx context.Context) ([]byte, error)
	ReadTile(ctx context.Context, l, i uint64, p uint8) ([]byte, error)
	ReadEntryBundle(ctx context.Context, i uint64, p uint8) ([]byte, error)
}

type pooledReader interface {
	ReadTilePooled(ctx context.Context, l, i uint64, p uint8) ([]byte, *pooledBuffer, error)
	ReadEntryBundlePooled(ctx context.Context, i uint64, p uint8) ([]byte, *pooledBuffer, error)
}

type pooledFileFetcher struct {
	root string
	pool *tieredBufferPool
}

func newPooledFileFetcher(root string, pool *tieredBufferPool) *pooledFileFetcher {
	if pool == nil {
		pool = globalBufferPool
	}
	return &pooledFileFetcher{
		root: root,
		pool: pool,
	}
}

func (f *pooledFileFetcher) ReadCheckpoint(_ context.Context) ([]byte, error) {
	return os.ReadFile(filepath.Join(f.root, layout.CheckpointPath))
}

func (f *pooledFileFetcher) ReadTile(ctx context.Context, l, i uint64, p uint8) ([]byte, error) {
	data, pBuf, err := f.ReadTilePooled(ctx, l, i, p)
	if err != nil {
		return nil, err
	}
	res := make([]byte, len(data))
	copy(res, data)
	pBuf.Release()
	return res, nil
}

func (f *pooledFileFetcher) ReadTilePooled(_ context.Context, l, i uint64, p uint8) ([]byte, *pooledBuffer, error) {
	tileRel := layout.TilePath(l, i, p)
	filePath := filepath.Join(f.root, tileRel)
	data, pBuf, err := readPooledFile(filePath, f.pool)
	if err != nil && p != 0 && errors.Is(err, os.ErrNotExist) {
		fallbackRel := layout.TilePath(l, i, 0)
		data, pBuf, err = readPooledFile(filepath.Join(f.root, fallbackRel), f.pool)
		if err == nil {
			wantBytes := int(p) * 32
			if len(data) < wantBytes {
				pBuf.Release()
				return nil, nil, fmt.Errorf("fallback tile %s too short: got %d bytes, want at least %d", fallbackRel, len(data), wantBytes)
			}
			data = data[:wantBytes]
		}
	}
	return data, pBuf, err
}

func (f *pooledFileFetcher) ReadEntryBundle(ctx context.Context, i uint64, p uint8) ([]byte, error) {
	data, pBuf, err := f.ReadEntryBundlePooled(ctx, i, p)
	if err != nil {
		return nil, err
	}
	res := make([]byte, len(data))
	copy(res, data)
	pBuf.Release()
	return res, nil
}

func (f *pooledFileFetcher) ReadEntryBundlePooled(_ context.Context, i uint64, p uint8) ([]byte, *pooledBuffer, error) {
	entriesRel := layout.EntriesPath(i, p)
	filePath := filepath.Join(f.root, entriesRel)
	data, pBuf, err := readPooledFile(filePath, f.pool)
	if err != nil && p != 0 && errors.Is(err, os.ErrNotExist) {
		fallbackRel := layout.EntriesPath(i, 0)
		return readPooledFile(filepath.Join(f.root, fallbackRel), f.pool)
	}
	return data, pBuf, err
}

type upperTileKey struct {
	level uint64
	index uint64
	p     uint8
}

type upperTileCall struct {
	done chan struct{}
	data []byte
	err  error
}

// TiledFetcher adapts a tlog-tiles or static-ct HTTP endpoint to the TileFetcher interface.
type TiledFetcher struct {
	mu              sync.Mutex
	fetcher         TiledReader
	policy          wire.Policy
	policyErr       error
	verifier        note.Verifier
	origin          string
	treeSize        uint64
	treeHash        [32]byte
	allowUnverified bool
	baseURL         *url.URL
	httpClient      *http.Client
	isStaticCT      bool
	skipTileAuth    bool

	upperTileMu   sync.Mutex
	upperTileSize uint64
	upperTileHash [32]byte
	upperTiles    map[upperTileKey][]byte
	upperInFlight map[upperTileKey]*upperTileCall
}

// SetTreeState sets both the target tree size and expected checkpoint root hash for tile verification.
func (f *TiledFetcher) SetTreeState(size uint64, hash [32]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.treeSize = size
	f.treeHash = hash
}

// SetAllowUnverifiedCheckpoints explicitly opts into accepting unsigned checkpoints (for local testing only).
func (f *TiledFetcher) SetAllowUnverifiedCheckpoints(allow bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allowUnverified = allow
}

// SetPolicy configures an explicit wire.Policy for Checkpoint verification.
func (f *TiledFetcher) SetPolicy(policy wire.Policy) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.policy = policy
	f.policyErr = nil
}

// SetStaticCT explicitly sets whether to fetch Static-CT entry bundles (tile/data) instead of standard tiles (tile/entries).
func (f *TiledFetcher) SetStaticCT(isStatic bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.isStaticCT = isStatic
}

func (f *TiledFetcher) isStaticCTMode() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.isStaticCT
}

// SetSkipTileAuth configures FetchTiles to fetch entry bundles without fetching per-bundle
// hash tiles (tile/0/*..tile/7/*), returning per-leaf RFC 6962 hashes in LeafBundle.LeafHashes
// so callers maintaining a running compact range can authenticate entries against signed checkpoints.
func (f *TiledFetcher) SetSkipTileAuth(skip bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.skipTileAuth = skip
}

// NewTiledFetcherWithReader creates a new TiledFetcher using a custom TiledReader.
func NewTiledFetcherWithReader(reader TiledReader, verifier note.Verifier, origin string) *TiledFetcher {
	if origin == "" && verifier != nil {
		origin = verifier.Name()
	}
	var pol wire.Policy
	var polErr error
	if verifier != nil {
		pol, polErr = wire.BuildPolicy(origin, verifier, nil, 0)
	}
	return &TiledFetcher{
		fetcher:   reader,
		policy:    pol,
		policyErr: polErr,
		verifier:  verifier,
		origin:    origin,
	}
}

// NewTiledFetcher creates a new TiledFetcher pointing to a baseURL.
func NewTiledFetcher(baseURL *url.URL, verifier note.Verifier, origin string, httpClient *http.Client) (*TiledFetcher, error) {
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        200,
				MaxIdleConnsPerHost: 100,
				IdleConnTimeout:     90 * time.Second,
			},
		}
	}
	if origin == "" && verifier != nil {
		origin = verifier.Name()
	}

	var reader TiledReader
	if baseURL.Scheme == "file" {
		reader = newPooledFileFetcher(baseURL.Path, globalBufferPool)
	} else {
		httpReader, err := tclient.NewHTTPFetcher(baseURL, httpClient)
		if err != nil {
			return nil, fmt.Errorf("failed to create HTTP fetcher for %s: %w", baseURL.String(), err)
		}
		reader = httpReader
	}

	isStaticCT := (origin != "" && (strings.Contains(origin, "certificate.transparency") || strings.Contains(origin, "static-ct"))) ||
		(baseURL != nil && (strings.Contains(baseURL.Host, "certificate.transparency") || strings.Contains(baseURL.Path, "static-ct")))

	var pol wire.Policy
	var polErr error
	if verifier != nil {
		pol, polErr = wire.BuildPolicy(origin, verifier, nil, 0)
	}

	return &TiledFetcher{
		fetcher:    reader,
		policy:     pol,
		policyErr:  polErr,
		verifier:   verifier,
		origin:     origin,
		baseURL:    baseURL,
		httpClient: httpClient,
		isStaticCT: isStaticCT,
	}, nil
}

const (
	maxCheckpointResponseBytes = 1 << 20  // 1 MiB
	maxTileResponseBytes       = 64 << 20 // 64 MiB
)

func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("HTTP response body exceeds %d bytes limit", limit)
	}
	return data, nil
}

// Checkpoint reads and validates the latest checkpoint from the log.
func (f *TiledFetcher) Checkpoint(ctx context.Context) (*Checkpoint, error) {
	rawCP, err := f.fetcher.ReadCheckpoint(ctx)
	if err != nil {
		metrics.InputFetchErrorsTotal.Inc()
		return nil, fmt.Errorf("failed to read checkpoint: %w", err)
	}
	if int64(len(rawCP)) > maxCheckpointResponseBytes {
		metrics.InputFetchErrorsTotal.Inc()
		return nil, fmt.Errorf("checkpoint size %d exceeds %d bytes limit", len(rawCP), maxCheckpointResponseBytes)
	}

	f.mu.Lock()
	policy := f.policy
	policyErr := f.policyErr
	verifier := f.verifier
	allowUnverified := f.allowUnverified
	f.mu.Unlock()

	if policyErr != nil {
		metrics.InputFetchErrorsTotal.Inc()
		return nil, fmt.Errorf("invalid checkpoint policy: %w", policyErr)
	}

	var cpOrigin string
	var cpSize uint64
	var h [32]byte

	if policy != nil {
		cp, err := policy.Verify(rawCP)
		if err != nil {
			metrics.InputFetchErrorsTotal.Inc()
			return nil, fmt.Errorf("failed to verify checkpoint signature: %w", err)
		}
		cpOrigin = cp.Origin
		cpSize = cp.Size
		copy(h[:], cp.Hash)
	} else if verifier == nil && allowUnverified {
		parsed, err := wire.ParseCheckpointHeader(rawCP)
		if err != nil {
			metrics.InputFetchErrorsTotal.Inc()
			return nil, fmt.Errorf("failed to parse checkpoint header: %w", err)
		}
		cpOrigin = parsed.Origin
		cpSize = parsed.Size
		copy(h[:], parsed.Hash)
	} else {
		metrics.InputFetchErrorsTotal.Inc()
		return nil, errors.New("checkpoint verification failed: nil verifier (call SetAllowUnverifiedCheckpoints(true) for local testing)")
	}

	f.mu.Lock()
	f.treeSize = cpSize
	f.treeHash = h
	f.mu.Unlock()

	return &Checkpoint{
		Raw:    rawCP,
		Origin: cpOrigin,
		Size:   cpSize,
		Hash:   h,
	}, nil
}

// FetchTiles retrieves bundles of leaves starting at startLeafIdx up to startLeafIdx+count.
func (f *TiledFetcher) FetchTiles(ctx context.Context, startLeafIdx, count uint64) ([]*LeafBundle, error) {
	if count == 0 {
		return nil, nil
	}
	const bundleSz = uint64(layout.EntryBundleWidth)
	startBundle := startLeafIdx / bundleSz
	endLeaf := startLeafIdx + count
	endBundle := (endLeaf + bundleSz - 1) / bundleSz
	numBundles := endBundle - startBundle

	f.mu.Lock()
	treeSize := f.treeSize
	treeHash := f.treeHash
	isStaticCT := f.isStaticCT
	skipTileAuth := f.skipTileAuth
	f.mu.Unlock()

	if treeSize > 0 {
		if startLeafIdx >= treeSize {
			return nil, nil
		}
		if endLeaf > treeSize {
			endLeaf = treeSize
		}
		endBundle = (endLeaf + bundleSz - 1) / bundleSz
		numBundles = endBundle - startBundle
		if numBundles == 0 {
			return nil, nil
		}
	}

	bundles := make([]*LeafBundle, numBundles)
	g, gCtx := errgroup.WithContext(ctx)
	g.SetLimit(50)

	for bIdx := startBundle; bIdx < endBundle; bIdx++ {
		bIdx := bIdx
		g.Go(func() error {
			if isStaticCT {
				bundle, err := f.fetchStaticCTBundle(gCtx, bIdx, treeSize, treeHash, skipTileAuth)
				if err != nil {
					metrics.InputFetchErrorsTotal.Inc()
					return fmt.Errorf("failed to fetch static-ct bundle %d: %w", bIdx, err)
				}
				bundles[bIdx-startBundle] = bundle
				return nil
			}

			p := layout.PartialTileSize(0, bIdx, treeSize)
			var bundle api.EntryBundle
			var bundlePBuf *pooledBuffer
			if pr, ok := f.fetcher.(pooledReader); ok {
				sRaw, pBuf, err := pr.ReadEntryBundlePooled(gCtx, bIdx, p)
				if err != nil {
					metrics.InputFetchErrorsTotal.Inc()
					return fmt.Errorf("failed to fetch entry bundle %d: %w", bIdx, err)
				}
				if err := bundle.UnmarshalText(sRaw); err != nil {
					pBuf.Release()
					metrics.InputFetchErrorsTotal.Inc()
					return fmt.Errorf("failed to parse EntryBundle at index %d: %w", bIdx, err)
				}
				bundlePBuf = pBuf
			} else {
				var err error
				bundle, err = tclient.GetEntryBundle(gCtx, f.fetcher.ReadEntryBundle, bIdx, treeSize)
				if err != nil {
					metrics.InputFetchErrorsTotal.Inc()
					return fmt.Errorf("failed to fetch entry bundle %d: %w", bIdx, err)
				}
			}
			if p != 0 {
				if len(bundle.Entries) < int(p) {
					if bundlePBuf != nil {
						bundlePBuf.Release()
					}
					metrics.InputFetchErrorsTotal.Inc()
					return fmt.Errorf("entry bundle %d has %d entries, want at least %d", bIdx, len(bundle.Entries), p)
				}
				bundle.Entries = bundle.Entries[:p]
			} else if (skipTileAuth || treeHash != ([32]byte{})) && treeSize > 0 && len(bundle.Entries) != int(bundleSz) {
				if bundlePBuf != nil {
					bundlePBuf.Release()
				}
				metrics.InputFetchErrorsTotal.Inc()
				return fmt.Errorf("entry bundle %d has %d entries, want %d", bIdx, len(bundle.Entries), bundleSz)
			} else if len(bundle.Entries) > int(bundleSz) {
				if bundlePBuf != nil {
					bundlePBuf.Release()
				}
				metrics.InputFetchErrorsTotal.Inc()
				return fmt.Errorf("entry bundle %d has %d entries, exceeds max width %d", bIdx, len(bundle.Entries), bundleSz)
			}

			bundleStartIdx := bIdx * bundleSz
			if skipTileAuth {
				bundles[bIdx-startBundle] = &LeafBundle{
					BundleIdx:       bIdx,
					StartLeafIdx:    bundleStartIdx,
					Leaves:          bundle.Entries,
					LeafHashes:      hashStandardLeaves(bundle.Entries),
					pooledBuf:       bundlePBuf,
					unauthenticated: true,
				}
				return nil
			}

			tileData, tileRelease, err := f.readLevel0Tile(gCtx, bIdx, p)
			if err != nil {
				if bundlePBuf != nil {
					bundlePBuf.Release()
				}
				metrics.InputFetchErrorsTotal.Inc()
				return fmt.Errorf("failed to fetch tree tile %d: %w", bIdx, err)
			}
			if tileRelease != nil {
				defer tileRelease()
			}

			if err := verifyBundleWithTile(&bundle, tileData, bundleStartIdx); err != nil {
				if bundlePBuf != nil {
					bundlePBuf.Release()
				}
				metrics.InputFetchErrorsTotal.Inc()
				return fmt.Errorf("failed to authenticate entry bundle %d against tree tile: %w", bIdx, err)
			}
			if err := f.verifyTileAgainstTreeRoot(gCtx, bIdx, bundleStartIdx, len(bundle.Entries), tileData, treeSize, treeHash); err != nil {
				if bundlePBuf != nil {
					bundlePBuf.Release()
				}
				metrics.InputFetchErrorsTotal.Inc()
				return fmt.Errorf("failed to authenticate tree tile %d against checkpoint root: %w", bIdx, err)
			}
			bundles[bIdx-startBundle] = &LeafBundle{
				BundleIdx:    bIdx,
				StartLeafIdx: bundleStartIdx,
				Leaves:       bundle.Entries,
				pooledBuf:    bundlePBuf,
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		for _, b := range bundles {
			if b != nil {
				b.Release()
			}
		}
		return nil, err
	}

	var totalLeavesInBundles int
	for _, b := range bundles {
		if b != nil {
			totalLeavesInBundles += len(b.Leaves)
		}
	}
	metrics.LeavesDownloadedTotal.Add(float64(totalLeavesInBundles))

	return bundles, nil
}

func (f *TiledFetcher) readCachedTile(ctx context.Context, treeSize uint64, treeHash [32]byte, level, index uint64, p uint8) ([]byte, error) {
	key := upperTileKey{level: level, index: index, p: p}
	f.upperTileMu.Lock()
	if f.upperTiles == nil || treeSize < f.upperTileSize {
		f.upperTiles = make(map[upperTileKey][]byte)
	} else if f.upperTileSize != treeSize || f.upperTileHash != treeHash {
		for k := range f.upperTiles {
			if k.p != 0 {
				delete(f.upperTiles, k)
			}
		}
	}
	f.upperTileSize = treeSize
	f.upperTileHash = treeHash

	if cached, ok := f.upperTiles[key]; ok {
		f.upperTileMu.Unlock()
		return cached, nil
	}
	if f.upperInFlight == nil {
		f.upperInFlight = make(map[upperTileKey]*upperTileCall)
	}
	if call, ok := f.upperInFlight[key]; ok {
		f.upperTileMu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-call.done:
			return call.data, call.err
		}
	}
	call := &upperTileCall{done: make(chan struct{})}
	f.upperInFlight[key] = call
	f.upperTileMu.Unlock()

	data, err := f.fetcher.ReadTile(ctx, level, index, p)
	if err == nil {
		data = bytes.Clone(data)
	}

	f.upperTileMu.Lock()
	delete(f.upperInFlight, key)
	validTileLen := (p == 0 && len(data) == int(layout.TileWidth)*sha256.Size) ||
		(p != 0 && len(data) >= int(p)*sha256.Size && len(data)%sha256.Size == 0)
	if err == nil && validTileLen && (p == 0 || (f.upperTileSize == treeSize && f.upperTileHash == treeHash)) && f.upperTiles != nil {
		if len(f.upperTiles) >= 4096 {
			// Evict level-0 tiles first so sequential consistency proofs do not flush hot upper tiles.
			for k := range f.upperTiles {
				if k.level == 0 {
					delete(f.upperTiles, k)
				}
			}
			if len(f.upperTiles) >= 4096 {
				clear(f.upperTiles)
			}
		}
		f.upperTiles[key] = data
	}
	call.data = data
	call.err = err
	close(call.done)
	f.upperTileMu.Unlock()
	return data, err
}

func (f *TiledFetcher) evictCachedTiles(keys []upperTileKey) {
	if len(keys) == 0 {
		return
	}
	f.upperTileMu.Lock()
	for _, k := range keys {
		delete(f.upperTiles, k)
	}
	f.upperTileMu.Unlock()
}

func (f *TiledFetcher) verifyTileAgainstTreeRoot(ctx context.Context, bIdx, bundleStartIdx uint64, numLeaves int, tileData []byte, treeSize uint64, treeHash [32]byte) error {
	if treeSize == 0 || treeHash == ([32]byte{}) || numLeaves == 0 {
		return nil
	}
	lastOffset := numLeaves - 1
	lastLeafIdx := bundleStartIdx + uint64(lastOffset)
	if lastLeafIdx >= treeSize {
		lastLeafIdx = treeSize - 1
		lastOffset = int(lastLeafIdx - bundleStartIdx)
	}
	if (lastOffset+1)*32 > len(tileData) {
		return fmt.Errorf("%w: tile data length %d too short for leaf offset %d", ErrBundleAuthFailed, len(tileData), lastOffset)
	}
	leafHash := tileData[lastOffset*32 : (lastOffset+1)*32]

	var touchedMu sync.Mutex
	var touched []upperTileKey
	pb, err := tclient.NewProofBuilder(ctx, treeSize, func(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
		if level == 0 && index == bIdx {
			wantLen := (lastOffset + 1) * 32
			if len(tileData) > wantLen {
				return tileData[:wantLen], nil
			}
			return tileData, nil
		}
		touchedMu.Lock()
		touched = append(touched, upperTileKey{level: level, index: index, p: p})
		touchedMu.Unlock()
		return f.readCachedTile(ctx, treeSize, treeHash, level, index, p)
	})
	if err != nil {
		return fmt.Errorf("failed to create proof builder for tree size %d: %w", treeSize, err)
	}

	incProof, err := pb.InclusionProof(ctx, lastLeafIdx)
	if err != nil {
		f.evictCachedTiles(touched)
		return fmt.Errorf("failed to build inclusion proof for leaf %d (bundle %d): %w", lastLeafIdx, bIdx, err)
	}
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, lastLeafIdx, treeSize, leafHash, incProof, treeHash[:]); err != nil {
		f.evictCachedTiles(touched)
		return fmt.Errorf("%w: level-0 tile %d failed inclusion verification against checkpoint root %x: %w", ErrBundleAuthFailed, bIdx, treeHash, err)
	}
	return nil
}

// ConsistencyProof builds a Merkle consistency proof between smaller and larger tree sizes.
func (f *TiledFetcher) ConsistencyProof(ctx context.Context, smaller, larger uint64) ([][]byte, error) {
	f.mu.Lock()
	treeSize := f.treeSize
	treeHash := f.treeHash
	f.mu.Unlock()
	var cacheHash [sha256.Size]byte
	if treeSize == larger {
		cacheHash = treeHash
	}
	return f.consistencyProof(ctx, smaller, larger, cacheHash, nil)
}

// VerifyConsistency builds and verifies an RFC 6962 consistency proof from (smaller, smallerHash)
// to (larger, largerHash). If verification fails using cached upper tiles, touched tiles are evicted
// and verification is retried once against fresh upstream tiles before returning an error wrapping
// ErrInvalidConsistencyProof.
func (f *TiledFetcher) VerifyConsistency(ctx context.Context, smaller uint64, smallerHash [sha256.Size]byte, larger uint64, largerHash [sha256.Size]byte) error {
	if smaller > larger {
		return fmt.Errorf("smaller tree size (%d) exceeds larger tree size (%d)", smaller, larger)
	}
	if smaller == 0 {
		return nil
	}
	if smaller == larger {
		if smallerHash != largerHash {
			return fmt.Errorf("%w: root mismatch at size %d: %x != %x", ErrInvalidConsistencyProof, smaller, smallerHash, largerHash)
		}
		return nil
	}
	for attempt := range 2 {
		var touched []upperTileKey
		consProof, err := f.consistencyProof(ctx, smaller, larger, largerHash, &touched)
		if err != nil {
			f.evictCachedTiles(touched)
			return err
		}
		vErr := proof.VerifyConsistency(rfc6962.DefaultHasher, smaller, larger, consProof, smallerHash[:], largerHash[:])
		if vErr == nil {
			return nil
		}
		f.evictCachedTiles(touched)
		if attempt == 0 && len(touched) > 0 {
			continue
		}
		return fmt.Errorf("%w (%d -> %d): %v", ErrInvalidConsistencyProof, smaller, larger, vErr)
	}
	return nil
}

func (f *TiledFetcher) consistencyProof(ctx context.Context, smaller, larger uint64, treeHash [sha256.Size]byte, touched *[]upperTileKey) ([][]byte, error) {
	if smaller > larger {
		return nil, fmt.Errorf("smaller tree size (%d) exceeds larger tree size (%d)", smaller, larger)
	}
	if smaller == 0 || smaller == larger {
		return nil, nil
	}
	readTile := f.fetcher.ReadTile
	var touchedMu sync.Mutex
	if treeHash != ([sha256.Size]byte{}) {
		readTile = func(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
			if touched != nil {
				touchedMu.Lock()
				*touched = append(*touched, upperTileKey{level: level, index: index, p: p})
				touchedMu.Unlock()
			}
			return f.readCachedTile(ctx, larger, treeHash, level, index, p)
		}
	}
	pb, err := tclient.NewProofBuilder(ctx, larger, readTile)
	if err != nil {
		return nil, fmt.Errorf("failed to create proof builder for consistency proof (%d -> %d): %w", smaller, larger, err)
	}
	return pb.ConsistencyProof(ctx, smaller, larger)
}

// CompactRangeAt constructs and verifies the RFC 6962 compact range hashes for [0, size)
// using only unpruned upper hash tiles (per c2sp.org/tlog-tiles pruning rules, every required
// tile has end_index > size). The resulting compact range root is verified against (treeSize, treeHash).
func (f *TiledFetcher) CompactRangeAt(ctx context.Context, size, treeSize uint64, treeHash [sha256.Size]byte) ([][sha256.Size]byte, error) {
	if size > treeSize {
		return nil, fmt.Errorf("compact range size (%d) exceeds tree size (%d)", size, treeSize)
	}
	if size == 0 {
		return nil, nil
	}
	if treeHash == ([sha256.Size]byte{}) {
		return nil, errors.New("cannot verify compact range against zero treeHash")
	}

	nodes := compact.RangeNodes(0, size, nil)

	hashes := make([][sha256.Size]byte, len(nodes))
	touched := make([]upperTileKey, 0, len(nodes))
	for i, id := range nodes {
		tileLevel, tileIdx, nodeLevel, nodeIdx := layout.NodeCoordsToTileAddress(uint64(id.Level), id.Index)
		span := uint64(1) << nodeLevel
		startOff := nodeIdx * span
		p := layout.PartialTileSize(tileLevel, tileIdx, treeSize)

		touched = append(touched, upperTileKey{level: tileLevel, index: tileIdx, p: p})
		tileData, err := f.readCachedTile(ctx, treeSize, treeHash, tileLevel, tileIdx, p)
		if err != nil {
			f.evictCachedTiles(touched)
			return nil, fmt.Errorf("failed to read tile (%d, %d, p=%d) for compact range node (%d, %d): %w", tileLevel, tileIdx, p, id.Level, id.Index, err)
		}
		needBytes := int(startOff+span) * sha256.Size
		if len(tileData) < needBytes {
			f.evictCachedTiles(touched)
			return nil, fmt.Errorf("tile (%d, %d, p=%d) too short: got %d bytes, need %d", tileLevel, tileIdx, p, len(tileData), needBytes)
		}

		subHash, err := foldTileSubtree(tileData[int(startOff)*sha256.Size : needBytes])
		if err != nil {
			return nil, err
		}
		hashes[i] = subHash
	}

	// Verify the reconstructed compact range root against the signed checkpoint (treeSize, treeHash).
	rf := compact.RangeFactory{Hash: rfc6962.DefaultHasher.HashChildren}
	rawHashes := make([][]byte, len(hashes))
	for i := range hashes {
		rawHashes[i] = hashes[i][:]
	}
	cr, err := rf.NewRange(0, size, rawHashes)
	if err != nil {
		return nil, fmt.Errorf("failed to construct compact range at size %d: %w", size, err)
	}
	crRoot, err := cr.GetRootHash(nil)
	if err != nil {
		return nil, fmt.Errorf("failed to compute compact range root at size %d: %w", size, err)
	}
	if size == treeSize {
		if !bytes.Equal(crRoot, treeHash[:]) {
			f.evictCachedTiles(touched)
			return nil, fmt.Errorf("compact range root %x != checkpoint root %x at size %d", crRoot, treeHash, size)
		}
		return hashes, nil
	}
	consProof, err := f.consistencyProof(ctx, size, treeSize, treeHash, &touched)
	if err != nil {
		f.evictCachedTiles(touched)
		return nil, fmt.Errorf("failed to fetch consistency proof (%d -> %d) for compact range seed: %w", size, treeSize, err)
	}
	if err := proof.VerifyConsistency(rfc6962.DefaultHasher, size, treeSize, consProof, crRoot, treeHash[:]); err != nil {
		f.evictCachedTiles(touched)
		return nil, fmt.Errorf("compact range seed (%d -> %d) failed consistency verification: %w", size, treeSize, err)
	}
	return hashes, nil
}

// foldTileSubtree folds a power-of-two slice of 32-byte RFC 6962 hashes into a single subtree root.
func foldTileSubtree(tileSlice []byte) ([sha256.Size]byte, error) {
	n := len(tileSlice) / sha256.Size
	if n == 0 || (n&(n-1)) != 0 {
		return [sha256.Size]byte{}, fmt.Errorf("invalid subtree hash count %d", n)
	}
	if n == 1 {
		var out [sha256.Size]byte
		copy(out[:], tileSlice[:sha256.Size])
		return out, nil
	}
	layer := make([][sha256.Size]byte, n)
	for i := range n {
		copy(layer[i][:], tileSlice[i*sha256.Size:(i+1)*sha256.Size])
	}
	for len(layer) > 1 {
		next := make([][sha256.Size]byte, len(layer)/2)
		for i := range next {
			h := rfc6962.DefaultHasher.HashChildren(layer[2*i][:], layer[2*i+1][:])
			copy(next[i][:], h)
		}
		layer = next
	}
	return layer[0], nil
}

func hashStandardLeaves(entries [][]byte) [][sha256.Size]byte {
	hashes := make([][sha256.Size]byte, len(entries))
	h := sha256.New()
	for i, leaf := range entries {
		h.Reset()
		h.Write(rfc6962LeafPrefix[:])
		h.Write(leaf)
		h.Sum(hashes[i][:0])
	}
	return hashes
}

func hashStaticCTLeaves(entries [][]byte) ([][sha256.Size]byte, error) {
	hashes := make([][sha256.Size]byte, len(entries))
	h := sha256.New()
	for i, raw := range entries {
		leaf, rem, err := sunlight.ReadTileLeaf(raw)
		if err != nil {
			return nil, fmt.Errorf("failed to parse cached static-ct leaf %d: %w", i, err)
		}
		if len(rem) != 0 {
			return nil, fmt.Errorf("cached static-ct leaf %d has %d trailing bytes", i, len(rem))
		}
		h.Reset()
		h.Write(rfc6962LeafPrefix[:])
		h.Write(leaf.MerkleTreeLeaf())
		h.Sum(hashes[i][:0])
	}
	return hashes, nil
}

func (f *TiledFetcher) readLevel0Tile(ctx context.Context, bIdx uint64, p uint8) ([]byte, func(), error) {
	var tileData []byte
	var tileRelease func()
	if pr, ok := f.fetcher.(pooledReader); ok {
		tData, tPBuf, err := pr.ReadTilePooled(ctx, 0, bIdx, p)
		if err != nil {
			return nil, nil, err
		}
		tileData = tData
		tileRelease = tPBuf.Release
	} else {
		tData, err := f.fetcher.ReadTile(ctx, 0, bIdx, p)
		if err != nil {
			return nil, nil, err
		}
		tileData = tData
	}
	if p != 0 && len(tileData) > int(p)*32 {
		tileData = tileData[:int(p)*32]
	}
	return tileData, tileRelease, nil
}

func (f *TiledFetcher) fetchStaticCTBundle(ctx context.Context, bIdx, treeSize uint64, treeHash [32]byte, skipTileAuth bool) (*LeafBundle, error) {
	p := layout.PartialTileSize(0, bIdx, treeSize)
	dataTile, dataPBuf, err := f.readStaticCTDataTilePooled(ctx, bIdx, p)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch data tile %d: %w", bIdx, err)
	}

	if skipTileAuth {
		lb, err := parseStaticCTBundleUnverified(dataTile, bIdx, p, treeSize)
		if err != nil {
			if dataPBuf != nil {
				dataPBuf.Release()
			}
			return nil, err
		}
		lb.pooledBuf = dataPBuf
		lb.unauthenticated = true
		return lb, nil
	}

	tileData, tileRelease, err := f.readLevel0Tile(ctx, bIdx, p)
	if err != nil {
		if dataPBuf != nil {
			dataPBuf.Release()
		}
		return nil, fmt.Errorf("failed to fetch tree tile %d: %w", bIdx, err)
	}
	if tileRelease != nil {
		defer tileRelease()
	}

	lb, err := parseAndVerifyStaticCTBundle(dataTile, tileData, bIdx, p)
	if err != nil {
		if dataPBuf != nil {
			dataPBuf.Release()
		}
		return nil, err
	}
	if err := f.verifyTileAgainstTreeRoot(ctx, bIdx, lb.StartLeafIdx, len(lb.Leaves), tileData, treeSize, treeHash); err != nil {
		if dataPBuf != nil {
			dataPBuf.Release()
		}
		return nil, fmt.Errorf("failed to authenticate static-ct tree tile %d against checkpoint root: %w", bIdx, err)
	}
	lb.pooledBuf = dataPBuf
	return lb, nil
}

func parseStaticCTBundleUnverified(dataTile []byte, bIdx uint64, p uint8, treeSize uint64) (*LeafBundle, error) {
	const maxWidth = int(layout.EntryBundleWidth)
	wantEntries := int(p)
	if wantEntries == 0 && treeSize > 0 {
		wantEntries = maxWidth
	}
	capHint := wantEntries
	if capHint == 0 {
		capHint = maxWidth
	}

	rest := dataTile
	leaves := make([][]byte, 0, capHint)
	leafHashes := make([][sha256.Size]byte, 0, capHint)
	h := sha256.New()
	idx := 0
	for len(rest) > 0 {
		if p != 0 && idx == int(p) {
			break
		}
		if idx == maxWidth {
			return nil, fmt.Errorf("static-ct bundle %d has trailing data beyond %d entries", bIdx, maxWidth)
		}
		leaf, remaining, err := sunlight.ReadTileLeaf(rest)
		if err != nil {
			return nil, fmt.Errorf("failed to parse static-ct leaf %d in bundle %d: %w", idx, bIdx, err)
		}
		rawLeaf := rest[:len(rest)-len(remaining)]
		var hh [sha256.Size]byte
		h.Reset()
		h.Write(rfc6962LeafPrefix[:])
		h.Write(leaf.MerkleTreeLeaf())
		h.Sum(hh[:0])
		leaves = append(leaves, rawLeaf)
		leafHashes = append(leafHashes, hh)
		rest = remaining
		idx++
	}
	if wantEntries > 0 && len(leaves) != wantEntries {
		return nil, fmt.Errorf("static-ct bundle %d has %d entries, want %d", bIdx, len(leaves), wantEntries)
	}
	if len(leaves) == 0 {
		return nil, fmt.Errorf("static-ct bundle %d is empty", bIdx)
	}
	return &LeafBundle{
		BundleIdx:    bIdx,
		StartLeafIdx: bIdx * uint64(layout.EntryBundleWidth),
		Leaves:       leaves,
		LeafHashes:   leafHashes,
	}, nil
}

func staticCTDataPath(bIdx uint64, p uint8) string {
	return "tile/data/" + strings.TrimPrefix(layout.TilePath(0, bIdx, p), "tile/0/")
}

func (f *TiledFetcher) readStaticCTDataTilePooled(ctx context.Context, bIdx uint64, p uint8) ([]byte, *pooledBuffer, error) {
	if f.baseURL == nil {
		return nil, nil, errors.New("cannot read static-ct data tile without baseURL")
	}
	relPath := staticCTDataPath(bIdx, p)
	if f.baseURL.Scheme == "file" {
		data, pBuf, err := readPooledFile(filepath.Join(f.baseURL.Path, relPath), globalBufferPool)
		if err != nil && p != 0 && errors.Is(err, os.ErrNotExist) {
			data, pBuf, err = readPooledFile(filepath.Join(f.baseURL.Path, staticCTDataPath(bIdx, 0)), globalBufferPool)
		}
		return data, pBuf, err
	}

	client := f.httpClient
	if client == nil {
		client = http.DefaultClient
	}
	data, found, err := readBundleResource(ctx, client, f.baseURL, relPath)
	if err != nil {
		return nil, nil, err
	}
	if found {
		return data, nil, nil
	}
	if p != 0 {
		fullData, fullFound, fullErr := readBundleResource(ctx, client, f.baseURL, staticCTDataPath(bIdx, 0))
		if fullErr != nil {
			return nil, nil, fullErr
		}
		if fullFound {
			return fullData, nil, nil
		}
	}
	return nil, nil, fmt.Errorf("static-ct data tile %s not found", relPath)
}

func parseAndVerifyStaticCTBundle(dataTile, treeTile []byte, bIdx uint64, p uint8) (*LeafBundle, error) {
	rest := dataTile
	capHint := len(treeTile) / sha256.Size
	leaves := make([][]byte, 0, capHint)
	leafHashes := make([][sha256.Size]byte, 0, capHint)
	h := sha256.New()
	idx := 0
	for len(rest) > 0 {
		if p != 0 && idx == int(p) {
			break
		}
		leaf, remaining, err := sunlight.ReadTileLeaf(rest)
		if err != nil {
			return nil, fmt.Errorf("failed to parse static-ct leaf %d in bundle %d: %w", idx, bIdx, err)
		}
		if len(treeTile) < (idx+1)*32 {
			return nil, fmt.Errorf("%w: static-ct tree tile length %d mismatch: too short for leaf %d in bundle %d", ErrBundleAuthFailed, len(treeTile), idx, bIdx)
		}
		rawLeaf := rest[:len(rest)-len(remaining)]
		var hh [sha256.Size]byte
		h.Reset()
		h.Write(rfc6962LeafPrefix[:])
		h.Write(leaf.MerkleTreeLeaf())
		h.Sum(hh[:0])
		expected := treeTile[idx*32 : (idx+1)*32]
		if !bytes.Equal(hh[:], expected) {
			return nil, fmt.Errorf("%w: leaf %d in bundle %d hash mismatch against tree tile", ErrBundleAuthFailed, idx, bIdx)
		}
		leaves = append(leaves, rawLeaf)
		leafHashes = append(leafHashes, hh)
		rest = remaining
		idx++
	}
	expectedTileLen := len(leaves) * 32
	if len(treeTile) != expectedTileLen {
		return nil, fmt.Errorf("%w: static-ct tree tile length %d mismatch with leaf count %d in bundle %d (expected %d bytes)", ErrBundleAuthFailed, len(treeTile), len(leaves), bIdx, expectedTileLen)
	}
	return &LeafBundle{
		BundleIdx:    bIdx,
		StartLeafIdx: bIdx * uint64(layout.EntryBundleWidth),
		Leaves:       leaves,
		LeafHashes:   leafHashes,
	}, nil
}

var rfc6962LeafPrefix = [1]byte{0x00}

func verifyBundleWithTile(bundle *api.EntryBundle, tileData []byte, startLeafIdx uint64) error {
	expectedTileLen := len(bundle.Entries) * 32
	if len(tileData) != expectedTileLen {
		return fmt.Errorf("%w: tile data length %d mismatch with entry count %d (expected %d bytes)", ErrBundleAuthFailed, len(tileData), len(bundle.Entries), expectedTileLen)
	}
	// Performance: instantiate a single SHA-256 hasher per bundle and reuse across leaves via Reset()
	// to avoid allocating a new hash.Hash and digest object per leaf (drops 256 allocs to 1 per bundle).
	h := sha256.New()
	var leafHash [sha256.Size]byte
	for j, leaf := range bundle.Entries {
		h.Reset()
		h.Write(rfc6962LeafPrefix[:])
		h.Write(leaf)
		h.Sum(leafHash[:0])
		expectedHash := tileData[j*32 : (j+1)*32]
		if !bytes.Equal(leafHash[:], expectedHash) {
			return fmt.Errorf("%w: leaf %d hash mismatch: got %x, want %x", ErrBundleAuthFailed, startLeafIdx+uint64(j), leafHash[:], expectedHash)
		}
	}
	return nil
}
