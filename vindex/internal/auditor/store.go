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
	"math"
	"math/bits"
	"runtime"
	"slices"
	"sort"

	"github.com/cockroachdb/pebble"
	"github.com/cockroachdb/pebble/bloom"
	"github.com/cockroachdb/pebble/vfs"
	"github.com/transparency-dev/incubator/vindex/internal/wire"
	"golang.org/x/sync/errgroup"
)

const (
	prefixKeyByte    byte = 'k' // 'k' || canonicalKey -> keyRecord
	prefixBucketByte byte = 'b' // 'b' || depth(2B) || prefixBytes -> bucketRecord
	prefixMetaByte   byte = 'm' // 'm' || metaName -> raw bytes

	defaultMaxBucketKeys  = 512
	defaultAuditorCacheMB = 64
	defaultHotKeyCacheCap = 131072
)

// valueLogCR is a per-key RFC 6962 compact range over Input Log entry indices.
type valueLogCR struct {
	hasLast bool
	lastIdx uint64
	count   uint64
	hashes  [][sha256.Size]byte
}

func (c *valueLogCR) clone() *valueLogCR {
	if c == nil {
		return &valueLogCR{}
	}
	return &valueLogCR{
		hasLast: c.hasLast,
		lastIdx: c.lastIdx,
		count:   c.count,
		hashes:  slices.Clone(c.hashes),
	}
}

func (c *valueLogCR) appendIndex(idx uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], idx)
	h := wire.LeafHash(b[:])
	trailingOnes := bits.TrailingZeros64(^c.count)
	for range trailingOnes {
		last := len(c.hashes) - 1
		h = wire.InteriorHash(c.hashes[last], h)
		c.hashes = c.hashes[:last]
	}
	c.hashes = append(c.hashes, h)
	c.count++
	c.hasLast = true
	c.lastIdx = idx
}

func (c *valueLogCR) valueRoot() [sha256.Size]byte {
	if c == nil || c.count == 0 || len(c.hashes) == 0 {
		return wire.EmptyRoot()
	}
	ln := len(c.hashes)
	mth := c.hashes[ln-1]
	for i := ln - 2; i >= 0; i-- {
		mth = wire.InteriorHash(c.hashes[i], mth)
	}
	return wire.ValueLogRoot(c.count, mth)
}

// Key record wire format:
//
//	[0:8]   lastIdx     (uint64 BE)
//	[8:16]  count       (uint64 BE)
//	[16:48] mptLeafHash (32 bytes)
//	[48:]   hashes      (32 * popcount(count) bytes)
func marshalKeyRecord(cr *valueLogCR, leafHash [sha256.Size]byte) []byte {
	buf := make([]byte, 48+len(cr.hashes)*sha256.Size)
	binary.BigEndian.PutUint64(buf[0:8], cr.lastIdx)
	binary.BigEndian.PutUint64(buf[8:16], cr.count)
	copy(buf[16:48], leafHash[:])
	off := 48
	for _, h := range cr.hashes {
		copy(buf[off:off+sha256.Size], h[:])
		off += sha256.Size
	}
	return buf
}

func unmarshalKeyRecord(b []byte) (*valueLogCR, [sha256.Size]byte, error) {
	if len(b) < 48 {
		return nil, [sha256.Size]byte{}, fmt.Errorf("key record too short: %d bytes", len(b))
	}
	lastIdx := binary.BigEndian.Uint64(b[0:8])
	count := binary.BigEndian.Uint64(b[8:16])
	var leafHash [sha256.Size]byte
	copy(leafHash[:], b[16:48])
	wantHashes := bits.OnesCount64(count)
	wantLen := 48 + wantHashes*sha256.Size
	if len(b) != wantLen {
		return nil, [sha256.Size]byte{}, fmt.Errorf("key record length %d != expected %d for count=%d", len(b), wantLen, count)
	}
	hashes := make([][sha256.Size]byte, wantHashes)
	off := 48
	for i := range wantHashes {
		copy(hashes[i][:], b[off:off+sha256.Size])
		off += sha256.Size
	}
	return &valueLogCR{
		hasLast: count > 0,
		lastIdx: lastIdx,
		count:   count,
		hashes:  hashes,
	}, leafHash, nil
}

// trieNode is a node in the in-memory adaptive bit-prefix top-of-tree.
// Leaf nodes correspond to disjoint Pebble byte ranges; internal nodes hold
// left (bit=0) and right (bit=1) children at bit position depth.
type trieNode struct {
	prefix bitPrefix
	isLeaf bool
	empty  bool
	count  uint32
	hash   [sha256.Size]byte
	parent *trieNode
	left   *trieNode
	right  *trieNode
}

func (n *trieNode) recomputeFromChildren() {
	if n.isLeaf {
		return
	}
	lEmpty := n.left == nil || n.left.empty
	rEmpty := n.right == nil || n.right.empty
	switch {
	case lEmpty && rEmpty:
		n.empty = true
		n.hash = emptyMPTHash
	case lEmpty:
		n.empty = false
		n.hash = n.right.hash
	case rEmpty:
		n.empty = false
		n.hash = n.left.hash
	default:
		n.empty = false
		n.hash = mptInnerHash(int(n.prefix.depth), n.left.hash, n.right.hash)
	}
}

func encodeBucketKey(p bitPrefix) []byte {
	k := make([]byte, 1+2+len(p.bytes))
	k[0] = prefixBucketByte
	binary.BigEndian.PutUint16(k[1:3], p.depth)
	copy(k[3:], p.bytes)
	return k
}

func decodeBucketKey(k []byte) (bitPrefix, error) {
	if len(k) < 3 || k[0] != prefixBucketByte {
		return bitPrefix{}, fmt.Errorf("invalid bucket key length %d", len(k))
	}
	depth := binary.BigEndian.Uint16(k[1:3])
	if depth > 8192 {
		return bitPrefix{}, fmt.Errorf("bucket key depth %d exceeds maximum 8192", depth)
	}
	wantBytes := int((depth + 7) / 8)
	if len(k) != 3+wantBytes {
		return bitPrefix{}, fmt.Errorf("bucket key length %d != expected %d for depth %d", len(k), 3+wantBytes, depth)
	}
	if r := depth & 7; r != 0 {
		if k[len(k)-1]&byte((1<<(8-r))-1) != 0 {
			return bitPrefix{}, fmt.Errorf("bucket key has non-zero trailing bits at depth %d", depth)
		}
	}
	return bitPrefix{
		depth: depth,
		bytes: bytes.Clone(k[3:]),
	}, nil
}

func marshalBucketVal(empty bool, count uint32, hash [sha256.Size]byte) []byte {
	var buf [37]byte
	if empty {
		buf[0] = 1
	}
	binary.BigEndian.PutUint32(buf[1:5], count)
	copy(buf[5:37], hash[:])
	return buf[:]
}

func unmarshalBucketVal(b []byte) (empty bool, count uint32, hash [sha256.Size]byte, err error) {
	if len(b) != 37 {
		return false, 0, [sha256.Size]byte{}, fmt.Errorf("bucket value length %d != 37", len(b))
	}
	empty = b[0] != 0
	count = binary.BigEndian.Uint32(b[1:5])
	copy(hash[:], b[5:37])
	return empty, count, hash, nil
}

func metaKey(k []byte) []byte {
	out := make([]byte, 1+len(k))
	out[0] = prefixMetaByte
	copy(out[1:], k)
	return out
}

func dataKey(canonicalKey string) []byte {
	out := make([]byte, 1+len(canonicalKey))
	out[0] = prefixKeyByte
	copy(out[1:], canonicalKey)
	return out
}

// auditorStore is a unified single-Pebble storage engine holding raw-key Value Log
// compact ranges ('k'), adaptive bit-prefix top-of-tree bucket descriptors ('b'),
// and auditor watermarks ('m').
type auditorStore struct {
	db            *pebble.DB
	cache         *pebble.Cache
	maxBucketKeys int
	onProgress    func()
	root          *trieNode

	// Two-generational hot-key cache for Value Log compact ranges.
	hotCur  map[string]*valueLogCR
	hotPrev map[string]*valueLogCR
	hotCap  int
}

type auditorStoreOptions struct {
	CacheSizeMB   int
	MaxOpenFiles  int
	MaxBucketKeys int
}

var auditorComparer = func() *pebble.Comparer {
	c := *pebble.DefaultComparer
	c.Name = "vindex.auditor_fullkey_comparer"
	c.Split = func(key []byte) int {
		return len(key)
	}
	return &c
}()

func openAuditorStore(dir string, opts auditorStoreOptions) (*auditorStore, error) {
	cacheMB := opts.CacheSizeMB
	if cacheMB <= 0 {
		cacheMB = defaultAuditorCacheMB
	}
	maxBucket := opts.MaxBucketKeys
	if maxBucket <= 0 {
		maxBucket = defaultMaxBucketKeys
	}
	cacheBytes := min(int64(cacheMB), math.MaxInt64>>20) << 20
	allocatedCache := pebble.NewCache(cacheBytes)
	bf := bloom.FilterPolicy(10)
	pOpts := &pebble.Options{
		Comparer:                    auditorComparer,
		Cache:                       allocatedCache,
		Filters:                     map[string]pebble.FilterPolicy{bf.Name(): bf},
		MemTableSize:                64 << 20,
		MemTableStopWritesThreshold: 6,
		L0CompactionThreshold:       8,
		L0StopWritesThreshold:       32,
		MaxConcurrentCompactions:    func() int { return 8 },
		MaxOpenFiles:                max(0, opts.MaxOpenFiles),
		Levels:                      make([]pebble.LevelOptions, 7),
	}
	for i := range pOpts.Levels {
		pOpts.Levels[i].FilterPolicy = bf
		pOpts.Levels[i].Compression = pebble.SnappyCompression
		if i >= 2 {
			pOpts.Levels[i].TargetFileSize = int64((8 << 20) * (1 << min(i-2, 3)))
		}
	}
	openDir := dir
	if openDir == "" || openDir == ":memory:" {
		pOpts.FS = vfs.NewMem()
		openDir = ""
	}
	pDB, err := pebble.Open(openDir, pOpts)
	if err != nil {
		allocatedCache.Unref()
		return nil, err
	}

	s := &auditorStore{
		db:            pDB,
		cache:         allocatedCache,
		maxBucketKeys: maxBucket,
		hotCur:        make(map[string]*valueLogCR, 1024),
		hotCap:        defaultHotKeyCacheCap,
	}
	if err := s.loadTopTree(); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("failed to load top-of-tree buckets: %w", err)
	}
	return s, nil
}

func (s *auditorStore) Close() error {
	var err error
	if s.db != nil {
		err = s.db.Close()
		s.db = nil
	}
	if s.cache != nil {
		s.cache.Unref()
		s.cache = nil
	}
	return err
}

func (s *auditorStore) Sync() error {
	return s.db.LogData(nil, pebble.Sync)
}

func (s *auditorStore) Root() [sha256.Size]byte {
	if s.root == nil || s.root.empty {
		return emptyMPTHash
	}
	return s.root.hash
}

func (s *auditorStore) GetMetadata(key []byte) ([]byte, error) {
	val, closer, err := s.db.Get(metaKey(key))
	if err != nil {
		if errors.Is(err, pebble.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = closer.Close() }()
	return bytes.Clone(val), nil
}

func (s *auditorStore) SetMetadata(key, val []byte) error {
	return s.db.Set(metaKey(key), val, pebble.Sync)
}

func (s *auditorStore) GetUint64(key []byte) (uint64, error) {
	raw, err := s.GetMetadata(key)
	if err != nil || len(raw) == 0 {
		return 0, err
	}
	if len(raw) != 8 {
		return 0, fmt.Errorf("corrupt uint64 metadata %q: len %d", key, len(raw))
	}
	return binary.BigEndian.Uint64(raw), nil
}

func (s *auditorStore) SetUint64(key []byte, v uint64) error {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	return s.SetMetadata(key, buf[:])
}

func (s *auditorStore) lookupHot(key string) (*valueLogCR, bool) {
	if cr, ok := s.hotCur[key]; ok {
		return cr, true
	}
	if s.hotPrev != nil {
		if cr, ok := s.hotPrev[key]; ok {
			return cr, true
		}
	}
	return nil, false
}

func (s *auditorStore) promoteHot(entries map[string]*valueLogCR) {
	if len(entries) == 0 || s.hotCap <= 0 {
		return
	}
	if len(s.hotCur)+len(entries) > s.hotCap {
		if len(entries) >= s.hotCap {
			// Incoming batch fills hotCur completely; drop hotPrev so no overwritten key
			// outside the retained subset can survive as a stale copy in hotPrev.
			s.hotPrev = nil
		} else {
			s.hotPrev = s.hotCur
		}
		s.hotCur = make(map[string]*valueLogCR, min(s.hotCap, max(1024, len(entries))))
	}
	for k, cr := range entries {
		if len(s.hotCur) < s.hotCap {
			s.hotCur[k] = cr
		} else if s.hotPrev != nil {
			delete(s.hotPrev, k)
		} else {
			break
		}
	}
}

func (s *auditorStore) clearHot() {
	s.hotCur = make(map[string]*valueLogCR, 1024)
	s.hotPrev = nil
}

func (s *auditorStore) loadKeyCR(key string) (*valueLogCR, error) {
	if cr, ok := s.lookupHot(key); ok {
		return cr.clone(), nil
	}
	val, closer, err := s.db.Get(dataKey(key))
	if err != nil {
		if errors.Is(err, pebble.ErrNotFound) {
			return &valueLogCR{}, nil
		}
		return nil, err
	}
	defer func() { _ = closer.Close() }()
	cr, _, err := unmarshalKeyRecord(val)
	if err != nil {
		return nil, err
	}
	return cr, nil
}

// loadTopTree reconstructs the in-memory adaptive binary trie from persisted 'b' records.
func (s *auditorStore) loadTopTree() error {
	iter, err := s.db.NewIter(&pebble.IterOptions{
		LowerBound: []byte{prefixBucketByte},
		UpperBound: []byte{prefixBucketByte + 1},
	})
	if err != nil {
		return err
	}
	defer func() { _ = iter.Close() }()

	type loadedBucket struct {
		prefix bitPrefix
		empty  bool
		count  uint32
		hash   [sha256.Size]byte
	}
	var buckets []loadedBucket
	for iter.First(); iter.Valid(); iter.Next() {
		p, err := decodeBucketKey(iter.Key())
		if err != nil {
			return err
		}
		empty, count, hash, err := unmarshalBucketVal(iter.Value())
		if err != nil {
			return err
		}
		buckets = append(buckets, loadedBucket{
			prefix: p,
			empty:  empty,
			count:  count,
			hash:   hash,
		})
	}
	if err := iter.Error(); err != nil {
		return err
	}

	if len(buckets) == 0 {
		s.root = &trieNode{
			prefix: bitPrefix{depth: 0},
			isLeaf: true,
			empty:  true,
			hash:   emptyMPTHash,
		}
		return nil
	}

	root := &trieNode{prefix: bitPrefix{depth: 0}}
	for _, b := range buckets {
		if b.prefix.depth == 0 {
			if root.isLeaf || root.left != nil || root.right != nil {
				return fmt.Errorf("corrupt top-of-tree: overlapping bucket at depth 0")
			}
			root.prefix = b.prefix
			root.isLeaf = true
			root.empty = b.empty
			root.count = b.count
			root.hash = b.hash
			continue
		}
		cur := root
		for d := uint16(0); d < b.prefix.depth; d++ {
			if cur.isLeaf {
				return fmt.Errorf("corrupt top-of-tree: bucket at depth %d descends through leaf at depth %d", b.prefix.depth, d)
			}
			bit := (b.prefix.bytes[d>>3] >> uint(7-(d&7))) & 1
			var next *trieNode
			if bit == 0 {
				if cur.left == nil {
					cur.left = &trieNode{prefix: bitPrefix{depth: d + 1}, parent: cur}
				}
				next = cur.left
			} else {
				if cur.right == nil {
					cur.right = &trieNode{prefix: bitPrefix{depth: d + 1}, parent: cur}
				}
				next = cur.right
			}
			cur = next
		}
		if cur.isLeaf || cur.left != nil || cur.right != nil {
			return fmt.Errorf("corrupt top-of-tree: overlapping bucket at depth %d", b.prefix.depth)
		}
		cur.prefix = b.prefix
		cur.isLeaf = true
		cur.empty = b.empty
		cur.count = b.count
		cur.hash = b.hash
	}
	fillMissingLeaves(root, bitPrefix{depth: 0})
	recomputeAll(root)
	s.root = root
	return nil
}

func fillMissingLeaves(n *trieNode, p bitPrefix) {
	if n == nil || n.isLeaf {
		return
	}
	if n.left == nil {
		n.left = &trieNode{
			prefix: p.child(0),
			isLeaf: true,
			empty:  true,
			hash:   emptyMPTHash,
			parent: n,
		}
	} else {
		fillMissingLeaves(n.left, p.child(0))
	}
	if n.right == nil {
		n.right = &trieNode{
			prefix: p.child(1),
			isLeaf: true,
			empty:  true,
			hash:   emptyMPTHash,
			parent: n,
		}
	} else {
		fillMissingLeaves(n.right, p.child(1))
	}
}

func recomputeAll(n *trieNode) {
	if n == nil || n.isLeaf {
		return
	}
	recomputeAll(n.left)
	recomputeAll(n.right)
	n.recomputeFromChildren()
}

func (s *auditorStore) findBucket(key []byte) *trieNode {
	cur := s.root
	for !cur.isLeaf {
		if bitAt(key, int(cur.prefix.depth)) == 0 {
			cur = cur.left
		} else {
			cur = cur.right
		}
	}
	return cur
}

// bucketResult holds the candidate replacement for a touched leaf bucket (either an
// updated single leaf or a split subtree of new leaves).
type bucketResult struct {
	target    *trieNode
	replaced  *trieNode // detached subtree replacing target if committed
	newLeaves []*trieNode
}

type stagedAuditCommit struct {
	store         *auditorStore
	batch         *pebble.Batch
	candidateRoot [sha256.Size]byte
	bucketResults []bucketResult
	stagedHotKeys map[string]*valueLogCR
	closed        bool
}

func (c *stagedAuditCommit) Close() error {
	if c == nil || c.closed {
		return nil
	}
	c.closed = true
	if c.batch != nil {
		return c.batch.Close()
	}
	return nil
}

func (c *stagedAuditCommit) SetMeta(key, val []byte) error {
	return c.batch.Set(metaKey(key), val, nil)
}

func (c *stagedAuditCommit) SetMetaUint64(key []byte, v uint64) error {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	return c.SetMeta(key, buf[:])
}

// Commit atomically applies staged key mutations, updated bucket descriptors, and metadata
// to Pebble, then promotes the in-memory top-of-tree and hot-key cache.
func (c *stagedAuditCommit) Commit(sync bool) error {
	// Stage updated bucket descriptors into the same atomic Pebble batch.
	// Empty sibling buckets are omitted from Pebble and reconstructed as empty leaves on load.
	for _, br := range c.bucketResults {
		if len(br.newLeaves) > 1 && !br.target.empty {
			if err := c.batch.Delete(encodeBucketKey(br.target.prefix), nil); err != nil {
				return err
			}
		}
		for _, lf := range br.newLeaves {
			if lf.empty {
				continue
			}
			if err := c.batch.Set(encodeBucketKey(lf.prefix), marshalBucketVal(lf.empty, lf.count, lf.hash), nil); err != nil {
				return err
			}
		}
	}
	wo := pebble.NoSync
	if sync {
		wo = pebble.Sync
	}
	if err := c.batch.Commit(wo); err != nil {
		return err
	}
	_ = c.Close()

	// Promote in-memory top-of-tree now that Pebble commit succeeded.
	for _, br := range c.bucketResults {
		parent := br.target.parent
		br.replaced.parent = parent
		if parent == nil {
			c.store.root = br.replaced
		} else if parent.left == br.target {
			parent.left = br.replaced
		} else {
			parent.right = br.replaced
		}
		for cur := parent; cur != nil; cur = cur.parent {
			cur.recomputeFromChildren()
		}
	}
	c.store.promoteHot(c.stagedHotKeys)
	return nil
}

type keyLeafPair struct {
	key      []byte
	leafHash [sha256.Size]byte
}

// buildSubtreeFromItems builds a leaf (or recursively split binary subtree when
// len(items) > maxBucketKeys) from sorted (key, mptLeafHash) pairs matching prefix p.
func buildSubtreeFromItems(p bitPrefix, items []keyLeafPair, maxBucketKeys int) (*trieNode, []*trieNode) {
	if len(items) == 0 {
		lf := &trieNode{
			prefix: p,
			isLeaf: true,
			empty:  true,
			count:  0,
			hash:   emptyMPTHash,
		}
		return lf, []*trieNode{lf}
	}
	if len(items) <= maxBucketKeys || p.depth >= 8192 {
		var st treeHashStack
		for _, it := range items {
			st.pushOwned(it.key, it.leafHash)
		}
		h, _ := st.finish()
		lf := &trieNode{
			prefix: p,
			isLeaf: true,
			empty:  false,
			count:  uint32(len(items)),
			hash:   h,
		}
		return lf, []*trieNode{lf}
	}

	// Partition sorted items by bit at p.depth (0-bit items precede 1-bit items).
	splitIdx := sort.Search(len(items), func(i int) bool {
		return bitAt(items[i].key, int(p.depth)) != 0
	})
	leftNode, leftLeaves := buildSubtreeFromItems(p.child(0), items[:splitIdx], maxBucketKeys)
	rightNode, rightLeaves := buildSubtreeFromItems(p.child(1), items[splitIdx:], maxBucketKeys)
	internal := &trieNode{
		prefix: bitPrefix{depth: p.depth},
		isLeaf: false,
		left:   leftNode,
		right:  rightNode,
	}
	leftNode.parent = internal
	rightNode.parent = internal
	internal.recomputeFromChildren()
	return internal, append(leftLeaves, rightLeaves...)
}

func applyKeyIndices(cr *valueLogCR, rawIdxs []uint64, targetSize uint64, sortBuf []uint64) ([]uint64, bool) {
	sortBuf = append(sortBuf[:0], rawIdxs...)
	if len(sortBuf) > 1 {
		slices.Sort(sortBuf)
		sortBuf = slices.Compact(sortBuf)
	}
	modified := false
	for _, idx := range sortBuf {
		if targetSize > 0 && idx >= targetSize {
			continue
		}
		if cr.hasLast && idx <= cr.lastIdx {
			continue
		}
		cr.appendIndex(idx)
		modified = true
	}
	return sortBuf, modified
}

// StageAndPredict stages modified canonical keys into a Pebble IndexedBatch, scans only
// the touched buckets via the indexed batch iterator, and computes the exact candidate
// mpt_root without mutating committed Pebble state or the live in-memory top-of-tree.
func (s *auditorStore) StageAndPredict(ctx context.Context, keyIndices map[string][]uint64, targetSize uint64) (*stagedAuditCommit, error) {
	batch := s.db.NewIndexedBatch()
	stagedHot := make(map[string]*valueLogCR, len(keyIndices))
	touched := make(map[*trieNode]struct{})

	var sortBuf []uint64
	for k, idxs := range keyIndices {
		if ctx.Err() != nil {
			_ = batch.Close()
			return nil, ctx.Err()
		}
		if len(idxs) == 0 {
			continue
		}
		if err := wire.ValidateCanonicalKeyString(k); err != nil {
			_ = batch.Close()
			return nil, err
		}
		cr, err := s.loadKeyCR(k)
		if err != nil {
			_ = batch.Close()
			return nil, err
		}
		var modified bool
		sortBuf, modified = applyKeyIndices(cr, idxs, targetSize, sortBuf)
		if !modified {
			continue
		}
		vr := cr.valueRoot()
		lh := mptLeafHash([]byte(k), vr)
		if err := batch.Set(dataKey(k), marshalKeyRecord(cr, lh), nil); err != nil {
			_ = batch.Close()
			return nil, err
		}
		stagedHot[k] = cr
		touched[s.findBucket([]byte(k))] = struct{}{}
	}

	if len(touched) == 0 {
		return &stagedAuditCommit{
			store:         s,
			batch:         batch,
			candidateRoot: s.Root(),
			stagedHotKeys: stagedHot,
		}, nil
	}

	// Scan each touched bucket against the IndexedBatch (merging staged writes with committed DB).
	results := make([]bucketResult, 0, len(touched))
	overrides := make(map[*trieNode]struct {
		empty bool
		hash  [sha256.Size]byte
	}, len(touched))

	for bNode := range touched {
		if ctx.Err() != nil {
			_ = batch.Close()
			return nil, ctx.Err()
		}
		lower, upper := bNode.prefix.pebbleBounds(prefixKeyByte)
		iter, err := batch.NewIter(&pebble.IterOptions{
			LowerBound: lower,
			UpperBound: upper,
		})
		if err != nil {
			_ = batch.Close()
			return nil, err
		}
		var items []keyLeafPair
		for iter.First(); iter.Valid(); iter.Next() {
			kBytes := iter.Key()[1:] // strip prefixKeyByte
			val := iter.Value()
			if len(val) < 48 {
				_ = iter.Close()
				_ = batch.Close()
				return nil, fmt.Errorf("corrupt key record for %q: len %d", kBytes, len(val))
			}
			var lh [sha256.Size]byte
			copy(lh[:], val[16:48])
			items = append(items, keyLeafPair{
				key:      bytes.Clone(kBytes),
				leafHash: lh,
			})
		}
		iterErr := iter.Error()
		_ = iter.Close()
		if iterErr != nil {
			_ = batch.Close()
			return nil, iterErr
		}

		replaced, newLeaves := buildSubtreeFromItems(bNode.prefix, items, s.maxBucketKeys)
		results = append(results, bucketResult{
			target:    bNode,
			replaced:  replaced,
			newLeaves: newLeaves,
		})
		overrides[bNode] = struct {
			empty bool
			hash  [sha256.Size]byte
		}{empty: replaced.empty, hash: replaced.hash}
	}

	// Compute candidate global root bottom-up without mutating s.root.
	candidateRoot := predictRootWithOverrides(s.root, overrides)
	return &stagedAuditCommit{
		store:         s,
		batch:         batch,
		candidateRoot: candidateRoot,
		bucketResults: results,
		stagedHotKeys: stagedHot,
	}, nil
}

func predictRootWithOverrides(root *trieNode, overrides map[*trieNode]struct {
	empty bool
	hash  [sha256.Size]byte
}) [sha256.Size]byte {
	// Mark ancestors of all overridden nodes so we only recurse down dirty paths.
	dirty := make(map[*trieNode]struct{}, len(overrides)*16)
	for n := range overrides {
		for cur := n; cur != nil; cur = cur.parent {
			dirty[cur] = struct{}{}
		}
	}
	var eval func(n *trieNode) (bool, [sha256.Size]byte)
	eval = func(n *trieNode) (bool, [sha256.Size]byte) {
		if n == nil {
			return true, emptyMPTHash
		}
		if ov, ok := overrides[n]; ok {
			return ov.empty, ov.hash
		}
		if _, isDirty := dirty[n]; !isDirty {
			return n.empty, n.hash
		}
		lEmpty, lHash := eval(n.left)
		rEmpty, rHash := eval(n.right)
		switch {
		case lEmpty && rEmpty:
			return true, emptyMPTHash
		case lEmpty:
			return false, rHash
		case rEmpty:
			return false, lHash
		default:
			return false, mptInnerHash(int(n.prefix.depth), lHash, rHash)
		}
	}
	empty, h := eval(root)
	if empty {
		return emptyMPTHash
	}
	return h
}

// IngestKeysBulk writes a batch of mapped keys directly to Pebble ('k' || canonicalKey)
// without touching the MPT. Used during Phase 1 of Genesis Backfill.
// Keys are sorted and range-partitioned into disjoint contiguous key slices across
// workers so each worker reuses a single Pebble iterator over disjoint SSTables
// without tableCache or block-cache contention across cores.
func (s *auditorStore) IngestKeysBulk(ctx context.Context, keyIndices map[string][]uint64, targetSize uint64, kvSize uint64, kvSizeMetaKey []byte, extraMeta map[string][]byte) error {
	commitMetaOnly := func() error {
		b := s.db.NewBatch()
		defer func() { _ = b.Close() }()
		var szBuf [8]byte
		binary.BigEndian.PutUint64(szBuf[:], kvSize)
		if err := b.Set(metaKey(kvSizeMetaKey), szBuf[:], nil); err != nil {
			return err
		}
		for k, v := range extraMeta {
			if err := b.Set(metaKey([]byte(k)), v, nil); err != nil {
				return err
			}
		}
		return b.Commit(pebble.NoSync)
	}
	if len(keyIndices) == 0 {
		return commitMetaOnly()
	}

	sortedKeys := make([]string, 0, len(keyIndices))
	for k, idxs := range keyIndices {
		if len(idxs) > 0 {
			sortedKeys = append(sortedKeys, k)
		}
	}
	if len(sortedKeys) == 0 {
		return commitMetaOnly()
	}
	slices.Sort(sortedKeys)

	numWorkers := min(16, max(1, runtime.GOMAXPROCS(0)/2))
	if numWorkers > len(sortedKeys) {
		numWorkers = len(sortedKeys)
	}

	type bulkWrite struct {
		key string
		val []byte
		cr  *valueLogCR
	}

	workerWrites := make([][]bulkWrite, numWorkers)
	chunkSize := (len(sortedKeys) + numWorkers - 1) / numWorkers
	g, gCtx := errgroup.WithContext(ctx)
	for w := range numWorkers {
		start := w * chunkSize
		if start >= len(sortedKeys) {
			continue
		}
		end := min(start+chunkSize, len(sortedKeys))
		partKeys := sortedKeys[start:end]
		g.Go(func() error {
			iter, err := s.db.NewIter(&pebble.IterOptions{
				LowerBound:   dataKey(partKeys[0]),
				UpperBound:   append(dataKey(partKeys[len(partKeys)-1]), 0x00),
				UseL6Filters: true,
			})
			if err != nil {
				return err
			}
			defer func() { _ = iter.Close() }()

			writes := make([]bulkWrite, 0, len(partKeys))
			var sortBuf []uint64
			var keyBuf []byte
			for _, k := range partKeys {
				if gCtx.Err() != nil {
					return gCtx.Err()
				}
				if err := wire.ValidateCanonicalKeyString(k); err != nil {
					return err
				}

				var cr *valueLogCR
				if hot, ok := s.lookupHot(k); ok {
					cr = hot.clone()
				} else {
					keyBuf = append(keyBuf[:0], prefixKeyByte)
					keyBuf = append(keyBuf, k...)
					if iter.SeekPrefixGE(keyBuf) && bytes.Equal(iter.Key(), keyBuf) {
						loaded, _, err := unmarshalKeyRecord(iter.Value())
						if err != nil {
							return err
						}
						cr = loaded
					} else {
						if err := iter.Error(); err != nil {
							return err
						}
						cr = &valueLogCR{}
					}
				}

				var modified bool
				sortBuf, modified = applyKeyIndices(cr, keyIndices[k], targetSize, sortBuf)
				if !modified {
					continue
				}
				vr := cr.valueRoot()
				lh := mptLeafHash([]byte(k), vr)
				writes = append(writes, bulkWrite{
					key: k,
					val: marshalKeyRecord(cr, lh),
					cr:  cr,
				})
			}
			workerWrites[w] = writes
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}

	b := s.db.NewBatch()
	defer func() { _ = b.Close() }()

	stagedHot := make(map[string]*valueLogCR, len(sortedKeys))
	var keyBuf []byte
	for _, writes := range workerWrites {
		for _, wr := range writes {
			keyBuf = append(keyBuf[:0], prefixKeyByte)
			keyBuf = append(keyBuf, wr.key...)
			if err := b.Set(keyBuf, wr.val, nil); err != nil {
				return err
			}
			stagedHot[wr.key] = wr.cr
		}
	}
	var szBuf [8]byte
	binary.BigEndian.PutUint64(szBuf[:], kvSize)
	if err := b.Set(metaKey(kvSizeMetaKey), szBuf[:], nil); err != nil {
		return err
	}
	for k, v := range extraMeta {
		if err := b.Set(metaKey([]byte(k)), v, nil); err != nil {
			return err
		}
	}
	if err := b.Commit(pebble.NoSync); err != nil {
		return err
	}
	s.promoteHot(stagedHot)
	return nil
}

// RebuildTopTreeFromDB scans all 'k' records in Pebble across a single consistent snapshot,
// constructing the adaptive bit-prefix top-of-tree and computing the exact mpt_root in
// O(workers * maxBucketKeys * depth) RAM. It partitions the keyspace into up to 64 balanced
// bit-prefix shards using Pebble's EstimateDiskUsage and splitBit (adapting to skewed key
// distributions such as reversed-DNS CT or SumDB) and processes shards concurrently with up to
// 16 workers via LPT work-stealing. Returns the candidate root hash, rebuilt root node,
// and non-empty leaf bucket descriptors ready for PersistRebuiltTopTree.
func (s *auditorStore) RebuildTopTreeFromDB(ctx context.Context) ([sha256.Size]byte, *trieNode, []*trieNode, error) {
	const maxRebuildWorkers = 16
	numWorkers := min(max(1, runtime.GOMAXPROCS(0)), maxRebuildWorkers)
	return s.rebuildTopTreeWithWorkers(ctx, numWorkers)
}

type rebuildShard struct {
	node     *trieNode // placeholder leaf in planning skeleton
	prefix   bitPrefix
	firstKey []byte // canonical key (without 'k' prefix)
	lastKey  []byte // canonical key (without 'k' prefix)
	estBytes uint64 // Pebble EstimateDiskUsage over [firstKey, lastKey]
}

func (s *auditorStore) rebuildTopTreeWithWorkers(ctx context.Context, numWorkers int) ([sha256.Size]byte, *trieNode, []*trieNode, error) {
	// Release Phase 1 hot-key cache before Phase 2 scanning to minimize peak RSS.
	s.clearHot()

	snap := s.db.NewSnapshot()
	defer func() { _ = snap.Close() }()

	if numWorkers <= 1 {
		newRoot, allLeaves, err := s.buildShardSubtree(ctx, snap, bitPrefix{depth: 0})
		if err != nil {
			return [sha256.Size]byte{}, nil, nil, err
		}
		if s.onProgress != nil {
			s.onProgress()
		}
		if newRoot.empty {
			return emptyMPTHash, newRoot, allLeaves, nil
		}
		return newRoot.hash, newRoot, allLeaves, nil
	}

	// Oversample shards 4x relative to workers (capped at 64) for dynamic work-stealing.
	targetShards := min(64, max(16, numWorkers*4))
	topRoot, shards, err := s.planRebuildShards(ctx, snap, targetShards)
	if err != nil {
		return [sha256.Size]byte{}, nil, nil, err
	}
	if len(shards) == 0 {
		return emptyMPTHash, topRoot, nil, nil
	}
	if len(shards) == 1 {
		newRoot, allLeaves, err := s.buildShardSubtree(ctx, snap, bitPrefix{depth: 0})
		if err != nil {
			return [sha256.Size]byte{}, nil, nil, err
		}
		if s.onProgress != nil {
			s.onProgress()
		}
		if newRoot.empty {
			return emptyMPTHash, newRoot, allLeaves, nil
		}
		return newRoot.hash, newRoot, allLeaves, nil
	}

	type shardResult struct {
		root   *trieNode
		leaves []*trieNode
	}
	results := make([]shardResult, len(shards))

	// Schedule largest shards first (LPT) so no straggler shard lands at the tail.
	jobOrder := make([]int, len(shards))
	for i := range shards {
		jobOrder[i] = i
	}
	slices.SortFunc(jobOrder, func(a, b int) int {
		if shards[a].estBytes != shards[b].estBytes {
			if shards[a].estBytes > shards[b].estBytes {
				return -1
			}
			return 1
		}
		return a - b
	})

	jobs := make(chan int, len(shards))
	for _, idx := range jobOrder {
		jobs <- idx
	}
	close(jobs)

	workers := min(numWorkers, len(shards))
	g, gCtx := errgroup.WithContext(ctx)
	for range workers {
		g.Go(func() error {
			for shardIdx := range jobs {
				if gCtx.Err() != nil {
					return gCtx.Err()
				}
				subRoot, subLeaves, err := s.buildShardSubtree(gCtx, snap, shards[shardIdx].prefix)
				if err != nil {
					return err
				}
				results[shardIdx] = shardResult{root: subRoot, leaves: subLeaves}
				if s.onProgress != nil {
					s.onProgress()
				}
			}
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return [sha256.Size]byte{}, nil, nil, err
	}

	// Stitch completed shard subtrees back into the planning skeleton and recompute only
	// skeleton internal nodes above the stitched roots (each shard subtree is already hashed).
	totalLeaves := 0
	isShardRoot := make(map[*trieNode]struct{}, len(shards))
	for i := range shards {
		subRoot := results[i].root
		totalLeaves += len(results[i].leaves)
		isShardRoot[subRoot] = struct{}{}

		shNode := shards[i].node
		parent := shNode.parent
		subRoot.parent = parent
		if parent == nil {
			topRoot = subRoot
		} else if parent.left == shNode {
			parent.left = subRoot
		} else {
			parent.right = subRoot
		}
	}

	var recomputeSkeleton func(n *trieNode)
	recomputeSkeleton = func(n *trieNode) {
		if n == nil || n.isLeaf {
			return
		}
		if _, stop := isShardRoot[n]; stop {
			return
		}
		recomputeSkeleton(n.left)
		recomputeSkeleton(n.right)
		n.recomputeFromChildren()
	}
	recomputeSkeleton(topRoot)

	allLeaves := make([]*trieNode, 0, totalLeaves)
	for i := range results {
		allLeaves = append(allLeaves, results[i].leaves...)
	}
	if topRoot.empty {
		return emptyMPTHash, topRoot, allLeaves, nil
	}
	return topRoot.hash, topRoot, allLeaves, nil
}

// planRebuildShards builds a lightweight top-of-tree skeleton partitioning all 'k' records
// in snap into up to targetShards non-empty, lexicographically ordered bit-prefix shards.
// It greedily splits the shard with the largest Pebble EstimateDiskUsage (tie-breaking on
// shallowest prefix depth so memtable-only DBs and single-block ranges split evenly).
func (s *auditorStore) planRebuildShards(ctx context.Context, snap *pebble.Snapshot, targetShards int) (*trieNode, []rebuildShard, error) {
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	planIter, err := snap.NewIter(&pebble.IterOptions{
		LowerBound: []byte{prefixKeyByte},
		UpperBound: []byte{prefixKeyByte + 1},
	})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = planIter.Close() }()

	if !planIter.First() {
		if err := planIter.Error(); err != nil {
			return nil, nil, err
		}
		emptyRoot := &trieNode{prefix: bitPrefix{depth: 0}, isLeaf: true, empty: true, hash: emptyMPTHash}
		return emptyRoot, nil, nil
	}
	firstKey := bytes.Clone(planIter.Key()[1:])
	if !planIter.Last() {
		if err := planIter.Error(); err != nil {
			return nil, nil, err
		}
		return nil, nil, errors.New("internal error: planRebuildShards Last() failed after First()")
	}
	lastKey := bytes.Clone(planIter.Key()[1:])

	topRoot := &trieNode{prefix: bitPrefix{depth: 0}, isLeaf: true}
	estimateRange := func(first, last []byte) (uint64, error) {
		if bytes.Equal(first, last) {
			return 0, nil
		}
		start := make([]byte, 1+len(first))
		start[0] = prefixKeyByte
		copy(start[1:], first)
		end := make([]byte, 1+len(last))
		end[0] = prefixKeyByte
		copy(end[1:], last)
		return s.db.EstimateDiskUsage(start, end)
	}
	est0, err := estimateRange(firstKey, lastKey)
	if err != nil {
		return nil, nil, err
	}

	shards := []rebuildShard{{
		node:     topRoot,
		prefix:   topRoot.prefix,
		firstKey: firstKey,
		lastKey:  lastKey,
		estBytes: est0,
	}}

	for len(shards) < targetShards {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}

		// Pick the splittable shard with largest estimated disk usage, tie-breaking by shallowest depth.
		bestIdx := -1
		for i := range shards {
			sh := &shards[i]
			if bytes.Equal(sh.firstKey, sh.lastKey) || sh.prefix.depth >= 8192 {
				continue
			}
			if bestIdx == -1 ||
				sh.estBytes > shards[bestIdx].estBytes ||
				(sh.estBytes == shards[bestIdx].estBytes && sh.prefix.depth < shards[bestIdx].prefix.depth) {
				bestIdx = i
			}
		}
		if bestIdx == -1 {
			break
		}

		sh := shards[bestIdx]
		b := splitBit(sh.firstKey, sh.lastKey)
		if b < int(sh.prefix.depth) || b >= 8192 {
			return nil, nil, fmt.Errorf("internal error: invalid splitBit %d for shard depth %d", b, sh.prefix.depth)
		}

		// Advance sh.node down shared prefix bits [sh.prefix.depth, b), placing empty leaves on unused siblings.
		curNode := sh.node
		curPrefix := sh.prefix
		for d := int(curPrefix.depth); d < b; d++ {
			bit := bitAt(sh.firstKey, d)
			emptySibling := &trieNode{
				prefix: curPrefix.child(1 - bit),
				isLeaf: true,
				empty:  true,
				hash:   emptyMPTHash,
				parent: curNode,
			}
			nextNode := &trieNode{
				prefix: curPrefix.child(bit),
				isLeaf: true,
				parent: curNode,
			}
			curNode.prefix = bitPrefix{depth: curPrefix.depth}
			curNode.isLeaf = false
			curNode.empty = false
			curNode.count = 0
			curNode.hash = [sha256.Size]byte{}
			if bit == 0 {
				curNode.left = nextNode
				curNode.right = emptySibling
			} else {
				curNode.left = emptySibling
				curNode.right = nextNode
			}
			curNode = nextNode
			curPrefix = nextNode.prefix
		}

		leftPrefix := curPrefix.child(0)
		rightPrefix := curPrefix.child(1)
		leftNode := &trieNode{
			prefix: leftPrefix,
			isLeaf: true,
			parent: curNode,
		}
		rightNode := &trieNode{
			prefix: rightPrefix,
			isLeaf: true,
			parent: curNode,
		}
		curNode.prefix = bitPrefix{depth: curPrefix.depth}
		curNode.isLeaf = false
		curNode.empty = false
		curNode.count = 0
		curNode.hash = [sha256.Size]byte{}
		curNode.left = leftNode
		curNode.right = rightNode

		_, leftUpper := leftPrefix.pebbleBounds(prefixKeyByte)
		rightLower, _ := rightPrefix.pebbleBounds(prefixKeyByte)

		if !planIter.SeekLT(leftUpper) {
			if err := planIter.Error(); err != nil {
				return nil, nil, err
			}
			return nil, nil, fmt.Errorf("internal error: empty left shard after split at bit %d", b)
		}
		leftLastKey := bytes.Clone(planIter.Key()[1:])
		if !leftPrefix.matches(leftLastKey) || bytes.Compare(leftLastKey, sh.firstKey) < 0 {
			return nil, nil, fmt.Errorf("internal error: left shard boundary key %q out of range at bit %d", leftLastKey, b)
		}

		if !planIter.SeekGE(rightLower) {
			if err := planIter.Error(); err != nil {
				return nil, nil, err
			}
			return nil, nil, fmt.Errorf("internal error: empty right shard after split at bit %d", b)
		}
		rightFirstKey := bytes.Clone(planIter.Key()[1:])
		if !rightPrefix.matches(rightFirstKey) || bytes.Compare(rightFirstKey, sh.lastKey) > 0 {
			return nil, nil, fmt.Errorf("internal error: right shard boundary key %q out of range at bit %d", rightFirstKey, b)
		}

		leftEst, err := estimateRange(sh.firstKey, leftLastKey)
		if err != nil {
			return nil, nil, err
		}
		rightEst, err := estimateRange(rightFirstKey, sh.lastKey)
		if err != nil {
			return nil, nil, err
		}

		leftShard := rebuildShard{
			node:     leftNode,
			prefix:   leftPrefix,
			firstKey: sh.firstKey,
			lastKey:  leftLastKey,
			estBytes: leftEst,
		}
		rightShard := rebuildShard{
			node:     rightNode,
			prefix:   rightPrefix,
			firstKey: rightFirstKey,
			lastKey:  sh.lastKey,
			estBytes: rightEst,
		}
		shards = slices.Replace(shards, bestIdx, bestIdx+1, leftShard, rightShard)
	}

	if err := planIter.Error(); err != nil {
		return nil, nil, err
	}
	return topRoot, shards, nil
}

// buildShardSubtree streams all 'k' records matching rootPrefix from snap, building the
// adaptive bit-prefix subtree rooted at rootPrefix and returning its root and non-empty leaves.
func (s *auditorStore) buildShardSubtree(ctx context.Context, snap *pebble.Snapshot, rootPrefix bitPrefix) (*trieNode, []*trieNode, error) {
	lower, upper := rootPrefix.pebbleBounds(prefixKeyByte)
	iter, err := snap.NewIter(&pebble.IterOptions{
		LowerBound: lower,
		UpperBound: upper,
	})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = iter.Close() }()

	// Single-item lookahead cursor over the sequential Pebble iterator.
	// Keys are copied into an append-only chunked arena to avoid one heap allocation per key.
	const keyArenaChunk = 16384
	var keyArena []byte
	cloneKey := func(src []byte) []byte {
		if len(src) == 0 {
			return nil
		}
		if len(src) > cap(keyArena)-len(keyArena) {
			keyArena = make([]byte, 0, max(keyArenaChunk, len(src)))
		}
		start := len(keyArena)
		keyArena = append(keyArena, src...)
		return keyArena[start : start+len(src) : start+len(src)]
	}

	hasCur := iter.First()
	var peekItem keyLeafPair
	hasPeek := false
	var scanned uint64
	nextItem := func() (keyLeafPair, bool, error) {
		if hasPeek {
			hasPeek = false
			return peekItem, true, nil
		}
		if !hasCur {
			return keyLeafPair{}, false, iter.Error()
		}
		scanned++
		if scanned&(1<<16-1) == 0 && s.onProgress != nil {
			s.onProgress()
		}
		kBytes := iter.Key()[1:]
		val := iter.Value()
		if len(val) < 48 {
			return keyLeafPair{}, false, fmt.Errorf("corrupt key record for %q: len %d", kBytes, len(val))
		}
		var lh [sha256.Size]byte
		copy(lh[:], val[16:48])
		it := keyLeafPair{key: cloneKey(kBytes), leafHash: lh}
		hasCur = iter.Next()
		return it, true, nil
	}

	var allLeaves []*trieNode
	var workerStack treeHashStack
	var build func(p bitPrefix, buffered []keyLeafPair) (*trieNode, error)
	build = func(p bitPrefix, buffered []keyLeafPair) (*trieNode, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		items := buffered
		overflow := len(items) > s.maxBucketKeys && p.depth < 8192
		if !overflow {
			for {
				it, ok, err := nextItem()
				if err != nil {
					return nil, err
				}
				if !ok {
					break
				}
				if !p.matches(it.key) {
					peekItem = it
					hasPeek = true
					break
				}
				if items == nil {
					items = make([]keyLeafPair, 0, min(s.maxBucketKeys+1, 4096))
				}
				items = append(items, it)
				if len(items) > s.maxBucketKeys && p.depth < 8192 {
					overflow = true
					break
				}
			}
		}
		if !overflow {
			if len(items) == 0 {
				return &trieNode{prefix: p, isLeaf: true, empty: true, hash: emptyMPTHash}, nil
			}
			workerStack.reset()
			for _, it := range items {
				workerStack.pushOwned(it.key, it.leafHash)
			}
			h, _ := workerStack.finish()
			workerStack.reset()
			lf := &trieNode{prefix: p, isLeaf: true, empty: false, count: uint32(len(items)), hash: h}
			allLeaves = append(allLeaves, lf)
			return lf, nil
		}

		// Overflow: partition buffered sorted items in O(log M) without pushing back to iterator.
		splitIdx := sort.Search(len(items), func(i int) bool {
			return bitAt(items[i].key, int(p.depth)) != 0
		})
		leftItems := items[:splitIdx]
		rightItems := items[splitIdx:]

		var leftNode, rightNode *trieNode
		if len(rightItems) > 0 {
			// Because keys are sorted and we already saw a 1-bit key at p.depth,
			// leftItems contains all keys matching p||0; finish left subtree purely in RAM.
			var leftLeaves []*trieNode
			leftNode, leftLeaves = buildSubtreeFromItems(p.child(0), leftItems, s.maxBucketKeys)
			for _, lf := range leftLeaves {
				if !lf.empty {
					allLeaves = append(allLeaves, lf)
				}
			}
			var rErr error
			rightNode, rErr = build(p.child(1), rightItems)
			if rErr != nil {
				return nil, rErr
			}
		} else {
			// All buffered items have bit 0 at p.depth; stream remaining p||0 then p||1.
			var lErr, rErr error
			leftNode, lErr = build(p.child(0), leftItems)
			if lErr != nil {
				return nil, lErr
			}
			rightNode, rErr = build(p.child(1), nil)
			if rErr != nil {
				return nil, rErr
			}
		}

		internal := &trieNode{
			prefix: bitPrefix{depth: p.depth},
			isLeaf: false,
			left:   leftNode,
			right:  rightNode,
		}
		leftNode.parent = internal
		rightNode.parent = internal
		internal.recomputeFromChildren()
		return internal, nil
	}

	newRoot, err := build(rootPrefix, nil)
	if err != nil {
		return nil, nil, err
	}
	if err := iter.Error(); err != nil {
		return nil, nil, err
	}
	if hasCur || hasPeek {
		return nil, nil, errors.New("internal error: RebuildTopTreeFromDB did not consume all keys")
	}
	return newRoot, allLeaves, nil
}

// PersistRebuiltTopTree replaces all persisted 'b' bucket descriptors with non-empty leaves in a
// single atomic Pebble batch alongside extraMeta (nil value deletes the metadata key), then installs newRoot in memory.
func (s *auditorStore) PersistRebuiltTopTree(newRoot *trieNode, leaves []*trieNode, extraMeta map[string][]byte) error {
	b := s.db.NewBatch()
	defer func() { _ = b.Close() }()

	if err := b.DeleteRange([]byte{prefixBucketByte}, []byte{prefixBucketByte + 1}, nil); err != nil {
		return err
	}
	for _, lf := range leaves {
		if lf.empty {
			continue
		}
		if err := b.Set(encodeBucketKey(lf.prefix), marshalBucketVal(lf.empty, lf.count, lf.hash), nil); err != nil {
			return err
		}
	}
	for k, v := range extraMeta {
		if v == nil {
			if err := b.Delete(metaKey([]byte(k)), nil); err != nil {
				return err
			}
			continue
		}
		if err := b.Set(metaKey([]byte(k)), v, nil); err != nil {
			return err
		}
	}
	if err := b.Commit(pebble.Sync); err != nil {
		return err
	}
	s.root = newRoot
	return nil
}
