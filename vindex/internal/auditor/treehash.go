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
	"crypto/sha256"
	"encoding/binary"
	"math/bits"
)

var emptyMPTHash = sha256.Sum256(nil)

// paddedByte returns byte i of padded(key) = key || 0x00 || 0xFF || 0xFF ...
func paddedByte(key []byte, i int) byte {
	if i < len(key) {
		return key[i]
	}
	if i == len(key) {
		return 0x00
	}
	return 0xFF
}

// bitAt returns bit b (0-indexed from MSB of byte 0) of padded(key).
func bitAt(key []byte, b int) byte {
	return (paddedByte(key, b>>3) >> uint(7-(b&7))) & 1
}

// splitBit returns the smallest bit position b (0 <= b <= 8191) at which padded(a) and padded(b) differ.
// Precondition: a != b and both are valid canonical keys (1..1024 bytes in 0x21..0x7E).
func splitBit(a, b []byte) int {
	minLen := min(len(a), len(b))
	for i := range minLen {
		if diff := a[i] ^ b[i]; diff != 0 {
			return (i << 3) + bits.LeadingZeros8(diff)
		}
	}
	// One key is a strict prefix of the other; at byte minLen, the shorter key has 0x00
	// and the longer key has a canonical byte in 0x21..0x7E.
	diff := paddedByte(a, minLen) ^ paddedByte(b, minLen)
	return (minLen << 3) + bits.LeadingZeros8(diff)
}

// mptLeafHash computes SHA-256(0x00 || uvarint(len(key)) || key || 0x20 || valueRoot)
// per c2sp.org/tlog-vindex.
func mptLeafHash(key []byte, valueRoot [sha256.Size]byte) [sha256.Size]byte {
	var lenBuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenBuf[:], uint64(len(key)))
	h := sha256.New()
	var prefix [1]byte
	prefix[0] = 0x00
	h.Write(prefix[:])
	h.Write(lenBuf[:n])
	h.Write(key)
	var valLen [1]byte
	valLen[0] = sha256.Size // 0x20
	h.Write(valLen[:])
	h.Write(valueRoot[:])
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// mptInnerHash computes SHA-256(0x01 || uvarint(splitBit) || left || right)
// per c2sp.org/tlog-vindex.
func mptInnerHash(b int, left, right [sha256.Size]byte) [sha256.Size]byte {
	var buf [1 + binary.MaxVarintLen64 + 2*sha256.Size]byte
	buf[0] = 0x01
	n := binary.PutUvarint(buf[1:], uint64(b))
	off := 1 + n
	copy(buf[off:off+sha256.Size], left[:])
	copy(buf[off+sha256.Size:off+2*sha256.Size], right[:])
	return sha256.Sum256(buf[:off+2*sha256.Size])
}

// treeHashFrame is one completed subtree on the streaming treehash stack.
type treeHashFrame struct {
	key  []byte // representative key (leftmost key in subtree)
	hash [sha256.Size]byte
}

// treeHashStack computes the exact c2sp.org/tlog-vindex MPT root hash over a
// lexicographically sorted stream of (key, mptLeafHash) pairs in O(log N) memory.
type treeHashStack struct {
	frames []treeHashFrame
}

// push adds the next leaf (key, leafHash) in strictly increasing lexicographical key order.
// The caller may reuse key's backing array after push returns (push clones key bytes).
func (s *treeHashStack) push(key []byte, leafHash [sha256.Size]byte) {
	s.pushOwned(bytes.Clone(key), leafHash)
}

// pushOwned adds the next leaf (key, leafHash) in strictly increasing lexicographical key order
// without cloning key. The caller must ensure key's backing bytes remain immutable until finish.
func (s *treeHashStack) pushOwned(key []byte, leafHash [sha256.Size]byte) {
	s.frames = append(s.frames, treeHashFrame{
		key:  key,
		hash: leafHash,
	})
	for len(s.frames) >= 3 {
		n := len(s.frames)
		bLeft := splitBit(s.frames[n-3].key, s.frames[n-2].key)
		bRight := splitBit(s.frames[n-2].key, s.frames[n-1].key)
		if bLeft <= bRight {
			break
		}
		merged := treeHashFrame{
			key:  s.frames[n-3].key,
			hash: mptInnerHash(bLeft, s.frames[n-3].hash, s.frames[n-2].hash),
		}
		s.frames[n-3] = merged
		s.frames[n-2] = s.frames[n-1]
		s.frames = s.frames[:n-1]
	}
}

func (s *treeHashStack) reset() {
	clear(s.frames[:cap(s.frames)])
	s.frames = s.frames[:0]
}

// finish folds remaining right-spine frames and returns the exact subtree root hash.
// Returns (emptyMPTHash, false) if no leaves were pushed.
func (s *treeHashStack) finish() ([sha256.Size]byte, bool) {
	if len(s.frames) == 0 {
		return emptyMPTHash, false
	}
	for len(s.frames) >= 2 {
		n := len(s.frames)
		b := splitBit(s.frames[n-2].key, s.frames[n-1].key)
		s.frames[n-2] = treeHashFrame{
			key:  s.frames[n-2].key,
			hash: mptInnerHash(b, s.frames[n-2].hash, s.frames[n-1].hash),
		}
		s.frames = s.frames[:n-1]
	}
	return s.frames[0].hash, true
}

// bitPrefix represents a binary bit-prefix of length depth bits, used to partition
// the MPT into disjoint, self-contained subtrees backed by contiguous Pebble byte ranges.
type bitPrefix struct {
	depth uint16 // number of valid bits (0..8192)
	bytes []byte // ceil(depth/8) bytes; unused trailing bits in last byte are 0
}

func (p bitPrefix) child(bit byte) bitPrefix {
	newDepth := p.depth + 1
	needBytes := int((newDepth + 7) / 8)
	b := make([]byte, needBytes)
	copy(b, p.bytes)
	if bit != 0 {
		b[p.depth>>3] |= 1 << uint(7-(p.depth&7))
	}
	return bitPrefix{depth: newDepth, bytes: b}
}

// matches reports whether padded(key) shares all p.depth leading bits with p.
func (p bitPrefix) matches(key []byte) bool {
	if p.depth == 0 {
		return true
	}
	q := int(p.depth >> 3)
	r := uint(p.depth & 7)
	if q <= len(key) {
		if !bytes.Equal(key[:q], p.bytes[:q]) {
			return false
		}
	} else {
		if !bytes.Equal(key, p.bytes[:len(key)]) {
			return false
		}
		if p.bytes[len(key)] != 0x00 {
			return false
		}
		for i := len(key) + 1; i < q; i++ {
			if p.bytes[i] != 0xFF {
				return false
			}
		}
	}
	if r == 0 {
		return true
	}
	mask := byte(0xFF << (8 - r))
	return (paddedByte(key, q) & mask) == (p.bytes[q] & mask)
}

// pebbleBounds returns the exact inclusive lower bound and exclusive upper bound
// in Pebble's keyspace ('k' || canonicalKey) for all canonical keys matching bitPrefix p.
func (p bitPrefix) pebbleBounds(keyPrefixByte byte) (lower, upper []byte) {
	q := int(p.depth >> 3)
	r := uint(p.depth & 7)

	var loByte byte
	var hiByte uint16
	if r == 0 {
		loByte = 0
		hiByte = 256
	} else {
		mask := byte(0xFF << (8 - r))
		loByte = p.bytes[q] & mask
		hiByte = uint16(loByte) + (1 << (8 - r))
	}

	if loByte == 0 {
		lower = make([]byte, 1+q)
		lower[0] = keyPrefixByte
		copy(lower[1:], p.bytes[:q])
	} else {
		lower = make([]byte, 1+q+1)
		lower[0] = keyPrefixByte
		copy(lower[1:1+q], p.bytes[:q])
		lower[1+q] = loByte
	}

	if hiByte < 256 {
		upper = make([]byte, 1+q+1)
		upper[0] = keyPrefixByte
		copy(upper[1:1+q], p.bytes[:q])
		upper[1+q] = byte(hiByte)
	} else {
		// Increment ('k' || p.bytes[:q]) as a big-endian byte string.
		upper = make([]byte, 1+q)
		upper[0] = keyPrefixByte
		copy(upper[1:], p.bytes[:q])
		for i := len(upper) - 1; i >= 0; i-- {
			if upper[i] < 0xFF {
				upper[i]++
				return lower, upper[:i+1]
			}
			upper[i] = 0
		}
	}
	return lower, upper
}
