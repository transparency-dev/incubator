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

//go:build !wasm

package sdk

import (
	"bytes"
	"strings"
	"sync"
	"testing"
)

func TestLog_OffsetsNormalizationCapAndConcurrency(t *testing.T) {
	if got := activeLeafOffset.Load(); got != 0 {
		t.Fatalf("activeLeafOffset outside executeBundle = %d, want 0", got)
	}

	var buf bytes.Buffer
	stderrMu.Lock()
	origWriter := stderrWriter
	stderrWriter = &buf
	stderrMu.Unlock()
	defer func() {
		stderrMu.Lock()
		stderrWriter = origWriter
		stderrMu.Unlock()
	}()

	// Outside executeBundle: no prefix, empty/CRLF-only skipped, embedded CR/LF normalized.
	Log("outside bundle")
	Log("")
	Log("\r\n")
	Log("line1\r\nline2\n")
	if got, want := buf.String(), "outside bundle\nline1  line2\n"; got != want {
		t.Fatalf("outside-bundle Log output = %q, want %q", got, want)
	}

	// Concurrent calls outside executeBundle neither race nor trip the per-bundle cap.
	buf.Reset()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range maxBundleLogs {
				Log("concurrent native")
			}
		}()
	}
	wg.Wait()
	if got := strings.Count(buf.String(), "concurrent native\n"); got != 8*maxBundleLogs {
		t.Fatalf("concurrent outside-bundle Log lines = %d, want %d", got, 8*maxBundleLogs)
	}

	buf.Reset()
	RegisterEmit(func(leaf []byte, emit func(key []byte)) {
		switch string(leaf) {
		case "skip":
			Log("skipped malformed\nentry")
			return
		case "trailing_nl":
			Log("dropped extra key\r\n")
		case "long":
			Log(strings.Repeat("a", maxLogLineBytes*2))
		}
		emit(leaf)
	})

	leaves := [][]byte{[]byte("ok"), []byte("skip"), []byte("trailing_nl"), []byte("long")}
	packedInput := packBundleInput(leaves)
	ptr := inputBuffer()
	copy(getInputSlice(ptr, uint32(len(packedInput))), packedInput)

	outPtr, outLen := executeBundle(ptr, uint32(len(packedInput)))
	if outPtr == 0 || outLen == 0 {
		t.Fatalf("executeBundle failed: (%d, %d)", outPtr, outLen)
	}
	if got := activeLeafOffset.Load(); got != 0 {
		t.Fatalf("activeLeafOffset after executeBundle = %d, want 0", got)
	}

	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d log lines, want 3:\n%s", len(lines), buf.String())
	}
	if lines[0] != "leaf[1]: skipped malformed entry" {
		t.Fatalf("line 0 = %q, want %q", lines[0], "leaf[1]: skipped malformed entry")
	}
	if lines[1] != "leaf[2]: dropped extra key" {
		t.Fatalf("line 1 = %q, want %q", lines[1], "leaf[2]: dropped extra key")
	}
	if len(lines[2])+1 != maxLogLineBytes || !strings.HasPrefix(lines[2], "leaf[3]: aaaa") || !strings.HasSuffix(lines[2], "...") {
		t.Fatalf("oversized line 2 invalid (len=%d): %q", len(lines[2])+1, lines[2])
	}

	// Per-bundle FFI cap: emit maxBundleLogs lines + 1 suppression notice, drop the rest,
	// and reset cleanly on the next bundle.
	buf.Reset()
	RegisterEmit(func(_ []byte, _ func(key []byte)) {
		for range maxBundleLogs + 20 {
			Log("noisy")
		}
	})
	packedOne := packBundleInput([][]byte{[]byte("x")})
	copy(getInputSlice(ptr, uint32(len(packedOne))), packedOne)
	if outPtr, outLen := executeBundle(ptr, uint32(len(packedOne))); outPtr == 0 || outLen == 0 {
		t.Fatalf("executeBundle(cap) failed: (%d, %d)", outPtr, outLen)
	}
	capLines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(capLines) != maxBundleLogs+1 {
		t.Fatalf("cap test emitted %d lines, want %d", len(capLines), maxBundleLogs+1)
	}
	if !strings.Contains(capLines[maxBundleLogs], "cap reached") {
		t.Fatalf("final cap line = %q, want cap reached notice", capLines[maxBundleLogs])
	}

	// Next bundle must reset the cap.
	buf.Reset()
	RegisterEmit(func(_ []byte, _ func(key []byte)) {
		Log("fresh bundle")
	})
	if outPtr, outLen := executeBundle(ptr, uint32(len(packedOne))); outPtr == 0 || outLen == 0 {
		t.Fatalf("executeBundle(reset) failed: (%d, %d)", outPtr, outLen)
	}
	if got := buf.String(); got != "leaf[0]: fresh bundle\n" {
		t.Fatalf("post-cap bundle log = %q, want %q", got, "leaf[0]: fresh bundle\n")
	}

	// Panic inside callback must still reset activeLeafOffset to 0.
	RegisterEmit(func(_ []byte, _ func(key []byte)) {
		panic("boom")
	})
	func() {
		defer func() { _ = recover() }()
		executeBundle(ptr, uint32(len(packedOne)))
	}()
	if got := activeLeafOffset.Load(); got != 0 {
		t.Fatalf("activeLeafOffset after panic = %d, want 0", got)
	}
}
