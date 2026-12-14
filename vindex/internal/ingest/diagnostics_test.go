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
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/transparency-dev/incubator/vindex/internal/metrics"
	"github.com/transparency-dev/incubator/vindex/internal/wasmhost"
	"github.com/transparency-dev/incubator/vindex/internal/wasmhost/wasmhosttest"
)

func TestStderrLogLimiter(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	lim := stderrLogLimiter{
		burst:    3,
		interval: time.Second,
		now:      func() time.Time { return now },
	}

	// First 3 calls consume the burst with 0 suppressed.
	for i := range 3 {
		ok, sup := lim.allow()
		if !ok || sup != 0 {
			t.Fatalf("burst call %d = (%v, %d), want (true, 0)", i, ok, sup)
		}
	}

	// Next 2 calls at same timestamp are suppressed.
	for i := range 2 {
		ok, sup := lim.allow()
		if ok || sup != 0 {
			t.Fatalf("throttled call %d = (%v, %d), want (false, 0)", i, ok, sup)
		}
	}

	// Advance 1s -> 1 token refills and reports 2 suppressed.
	now = now.Add(time.Second)
	if ok, sup := lim.allow(); !ok || sup != 2 {
		t.Fatalf("refill call = (%v, %d), want (true, 2)", ok, sup)
	}
	if ok, sup := lim.allow(); ok || sup != 0 {
		t.Fatalf("post-refill throttled call = (%v, %d), want (false, 0)", ok, sup)
	}

	// Huge clock jump caps tokens at burst without integer overflow.
	now = now.Add(365 * 24 * time.Hour)
	if ok, sup := lim.allow(); !ok || sup != 1 {
		t.Fatalf("post-jump call 1 = (%v, %d), want (true, 1)", ok, sup)
	}
	for i := range 2 {
		if ok, sup := lim.allow(); !ok || sup != 0 {
			t.Fatalf("post-jump burst call %d = (%v, %d), want (true, 0)", i, ok, sup)
		}
	}
	if ok, _ := lim.allow(); ok {
		t.Fatal("expected burst exhausted after huge clock jump")
	}

	// Backward wall-clock jump must not stall future refills.
	now = now.Add(-10 * time.Second)
	if ok, sup := lim.allow(); ok || sup != 0 {
		t.Fatalf("backward clock call = (%v, %d), want (false, 0)", ok, sup)
	}
	now = now.Add(time.Second)
	if ok, sup := lim.allow(); !ok || sup != 2 {
		t.Fatalf("post-backward refill call = (%v, %d), want (true, 2)", ok, sup)
	}
}

func TestPipeline_LeavesWithoutKeysAndStderrDiagnostics(t *testing.T) {
	host := wasmhosttest.Host()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// 4 bundles of 4 leaves each (16 leaves total) with burst=2 so rate limiting triggers.
	leaves := [][]byte{
		// Bundle 0 (leaves [0, 4)): 1 quiet key, 1 whitespace-only (0 keys, no stderr),
		// 1 full-skip with stderr + control char, 1 partial-skip with stderr + emitted key.
		[]byte("key_0"),
		[]byte("   \n\t"),
		[]byte("\x04skipped bad\x1b[31m leaf"),
		[]byte("\x04dropped extra\x04key_3"),
		// Bundle 1 (leaves [4, 8)): 1 stderr skip + 3 normal keys.
		[]byte("\x04bundle1 skip"),
		[]byte("key_5"),
		[]byte("key_6"),
		[]byte("key_7"),
		// Bundle 2 (leaves [8, 12)): triggers rate limit (burst=2 already spent).
		[]byte("\x04bundle2 suppressed"),
		[]byte("key_9"),
		[]byte("key_10"),
		[]byte("key_11"),
		// Bundle 3 (leaves [12, 16)): also triggers rate limit + 1 empty leaf.
		[]byte("\x04bundle3 suppressed"),
		[]byte("   "),
		[]byte("key_14"),
		[]byte("key_15"),
	}

	fetcher := &mockTileFetcher{leaves: leaves, origin: "diag-log", bundleSize: 4}
	pipeline := NewPipeline(fetcher, nil, host, 1)
	pipeline.bundleSize = 4

	var logMu sync.Mutex
	var logs []string
	fixedNow := time.Unix(1_700_000_000, 0)
	pipeline.stderrLimiter = stderrLogLimiter{
		burst:    2,
		interval: time.Hour,
		now:      func() time.Time { return fixedNow },
	}
	pipeline.stderrLogf = func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		logs = append(logs, fmt.Sprintf(format, args...))
	}

	beforeZeroKey := testutil.ToFloat64(metrics.LeavesWithoutKeysTotal)
	beforeStderrBundles := testutil.ToFloat64(metrics.MapStderrBundlesTotal)

	batchChan, errChan := pipeline.StreamBatches(ctx, 0, uint64(len(leaves)))
	gotKeys := make(map[string][]uint64)
	for batch := range batchChan {
		for k, idxs := range batch.KeyIndices {
			gotKeys[k] = append(gotKeys[k], idxs...)
		}
	}
	if err := <-errChan; err != nil {
		t.Fatalf("StreamBatches failed: %v", err)
	}

	// Expected zero-key leaves: indices 1 (whitespace), 2 (full skip), 4 (full skip),
	// 8 (full skip), 12 (full skip), 13 (whitespace) = 6 leaves.
	if delta := testutil.ToFloat64(metrics.LeavesWithoutKeysTotal) - beforeZeroKey; delta != 6 {
		t.Fatalf("LeavesWithoutKeysTotal delta = %v, want 6", delta)
	}
	// All 4 bundles produced stderr output.
	if delta := testutil.ToFloat64(metrics.MapStderrBundlesTotal) - beforeStderrBundles; delta != 4 {
		t.Fatalf("MapStderrBundlesTotal delta = %v, want 4", delta)
	}
	// Partial-skip leaf 3 still indexed its kept key.
	if idxs := gotKeys["key_3"]; len(idxs) != 1 || idxs[0] != 3 {
		t.Fatalf("key_3 indices = %v, want [3]", idxs)
	}

	logMu.Lock()
	defer logMu.Unlock()
	if len(logs) != 2 {
		t.Fatalf("emitted stderr logs = %d, want 2 (burst=2, 2 suppressed):\n%s", len(logs), strings.Join(logs, "\n"))
	}
	if !strings.Contains(logs[0], "bundle 0 (leaves [0, 4); leaf[i] is relative to 0)") || !strings.Contains(logs[0], `leaf[2]: skipped bad\x1b[31m leaf`) || !strings.Contains(logs[0], `leaf[3]: dropped extra`) {
		t.Fatalf("unexpected bundle 0 stderr log: %s", logs[0])
	}
	if !strings.Contains(logs[1], "bundle 1 (leaves [4, 8); leaf[i] is relative to 4)") || !strings.Contains(logs[1], "leaf[0]: bundle1 skip") {
		t.Fatalf("unexpected bundle 1 stderr log: %s", logs[1])
	}

	// Verify suppressed count is reported once rate limiter refills.
	fixedNow = fixedNow.Add(2 * time.Hour)
	if ok, suppressed := pipeline.stderrLimiter.allow(); !ok || suppressed != 2 {
		t.Fatalf("post-refill allow() = (%v, %d), want (true, 2)", ok, suppressed)
	}
}

func TestPipeline_TrapSurfacesGuestStderrInBundleMapError(t *testing.T) {
	host := wasmhosttest.Host()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	leaves := [][]byte{
		[]byte("ok_leaf"),
		[]byte("\x00panic_leaf"),
	}
	fetcher := &mockTileFetcher{leaves: leaves, origin: "trap-log", bundleSize: 4}
	pipeline := NewPipeline(fetcher, nil, host, 1)
	pipeline.bundleSize = 4

	beforeStderrBundles := testutil.ToFloat64(metrics.MapStderrBundlesTotal)

	batchChan, errChan := pipeline.StreamBatches(ctx, 0, uint64(len(leaves)))
	for range batchChan {
	}
	err := <-errChan
	if err == nil {
		t.Fatal("expected BundleMapError on guest panic, got nil")
	}
	var bme *BundleMapError
	if !errors.As(err, &bme) {
		t.Fatalf("expected *BundleMapError, got %T: %v", err, err)
	}
	if !errors.Is(err, wasmhost.ErrWasmHalt) {
		t.Fatalf("expected ErrWasmHalt, got: %v", err)
	}
	if !strings.Contains(err.Error(), "bundle 0 (leaves [0, 2))") {
		t.Fatalf("expected leaf range in BundleMapError, got: %v", err)
	}
	if !strings.Contains(err.Error(), "injected trap: NUL byte in leaf") {
		t.Fatalf("expected guest panic stderr in BundleMapError, got: %v", err)
	}
	if delta := testutil.ToFloat64(metrics.MapStderrBundlesTotal) - beforeStderrBundles; delta != 1 {
		t.Fatalf("MapStderrBundlesTotal delta = %v, want 1", delta)
	}
}

func TestPipeline_MidBundleSliceLogsRelativeOffsetBase(t *testing.T) {
	host := wasmhosttest.Host()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Single 4-leaf bundle, sliced starting at fromLeafIdx=2 -> leaves [2, 4).
	leaves := [][]byte{
		[]byte("ignored_0"),
		[]byte("ignored_1"),
		[]byte("kept_2"),
		[]byte("\x04mid-bundle skip"),
	}
	fetcher := &mockTileFetcher{leaves: leaves, origin: "slice-log", bundleSize: 4}
	pipeline := NewPipeline(fetcher, nil, host, 1)
	pipeline.bundleSize = 4

	var logs []string
	pipeline.stderrLogf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}

	batchChan, errChan := pipeline.StreamBatches(ctx, 2, 4)
	for range batchChan {
	}
	if err := <-errChan; err != nil {
		t.Fatalf("StreamBatches failed: %v", err)
	}
	if len(logs) != 1 {
		t.Fatalf("got %d logs, want 1: %v", len(logs), logs)
	}
	// Global leaf 3 is index 1 within sub-slice [2, 4), so log explicitly states relative base 2.
	if !strings.Contains(logs[0], "bundle 0 (leaves [2, 4); leaf[i] is relative to 2)") || !strings.Contains(logs[0], "leaf[1]: mid-bundle skip") {
		t.Fatalf("unexpected mid-bundle stderr log: %s", logs[0])
	}
}

type unauthMockTileFetcher struct {
	*mockTileFetcher
}

func (f *unauthMockTileFetcher) FetchTiles(ctx context.Context, startIdx, count uint64) ([]*LeafBundle, error) {
	bundles, err := f.mockTileFetcher.FetchTiles(ctx, startIdx, count)
	if err != nil {
		return nil, err
	}
	for _, b := range bundles {
		b.unauthenticated = true
	}
	return bundles, nil
}

func TestPipeline_UnauthenticatedBundleTaggedAndWarningCapped(t *testing.T) {
	host := wasmhosttest.Host()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// 8 KiB stderr flood on an unauthenticated bundle (skipTileAuth compact-range scan).
	leaves := [][]byte{[]byte("\x05")}
	fetcher := &unauthMockTileFetcher{
		mockTileFetcher: &mockTileFetcher{leaves: leaves, origin: "unauth-log", bundleSize: 4},
	}
	pipeline := NewPipeline(fetcher, nil, host, 1)
	pipeline.bundleSize = 4

	var logs []string
	pipeline.stderrLogf = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}

	batchChan, errChan := pipeline.StreamBatches(ctx, 0, 1)
	for range batchChan {
	}
	if err := <-errChan; err != nil {
		t.Fatalf("StreamBatches failed: %v", err)
	}
	if len(logs) != 1 {
		t.Fatalf("got %d logs, want 1: %v", len(logs), logs)
	}
	if !strings.Contains(logs[0], "unauthenticated=true") {
		t.Fatalf("expected unauthenticated=true tag in warning log, got: %s", logs[0])
	}
	if !strings.Contains(logs[0], "[truncated]") || len(logs[0]) > maxWarningStderrBytes+256 {
		t.Fatalf("expected capped truncated warning log (len=%d), got: %s", len(logs[0]), logs[0])
	}
}
