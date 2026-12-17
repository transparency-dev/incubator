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

package vindex_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	mathrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/incubator/vindex"
	"github.com/transparency-dev/incubator/vindex/client"
	"github.com/transparency-dev/incubator/vindex/internal/wasmhost/wasmhosttest"
	"github.com/transparency-dev/incubator/vindex/internal/wasmhost/wasmtest"
	"github.com/transparency-dev/incubator/vindex/internal/wire"
	"github.com/transparency-dev/tessera"
	"github.com/transparency-dev/tessera/storage/posix"
	"golang.org/x/mod/sumdb/note"
)

var isRaceDarwin = sync.OnceValue(func() bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-race" && s.Value == "true" {
			return true
		}
	}
	return false
})

// testMPTDir returns ":memory:" under the race detector on macOS because each disk-backed
// torchwood/mpt open reserves a 16 TiB virtual address span via mmap, which collides with
// ThreadSanitizer's fixed Go heap arena on darwin/arm64 ("too many address space collisions
// for -race mode"). Disk-backed MPT runs on macOS without -race and on Linux with -race.
func testMPTDir(rootDir, sub string) string {
	if isRaceDarwin() {
		return ":memory:"
	}
	return filepath.Join(rootDir, sub)
}

func deterministicRand(label string) *mathrand.ChaCha8 {
	return mathrand.NewChaCha8(sha256.Sum256([]byte(label)))
}

func newBaseEngineSetup(t *testing.T) (vindex.StorageConfig, note.Signer) {
	t.Helper()
	rootDir := t.TempDir()
	outSKey, _, err := note.GenerateKey(deterministicRand(t.Name()+"/base-outlog"), "test.outputlog")
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	outSigner, err := note.NewSigner(outSKey)
	if err != nil {
		t.Fatalf("note.NewSigner failed: %v", err)
	}
	return vindex.StorageConfig{
		DBPath:       filepath.Join(rootDir, "db"),
		MPTDir:       testMPTDir(rootDir, "mpt"),
		TileCacheDir: filepath.Join(rootDir, "cache"),
		OutputLogDir: filepath.Join(rootDir, "outlog"),
	}, outSigner
}

func newPOSIXInputLog(t *testing.T, ctx context.Context, dir string, signer note.Signer) func(payloads ...[]byte) []uint64 {
	t.Helper()
	appCtx, appCancel := context.WithCancel(context.Background())
	drv, err := posix.New(appCtx, posix.Config{Path: dir})
	if err != nil {
		appCancel()
		t.Fatalf("posix.New(%q) failed: %v", dir, err)
	}
	appender, shutdown, reader, err := tessera.NewAppender(appCtx, drv, tessera.NewAppendOptions().
		WithCheckpointSigner(signer).
		WithBatching(64, time.Millisecond).
		WithCheckpointInterval(100*time.Millisecond))
	if err != nil {
		appCancel()
		t.Fatalf("tessera.NewAppender failed: %v", err)
	}
	t.Cleanup(func() {
		sCtx, sCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer sCancel()
		_ = shutdown(sCtx)
		appCancel()
	})

	awaiter := tessera.NewPublicationAwaiter(appCtx, reader.ReadCheckpoint, 5*time.Millisecond)
	return func(payloads ...[]byte) []uint64 {
		t.Helper()
		futs := make([]tessera.IndexFuture, len(payloads))
		for i, p := range payloads {
			futs[i] = appender.Add(ctx, tessera.NewEntry(p))
		}
		indices := make([]uint64, len(payloads))
		for i, f := range futs {
			idx, rawCP, aErr := awaiter.Await(ctx, f)
			if aErr != nil || len(rawCP) == 0 {
				t.Fatalf("await leaf %d failed: %v", i, aErr)
			}
			indices[i] = idx.Index
		}
		return indices
	}
}

func TestVIndex_PublicAPIAndSharedWASMHostSurvivesClose(t *testing.T) {
	for _, name := range []string{"allow", "none", "reversed-dns"} {
		if _, err := vindex.ParsePrefixPolicy(name); err != nil {
			t.Fatalf("ParsePrefixPolicy(%q) failed: %v", name, err)
		}
	}
	if _, err := vindex.ParsePrefixPolicy("invalid_policy"); err == nil {
		t.Fatal("expected ParsePrefixPolicy(invalid_policy) to fail")
	}
	if _, err := vindex.ParsePrefixPolicy("regex"); err == nil {
		t.Fatal("expected ParsePrefixPolicy(regex) to fail without a policy file")
	}
	regexPolicy, err := vindex.ParseRegexPrefixPolicy([]byte("allow [a-z]+\\.\ndeny admin\\.\n"))
	if err != nil {
		t.Fatalf("ParseRegexPrefixPolicy failed: %v", err)
	}
	if err := regexPolicy("user."); err != nil {
		t.Fatalf("regex policy rejected %q: %v", "user.", err)
	}
	for _, prefix := range []string{"admin.", "user", "user.alice"} {
		if err := regexPolicy(prefix); err == nil {
			t.Fatalf("regex policy permitted %q, want rejection", prefix)
		}
	}
	if _, err := vindex.ParseRegexPrefixPolicy([]byte("deny admin\\.\n")); err == nil {
		t.Fatal("expected ParseRegexPrefixPolicy without an allow rule to fail")
	}

	sharedHost, err := vindex.NewWASMHost(context.Background(), wasmtest.Bytes(), 2)
	if err != nil {
		t.Fatalf("NewWASMHost failed: %v", err)
	}
	t.Cleanup(func() { _ = sharedHost.Close(context.Background()) })

	storage, outSigner := newBaseEngineSetup(t)
	eng, err := vindex.New(storage, outSigner,
		vindex.WithTuning(vindex.TuningOptions{PollInterval: 10 * time.Millisecond}),
	)
	if err != nil {
		t.Fatalf("vindex.New failed: %v", err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("eng.Close failed: %v", err)
	}

	batch, err := sharedHost.MapBundle(context.Background(), [][]byte{[]byte("hello")})
	if err != nil {
		t.Fatalf("sharedHost.MapBundle after Engine.Close() failed: %v", err)
	}
	if len(batch) != 1 || len(batch[0]) != 1 || batch[0][0].Key != "hello" || batch[0][0].KeyHash != sha256.Sum256([]byte("hello")) {
		t.Fatalf("unexpected canonical entries: %+v", batch)
	}
}

func TestEngine_Lifecycle_EndToEndIngestionAndLookup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	rng := deterministicRand(t.Name())
	inSKey, inVKey, err := note.GenerateKey(rng, "test.inputlog")
	if err != nil {
		t.Fatalf("failed to generate input log key: %v", err)
	}
	inSigner, _ := note.NewSigner(inSKey)
	inVerifier, _ := note.NewVerifier(inVKey)
	inPolicy, err := client.SingleKeyPolicy("test.inputlog", inVerifier)
	if err != nil {
		t.Fatalf("SingleKeyPolicy(in) failed: %v", err)
	}

	outSKey, outVKey, err := note.GenerateKey(rng, "test.outputlog")
	if err != nil {
		t.Fatalf("failed to generate output log key: %v", err)
	}
	outSigner, err := note.NewSigner(outSKey)
	if err != nil {
		t.Fatalf("note.NewSigner failed: %v", err)
	}
	outVerifier, _ := note.NewVerifier(outVKey)

	rootDir := t.TempDir()
	inLogDir := filepath.Join(rootDir, "inlog")
	appendLeaves := newPOSIXInputLog(t, ctx, inLogDir, inSigner)

	if idxs := appendLeaves([]byte("apple alpha"), []byte("banana beta"), []byte("apple gamma")); !slices.Equal(idxs, []uint64{0, 1, 2}) {
		t.Fatalf("unexpected indices: %v", idxs)
	}

	storage := vindex.StorageConfig{
		DBPath:       filepath.Join(rootDir, "db"),
		MPTDir:       testMPTDir(rootDir, "mpt"),
		TileCacheDir: filepath.Join(rootDir, "cache"),
		OutputLogDir: filepath.Join(rootDir, "outlog"),
	}
	opts := []vindex.Option{
		vindex.WithInputLog("file://"+inLogDir, inPolicy, wasmhosttest.Host()),
		vindex.WithServing(vindex.ServeOptions{ServeOutputTiles: true}),
		vindex.WithTuning(vindex.TuningOptions{
			ChunkSize:    64,
			PollInterval: 50 * time.Millisecond,
		}),
	}

	engine, err := vindex.New(storage, outSigner, opts...)
	if err != nil {
		t.Fatalf("vindex.New failed: %v", err)
	}
	if err := engine.Start(ctx); err != nil {
		t.Fatalf("engine.Start failed: %v", err)
	}

	ts := httptest.NewServer(engine.Handler())
	defer ts.Close()
	adminTS := httptest.NewServer(engine.AdminHandler())
	defer adminTS.Close()

	for _, liveURL := range []string{
		ts.URL + "/checkpoint",
		ts.URL + "/tile/entries/000.p/1",
		adminTS.URL + "/healthz",
		adminTS.URL + "/readyz",
		adminTS.URL + "/metrics",
	} {
		resp, gErr := ts.Client().Get(liveURL)
		if gErr != nil {
			t.Fatalf("GET %s failed: %v", liveURL, gErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", liveURL, resp.StatusCode)
		}
	}

	outPolicy, err := client.SingleKeyPolicy("test.outputlog", outVerifier)
	if err != nil {
		t.Fatalf("SingleKeyPolicy(out) failed: %v", err)
	}
	verifierCfg := client.Config{
		ExpectedOutputLogOrigin: "test.outputlog",
		OutputLogPolicy:         outPolicy,
		ExpectedInputLogOrigin:  "test.inputlog",
	}
	cli, err := client.New(ts.URL, verifierCfg, client.WithHTTPClient(ts.Client()))
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}

	collectAscending := func(c *client.Client, key string) ([]uint64, error) {
		res, lErr := c.LookupKey(ctx, key)
		if lErr != nil {
			return nil, lErr
		}
		if len(res.Keys) == 0 {
			return nil, nil
		}
		var out []uint64
		for idx, vErr := range res.Keys[0].Values(ctx) {
			if vErr != nil {
				return nil, vErr
			}
			out = append(out, idx)
		}
		slices.Reverse(out)
		return out, nil
	}

	if indicesApple, err := collectAscending(cli, "apple"); err != nil || !slices.Equal(indicesApple, []uint64{0, 2}) {
		t.Fatalf("LookupKey/Values(apple) = %v, err=%v, want [0 2]", indicesApple, err)
	}
	if prefResp, err := cli.LookupPrefix(ctx, "a"); err != nil || len(prefResp.Keys) != 1 || prefResp.Keys[0].Key != "apple" {
		t.Fatalf("LookupPrefix(a) = %+v, err=%v", prefResp, err)
	}
	if indicesBanana, err := collectAscending(cli, "banana"); err != nil || !slices.Equal(indicesBanana, []uint64{1}) {
		t.Fatalf("LookupKey/Values(banana) = %v, err=%v, want [1]", indicesBanana, err)
	}
	if krCherry, err := cli.LookupKey(ctx, "cherry"); err != nil || len(krCherry.Keys) != 0 {
		t.Fatalf("LookupKey(cherry) = %+v, err=%v", krCherry, err)
	}

	if idxs := appendLeaves([]byte("apple delta")); !slices.Equal(idxs, []uint64{3}) {
		t.Fatalf("unexpected idxs = %v, want [3]", idxs)
	}

	deadline := time.Now().Add(5 * time.Second)
	updated := false
	for time.Now().Before(deadline) {
		if indices, err := collectAscending(cli, "apple"); err == nil && slices.Equal(indices, []uint64{0, 2, 3}) {
			updated = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !updated {
		t.Fatal("timed out waiting for background synchronization of dynamic leaf 3")
	}

	if err := engine.Close(); err != nil {
		t.Fatalf("engine.Close failed: %v", err)
	}

	// Warm restart recovery via SyncOnce.
	engine2, err := vindex.New(storage, outSigner, opts...)
	if err != nil {
		t.Fatalf("vindex.New (restart) failed: %v", err)
	}
	if err := engine2.SyncOnce(ctx); err != nil {
		t.Fatalf("engine2.SyncOnce failed: %v", err)
	}
	defer func() { _ = engine2.Close() }()

	ts2 := httptest.NewServer(engine2.Handler())
	defer ts2.Close()

	cli2, err := client.New(ts2.URL, verifierCfg, client.WithHTTPClient(ts2.Client()))
	if err != nil {
		t.Fatalf("client.New (restart) failed: %v", err)
	}
	if indicesRestart, err := collectAscending(cli2, "apple"); err != nil || !slices.Equal(indicesRestart, []uint64{0, 2, 3}) {
		t.Fatalf("after restart: indices=%v, err=%v, want [0 2 3]", indicesRestart, err)
	}
}

func TestEngine_HandlersLifecycleAndValidation(t *testing.T) {
	httpCli := &http.Client{Timeout: 5 * time.Second}

	t.Run("handlers_and_lifecycle_guards", func(t *testing.T) {
		storage, outSigner := newBaseEngineSetup(t)
		engine, err := vindex.New(storage, outSigner,
			vindex.WithServing(vindex.ServeOptions{ServeOutputTiles: true}),
			vindex.WithTuning(vindex.TuningOptions{PollInterval: 10 * time.Millisecond}),
		)
		if err != nil {
			t.Fatalf("vindex.New failed: %v", err)
		}

		adminTS := httptest.NewServer(engine.AdminHandler())
		defer adminTS.Close()

		resp, err := httpCli.Get(adminTS.URL + "/healthz")
		if err != nil {
			t.Fatalf("GET /healthz failed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
		}

		ctx := context.Background()
		if err := engine.Start(ctx); err != nil {
			t.Fatalf("engine.Start failed: %v", err)
		}
		if err := engine.Start(ctx); err == nil {
			t.Error("expected error calling Start() when already running")
		}
		if err := engine.Run(ctx); err == nil {
			t.Error("expected error calling Run() when already running")
		}
		if err := engine.Close(); err != nil {
			t.Fatalf("engine.Close failed: %v", err)
		}
		if err := engine.Close(); err != nil {
			t.Fatalf("second Close failed: %v", err)
		}
		if err := engine.Start(ctx); err == nil {
			t.Error("expected error calling Start() after Close")
		}
		if err := engine.Run(ctx); err == nil {
			t.Error("expected error calling Run() after Close")
		}
		if err := engine.SyncOnce(ctx); err == nil {
			t.Error("expected error calling SyncOnce() after Close")
		}
	})

	t.Run("concurrent_run_synconce_and_close_never_deadlocks", func(t *testing.T) {
		for range 8 {
			storage, outSigner := newBaseEngineSetup(t)
			engine, err := vindex.New(storage, outSigner,
				vindex.WithTuning(vindex.TuningOptions{PollInterval: 10 * time.Millisecond}),
			)
			if err != nil {
				t.Fatalf("vindex.New failed: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			var wg sync.WaitGroup
			wg.Add(4)
			go func() {
				defer wg.Done()
				_ = engine.Start(ctx)
			}()
			go func() {
				defer wg.Done()
				_ = engine.Run(ctx)
			}()
			go func() {
				defer wg.Done()
				_ = engine.SyncOnce(ctx)
			}()
			go func() {
				defer wg.Done()
				_ = engine.Close()
			}()
			done := make(chan struct{})
			go func() {
				wg.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				cancel()
				t.Fatal("deadlock detected between concurrent Start, Run, SyncOnce, and Close")
			}
			cancel()
		}
	})

	t.Run("disable_ui_and_multilog_input_policy", func(t *testing.T) {
		storage, outSigner := newBaseEngineSetup(t)
		engine, err := vindex.New(storage, outSigner,
			vindex.WithServing(vindex.ServeOptions{DisableUI: true}),
		)
		if err != nil {
			t.Fatalf("vindex.New(DisableUI) failed: %v", err)
		}
		defer func() { _ = engine.Close() }()

		ts := httptest.NewServer(engine.Handler())
		defer ts.Close()
		for _, p := range []string{"/", "/index.html"} {
			r, gErr := httpCli.Get(ts.URL + p)
			if gErr != nil {
				t.Fatalf("GET %s failed: %v", p, gErr)
			}
			_ = r.Body.Close()
			if r.StatusCode != http.StatusNotFound {
				t.Errorf("DisableUI GET %s status = %d, want 404", p, r.StatusCode)
			}
		}

		// Multi-log InputLogPolicy requires explicit WithInputOrigin and rejects checkpoints signed by another log in the policy.
		rng := deterministicRand(t.Name())
		skeyA, vkeyA, _ := note.GenerateKey(rng, "multi.log.a")
		_, vkeyB, _ := note.GenerateKey(rng, "multi.log.b")
		multiPol, err := client.ParsePolicy([]byte("log " + vkeyA + "\nlog " + vkeyB + "\nquorum none\n"))
		if err != nil {
			t.Fatalf("ParsePolicy(multi) failed: %v", err)
		}
		stNoOrigin, signerNoOrigin := newBaseEngineSetup(t)
		if _, err := vindex.New(stNoOrigin, signerNoOrigin,
			vindex.WithInputLog("file:///tmp/unused", multiPol, wasmhosttest.Host()),
		); err == nil {
			t.Fatal("expected multi-log CheckpointPolicy without WithInputOrigin to fail closed")
		}

		inDir := t.TempDir()
		signerA, _ := note.NewSigner(skeyA)
		appCtx, appCancel := context.WithCancel(context.Background())
		defer appCancel()
		drv, err := posix.New(appCtx, posix.Config{Path: inDir})
		if err != nil {
			t.Fatal(err)
		}
		app, shutdown, reader, err := tessera.NewAppender(appCtx, drv, tessera.NewAppendOptions().
			WithCheckpointSigner(signerA).
			WithBatching(4, time.Millisecond).
			WithCheckpointInterval(100*time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = shutdown(context.Background()) }()
		awaiter := tessera.NewPublicationAwaiter(appCtx, reader.ReadCheckpoint, 5*time.Millisecond)
		if _, _, err := awaiter.Await(t.Context(), app.Add(t.Context(), tessera.NewEntry([]byte("leaf")))); err != nil {
			t.Fatal(err)
		}

		stWrong, signerWrong := newBaseEngineSetup(t)
		engWrong, err := vindex.New(stWrong, signerWrong,
			vindex.WithInputLog("file://"+inDir, multiPol, wasmhosttest.Host()),
			vindex.WithInputOrigin("multi.log.b"),
		)
		if err != nil {
			t.Fatalf("vindex.New(multi.log.b) failed: %v", err)
		}
		defer func() { _ = engWrong.Close() }()
		if err := engWrong.SyncOnce(t.Context()); err == nil {
			t.Fatal("expected SyncOnce to reject checkpoint signed by multi.log.a when WithInputOrigin=multi.log.b")
		}
	})

	t.Run("run_and_context_cancel", func(t *testing.T) {
		storage, outSigner := newBaseEngineSetup(t)
		engine, err := vindex.New(storage, outSigner,
			vindex.WithTuning(vindex.TuningOptions{PollInterval: 10 * time.Millisecond}),
		)
		if err != nil {
			t.Fatalf("vindex.New failed: %v", err)
		}
		defer func() { _ = engine.Close() }()

		ctx, cancel := context.WithCancel(context.Background())
		runErrCh := make(chan error, 1)
		go func() {
			runErrCh <- engine.Run(ctx)
		}()
		time.Sleep(25 * time.Millisecond)
		cancel()

		select {
		case err := <-runErrCh:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Fatalf("Run returned unexpected error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for engine.Run to exit after cancel()")
		}
	})

	t.Run("config_validation_errors", func(t *testing.T) {
		rootDir := t.TempDir()
		rng := deterministicRand(t.Name())
		outSKey, outVKey, _ := note.GenerateKey(rng, "test.out")
		outSigner, _ := note.NewSigner(outSKey)
		_, otherVKey, _ := note.GenerateKey(rng, "other.origin")
		otherVerifier, _ := note.NewVerifier(otherVKey)
		singleInPol, _ := client.SingleKeyPolicy("test.in", otherVerifier)

		mkStorage := func(sub string) vindex.StorageConfig {
			return vindex.StorageConfig{
				DBPath:       filepath.Join(rootDir, "db_"+sub),
				MPTDir:       filepath.Join(rootDir, "mpt_"+sub),
				OutputLogDir: filepath.Join(rootDir, "out_"+sub),
			}
		}

		for _, tc := range []struct {
			name    string
			storage vindex.StorageConfig
			signer  note.Signer
			opts    []vindex.Option
		}{
			{
				name: "missing_db_path",
				storage: vindex.StorageConfig{
					MPTDir:       filepath.Join(rootDir, "mpt_nodb"),
					OutputLogDir: filepath.Join(rootDir, "out_nodb"),
				},
				signer: outSigner,
			},
			{
				name: "missing_mpt_dir",
				storage: vindex.StorageConfig{
					DBPath:       filepath.Join(rootDir, "db_nompt"),
					OutputLogDir: filepath.Join(rootDir, "out_nompt"),
				},
				signer: outSigner,
			},
			{
				name: "missing_output_log_dir",
				storage: vindex.StorageConfig{
					DBPath: filepath.Join(rootDir, "db_noout"),
					MPTDir: filepath.Join(rootDir, "mpt_noout"),
				},
				signer: outSigner,
			},
			{
				name:    "nil_output_signer",
				storage: mkStorage("nilsigner"),
				signer:  nil,
			},
			{
				name:    "chunk_size_exceeds_max",
				storage: mkStorage("cs"),
				signer:  outSigner,
				opts:    []vindex.Option{vindex.WithTuning(vindex.TuningOptions{ChunkSize: 100_000})},
			},
			{
				name:    "from_overflows_int64",
				storage: mkStorage("from_ovf"),
				signer:  outSigner,
				opts:    []vindex.Option{vindex.WithFrom(uint64(math.MaxInt64) + 1)},
			},
			{
				name:    "input_log_nil_policy",
				storage: mkStorage("nilpol"),
				signer:  outSigner,
				opts:    []vindex.Option{vindex.WithInputLog("file:///tmp/some-log", nil, wasmhosttest.Host())},
			},
			{
				name:    "input_log_nil_wasm",
				storage: mkStorage("nilwasm"),
				signer:  outSigner,
				opts:    []vindex.Option{vindex.WithInputLog("file:///tmp/some-log", singleInPol, nil)},
			},
			{
				name:    "input_log_invalid_scheme",
				storage: mkStorage("badscheme"),
				signer:  outSigner,
				opts:    []vindex.Option{vindex.WithInputLog("ftp://example.com/log", singleInPol, wasmhosttest.Host())},
			},
			{
				name:    "input_log_mismatched_origin",
				storage: mkStorage("inorigin_mismatch"),
				signer:  outSigner,
				opts: []vindex.Option{
					vindex.WithInputLog("file:///tmp/some-log", singleInPol, wasmhosttest.Host()),
					vindex.WithInputOrigin("different.in"),
				},
			},
			{
				name:    "duplicate_input_log_options",
				storage: mkStorage("dupin"),
				signer:  outSigner,
				opts: []vindex.Option{
					vindex.WithInputLog("file:///tmp/some-log", singleInPol, wasmhosttest.Host()),
					vindex.WithUnverifiedInputLog("file:///tmp/some-log", "test.in", wasmhosttest.Host()),
				},
			},
			{
				name:    "mismatched_output_witness_policy_origin",
				storage: mkStorage("outpol_mismatch"),
				signer:  outSigner,
				opts: []vindex.Option{
					vindex.WithOutputWitnessPolicy([]byte("log " + otherVKey + "\nquorum none\n")),
				},
			},
			{
				name:    "conflicting_output_witness_options",
				storage: mkStorage("outwit_conflict"),
				signer:  outSigner,
				opts: []vindex.Option{
					vindex.WithOutputWitnessPolicy([]byte("log " + outVKey + "\nquorum none\n")),
					vindex.WithOutputWitnesses(nil, []string{"https://w.example"}, []string{otherVKey}),
				},
			},
		} {
			if _, err := vindex.New(tc.storage, tc.signer, tc.opts...); err == nil {
				t.Errorf("%s: expected error from vindex.New, got nil", tc.name)
			}
			// Validation failures must not create Pebble/MPT directories on disk.
			if tc.storage.DBPath != "" {
				if _, statErr := os.Stat(tc.storage.DBPath); statErr == nil {
					t.Errorf("%s: unexpected directory created at %s on validation failure", tc.name, tc.storage.DBPath)
				}
			}
		}
	})

	t.Run("fatal_background_halt_flips_readyz_to_503", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		inSKey, inVKey, err := note.GenerateKey(deterministicRand(t.Name()), "test.halt.in")
		if err != nil {
			t.Fatal(err)
		}
		inSigner, _ := note.NewSigner(inSKey)
		inVerifier, _ := note.NewVerifier(inVKey)
		inPol, err := client.SingleKeyPolicy("test.halt.in", inVerifier)
		if err != nil {
			t.Fatal(err)
		}

		rootDir := t.TempDir()
		inLogDir1 := filepath.Join(rootDir, "in1")
		inLogDir2 := filepath.Join(rootDir, "in2")

		newPOSIXInputLog(t, ctx, inLogDir1, inSigner)([]byte("honest"))
		newPOSIXInputLog(t, ctx, inLogDir2, inSigner)([]byte("split_view_forged"))

		var serveSplit atomic.Bool
		fs1 := http.FileServer(http.Dir(inLogDir1))
		fs2 := http.FileServer(http.Dir(inLogDir2))
		inTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if serveSplit.Load() {
				fs2.ServeHTTP(w, r)
				return
			}
			fs1.ServeHTTP(w, r)
		}))
		defer inTS.Close()

		storage, outSigner := newBaseEngineSetup(t)
		engine, err := vindex.New(storage, outSigner,
			vindex.WithInputLog(inTS.URL, inPol, wasmhosttest.Host()),
			vindex.WithTuning(vindex.TuningOptions{PollInterval: 25 * time.Millisecond}),
		)
		if err != nil {
			t.Fatalf("vindex.New failed: %v", err)
		}
		defer func() { _ = engine.Close() }()

		if err := engine.Start(ctx); err != nil {
			t.Fatalf("engine.Start failed: %v", err)
		}
		adminTS := httptest.NewServer(engine.AdminHandler())
		defer adminTS.Close()

		readyURL := adminTS.URL + "/readyz"
		resp, err := httpCli.Get(readyURL)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("initial /readyz status=%v err=%v, want 200", resp, err)
		}
		_ = resp.Body.Close()

		serveSplit.Store(true)
		deadline := time.Now().Add(3 * time.Second)
		halted := false
		for time.Now().Before(deadline) {
			r503, rErr := httpCli.Get(readyURL)
			if rErr == nil {
				_ = r503.Body.Close()
				if r503.StatusCode == http.StatusServiceUnavailable {
					halted = true
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		if !halted {
			t.Fatal("expected /readyz to transition to 503 after fatal background sync error")
		}
	})
}

func TestEngine_MLDSA44OutputLog_EndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	inSKey, inVKey, err := fnote.GenerateMLDSAKey("test.mldsa.inputlog")
	if err != nil {
		t.Fatalf("GenerateMLDSAKey(input) failed: %v", err)
	}
	inSigner, err := fnote.NewSigner(inSKey)
	if err != nil {
		t.Fatalf("fnote.NewSigner(input) failed: %v", err)
	}
	inVerifier, err := fnote.NewVerifier(inVKey)
	if err != nil {
		t.Fatalf("fnote.NewVerifier(input) failed: %v", err)
	}
	inPolicy, err := client.SingleKeyPolicy("test.mldsa.inputlog", inVerifier)
	if err != nil {
		t.Fatalf("SingleKeyPolicy(in) failed: %v", err)
	}

	outSKey, outVKey, err := fnote.GenerateMLDSAKey("test.mldsa.outputlog")
	if err != nil {
		t.Fatalf("GenerateMLDSAKey(output) failed: %v", err)
	}
	outSigner, err := fnote.NewSigner(outSKey)
	if err != nil {
		t.Fatalf("fnote.NewSigner(output) failed: %v", err)
	}
	outVerifier, err := fnote.NewVerifier(outVKey)
	if err != nil {
		t.Fatalf("fnote.NewVerifier(output) failed: %v", err)
	}

	rootDir := t.TempDir()
	inLogDir := filepath.Join(rootDir, "inlog")
	appendLeaves := newPOSIXInputLog(t, ctx, inLogDir, inSigner)
	if idxs := appendLeaves([]byte("pqc-key one")); !slices.Equal(idxs, []uint64{0}) {
		t.Fatalf("unexpected indices: %v", idxs)
	}

	engine, err := vindex.New(vindex.StorageConfig{
		DBPath:       filepath.Join(rootDir, "db"),
		MPTDir:       testMPTDir(rootDir, "mpt"),
		TileCacheDir: filepath.Join(rootDir, "cache"),
		OutputLogDir: filepath.Join(rootDir, "outlog"),
	}, outSigner,
		vindex.WithInputLog("file://"+inLogDir, inPolicy, wasmhosttest.Host()),
		vindex.WithTuning(vindex.TuningOptions{
			ChunkSize:    64,
			PollInterval: 50 * time.Millisecond,
		}),
	)
	if err != nil {
		t.Fatalf("vindex.New(ML-DSA-44) failed: %v", err)
	}
	defer func() { _ = engine.Close() }()

	if err := engine.Start(ctx); err != nil {
		t.Fatalf("engine.Start(ML-DSA-44) failed: %v", err)
	}

	ts := httptest.NewServer(engine.Handler())
	defer ts.Close()

	outPolicy, err := client.SingleKeyPolicy("test.mldsa.outputlog", outVerifier)
	if err != nil {
		t.Fatalf("SingleKeyPolicy failed: %v", err)
	}
	cli, err := client.New(ts.URL, client.Config{
		ExpectedOutputLogOrigin: "test.mldsa.outputlog",
		OutputLogPolicy:         outPolicy,
		ExpectedInputLogOrigin:  "test.mldsa.inputlog",
	}, client.WithHTTPClient(ts.Client()))
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}

	res, err := cli.LookupKey(ctx, "pqc-key")
	if err != nil {
		t.Fatalf("LookupKey(pqc-key) failed: %v", err)
	}
	if len(res.Keys) != 1 {
		t.Fatalf("LookupKey(pqc-key) returned %d keys, want 1", len(res.Keys))
	}
	var gotIndices []uint64
	for idx, err := range res.Keys[0].Values(ctx) {
		if err != nil {
			t.Fatalf("Values(pqc-key) failed: %v", err)
		}
		gotIndices = append(gotIndices, idx)
	}
	if !slices.Equal(gotIndices, []uint64{0}) {
		t.Fatalf("Values(pqc-key) = %v, want [0]", gotIndices)
	}
}

func TestEngine_EmptyTileCacheDirAndTuningOptions(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	rng := deterministicRand(t.Name())
	inSKey, inVKey, err := note.GenerateKey(rng, "test.nocache.in")
	if err != nil {
		t.Fatal(err)
	}
	inSigner, _ := note.NewSigner(inSKey)
	inVerifier, _ := note.NewVerifier(inVKey)
	inPolicy, err := client.SingleKeyPolicy("test.nocache.in", inVerifier)
	if err != nil {
		t.Fatal(err)
	}

	outSKey, outVKey, err := note.GenerateKey(rng, "test.nocache.out")
	if err != nil {
		t.Fatal(err)
	}
	outSigner, _ := note.NewSigner(outSKey)
	outVerifier, _ := note.NewVerifier(outVKey)

	rootDir := t.TempDir()
	inLogDir := filepath.Join(rootDir, "inlog")
	newPOSIXInputLog(t, ctx, inLogDir, inSigner)([]byte("nocache-key alpha"), []byte("nocache-key beta"))

	engine, err := vindex.New(vindex.StorageConfig{
		DBPath:       filepath.Join(rootDir, "db"),
		MPTDir:       testMPTDir(rootDir, "mpt"),
		OutputLogDir: filepath.Join(rootDir, "outlog"),
		// TileCacheDir intentionally empty: must operate without in-RAM clone FIFO or reaper errors.
	}, outSigner,
		vindex.WithInputLog("file://"+inLogDir, inPolicy, wasmhosttest.Host()),
		vindex.WithTuning(vindex.TuningOptions{
			ChunkSize:                  64,
			KVIndexerWorkers:           2,
			KVChunkCacheSize:           512,
			DBCacheSizeMB:              16,
			DBMemTableSizeMB:           16,
			DBL0CompactionThreshold:    4,
			DBMaxConcurrentCompactions: 2,
		}),
	)
	if err != nil {
		t.Fatalf("vindex.New(empty TileCacheDir) failed: %v", err)
	}
	defer func() { _ = engine.Close() }()

	if err := engine.SyncOnce(ctx); err != nil {
		t.Fatalf("SyncOnce(empty TileCacheDir) failed: %v", err)
	}

	ts := httptest.NewServer(engine.Handler())
	defer ts.Close()
	outPolicy, _ := client.SingleKeyPolicy("test.nocache.out", outVerifier)
	cli, err := client.New(ts.URL, client.Config{
		ExpectedOutputLogOrigin: "test.nocache.out",
		OutputLogPolicy:         outPolicy,
		ExpectedInputLogOrigin:  "test.nocache.in",
	}, client.WithHTTPClient(ts.Client()))
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}
	res, err := cli.LookupKey(ctx, "nocache-key")
	if err != nil || len(res.Keys) != 1 {
		t.Fatalf("LookupKey(nocache-key) = %+v, err=%v", res, err)
	}
}

func startE2EMockWitness(t *testing.T, name string, reject *atomic.Bool, calls *atomic.Int64) (*httptest.Server, string) {
	t.Helper()
	skey, rawVKey, err := note.GenerateKey(deterministicRand(t.Name()+"/"+name), name)
	if err != nil {
		t.Fatalf("GenerateKey(%s) failed: %v", name, err)
	}
	signer, err := fnote.NewSignerForCosignatureV1(skey)
	if err != nil {
		t.Fatalf("NewSignerForCosignatureV1(%s) failed: %v", name, err)
	}
	cosigVKey, err := fnote.VKeyToCosignatureV1(rawVKey)
	if err != nil {
		t.Fatalf("VKeyToCosignatureV1(%s) failed: %v", name, err)
	}

	var seenSize atomic.Uint64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls != nil {
			calls.Add(1)
		}
		if reject != nil && reject.Load() {
			http.Error(w, "witness unavailable", http.StatusServiceUnavailable)
			return
		}
		reqBody, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		headerBlock, cpNote, ok := bytes.Cut(reqBody, []byte("\n\n"))
		if !ok {
			http.Error(w, "missing blank line", http.StatusBadRequest)
			return
		}
		firstLine, _, _ := bytes.Cut(headerBlock, []byte("\n"))
		oldStr, ok := strings.CutPrefix(string(firstLine), "old ")
		if !ok {
			http.Error(w, "missing old size line", http.StatusBadRequest)
			return
		}
		oldSize, err := strconv.ParseUint(strings.TrimSpace(oldStr), 10, 64)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if cur := seenSize.Load(); oldSize != cur {
			w.Header().Set("Content-Type", "text/x.tlog.size")
			w.WriteHeader(http.StatusConflict)
			_, _ = fmt.Fprintf(w, "%d\n", cur)
			return
		}
		cpBody, _, ok := bytes.Cut(cpNote, []byte("\n\n"))
		if !ok {
			http.Error(w, "malformed note", http.StatusBadRequest)
			return
		}
		parsedCP, err := wire.ParseCheckpointHeader(cpBody)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		signed, err := note.Sign(&note.Note{Text: string(cpBody) + "\n"}, signer)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		seenSize.Store(parsedCP.Size)
		_, sigBlock, _ := bytes.Cut(signed, []byte("\n\n"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(sigBlock)
	}))
	t.Cleanup(srv.Close)
	return srv, cosigVKey
}

func TestEngine_StartupRewitness_Phase1ToPhase2AndWitnessRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	rng := deterministicRand(t.Name())
	inSKey, inVKey, err := note.GenerateKey(rng, "test.rewit.in")
	if err != nil {
		t.Fatal(err)
	}
	inSigner, _ := note.NewSigner(inSKey)
	inVerifier, _ := note.NewVerifier(inVKey)
	inPolicy, err := client.SingleKeyPolicy("test.rewit.in", inVerifier)
	if err != nil {
		t.Fatal(err)
	}

	outSKey, outVKey, err := note.GenerateKey(rng, "test.rewit.out")
	if err != nil {
		t.Fatal(err)
	}
	outSigner, _ := note.NewSigner(outSKey)

	rootDir := t.TempDir()
	inLogDir := filepath.Join(rootDir, "inlog")
	newPOSIXInputLog(t, ctx, inLogDir, inSigner)([]byte("apple one"), []byte("banana two"), []byte("apple three"))

	storage := vindex.StorageConfig{
		DBPath:       filepath.Join(rootDir, "db"),
		MPTDir:       testMPTDir(rootDir, "mpt"),
		TileCacheDir: filepath.Join(rootDir, "cache"),
		OutputLogDir: filepath.Join(rootDir, "outlog"),
	}
	baseOpts := []vindex.Option{
		vindex.WithInputLog("file://"+inLogDir, inPolicy, wasmhosttest.Host()),
		vindex.WithServing(vindex.ServeOptions{ServeOutputTiles: true}),
		vindex.WithTuning(vindex.TuningOptions{
			ChunkSize:    64,
			PollInterval: 50 * time.Millisecond,
		}),
	}

	// Step 1 (Phase 1, unwitnessed): index initial entries and shut down. Input log stays frozen afterward.
	eng1, err := vindex.New(storage, outSigner, baseOpts...)
	if err != nil {
		t.Fatalf("vindex.New(phase1) failed: %v", err)
	}
	if err := eng1.SyncOnce(ctx); err != nil {
		t.Fatalf("eng1.SyncOnce failed: %v", err)
	}
	if err := eng1.Close(); err != nil {
		t.Fatalf("eng1.Close failed: %v", err)
	}

	var rejectW1 atomic.Bool
	var callsW1, callsW2 atomic.Int64
	w1Srv, w1VKey := startE2EMockWitness(t, "witness1.example", &rejectW1, &callsW1)
	w2Srv, w2VKey := startE2EMockWitness(t, "witness2.example", nil, &callsW2)

	policyV1Bytes := fmt.Appendf(nil, "log %s\nwitness w1 %s %s\nquorum w1\n", outVKey, w1VKey, w1Srv.URL)
	policyV2Bytes := fmt.Appendf(nil, "log %s\nwitness w1 %s %s\nwitness w2 %s %s\ngroup both 2 w1 w2\nquorum both\n",
		outVKey, w1VKey, w1Srv.URL, w2VKey, w2Srv.URL)

	// Step 2 (Phase 2a, witness down): startup MUST fail closed and /keys MUST remain 503.
	rejectW1.Store(true)
	engFail, err := vindex.New(storage, outSigner, append(slices.Clone(baseOpts), vindex.WithOutputWitnessPolicy(policyV1Bytes))...)
	if err != nil {
		t.Fatalf("vindex.New(phase2-down) failed: %v", err)
	}
	tsFail := httptest.NewServer(engFail.Handler())
	if err := engFail.Start(ctx); err == nil {
		tsFail.Close()
		_ = engFail.Close()
		t.Fatal("expected Start to fail closed while newly configured witness is unavailable")
	}
	resp, err := tsFail.Client().Get(tsFail.URL + "/keys?key=apple")
	if err != nil {
		tsFail.Close()
		_ = engFail.Close()
		t.Fatalf("GET /keys during failed startup: %v", err)
	}
	_ = resp.Body.Close()
	tsFail.Close()
	_ = engFail.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("GET /keys status after failed re-witnessing = %d, want 503", resp.StatusCode)
	}

	// Step 3 (Phase 2a, witness up on frozen shard): startup auto-re-witnesses existing checkpoint and serves.
	rejectW1.Store(false)
	eng2, err := vindex.New(storage, outSigner, append(slices.Clone(baseOpts), vindex.WithOutputWitnessPolicy(policyV1Bytes))...)
	if err != nil {
		t.Fatalf("vindex.New(phase2-up) failed: %v", err)
	}
	if err := eng2.Start(ctx); err != nil {
		_ = eng2.Close()
		t.Fatalf("eng2.Start(phase2-up) failed: %v", err)
	}
	ts2 := httptest.NewServer(eng2.Handler())
	clientPolV1, err := client.ParsePolicy(policyV1Bytes)
	if err != nil {
		t.Fatalf("client.ParsePolicy(V1) failed: %v", err)
	}
	cliV1, err := client.New(ts2.URL, client.Config{
		ExpectedOutputLogOrigin: "test.rewit.out",
		OutputLogPolicy:         clientPolV1,
		ExpectedInputLogOrigin:  "test.rewit.in",
	}, client.WithHTTPClient(ts2.Client()))
	if err != nil {
		t.Fatalf("client.New(V1) failed: %v", err)
	}
	if res, err := cliV1.LookupKey(ctx, "apple"); err != nil || len(res.Keys) != 1 {
		t.Fatalf("LookupKey(apple) under policy V1 = %+v, err=%v", res, err)
	}
	ts2.Close()
	if err := eng2.Close(); err != nil {
		t.Fatalf("eng2.Close failed: %v", err)
	}

	// Step 4 (Warm restart with same policy V1): zero additional witness calls on startup.
	callsBeforeWarm := callsW1.Load()
	engWarm, err := vindex.New(storage, outSigner, append(slices.Clone(baseOpts), vindex.WithOutputWitnessPolicy(policyV1Bytes))...)
	if err != nil {
		t.Fatalf("vindex.New(warm) failed: %v", err)
	}
	if err := engWarm.SyncOnce(ctx); err != nil {
		_ = engWarm.Close()
		t.Fatalf("engWarm.SyncOnce failed: %v", err)
	}
	if err := engWarm.Close(); err != nil {
		t.Fatalf("engWarm.Close failed: %v", err)
	}
	if callsW1.Load() != callsBeforeWarm {
		t.Fatalf("warm restart called witness W1 %d extra times, want 0", callsW1.Load()-callsBeforeWarm)
	}

	// Step 5 (Witness policy rotation V1 -> V2 requiring 2-of-2 W1+W2 on frozen shard).
	eng3, err := vindex.New(storage, outSigner, append(slices.Clone(baseOpts), vindex.WithOutputWitnessPolicy(policyV2Bytes))...)
	if err != nil {
		t.Fatalf("vindex.New(policyV2) failed: %v", err)
	}
	if err := eng3.Start(ctx); err != nil {
		_ = eng3.Close()
		t.Fatalf("eng3.Start(policyV2) failed: %v", err)
	}
	ts3 := httptest.NewServer(eng3.Handler())
	clientPolV2, err := client.ParsePolicy(policyV2Bytes)
	if err != nil {
		t.Fatalf("client.ParsePolicy(V2) failed: %v", err)
	}
	cliV2, err := client.New(ts3.URL, client.Config{
		ExpectedOutputLogOrigin: "test.rewit.out",
		OutputLogPolicy:         clientPolV2,
		ExpectedInputLogOrigin:  "test.rewit.in",
	}, client.WithHTTPClient(ts3.Client()))
	if err != nil {
		t.Fatalf("client.New(V2) failed: %v", err)
	}
	if res, err := cliV2.LookupKey(ctx, "apple"); err != nil || len(res.Keys) != 1 {
		t.Fatalf("LookupKey(apple) under policy V2 = %+v, err=%v", res, err)
	}
	ts3.Close()
	if err := eng3.Close(); err != nil {
		t.Fatalf("eng3.Close failed: %v", err)
	}

	// Step 6 (Tampered primary signature on disk): MUST fail hard without contacting witnesses.
	cpPath := filepath.Join(storage.OutputLogDir, "checkpoint")
	rawCP, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatalf("ReadFile(checkpoint) failed: %v", err)
	}
	tampered := bytes.Clone(rawCP)
	const primarySigPrefix = "— test.rewit.out "
	idx := bytes.Index(tampered, []byte(primarySigPrefix))
	if idx < 0 {
		t.Fatalf("primary signature line not found in %q", string(tampered))
	}
	b64Start := idx + len(primarySigPrefix)
	nl := bytes.IndexByte(tampered[b64Start:], '\n')
	if nl < 0 {
		t.Fatalf("unterminated primary signature line in %q", string(tampered))
	}
	rawSig, err := base64.StdEncoding.DecodeString(string(tampered[b64Start : b64Start+nl]))
	if err != nil || len(rawSig) <= 4 {
		t.Fatalf("failed to decode primary signature: len=%d err=%v", len(rawSig), err)
	}
	rawSig[len(rawSig)-1] ^= 0xff
	corruptB64 := base64.StdEncoding.EncodeToString(rawSig)
	tampered = slices.Concat(tampered[:b64Start], []byte(corruptB64), tampered[b64Start+nl:])
	if err := os.WriteFile(cpPath, tampered, 0o644); err != nil {
		t.Fatalf("WriteFile(tampered checkpoint) failed: %v", err)
	}
	w1BeforeTamper, w2BeforeTamper := callsW1.Load(), callsW2.Load()
	engTamper, err := vindex.New(storage, outSigner, append(slices.Clone(baseOpts), vindex.WithOutputWitnessPolicy(policyV2Bytes))...)
	if err != nil {
		t.Fatalf("vindex.New(tampered) failed: %v", err)
	}
	defer func() { _ = engTamper.Close() }()
	if err := engTamper.SyncOnce(ctx); err == nil {
		t.Fatal("expected SyncOnce to fail hard on corrupted primary log signature")
	}
	if callsW1.Load() != w1BeforeTamper || callsW2.Load() != w2BeforeTamper {
		t.Fatalf("tampered checkpoint unexpectedly contacted witnesses: w1=%d->%d w2=%d->%d",
			w1BeforeTamper, callsW1.Load(), w2BeforeTamper, callsW2.Load())
	}
}
