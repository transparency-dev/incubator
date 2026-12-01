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

package metrics

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestParseProcBytes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		input  string
		want   uint64
		wantOK bool
	}{
		{name: "kilobytes with leading whitespace", input: "\t     164 kB", want: 164 * 1024, wantOK: true},
		{name: "tab between value and unit", input: "4096\tkB", want: 4096 * 1024, wantOK: true},
		{name: "zero kB", input: "0 kB", want: 0, wantOK: true},
		{name: "unitless bytes", input: "512", want: 512, wantOK: true},
		{name: "empty", input: "   ", wantOK: false},
		{name: "non-numeric", input: "bad kB", wantOK: false},
		{name: "unknown unit", input: "123 MB", wantOK: false},
		{name: "trailing garbage", input: "123 kB extra", wantOK: false},
		{name: "uint64 overflow", input: "18446744073709551615 kB", wantOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := parseProcBytes(tt.input)
			if ok != tt.wantOK || got != tt.want {
				t.Fatalf("parseProcBytes(%q) = (%d, %v), want (%d, %v)", tt.input, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestParseProcPressure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		content  string
		wantSome float64
		hasSome  bool
		wantFull float64
		hasFull  bool
	}{
		{
			name: "standard memory psi",
			content: "some avg10=0.40 avg60=0.12 avg300=0.05 total=379580650\n" +
				"full avg10=0.10 avg60=0.02 avg300=0.01 total=376018515\n",
			wantSome: 379.580650,
			hasSome:  true,
			wantFull: 376.018515,
			hasFull:  true,
		},
		{
			name:     "only some line present",
			content:  "some avg10=0.00 avg60=0.00 avg300=0.00 total=1500000\n",
			wantSome: 1.5,
			hasSome:  true,
		},
		{
			name:    "malformed total ignored",
			content: "some avg10=0.00 total=notanumber\nfull avg10=0.00\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			some, hasSome, full, hasFull := parseProcPressure(tt.content)
			if some != tt.wantSome || hasSome != tt.hasSome || full != tt.wantFull || hasFull != tt.hasFull {
				t.Fatalf("parseProcPressure() = (%v,%v,%v,%v), want (%v,%v,%v,%v)",
					some, hasSome, full, hasFull, tt.wantSome, tt.hasSome, tt.wantFull, tt.hasFull)
			}
		})
	}
}

func TestSystemCollector_CollectAndLint(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	for _, dir := range []string{"self", "pressure"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
	}
	files := map[string]string{
		"self/status":     "Name:\tvindexd\nRssAnon:\t100 kB\nRssFile:\t200 kB\nVmSwap:\t50 kB\n",
		"self/io":         "rchar: 9999\nread_bytes: 4096\nwrite_bytes: 8192\n",
		"pressure/memory": "some avg10=0.00 avg60=0.00 avg300=0.00 total=2500000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1250000\n",
		"pressure/io":     "some avg10=0.00 avg60=0.00 avg300=0.00 total=3000000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1500000\n",
		"pressure/cpu":    "some avg10=0.00 avg60=0.00 avg300=0.00 total=4000000\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
		"meminfo":         "MemTotal:       1048576 kB\nMemAvailable:    524288 kB\n",
	}
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	c := &systemCollector{
		procRoot:      root,
		majorFaultsFn: func() (float64, bool) { return 42, true },
		numCPUsFn:     func() int { return 8 },
	}
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	const want = `
# HELP vindex_cpu_psi_some_seconds_total Cumulative seconds in which at least one task was stalled waiting for CPU (/proc/pressure/cpu some).
# TYPE vindex_cpu_psi_some_seconds_total counter
vindex_cpu_psi_some_seconds_total 4
# HELP vindex_host_cpus Number of logical CPUs available on the host (runtime.NumCPU).
# TYPE vindex_host_cpus gauge
vindex_host_cpus 8
# HELP vindex_host_memory_available_bytes Estimated host memory available for starting new applications without swapping in bytes (MemAvailable).
# TYPE vindex_host_memory_available_bytes gauge
vindex_host_memory_available_bytes 5.36870912e+08
# HELP vindex_host_memory_total_bytes Total usable host physical memory in bytes (MemTotal).
# TYPE vindex_host_memory_total_bytes gauge
vindex_host_memory_total_bytes 1.073741824e+09
# HELP vindex_io_psi_full_seconds_total Cumulative seconds in which all non-idle tasks were stalled on I/O pressure (/proc/pressure/io full).
# TYPE vindex_io_psi_full_seconds_total counter
vindex_io_psi_full_seconds_total 1.5
# HELP vindex_io_psi_some_seconds_total Cumulative seconds in which at least one task was stalled on I/O pressure (/proc/pressure/io some).
# TYPE vindex_io_psi_some_seconds_total counter
vindex_io_psi_some_seconds_total 3
# HELP vindex_memory_psi_full_seconds_total Cumulative seconds in which all non-idle tasks were stalled on memory pressure (/proc/pressure/memory full).
# TYPE vindex_memory_psi_full_seconds_total counter
vindex_memory_psi_full_seconds_total 1.25
# HELP vindex_memory_psi_some_seconds_total Cumulative seconds in which at least one task was stalled on memory pressure (/proc/pressure/memory some).
# TYPE vindex_memory_psi_some_seconds_total counter
vindex_memory_psi_some_seconds_total 2.5
# HELP vindex_process_io_read_bytes_total Cumulative physical storage bytes read by this process (/proc/self/io read_bytes).
# TYPE vindex_process_io_read_bytes_total counter
vindex_process_io_read_bytes_total 4096
# HELP vindex_process_io_write_bytes_total Cumulative physical storage bytes written by this process (/proc/self/io write_bytes).
# TYPE vindex_process_io_write_bytes_total counter
vindex_process_io_write_bytes_total 8192
# HELP vindex_process_major_page_faults_total Cumulative number of major page faults requiring I/O for this process.
# TYPE vindex_process_major_page_faults_total counter
vindex_process_major_page_faults_total 42
# HELP vindex_process_rss_anon_bytes Current anonymous resident memory for this process in bytes (RssAnon).
# TYPE vindex_process_rss_anon_bytes gauge
vindex_process_rss_anon_bytes 102400
# HELP vindex_process_rss_file_bytes Current file-backed resident memory for this process in bytes (RssFile).
# TYPE vindex_process_rss_file_bytes gauge
vindex_process_rss_file_bytes 204800
# HELP vindex_process_swap_bytes Current amount of swapped-out virtual memory for this process in bytes (VmSwap).
# TYPE vindex_process_swap_bytes gauge
vindex_process_swap_bytes 51200
`
	if err := testutil.GatherAndCompare(reg, strings.NewReader(want)); err != nil {
		t.Fatalf("GatherAndCompare mismatch:\n%v", err)
	}

	problems, err := testutil.GatherAndLint(reg)
	if err != nil {
		t.Fatalf("GatherAndLint error: %v", err)
	}
	if len(problems) > 0 {
		t.Fatalf("GatherAndLint reported problems: %+v", problems)
	}
}

func TestSystemCollector_GracefulMissingProc(t *testing.T) {
	t.Parallel()

	c := &systemCollector{
		procRoot:      filepath.Join(t.TempDir(), "nonexistent"),
		majorFaultsFn: func() (float64, bool) { return 7, true },
		numCPUsFn:     func() int { return 4 },
	}
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	const want = `
# HELP vindex_host_cpus Number of logical CPUs available on the host (runtime.NumCPU).
# TYPE vindex_host_cpus gauge
vindex_host_cpus 4
# HELP vindex_process_major_page_faults_total Cumulative number of major page faults requiring I/O for this process.
# TYPE vindex_process_major_page_faults_total counter
vindex_process_major_page_faults_total 7
`
	if err := testutil.GatherAndCompare(reg, strings.NewReader(want)); err != nil {
		t.Fatalf("GatherAndCompare mismatch:\n%v", err)
	}
}

func TestSystemCollector_DefaultRegistryLive(t *testing.T) {
	t.Parallel()

	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("DefaultGatherer.Gather() failed: %v", err)
	}
	present := make(map[string]bool, len(mfs))
	for _, mf := range mfs {
		present[mf.GetName()] = true
	}

	if !present["vindex_host_cpus"] {
		t.Errorf("expected vindex_host_cpus in default registry")
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if !present["vindex_process_major_page_faults_total"] {
			t.Errorf("expected vindex_process_major_page_faults_total in default registry on %s", runtime.GOOS)
		}
	}
	if runtime.GOOS == "linux" {
		for _, name := range []string{
			"vindex_host_memory_total_bytes",
			"vindex_host_memory_available_bytes",
		} {
			if !present[name] {
				t.Errorf("expected %s in default registry on linux", name)
			}
		}
	}
}
