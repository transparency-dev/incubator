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
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
)

var (
	descMajorPageFaults = prometheus.NewDesc(
		"vindex_process_major_page_faults_total",
		"Cumulative number of major page faults requiring I/O for this process.",
		nil, nil,
	)
	descProcessSwap = prometheus.NewDesc(
		"vindex_process_swap_bytes",
		"Current amount of swapped-out virtual memory for this process in bytes (VmSwap).",
		nil, nil,
	)
	descProcessRSSAnon = prometheus.NewDesc(
		"vindex_process_rss_anon_bytes",
		"Current anonymous resident memory for this process in bytes (RssAnon).",
		nil, nil,
	)
	descProcessRSSFile = prometheus.NewDesc(
		"vindex_process_rss_file_bytes",
		"Current file-backed resident memory for this process in bytes (RssFile).",
		nil, nil,
	)
	descProcessIOReadBytes = prometheus.NewDesc(
		"vindex_process_io_read_bytes_total",
		"Cumulative physical storage bytes read by this process (/proc/self/io read_bytes).",
		nil, nil,
	)
	descProcessIOWriteBytes = prometheus.NewDesc(
		"vindex_process_io_write_bytes_total",
		"Cumulative physical storage bytes written by this process (/proc/self/io write_bytes).",
		nil, nil,
	)
	descPSIMemSome = prometheus.NewDesc(
		"vindex_memory_psi_some_seconds_total",
		"Cumulative seconds in which at least one task was stalled on memory pressure (/proc/pressure/memory some).",
		nil, nil,
	)
	descPSIMemFull = prometheus.NewDesc(
		"vindex_memory_psi_full_seconds_total",
		"Cumulative seconds in which all non-idle tasks were stalled on memory pressure (/proc/pressure/memory full).",
		nil, nil,
	)
	descPSIIOSome = prometheus.NewDesc(
		"vindex_io_psi_some_seconds_total",
		"Cumulative seconds in which at least one task was stalled on I/O pressure (/proc/pressure/io some).",
		nil, nil,
	)
	descPSIIOFull = prometheus.NewDesc(
		"vindex_io_psi_full_seconds_total",
		"Cumulative seconds in which all non-idle tasks were stalled on I/O pressure (/proc/pressure/io full).",
		nil, nil,
	)
	descPSICPUSome = prometheus.NewDesc(
		"vindex_cpu_psi_some_seconds_total",
		"Cumulative seconds in which at least one task was stalled waiting for CPU (/proc/pressure/cpu some).",
		nil, nil,
	)
	descHostMemTotal = prometheus.NewDesc(
		"vindex_host_memory_total_bytes",
		"Total usable host physical memory in bytes (MemTotal).",
		nil, nil,
	)
	descHostMemAvail = prometheus.NewDesc(
		"vindex_host_memory_available_bytes",
		"Estimated host memory available for starting new applications without swapping in bytes (MemAvailable).",
		nil, nil,
	)
	descHostCPUs = prometheus.NewDesc(
		"vindex_host_cpus",
		"Number of logical CPUs available on the host (runtime.NumCPU).",
		nil, nil,
	)
)

func init() {
	procRoot := ""
	if runtime.GOOS == "linux" {
		procRoot = "/proc"
	}
	prometheus.MustRegister(&systemCollector{
		procRoot:      procRoot,
		majorFaultsFn: readMajorPageFaults,
		numCPUsFn:     runtime.NumCPU,
	})
}

// systemCollector exports lightweight, scrape-time OS memory pressure, paging,
// swap, disk I/O, PSI, and host capacity metrics for diagnosing hardware-constrained nodes.
type systemCollector struct {
	procRoot      string
	majorFaultsFn func() (float64, bool)
	numCPUsFn     func() int
}

func (c *systemCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- descMajorPageFaults
	ch <- descProcessSwap
	ch <- descProcessRSSAnon
	ch <- descProcessRSSFile
	ch <- descProcessIOReadBytes
	ch <- descProcessIOWriteBytes
	ch <- descPSIMemSome
	ch <- descPSIMemFull
	ch <- descPSIIOSome
	ch <- descPSIIOFull
	ch <- descPSICPUSome
	ch <- descHostMemTotal
	ch <- descHostMemAvail
	ch <- descHostCPUs
}

func (c *systemCollector) Collect(ch chan<- prometheus.Metric) {
	if c.majorFaultsFn != nil {
		if v, ok := c.majorFaultsFn(); ok {
			ch <- prometheus.MustNewConstMetric(descMajorPageFaults, prometheus.CounterValue, v)
		}
	}
	if c.numCPUsFn != nil {
		if n := c.numCPUsFn(); n > 0 {
			ch <- prometheus.MustNewConstMetric(descHostCPUs, prometheus.GaugeValue, float64(n))
		}
	}
	if c.procRoot == "" {
		return
	}

	if data, err := os.ReadFile(filepath.Join(c.procRoot, "self", "status")); err == nil {
		emitProcKVBytes(ch, string(data), prometheus.GaugeValue, map[string]*prometheus.Desc{
			"VmSwap":  descProcessSwap,
			"RssAnon": descProcessRSSAnon,
			"RssFile": descProcessRSSFile,
		})
	}

	if data, err := os.ReadFile(filepath.Join(c.procRoot, "self", "io")); err == nil {
		emitProcKVBytes(ch, string(data), prometheus.CounterValue, map[string]*prometheus.Desc{
			"read_bytes":  descProcessIOReadBytes,
			"write_bytes": descProcessIOWriteBytes,
		})
	}

	c.collectPSI(ch, "memory", descPSIMemSome, descPSIMemFull)
	c.collectPSI(ch, "io", descPSIIOSome, descPSIIOFull)
	c.collectPSI(ch, "cpu", descPSICPUSome, nil)

	if data, err := os.ReadFile(filepath.Join(c.procRoot, "meminfo")); err == nil {
		emitProcKVBytes(ch, string(data), prometheus.GaugeValue, map[string]*prometheus.Desc{
			"MemTotal":     descHostMemTotal,
			"MemAvailable": descHostMemAvail,
		})
	}
}

func (c *systemCollector) collectPSI(ch chan<- prometheus.Metric, resource string, someDesc, fullDesc *prometheus.Desc) {
	data, err := os.ReadFile(filepath.Join(c.procRoot, "pressure", resource))
	if err != nil {
		return
	}
	some, hasSome, full, hasFull := parseProcPressure(string(data))
	if hasSome && someDesc != nil {
		ch <- prometheus.MustNewConstMetric(someDesc, prometheus.CounterValue, some)
	}
	if hasFull && fullDesc != nil {
		ch <- prometheus.MustNewConstMetric(fullDesc, prometheus.CounterValue, full)
	}
}

func emitProcKVBytes(ch chan<- prometheus.Metric, content string, valType prometheus.ValueType, targets map[string]*prometheus.Desc) {
	for line := range strings.SplitSeq(content, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		desc, wanted := targets[key]
		if !wanted {
			continue
		}
		if v, ok := parseProcBytes(rest); ok {
			ch <- prometheus.MustNewConstMetric(desc, valType, float64(v))
		}
	}
}

// parseProcBytes parses a /proc byte-quantity field such as "164 kB" or "1024".
func parseProcBytes(s string) (uint64, bool) {
	fields := strings.Fields(s)
	if len(fields) == 0 || len(fields) > 2 {
		return 0, false
	}
	v, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil {
		return 0, false
	}
	if len(fields) == 1 {
		return v, true
	}
	if fields[1] == "kB" {
		if v > math.MaxUint64/1024 {
			return 0, false
		}
		return v * 1024, true
	}
	return 0, false
}

// parseProcPressure parses Linux /proc/pressure/<resource> lines of the form:
//
//	some avg10=0.00 avg60=0.00 avg300=0.00 total=379580650
//	full avg10=0.00 avg60=0.00 avg300=0.00 total=376018515
func parseProcPressure(content string) (someSec float64, hasSome bool, fullSec float64, hasFull bool) {
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		kind, rest, ok := strings.Cut(line, " ")
		if !ok || (kind != "some" && kind != "full") {
			continue
		}
		for tok := range strings.FieldsSeq(rest) {
			valStr, found := strings.CutPrefix(tok, "total=")
			if !found {
				continue
			}
			micros, err := strconv.ParseUint(valStr, 10, 64)
			if err != nil {
				break
			}
			secs := float64(micros) / 1e6
			if kind == "some" {
				someSec, hasSome = secs, true
			} else {
				fullSec, hasFull = secs, true
			}
			break
		}
	}
	return someSec, hasSome, fullSec, hasFull
}
