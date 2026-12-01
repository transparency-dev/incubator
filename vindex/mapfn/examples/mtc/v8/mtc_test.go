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

package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/transparency-dev/incubator/vindex/client"
	"github.com/transparency-dev/incubator/vindex/internal/wasmhost"
)

func newMTCV8WASMHost(tb testing.TB, workers int) *wasmhost.WASMHost {
	tb.Helper()
	ctx := context.Background()
	wasmPath := filepath.Join(tb.TempDir(), "mtc-v8.wasm")

	cmd := exec.Command("go", "build", "-trimpath", "-ldflags=-buildid=", "-buildmode=c-shared", "-o", wasmPath, ".")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		tb.Fatalf("failed to build mtc-v8.wasm: %v\n%s", err, string(out))
	}

	wasmBytes, err := os.ReadFile(wasmPath)
	if err != nil {
		tb.Fatalf("failed to read compiled wasm: %v", err)
	}

	host, err := wasmhost.NewWASMHost(ctx, wasmBytes, workers)
	if err != nil {
		tb.Fatalf("failed to create WASM host: %v", err)
	}
	tb.Cleanup(func() { _ = host.Close(ctx) })
	return host
}

// tbsCertificateLogEntryV8 mirrors draft-ietf-plants-merkle-tree-certs-08 §5.2.1.
type tbsCertificateLogEntryV8 struct {
	Version                   int `asn1:"optional,explicit,default:0,tag:0"`
	Issuer                    pkix.RDNSequence
	Validity                  struct{ NotBefore, NotAfter time.Time }
	Subject                   pkix.RDNSequence
	SubjectPublicKeyAlgorithm pkix.AlgorithmIdentifier
	SubjectPublicKeyInfoHash  []byte
	IssuerUniqueID            asn1.BitString  `asn1:"optional,tag:1"`
	SubjectUniqueID           asn1.BitString  `asn1:"optional,tag:2"`
	Extensions                []asn1.RawValue `asn1:"optional,explicit,tag:3"`
}

type logEntryExt struct {
	extType uint16
	data    []byte
}

func buildV8MTCLeaf(t testing.TB, version int, cn string, sans []string, logExts ...logEntryExt) []byte {
	t.Helper()
	var subj pkix.RDNSequence
	if cn != "" {
		subj = pkix.RDNSequence{
			pkix.RelativeDistinguishedNameSET{
				pkix.AttributeTypeAndValue{
					Type:  asn1.ObjectIdentifier{2, 5, 4, 3},
					Value: cn,
				},
			},
		}
	}

	var exts []asn1.RawValue
	if len(sans) > 0 {
		var rawNames []asn1.RawValue
		for _, s := range sans {
			rawNames = append(rawNames, asn1.RawValue{Tag: 2, Class: 2, Bytes: []byte(s)})
		}
		sanVal, err := asn1.Marshal(rawNames)
		if err != nil {
			t.Fatalf("failed to marshal SANs: %v", err)
		}
		ext := struct {
			Id       asn1.ObjectIdentifier
			Critical bool `asn1:"optional,default:false"`
			Value    []byte
		}{
			Id:    asn1.ObjectIdentifier{2, 5, 29, 17},
			Value: sanVal,
		}
		extBytes, err := asn1.Marshal(ext)
		if err != nil {
			t.Fatalf("failed to marshal extension: %v", err)
		}
		exts = append(exts, asn1.RawValue{FullBytes: extBytes})
	}

	derSeq, err := asn1.Marshal(tbsCertificateLogEntryV8{
		Version: version,
		Issuer: pkix.RDNSequence{
			pkix.RelativeDistinguishedNameSET{
				pkix.AttributeTypeAndValue{
					Type:  asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 99},
					Value: "32473.1",
				},
			},
		},
		Validity: struct{ NotBefore, NotAfter time.Time }{
			NotBefore: time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
			NotAfter:  time.Date(2026, 4, 8, 0, 0, 0, 0, time.UTC),
		},
		Subject: subj,
		SubjectPublicKeyAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}, // id-ecPublicKey
		},
		SubjectPublicKeyInfoHash: make([]byte, 32),
		Extensions:               exts,
	})
	if err != nil {
		t.Fatalf("failed to marshal TBSCertificateLogEntry: %v", err)
	}

	// Strip outer SEQUENCE tag and length per draft-08 §5.2.1.
	tag, tbsContents, rest, ok := readTagLen(derSeq)
	if !ok || tag != 0x30 || len(rest) != 0 {
		t.Fatalf("unexpected DER SEQUENCE framing: tag=0x%x rest=%d ok=%v", tag, len(rest), ok)
	}

	var extBuf []byte
	for _, e := range logExts {
		extBuf = binary.BigEndian.AppendUint16(extBuf, e.extType)
		extBuf = binary.BigEndian.AppendUint16(extBuf, uint16(len(e.data)))
		extBuf = append(extBuf, e.data...)
	}

	var out []byte
	out = binary.BigEndian.AppendUint16(out, uint16(len(extBuf)))
	out = append(out, extBuf...)
	out = binary.BigEndian.AppendUint16(out, 1) // tbs_cert_entry(1)
	out = append(out, tbsContents...)
	return out
}

func TestMapMTCLeaf_V8Formats(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		leaf []byte
		want []string
	}{
		{
			name: "v3 cert with empty extensions",
			leaf: buildV8MTCLeaf(t, 2, "example.com", []string{"example.com", "*.example.com"}),
			want: []string{"com.example.", "com.example.*."},
		},
		{
			name: "v3 cert with non-empty MTCLogEntryExtensions",
			leaf: buildV8MTCLeaf(t, 2, "", []string{"api.example.org", "www.example.org"},
				logEntryExt{extType: 0x0001, data: []byte{0xde, 0xad}},
				logEntryExt{extType: 0x0002, data: []byte{0xbe, 0xef, 0x01}},
			),
			want: []string{"org.example.api.", "org.example.www."},
		},
		{
			name: "v1 cert without explicit version tag",
			leaf: buildV8MTCLeaf(t, 0, "v1.example.net", []string{"san.v1.example.net"}),
			want: []string{"net.example.v1.", "net.example.v1.san."},
		},
		{
			name: "null_entry (type 0) ignored",
			leaf: []byte{0x00, 0x00, 0x00, 0x00},
			want: nil,
		},
		{
			name: "unknown entry type (type 2) ignored",
			leaf: []byte{0x00, 0x00, 0x00, 0x02, 0xaa, 0xbb},
			want: nil,
		},
		{
			name: "legacy v0 bootstrap leaf (no extensions prefix, outer SEQUENCE) ignored",
			leaf: []byte{0x00, 0x01, 0x30, 0x00},
			want: nil,
		},
		{
			name: "truncated extensions vector ignored",
			leaf: []byte{0x00, 0x10, 0x00, 0x01, 0x00, 0x01},
			want: nil,
		},
		{
			name: "malformed extension TLV length ignored",
			leaf: []byte{0x00, 0x04, 0x00, 0x01, 0x00, 0x05, 0x00, 0x01},
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			MapMTCLeaf(tc.leaf, func(key []byte) {
				got = append(got, string(key))
			})
			want := slices.Clone(tc.want)
			slices.Sort(got)
			slices.Sort(want)
			if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("MapMTCLeaf() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestMapMTCLeaf_ConcurrentSafety(t *testing.T) {
	t.Parallel()
	leaves := []struct {
		leaf []byte
		want []string
	}{
		{
			leaf: buildV8MTCLeaf(t, 2, "a.example.com", []string{"*.a.example.com"}),
			want: []string{"com.example.a.", "com.example.a.*."},
		},
		{
			leaf: buildV8MTCLeaf(t, 2, "", []string{"b.example.org", "c.example.org"}, logEntryExt{extType: 7, data: []byte{1, 2, 3}}),
			want: []string{"org.example.b.", "org.example.c."},
		},
	}

	var wg sync.WaitGroup
	for g := range 16 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for iter := range 50 {
				tc := leaves[(worker+iter)%len(leaves)]
				var got []string
				MapMTCLeaf(tc.leaf, func(key []byte) {
					got = append(got, string(key))
				})
				slices.Sort(got)
				if diff := cmp.Diff(tc.want, got, cmpopts.EquateEmpty()); diff != "" {
					t.Errorf("concurrent MapMTCLeaf mismatch:\n%s", diff)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestMapMTCLeaf_WASMHost_AndMalformedOverflow(t *testing.T) {
	ctx := context.Background()
	host := newMTCV8WASMHost(t, 2)

	less := func(a, b wasmhost.MappedEntry) bool {
		return a.Key < b.Key
	}

	leaf := buildV8MTCLeaf(t, 2, "cn.example.com", []string{"*.example.com", "bücher.example.com"},
		logEntryExt{extType: 0x0001, data: []byte{0x42}},
	)
	bundleEntries, err := host.MapBundle(ctx, [][]byte{leaf})
	if err != nil {
		t.Fatalf("host.MapBundle failed: %v", err)
	}
	wantDomains := []string{
		"com.example.*.",
		"com.example.cn.",
		"com.example.xn--bcher-kva.",
	}
	var want []wasmhost.MappedEntry
	for _, d := range wantDomains {
		want = append(want, wasmhost.MappedEntry{
			Key:     d,
			KeyHash: sha256.Sum256([]byte(d)),
		})
	}
	if diff := cmp.Diff(want, bundleEntries[0], cmpopts.SortSlices(less), cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("host.MapBundle() mismatch (-want +got):\n%s", diff)
	}

	// Regression test for 32-bit wasip1 int32 addition overflow in readTagLen on crafted ASN.1 lengths.
	malformedLeaves := [][]byte{
		{0x00, 0x00, 0x00, 0x01, 0x30, 0x84, 0x7f, 0xff, 0xff, 0xff}, // l = MaxInt32
		{0x00, 0x00, 0x00, 0x01, 0x30, 0x84, 0x7f, 0xff, 0xff, 0xfa}, // l = MaxInt32 - 5
		{0x00, 0x00, 0x00, 0x01, 0x30, 0x84, 0x80, 0x00, 0x00, 0x00}, // l = MinInt32 on 32-bit
		{0x00, 0x00, 0x00, 0x01, 0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, // l = -1 on 32-bit
	}
	for _, ml := range malformedLeaves {
		MapMTCLeaf(ml, func(key []byte) {
			t.Fatalf("expected 0 emitted keys on malformed ASN.1 leaf %x, got %q", ml, key)
		})
	}
	malEntries, err := host.MapBundle(ctx, malformedLeaves)
	if err != nil {
		t.Fatalf("host.MapBundle trapped on crafted 4-byte ASN.1 lengths: %v", err)
	}
	for i, entries := range malEntries {
		if len(entries) != 0 {
			t.Fatalf("malformed leaf %d emitted %v, want empty", i, entries)
		}
	}
}

func TestMapMTCLeaf_SubjectCN_IDNA_TrailingDot_And_Overflow(t *testing.T) {
	t.Parallel()
	leaf1 := buildV8MTCLeaf(t, 2, "cn-only.example.com.", []string{"münchen.de.", "*.münchen.de"})
	var got1 []string
	MapMTCLeaf(leaf1, func(key []byte) {
		got1 = append(got1, string(key))
	})
	want1 := []string{
		"com.example.cn-only.",
		"de.xn--mnchen-3ya.",
		"de.xn--mnchen-3ya.*.",
	}
	if diff := cmp.Diff(want1, got1); diff != "" {
		t.Errorf("MapMTCLeaf(CN/IDNA/TrailingDot) mismatch (-want +got):\n%s", diff)
	}

	var sans []string
	var want2 []string
	for i := range 100 {
		sans = append(sans, fmt.Sprintf("host-%03d.long-subdomain-segment.example.com", i))
		want2 = append(want2, fmt.Sprintf("com.example.long-subdomain-segment.host-%03d.", i))
	}
	leaf2 := buildV8MTCLeaf(t, 2, "", sans)
	var got2 []string
	MapMTCLeaf(leaf2, func(key []byte) {
		got2 = append(got2, string(key))
	})
	if diff := cmp.Diff(want2, got2); diff != "" {
		t.Errorf("MapMTCLeaf(100 SANs overflow) mismatch (-want +got):\n%s", diff)
	}
}

func TestCanonicalizeDomainBytes(t *testing.T) {
	t.Parallel()

	jpLabel := strings.Repeat("日本語", 6)
	longUTF8IDN := strings.Join([]string{jpLabel, jpLabel, jpLabel, jpLabel, jpLabel, "jp"}, ".")
	if len(longUTF8IDN) <= 253 {
		t.Fatalf("expected longUTF8IDN > 253 UTF-8 bytes, got %d", len(longUTF8IDN))
	}
	wantLongIDN, err := client.DomainToCanonicalKey(longUTF8IDN)
	if err != nil {
		t.Fatalf("client.DomainToCanonicalKey(longUTF8IDN) failed: %v", err)
	}

	tests := []struct {
		name   string
		in     string
		want   string
		wantOK bool
	}{
		{name: "IPv4 literal 192.0.2.1", in: "192.0.2.1", want: "", wantOK: false},
		{name: "IPv6 literal", in: "2001:db8::1", want: "", wantOK: false},
		{name: "leading hyphen label", in: "-bad.example.com", want: "", wantOK: false},
		{name: "trailing hyphen TLD", in: "example.com-", want: "", wantOK: false},
		{name: "numeric subdomains", in: "1.2.example.com", want: "com.example.2.1.", wantOK: true},
		{name: "wildcard subdomain", in: "*.mail.example.com", want: "com.example.mail.*.", wantOK: true},
		{name: "IDN domain", in: "bücher.example.com", want: "com.example.xn--bcher-kva.", wantOK: true},
		{name: "multi-label UTF-8 IDN >253 raw bytes", in: longUTF8IDN, want: wantLongIDN, wantOK: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf [256]byte
			got, ok := canonicalizeDomainBytes([]byte(tc.in), &buf)
			if ok != tc.wantOK || string(got) != tc.want {
				t.Errorf("canonicalizeDomainBytes(%q) = (%q, %v), want (%q, %v)", tc.in, string(got), ok, tc.want, tc.wantOK)
			}
		})
	}
}

func BenchmarkMapMTCLeaf(b *testing.B) {
	leaf := buildV8MTCLeaf(b, 2, "example.com", []string{"example.com", "*.example.com"})
	b.ReportAllocs()
	emitSink := func([]byte) {}
	for b.Loop() {
		MapMTCLeaf(leaf, emitSink)
	}
}

func BenchmarkMapMTCLeaf_WASM(b *testing.B) {
	ctx := context.Background()
	host := newMTCV8WASMHost(b, 4)
	bundle := [][]byte{buildV8MTCLeaf(b, 2, "example.com", []string{"example.com", "*.example.com"})}

	b.ReportAllocs()
	for b.Loop() {
		if _, err := host.MapBundle(ctx, bundle); err != nil {
			b.Fatalf("host.MapBundle failed: %v", err)
		}
	}
}
