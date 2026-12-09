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

//go:build wasip1

package sdk

import "unsafe"

// Static scratch and WASI iovec storage keeps fd_write pointers GC-safe with
// zero heap escapes and avoids importing os/syscall (~200 KB plugin bloat).
var (
	wasiLogBuf [maxLogLineBytes]byte
	wasiIOVec  [2]uint32
	wasiNWrite uint32
)

//go:wasmimport wasi_snapshot_preview1 fd_write
func wasiFDWrite(fd uint32, iovs unsafe.Pointer, iovsLen uint32, nwritten unsafe.Pointer) uint32

func writeStderr(line []byte) {
	n := copy(wasiLogBuf[:], line)
	if n == 0 {
		return
	}
	wasiIOVec[0] = uint32(uintptr(unsafe.Pointer(&wasiLogBuf[0])))
	wasiIOVec[1] = uint32(n)
	_ = wasiFDWrite(2, unsafe.Pointer(&wasiIOVec[0]), 1, unsafe.Pointer(&wasiNWrite))
}
