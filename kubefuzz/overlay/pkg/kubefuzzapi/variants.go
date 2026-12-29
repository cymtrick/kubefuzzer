/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package kubefuzzapi

import (
	"crypto/sha1"
	"encoding/binary"
	"math/rand"
	"os"
	"strconv"
)

// Variants runs an input and n-1 changed copies of it.
//
// After almost every input Go sends its coverage table between two processes.
// The table is huge here, and that took 97% of the time. So one input from Go
// stands for several. The same input always gives the same variants, and a
// finding holds the variant itself. KUBEFUZZ_VARIANTS=1 turns this off.
//
// size is the number of bytes of one edit in the scripts.
func Variants(n, size int, typ uint8, script, update []byte, run func(script, update []byte)) {
	if v, err := strconv.Atoi(os.Getenv("KUBEFUZZ_VARIANTS")); err == nil {
		n = v
	}
	run(script, update)
	sum := sha1.Sum(append(append([]byte{typ}, script...), update...))
	rnd := rand.New(rand.NewSource(int64(binary.LittleEndian.Uint64(sum[:]))))
	for i := 1; i < n; i++ {
		run(vary(rnd, size, script), vary(rnd, size, update))
	}
}

// vary replaces one edit, or adds one at the end.
func vary(rnd *rand.Rand, size int, script []byte) []byte {
	edit := make([]byte, size)
	rnd.Read(edit)
	at := size * rnd.Intn(len(script)/size+1)
	out := append(append([]byte{}, script[:at]...), edit...)
	if at+size < len(script) {
		out = append(out, script[at+size:]...)
	}
	return out
}
