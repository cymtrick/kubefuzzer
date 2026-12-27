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

// kubefuzz-bridge is the Go half of the LPM fuzzer, built as a C archive:
//
//	go build -tags=libfuzzer -buildmode=c-archive -gcflags=all=-d=libfuzzer ./cmd/kubefuzz-bridge
//
// -d=libfuzzer makes the Go compiler emit libFuzzer coverage counters and
// comparison hooks, so libFuzzer is guided by kubelet coverage (the 2024
// harness was built without it and was blind to Go code).
//
// Every finding is written to $KUBEFUZZ_FINDINGS together with the raw input.
// Invariant violations do not stop the fuzzer (KUBEFUZZ_ABORT_ON_INVARIANT=1
// restores that). A panic calls abort(), which libFuzzer turns into a saved
// crash-* input, until maxSamples inputs with the same signature are saved;
// after that the fuzzer continues past it.
//
// KUBEFUZZ_STATUS=spec (default) resets the fuzzed pod status, so findings are
// reachable with a plain pod create. KUBEFUZZ_STATUS=status keeps it; that
// needs pods/status write access on a real cluster.
//
// Panics in kubelet goroutines cannot be recovered; run with
// GOTRACEBACK=crash so they abort too (scripts/run-lpm.sh does this).
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"unsafe"

	v1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	"k8s.io/kubernetes/pkg/kubefuzz"
	"k8s.io/kubernetes/pkg/kubelet"
)

var (
	opts        kubefuzz.Options
	mode        = kubefuzz.FuzzValidOnly
	findingsDir = "findings"
	abortOnInv  = false
	keepStatus  = false
	saved       = map[string]int{} // finding directory -> samples on disk

	// Funnel statistics: how many inputs reach each stage. Printed
	// periodically; the "ran" share is the number to compare across fuzzers.
	nTotal, nDecoded, nValid, nRan, nFindings atomic.Int64
	statsEvery                                int64 = 5000
)

//export KubeFuzzInit
func KubeFuzzInit() {
	kubefuzz.QuietKlog()
	opts = kubefuzz.DefaultOptions()
	if os.Getenv("KUBEFUZZ_MODE") == "all" {
		mode = kubefuzz.FuzzAll
	}
	if d := os.Getenv("KUBEFUZZ_FINDINGS"); d != "" {
		findingsDir = d
	}
	abortOnInv = os.Getenv("KUBEFUZZ_ABORT_ON_INVARIANT") == "1"
	keepStatus = os.Getenv("KUBEFUZZ_STATUS") == "status"
	if v, err := strconv.ParseInt(os.Getenv("KUBEFUZZ_STATS_EVERY"), 10, 64); err == nil && v > 0 {
		statsEvery = v
	}
	fmt.Fprintf(os.Stderr, "kubefuzz: mode=%s keepStatus=%v findings=%s canary=%v\n", mode, keepStatus, findingsDir, opts.Canary)
}

func stats() {
	t := nTotal.Load()
	if t%statsEvery != 0 {
		return
	}
	pct := func(n int64) float64 { return 100 * float64(n) / float64(t) }
	fmt.Fprintf(os.Stderr, "kubefuzz: %d inputs | decoded %.1f%% | api-valid %.1f%% | ran kubelet %.1f%% | findings %d\n",
		t, pct(nDecoded.Load()), pct(nValid.Load()), pct(nRan.Load()), nFindings.Load())
}

// maxSamples is how many different inputs are kept per finding.
const maxSamples = 3

// save stores one more sample of a finding. isNew is false once enough
// samples exist, counting those of earlier or parallel fuzzer processes.
func save(raw []byte, in kubefuzz.Input, rep kubefuzz.Report, fd kubefuzz.Finding) (dir string, isNew bool) {
	name := fd.Kind + "-" + fd.Signature
	if fd.Known != "" {
		name += "-known"
	}
	dir = filepath.Join(findingsDir, name)
	if saved[dir] >= maxSamples {
		return dir, false
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", true
	}
	have, _ := filepath.Glob(filepath.Join(dir, "input-*.bin"))
	saved[dir] = len(have)
	if len(have) >= maxSamples {
		return dir, false
	}
	sum := sha1.Sum(raw)
	path := filepath.Join(dir, "input-"+hex.EncodeToString(sum[:6])+".bin")
	if _, err := os.Stat(path); err == nil {
		return dir, false
	}
	_ = os.WriteFile(path, raw, 0o644)
	saved[dir]++
	if len(have) > 0 {
		return dir, true // report.json and stack.txt describe the first sample
	}
	if in.Pod != nil {
		if b, err := yaml.Marshal(in.Pod); err == nil {
			_ = os.WriteFile(filepath.Join(dir, "pod-as-kubelet-received.yaml"), b, 0o644)
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "stack.txt"), []byte(fd.Message+"\n\n"+fd.Stack), 0o644)
	if b, err := json.MarshalIndent(rep, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "report.json"), b, 0o644)
	}
	return dir, true
}

//export KubeFuzzRun
func KubeFuzzRun(podPtr unsafe.Pointer, podLen C.size_t, nodePtr unsafe.Pointer, nodeLen C.size_t, scenarios C.uint32_t) C.int {
	nTotal.Add(1)
	defer stats()
	podBytes := C.GoBytes(podPtr, C.int(podLen))
	pod := &v1.Pod{}
	if pod.Unmarshal(podBytes) != nil {
		return -1
	}
	if !keepStatus {
		kubefuzz.DropStatus(pod)
	}
	in := kubefuzz.InputFromPod(pod, mode)
	nDecoded.Add(1)
	if in.APIValid {
		nValid.Add(1)
	}
	if in.Rejected {
		return 1
	}
	o := opts
	if scenarios != 0 {
		o.Scenarios = kubelet.KubeFuzzScenario(uint32(scenarios)) | kubelet.KubeFuzzAdmitSync
	}
	nodeBytes := C.GoBytes(nodePtr, C.int(nodeLen))
	if nodeLen > 0 {
		n := &v1.Node{}
		if n.Unmarshal(nodeBytes) == nil {
			o.Node = n
		}
	}
	nRan.Add(1)
	rep := kubefuzz.RunInput(in, o)
	for _, fd := range rep.Findings {
		nFindings.Add(1)
		// The pod as it was run (status dropped or not), not the raw bytes.
		if !keepStatus {
			if b, err := pod.Marshal(); err == nil {
				podBytes = b
			}
		}
		raw := kubefuzz.EncodeFuzzInput(podBytes, nodeBytes, uint32(scenarios))
		dir, isNew := save(raw, in, rep, fd)
		if !isNew {
			continue
		}
		fmt.Fprintf(os.Stderr, "\n==== kubefuzz finding: %s during %q (apiValid=%v)\n%s\nat %s\nsaved %s\n%s\n",
			fd.Kind, fd.Step, in.APIValid, fd.Message, fd.TopFrame, dir, fd.Stack)
		if fd.Kind != kubefuzz.KindInvariant || abortOnInv {
			C.abort()
		}
	}
	return 0
}

func main() {}
