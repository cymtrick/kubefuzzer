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

package kubefuzz

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzKubeletPod is the native Go fuzzing baseline for the LPM fuzzer:
// byte-level mutation of the protobuf Pod encoding, same oracle, same harness.
//
//	go test ./pkg/kubefuzz -run '^$' -fuzz FuzzKubeletPod -fuzztime 10m
//
// KUBEFUZZ_MODE=all also runs pods that fail API validation.
func FuzzKubeletPod(f *testing.F) {
	QuietKlog()
	files, _ := filepath.Glob("testdata/*.yaml")
	for _, p := range files {
		if strings.HasPrefix(filepath.Base(p), "canary-") {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		ins, _ := InputsFromYAML(p, data)
		for _, in := range ins {
			if in.Pod == nil || in.Origin != OriginAPI {
				continue
			}
			b, err := in.Pod.Marshal()
			if err != nil {
				f.Fatal(err)
			}
			f.Add(b)
		}
	}
	mode := FuzzValidOnly
	if os.Getenv("KUBEFUZZ_MODE") == "all" {
		mode = FuzzAll
	}
	opts := DefaultOptions()
	f.Fuzz(func(t *testing.T, data []byte) {
		in, ok := InputFromProto(data, mode)
		if !ok || in.Rejected {
			return
		}
		rep := RunInput(in, opts)
		for _, fd := range rep.Findings {
			if fd.Kind == KindHarnessFail {
				t.Fatalf("harness error (fix the harness, not a kubelet bug): %s", fd.Message)
			}
			t.Fatalf("%s during %q (apiValid=%v): %s\n  at %s\n%s", fd.Kind, fd.Step, in.APIValid, fd.Message, fd.TopFrame, fd.Stack)
		}
	})
}

// TestExamples keeps the example manifests green: valid ones must run clean,
// invalid ones must be rejected before the kubelet.
func TestExamples(t *testing.T) {
	QuietKlog()
	cases := map[string]bool{"nginx-pod.yaml": true, "web-app.yaml": true, "invalid-pod.yaml": false}
	for file, wantRun := range cases {
		data, err := os.ReadFile(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		ins, err := InputsFromYAML(file, data)
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range ins {
			if in.Rejected == wantRun {
				t.Errorf("%s: rejected=%v, reasons=%v", in.Label, in.Rejected, in.RejectReasons)
				continue
			}
			rep := RunInput(in, DefaultOptions())
			if len(rep.Findings) > 0 {
				t.Errorf("%s: unexpected findings: %+v", in.Label, rep.Findings)
			}
			if wantRun && (rep.Result == nil || rep.Result.FinalPhase == "") {
				t.Errorf("%s: kubelet never produced a pod status", in.Label)
			}
		}
	}
}
