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
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"math/rand"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/klog/v2"

	"k8s.io/kubernetes/pkg/api/legacyscheme"
)

type seed struct {
	gvk schema.GroupVersionKind
	obj runtime.Object
}

// loadSeeds reads one small valid object per type.
func loadSeeds(tb testing.TB) []seed {
	path := os.Getenv("KUBEFUZZ_API_SEEDS")
	if path == "" {
		path = "testdata/seeds.yaml"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		tb.Fatal(err)
	}
	var out []seed
	r := utilyaml.NewYAMLReader(bufio.NewReader(bytes.NewReader(data)))
	for {
		doc, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			tb.Fatal(err)
		}
		js, err := utilyaml.ToJSON(doc)
		if err != nil {
			tb.Fatal(err)
		}
		if string(js) == "null" {
			continue
		}
		obj, gvk, err := legacyscheme.Codecs.UniversalDeserializer().Decode(js, nil, nil)
		if err != nil {
			tb.Errorf("seed does not decode: %v\n%s", err, doc)
			continue
		}
		if Strategy(gvk.GroupKind()) == nil {
			tb.Errorf("%s: no strategy", gvk)
			continue
		}
		out = append(out, seed{*gvk, obj})
	}
	return out
}

func quiet() {
	fs := flag.NewFlagSet("klog", flag.ContinueOnError)
	klog.InitFlags(fs)
	_ = fs.Set("logtostderr", "false")
	_ = fs.Set("stderrthreshold", "FATAL")
	klog.SetOutput(io.Discard)
}

// TestSeedsAreAccepted keeps the seeds valid: every type with a strategy must
// have one object that the API server would accept.
func TestSeedsAreAccepted(t *testing.T) {
	quiet()
	seen := map[schema.GroupKind]bool{}
	for _, s := range loadSeeds(t) {
		res := Run(s.gvk, s.obj.DeepCopyObject(), "", nil)
		if res.Accepted {
			seen[s.gvk.GroupKind()] = true
		} else {
			t.Errorf("%s: %s", s.gvk.GroupKind(), res.Reason)
		}
		for _, f := range res.Findings {
			t.Logf("FINDING %s %s: %.600s", f.Kind, f.Type, f.Message)
		}
	}
	for gk := range strategies {
		if !seen[gk] {
			t.Errorf("%s: no accepted seed", gk)
		}
	}
	t.Logf("%d of %d types accepted", len(seen), len(strategies))
}

func TestMutateIsDeterministic(t *testing.T) {
	script := []byte("some edit script that is long enough to change many things")
	for _, s := range loadSeeds(t) {
		a, b := s.obj.DeepCopyObject(), s.obj.DeepCopyObject()
		Mutate(a, script, nil)
		Mutate(b, script, nil)
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		if !bytes.Equal(x, y) {
			t.Errorf("%s: two different results", s.gvk)
		}
	}
}

func TestVariants(t *testing.T) {
	collect := func() (all []string) {
		Variants(20, 4, 1, []byte("abcdefgh"), nil, func(s, u []byte) { all = append(all, string(s)+"|"+string(u)) })
		return
	}
	a := collect()
	if len(a) != 20 || a[0] != "abcdefgh|" || strings.Join(a, "") != strings.Join(collect(), "") {
		t.Errorf("not 20 repeatable variants that start with the input: %q", a)
	}
	distinct := map[string]bool{}
	for _, v := range a {
		distinct[v] = true
	}
	if len(distinct) != 20 {
		t.Errorf("only %d of 20 are different", len(distinct))
	}
}

// ---------------------------------------------------------------- fuzz ---

// FuzzAPI mutates valid objects of every type. Findings are saved in
// $KUBEFUZZ_API_OUT and do not stop the fuzzer.
func FuzzAPI(f *testing.F) {
	quiet()
	seeds := loadSeeds(f)
	for i := range seeds {
		f.Add(uint8(i), []byte{}, []byte{})
		// Random edits for every type, so that none depends on the fuzzer
		// growing a script from nothing.
		rnd := rand.New(rand.NewSource(int64(i)))
		for n := 0; n < 2; n++ {
			script, update := make([]byte, 4*(1+n%6)), make([]byte, 8)
			rnd.Read(script)
			rnd.Read(update)
			f.Add(uint8(i), script, update)
		}
	}
	out := os.Getenv("KUBEFUZZ_API_OUT")
	if out == "" {
		out = f.TempDir()
	}
	canary := os.Getenv("KUBEFUZZ_CANARY_WORD")
	var extra []string
	for i := 0; canary != "" && i < 20; i++ { // often enough for a short self-test
		extra = append(extra, canary)
	}
	rec := NewRecorder(out)
	export := os.Getenv("KUBEFUZZ_API_EXPORT")
	one := func(typ uint8, script, update []byte) {
		s := seeds[int(typ)%len(seeds)]
		obj := s.obj.DeepCopyObject()
		Mutate(obj, script, extra)
		watchdog := time.AfterFunc(5*time.Second, func() {
			b, _ := json.Marshal(obj)
			rec.Save(NewFinding("timeout", s.gvk.GroupKind().String(), "", "no result after 5 s", ""), b, script, update)
		})
		res := Run(s.gvk, obj, canary, func(o runtime.Object) { Mutate(o, update, extra) })
		watchdog.Stop()
		rec.Lock()
		defer rec.Unlock()
		if export != "" && res.Accepted { // for the real cluster, see scripts/cluster_fuzz.py
			if f, err := os.OpenFile(export, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
				_, _ = f.Write(append(res.Object, '\n'))
				_ = f.Close()
			}
		}
		c := rec.Count(s.gvk.GroupKind().String())
		c.Tried++
		if res.Accepted {
			c.Accepted++
		}
		c.Findings += len(res.Findings)
		sort.Slice(res.Findings, func(i, j int) bool { return res.Findings[i].Signature < res.Findings[j].Signature })
		for _, fd := range res.Findings {
			rec.Save(fd, res.Object, script, update)
		}
		rec.Flush()
	}
	f.Fuzz(func(t *testing.T, typ uint8, script, update []byte) {
		Variants(64, 4, typ, script, update, func(script, update []byte) { one(typ, script, update) })
	})
}
