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
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"sync"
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

// ---------------------------------------------------------------- fuzz ---

type count struct{ Tried, Accepted, Findings int }

type recorder struct {
	sync.Mutex
	dir    string
	counts map[string]*count
	last   time.Time
}

// flush writes this worker's numbers; the coordinator kills workers at the end.
func (r *recorder) flush(force bool) {
	if !force && time.Since(r.last) < time.Second {
		return
	}
	r.last = time.Now()
	b, _ := json.Marshal(r.counts)
	tmp := filepath.Join(r.dir, fmt.Sprintf(".stats-%d", os.Getpid()))
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(r.dir, fmt.Sprintf("stats-%d.json", os.Getpid())))
	}
}

// save keeps the first object of each finding.
func (r *recorder) save(f Finding, object, script, update []byte) {
	dir := filepath.Join(r.dir, "findings", f.Kind+"-"+f.Signature)
	if os.MkdirAll(filepath.Dir(dir), 0o700) != nil || os.Mkdir(dir, 0o700) != nil {
		return // already known
	}
	_ = os.WriteFile(filepath.Join(dir, "object.json"), object, 0o600)
	b, _ := json.MarshalIndent(map[string]interface{}{"finding": f, "script": script, "update": update}, "", "  ")
	_ = os.WriteFile(filepath.Join(dir, "report.json"), b, 0o600)
}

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
		for n := 0; n < 16; n++ {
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
	if canary != "" {
		extra = []string{canary}
	}
	rec := &recorder{dir: out, counts: map[string]*count{}}
	f.Fuzz(func(t *testing.T, typ uint8, script, update []byte) {
		s := seeds[int(typ)%len(seeds)]
		obj := s.obj.DeepCopyObject()
		Mutate(obj, script, extra)
		watchdog := time.AfterFunc(5*time.Second, func() {
			b, _ := json.Marshal(obj)
			rec.save(finding("timeout", s.gvk.GroupKind().String(), "", "no result after 5 s", ""), b, script, update)
		})
		res := Run(s.gvk, obj, canary, func(o runtime.Object) { Mutate(o, update, extra) })
		watchdog.Stop()
		rec.Lock()
		defer rec.Unlock()
		name := s.gvk.GroupKind().String()
		c := rec.counts[name]
		if c == nil {
			c = &count{}
			rec.counts[name] = c
		}
		c.Tried++
		if res.Accepted {
			c.Accepted++
		}
		c.Findings += len(res.Findings)
		sort.Slice(res.Findings, func(i, j int) bool { return res.Findings[i].Signature < res.Findings[j].Signature })
		for _, fd := range res.Findings {
			rec.save(fd, res.Object, script, update)
		}
		rec.flush(false)
	})
}
