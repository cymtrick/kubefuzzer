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

package kubefuzzworld

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	goruntime "runtime"
	"sort"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/klog/v2"

	"k8s.io/kubernetes/pkg/kubefuzzapi"
)

func load(tb testing.TB) (names []string, seeds map[string][]Object) {
	fs := flag.NewFlagSet("klog", flag.ContinueOnError)
	klog.InitFlags(fs)
	_ = fs.Set("logtostderr", "false")
	_ = fs.Set("stderrthreshold", "FATAL")
	klog.SetOutput(io.Discard)
	dir := os.Getenv("KUBEFUZZ_WORLD_SEEDS")
	if dir == "" {
		dir = "testdata"
	}
	seeds = map[string][]Object{}
	only := os.Getenv("KUBEFUZZ_COMPONENTS")
	for name := range components {
		if only != "" && !strings.Contains(","+only+",", ","+name+",") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name+".yaml"))
		if err != nil {
			tb.Fatal(err)
		}
		if seeds[name], err = Load(data); err != nil {
			tb.Fatalf("%s: %v", name, err)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return
}

// expect is something each component must do with its unchanged seeds. Without
// it, "no findings" could mean that nothing ran.
var expect = map[string][]string{
	"deployment": {"create replicasets"}, "replicaset": {"create pods"}, "statefulset": {"create pods", "create persistentvolumeclaims"},
	"daemonset": {"create pods"}, "job": {"create pods"}, "cronjob": {"create jobs"}, "endpointslice": {"create endpointslices"},
	"scheduler": {"node node-", "no node, preemption: "},
	"iptables":  {"rules"}, "nftables": {"rules"},
}

func TestSeedsReachTheComponent(t *testing.T) {
	names, seeds := load(t)
	for _, name := range names {
		w, err := Build(name, seeds[name], nil, nil, nil)
		if err != nil {
			t.Error(err)
			continue
		}
		w.Run()
		trace := strings.Join(w.Trace, "\n")
		for _, e := range expect[name] {
			if !strings.Contains(trace, e) {
				t.Errorf("%s: expected %q", name, e)
			}
		}
		if len(expect[name]) == 0 {
			t.Errorf("%s: nothing is expected of it", name)
		}
		for _, f := range w.Findings {
			t.Errorf("%s: %s in %s: %.500s\n%.1500s", name, f.Kind, f.Step, f.Message, f.Stack)
		}
		t.Logf("%s: %s", name, strings.Join(w.Trace, "; "))
	}
}

// Refusals that come from an unchecked template are known, all others count.
func TestRefusedWrites(t *testing.T) {
	for _, c := range []struct {
		kind   string
		fields []string
		known  bool
	}{
		{"Pod", []string{"metadata.finalizers[0]"}, true},
		{"Pod", []string{"metadata.labels"}, false},
		{"Pod", []string{"metadata.finalizers", "spec.containers"}, false},
		{"Job", []string{"metadata.labels", "metadata.annotations"}, true},
		{"Job", []string{"metadata.name"}, false},
		{"PersistentVolumeClaim", []string{"metadata.ownerReferences[0].uid"}, true},
		{"PersistentVolumeClaim", []string{"metadata.name"}, false},
		{"ReplicaSet", []string{"metadata.labels"}, false},
		{"Pod", nil, false},
	} {
		var errs field.ErrorList
		for _, f := range c.fields {
			errs = append(errs, field.Invalid(field.NewPath(f), "x", "y"))
		}
		err := apierrors.NewInvalid(schema.GroupKind{Kind: c.kind}, "a", errs)
		if got := onlyTemplateMetadata(c.kind, err); got != c.known {
			t.Errorf("%s %v: known = %v", c.kind, c.fields, got)
		}
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	names, seeds := load(t)
	script := []byte("a script that is long enough to edit several objects of a world")
	for _, name := range names {
		a, _ := Build(name, seeds[name], script, script[7:], nil)
		b, _ := Build(name, seeds[name], script, script[7:], nil)
		if a == nil || b == nil {
			t.Errorf("%s: not built", name)
		} else if !bytes.Equal(a.JSON(), b.JSON()) {
			t.Errorf("%s: two different worlds", name)
		}
	}
}

// FuzzWorld edits the seeds of every component. Findings are saved in
// $KUBEFUZZ_API_OUT and do not stop the fuzzer.
func FuzzWorld(f *testing.F) {
	names, seeds := load(f)
	for i := range names {
		f.Add(uint8(i), []byte{}, []byte{})
		rnd := rand.New(rand.NewSource(int64(i)))
		for n := 0; n < 24; n++ {
			script, update := make([]byte, 5*(1+n%8)), make([]byte, 5*(n%3))
			rnd.Read(script)
			rnd.Read(update)
			f.Add(uint8(i), script, update)
		}
	}
	out := os.Getenv("KUBEFUZZ_API_OUT")
	if out == "" {
		out = f.TempDir()
	}
	word := os.Getenv("KUBEFUZZ_CANARY_WORD")
	var extra []string
	if word != "" {
		n := 100 // often enough for a short self-test
		if strings.HasSuffix(word, "goroutine") {
			n = 10 // each one restarts the fuzzer
		}
		for i := 0; i < n; i++ {
			extra = append(extra, word)
		}
	}
	rec := kubefuzzapi.NewRecorder(out)
	// A panic in a goroutine ends the process, and Go loses the input if that
	// happens during its warm-up. So each input is noted before it runs. The
	// coordinator replays what a dead worker left and lists it in "skip".
	running := filepath.Join(out, fmt.Sprintf("running-%d", os.Getpid()))
	skip := map[string]bool{}
	if data, err := os.ReadFile(filepath.Join(out, "skip")); err == nil {
		for _, l := range strings.Fields(string(data)) {
			skip[l] = true
		}
	}
	one := func(comp uint8, script, update []byte) {
		note := fmt.Sprintf("go test fuzz v1\nbyte(%q)\n[]byte(%q)\n[]byte(%q)\n", rune(comp), script, update)
		if sum := sha1.Sum([]byte(note)); skip[hex.EncodeToString(sum[:])] {
			return // crashed before
		}
		_ = os.WriteFile(running, []byte(note), 0o600)
		defer os.Remove(running)
		name := names[int(comp)%len(names)]
		w, err := Build(name, seeds[name], script, update, extra)
		if err != nil {
			return
		}
		stop := make(chan struct{})
		go watch(rec, w, script, update, stop)
		w.Run()
		current.Store(w)
		func() {
			defer func() {
				if r := recover(); r != nil {
					w.report("panic", "planted", "")
				}
			}()
			canary(w, word)
		}()
		close(stop)
		rec.Lock()
		defer rec.Unlock()
		c := rec.Count(name)
		c.Tried++
		if w.Mutated > 0 {
			c.Accepted++
		}
		c.Findings += len(w.Findings)
		for _, fd := range w.Findings {
			rec.Save(fd, w.JSON(), script, update)
		}
		rec.Flush()
	}
	f.Fuzz(func(t *testing.T, comp uint8, script, update []byte) {
		kubefuzzapi.Variants(16, 5, comp, script, update, func(script, update []byte) { one(comp, script, update) })
	})
}

// watch reports an input that hangs or uses a lot of memory, and ends the
// process before the machine suffers.
func watch(rec *kubefuzzapi.Recorder, w *World, script, update []byte, stop <-chan struct{}) {
	begin := time.Now()
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
		}
		var m goruntime.MemStats
		goruntime.ReadMemStats(&m)
		kind := ""
		if m.HeapAlloc > 1500<<20 {
			kind = "memory"
		} else if time.Since(begin) > 10*time.Second {
			kind = "timeout"
		}
		if kind != "" {
			buf := make([]byte, 1<<20)
			buf = buf[:goruntime.Stack(buf, true)]
			fd := kubefuzzapi.NewFinding(kind, w.Component, "", "stopped the worker", "")
			fd.Stack = string(buf)
			rec.Save(fd, w.JSON(), script, update)
			os.Exit(3)
		}
	}
}
