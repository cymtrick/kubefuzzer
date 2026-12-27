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
	"crypto/sha1"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/klog/v2"
	"k8s.io/kubernetes/pkg/kubelet"
)

// Finding kinds.
const (
	KindNilDeref    = "nil-pointer-dereference"
	KindNilMap      = "nil-map-write"
	KindIndex       = "index-out-of-range"
	KindSlice       = "slice-bounds-out-of-range"
	KindDivZero     = "integer-divide-by-zero"
	KindTypeAssert  = "bad-type-assertion"
	KindConcurrent  = "concurrent-map-access"
	KindDeadlock    = "deadlock"
	KindOOM         = "out-of-memory"
	KindPanic       = "panic"
	KindInvariant   = "invariant-violation"
	KindTimeout     = "timeout"
	KindHarnessFail = "harness-error"
)

// Finding is one problem the kubelet showed for an input.
type Finding struct {
	Kind      string `json:"kind"`
	Step      string `json:"step,omitempty"`
	Message   string `json:"message"`
	TopFrame  string `json:"topFrame,omitempty"`
	Stack     string `json:"stack,omitempty"`
	Signature string `json:"signature"`
	// Known is the upstream issue that already covers this finding, if any.
	Known string `json:"known,omitempty"`
	// InOtherGoroutine: the panic happened in a goroutine the kubelet spawned,
	// so it would take down a real kubelet process.
	InOtherGoroutine bool `json:"inOtherGoroutine,omitempty"`
}

// Report is the outcome for one Input.
type Report struct {
	Input      Input                   `json:"input"`
	Ran        bool                    `json:"ran"`
	Result     *kubelet.KubeFuzzResult `json:"result,omitempty"`
	Findings   []Finding               `json:"findings,omitempty"`
	DurationMs int64                   `json:"durationMs"`
}

// Crashed reports whether a panic-class finding exists.
func (r *Report) Crashed() bool {
	for _, f := range r.Findings {
		if f.Kind != KindInvariant && f.Kind != KindHarnessFail {
			return true
		}
	}
	return false
}

// Options configure a run.
type Options struct {
	Scenarios kubelet.KubeFuzzScenario
	Node      *v1.Node
	// AutoCreateRefs creates ConfigMaps/Secrets the pod references so env and
	// volume code processes real data instead of stopping at "not found".
	AutoCreateRefs bool
	// Canary enables deliberately planted bugs (container names starting with
	// "kfcanary") to prove the pipeline detects crashes end to end.
	Canary bool
}

// DefaultOptions are what the CLI and fuzzers use.
func DefaultOptions() Options {
	return Options{Scenarios: kubelet.KubeFuzzAll, AutoCreateRefs: true, Canary: os.Getenv("KUBEFUZZ_CANARY") == "1"}
}

var quietOnce sync.Once

// QuietKlog silences kubelet logging; at fuzzing speed it is pure overhead.
// KUBEFUZZ_VERBOSE=N keeps logs at that verbosity on stderr.
func QuietKlog() {
	quietOnce.Do(func() {
		fs := flag.NewFlagSet("klog", flag.ContinueOnError)
		klog.InitFlags(fs)
		if v := os.Getenv("KUBEFUZZ_VERBOSE"); v != "" {
			_ = fs.Set("v", v)
			return
		}
		_ = fs.Set("logtostderr", "false")
		_ = fs.Set("alsologtostderr", "false")
		_ = fs.Set("stderrthreshold", "FATAL")
		klog.SetOutput(io.Discard)
		klog.LogToStderr(false)
	})
}

var currentStep struct {
	sync.Mutex
	name string
}

// StepListener, if set, is told about every kubelet step as it starts. The
// CLI child uses it to tell its parent where a hard crash happened.
var StepListener func(step string)

func init() {
	kubelet.KubeFuzzStepHook = func(s string) {
		currentStep.Lock()
		currentStep.name = s
		currentStep.Unlock()
		if StepListener != nil {
			StepListener(s)
		}
	}
}

// CurrentStep is the kubelet step in progress (for crash reports from
// signal/abort paths).
func CurrentStep() string {
	currentStep.Lock()
	defer currentStep.Unlock()
	return currentStep.name
}

// referencedObjects creates the ConfigMaps/Secrets a pod points at, with every
// key it asks for, unless the manifest already provided them.
func referencedObjects(pod *v1.Pod, provided []interface{}) []interface{} {
	have := map[string]bool{}
	for _, o := range provided {
		switch t := o.(type) {
		case *v1.ConfigMap:
			have["cm/"+t.Name] = true
		case *v1.Secret:
			have["secret/"+t.Name] = true
		}
	}
	cms := map[string]map[string]string{}
	secrets := map[string]map[string][]byte{}
	addCM := func(name, key string) {
		if name == "" || have["cm/"+name] {
			return
		}
		if cms[name] == nil {
			cms[name] = map[string]string{"key": "value"}
		}
		if key != "" {
			cms[name][key] = "kubefuzz-" + key
		}
	}
	addSecret := func(name, key string) {
		if name == "" || have["secret/"+name] {
			return
		}
		if secrets[name] == nil {
			secrets[name] = map[string][]byte{"key": []byte("value")}
		}
		if key != "" {
			secrets[name][key] = []byte("kubefuzz-" + key)
		}
	}
	visit := func(cs []v1.Container) {
		for _, c := range cs {
			for _, e := range c.Env {
				if e.ValueFrom == nil {
					continue
				}
				if r := e.ValueFrom.ConfigMapKeyRef; r != nil {
					addCM(r.Name, r.Key)
				}
				if r := e.ValueFrom.SecretKeyRef; r != nil {
					addSecret(r.Name, r.Key)
				}
			}
			for _, ef := range c.EnvFrom {
				if ef.ConfigMapRef != nil {
					addCM(ef.ConfigMapRef.Name, "")
				}
				if ef.SecretRef != nil {
					addSecret(ef.SecretRef.Name, "")
				}
			}
		}
	}
	visit(pod.Spec.InitContainers)
	visit(pod.Spec.Containers)
	for _, ec := range pod.Spec.EphemeralContainers {
		visit([]v1.Container{v1.Container(ec.EphemeralContainerCommon)})
	}
	for _, vol := range pod.Spec.Volumes {
		if vol.ConfigMap != nil {
			addCM(vol.ConfigMap.Name, "")
			for _, it := range vol.ConfigMap.Items {
				addCM(vol.ConfigMap.Name, it.Key)
			}
		}
		if vol.Secret != nil {
			addSecret(vol.Secret.SecretName, "")
			for _, it := range vol.Secret.Items {
				addSecret(vol.Secret.SecretName, it.Key)
			}
		}
		if vol.Projected != nil {
			for _, src := range vol.Projected.Sources {
				if src.ConfigMap != nil {
					addCM(src.ConfigMap.Name, "")
				}
				if src.Secret != nil {
					addSecret(src.Secret.Name, "")
				}
			}
		}
	}
	for _, ps := range pod.Spec.ImagePullSecrets {
		if ps.Name != "" && !have["secret/"+ps.Name] {
			secrets[ps.Name] = map[string][]byte{v1.DockerConfigJsonKey: []byte(`{"auths":{"registry.example":{"auth":"dXNlcjpwYXNz"}}}`)}
		}
	}
	out := append([]interface{}{}, provided...)
	for name, data := range cms {
		out = append(out, &v1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: pod.Namespace}, Data: data})
	}
	for name, data := range secrets {
		typ := v1.SecretTypeOpaque
		if _, ok := data[v1.DockerConfigJsonKey]; ok {
			typ = v1.SecretTypeDockerConfigJson
		}
		out = append(out, &v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: pod.Namespace}, Type: typ, Data: data})
	}
	return out
}

// canary plants bugs that mimic real kubelet crashes, to prove detection works.
func canary(pod *v1.Pod) {
	for _, c := range pod.Spec.Containers {
		switch {
		case strings.Contains(c.Name, "kfcanary-goroutine"):
			done := make(chan struct{})
			go func() {
				defer close(done)
				var m map[string]int
				m[c.Name] = 1 // unrecoverable: panics outside the calling goroutine
			}()
			<-done
		case strings.Contains(c.Name, "kfcanary"):
			var cfg *v1.SecurityContext
			_ = *cfg.Privileged // nil pointer dereference on the calling goroutine
		}
	}
}

// RunInput runs one input through the kubelet harness. Panics on the calling
// goroutine are converted into findings; panics in kubelet-spawned goroutines
// kill the process (run the CLI's isolated mode to survive those).
func RunInput(in Input, opts Options) (rep Report) {
	rep.Input = in
	if in.Rejected || in.Pod == nil {
		return rep
	}
	start := time.Now()
	defer func() {
		rep.DurationMs = time.Since(start).Milliseconds()
		for i := range rep.Findings {
			rep.Findings[i].Known = KnownBug(in.Pod, rep.Findings[i])
		}
	}()

	objs := in.Objects
	if opts.AutoCreateRefs {
		objs = referencedObjects(in.Pod, in.Objects)
	}
	env, err := newEnvSafe(opts.Node, objs)
	if err != nil {
		rep.Findings = append(rep.Findings, Finding{Kind: KindHarnessFail, Message: err.Error(), Signature: "harness"})
		return rep
	}
	defer env.Close()

	defer func() {
		if r := recover(); r != nil {
			stack := string(debug.Stack())
			rep.Findings = append(rep.Findings, FindingFromPanic(fmt.Sprint(r), stack, CurrentStep(), false))
		}
	}()
	rep.Ran = true
	if opts.Canary {
		canary(in.Pod)
	}
	scen := opts.Scenarios
	if scen == 0 {
		scen = kubelet.KubeFuzzAll
	}
	rep.Result = env.Run(in.Pod, scen)
	if in.APIValid {
		for _, inv := range rep.Result.Invariants {
			rep.Findings = append(rep.Findings, Finding{Kind: KindInvariant, Message: inv, Signature: signature(KindInvariant, []string{normalizeInvariant(inv)})})
		}
	}
	return rep
}

// newEnvSafe keeps harness wiring bugs from being reported as kubelet crashes.
func newEnvSafe(node *v1.Node, objs []interface{}) (env *kubelet.KubeFuzzEnv, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic while building the test kubelet (harness bug, not a finding): %v\n%s", r, debug.Stack())
		}
	}()
	return kubelet.NewKubeFuzzEnv(node, objs...)
}

var invariantNoise = regexp.MustCompile(`"[^"]*"|[0-9a-f]{8}-[0-9a-f-]{27}`)

func normalizeInvariant(s string) string { return invariantNoise.ReplaceAllString(s, "_") }

// ClassifyPanic maps a Go panic / fatal error message to a finding kind.
func ClassifyPanic(msg string) string {
	switch {
	case strings.Contains(msg, "nil pointer dereference"):
		return KindNilDeref
	case strings.Contains(msg, "assignment to entry in nil map"):
		return KindNilMap
	case strings.Contains(msg, "index out of range"):
		return KindIndex
	case strings.Contains(msg, "slice bounds out of range"):
		return KindSlice
	case strings.Contains(msg, "integer divide by zero"):
		return KindDivZero
	case strings.Contains(msg, "interface conversion"):
		return KindTypeAssert
	case strings.Contains(msg, "concurrent map"):
		return KindConcurrent
	case strings.Contains(msg, "all goroutines are asleep"):
		return KindDeadlock
	case strings.Contains(msg, "out of memory"):
		return KindOOM
	}
	return KindPanic
}

type frame struct{ fn, loc string }

// parseFrames reads the first goroutine block of a Go traceback.
func parseFrames(stack string) []frame {
	lines := strings.Split(stack, "\n")
	var out []frame
	inBlock := false
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if strings.HasPrefix(l, "goroutine ") {
			if inBlock && len(out) > 0 {
				break
			}
			inBlock = true
			continue
		}
		if !inBlock || l == "" || strings.HasPrefix(l, "\t") || strings.HasPrefix(l, "created by") {
			if inBlock && l == "" && len(out) > 0 {
				break
			}
			continue
		}
		fn := l
		if p := strings.LastIndex(fn, "("); p > 0 {
			fn = fn[:p]
		}
		loc := ""
		if i+1 < len(lines) && strings.HasPrefix(lines[i+1], "\t") {
			loc = strings.TrimSpace(lines[i+1])
			if p := strings.LastIndex(loc, " +0x"); p > 0 {
				loc = loc[:p]
			}
			if p := strings.Index(loc, "/k8s.io/"); p >= 0 {
				loc = loc[p+1:]
			} else if p := strings.Index(loc, "/pkg/"); p >= 0 {
				loc = loc[p+1:]
			}
			i++
		}
		out = append(out, frame{fn: fn, loc: loc})
	}
	return out
}

func interesting(f frame) bool {
	return !strings.HasPrefix(f.fn, "runtime.") && !strings.HasPrefix(f.fn, "runtime/debug.") &&
		!strings.HasPrefix(f.fn, "panic(") && !strings.HasPrefix(f.fn, "panic") &&
		!strings.Contains(f.fn, "pkg/kubefuzz.") && !strings.HasPrefix(f.fn, "main.") &&
		!strings.HasPrefix(f.fn, "_cgoexp")
}

func signature(kind string, parts []string) string {
	h := sha1.Sum([]byte(kind + "|" + strings.Join(parts, "|")))
	return hex.EncodeToString(h[:6])
}

// FindingFromPanic builds a deduplicated finding from a panic message and
// traceback. The signature hashes kind + top 3 non-runtime frames, so the same
// bug reached through different inputs collapses to one finding.
func FindingFromPanic(msg, stack, step string, otherGoroutine bool) Finding {
	kind := ClassifyPanic(msg)
	f := Finding{Kind: kind, Step: step, Message: strings.TrimSpace(msg), Stack: stack, InOtherGoroutine: otherGoroutine}
	var top []string
	for _, fr := range parseFrames(stack) {
		if !interesting(fr) {
			continue
		}
		if f.TopFrame == "" {
			f.TopFrame = fr.fn + " (" + fr.loc + ")"
		}
		top = append(top, fr.fn)
		if len(top) == 3 {
			break
		}
	}
	f.Signature = signature(kind, top)
	return f
}

// ParseCrashOutput extracts a finding from a crashed process's stderr
// (an unrecovered panic or fatal error). ok=false if none is present.
func ParseCrashOutput(stderr string) (Finding, bool) {
	idx := strings.Index(stderr, "\npanic: ")
	if strings.HasPrefix(stderr, "panic: ") {
		idx = 0
	} else if idx >= 0 {
		idx++
	}
	if idx < 0 {
		idx = strings.Index(stderr, "fatal error: ")
	}
	if idx < 0 {
		return Finding{}, false
	}
	rest := stderr[idx:]
	msg := rest
	if nl := strings.Index(rest, "\n"); nl >= 0 {
		msg = rest[:nl]
	}
	msg = strings.TrimPrefix(strings.TrimPrefix(msg, "panic: "), "fatal error: ")
	// "panic: X [recovered]" chains: the original cause is the first line.
	return FindingFromPanic(msg, rest, "", true), true
}

// GoroutineCount helps detect harness or kubelet goroutine leaks per input.
func GoroutineCount() int { return runtime.NumGoroutine() }
