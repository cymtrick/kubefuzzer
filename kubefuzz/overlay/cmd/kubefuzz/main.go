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

// kubefuzz checks Kubernetes manifests against the real kubelet code paths.
//
//	kubefuzz check pod.yaml deploy.yaml     one-shot check
//	kubefuzz watch ./manifests              re-check every time a file is saved
//	kubefuzz repro crash-1234               replay a libFuzzer crash input
//	kubefuzz seed -o corpus *.yaml          build a fuzzer seed corpus
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	v1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	"k8s.io/kubernetes/pkg/kubefuzz"
	"k8s.io/kubernetes/pkg/kubelet"
)

const childCmd = "__child"

type cliFlags struct {
	jsonOut     bool
	timeout     time.Duration
	findingsDir string
	scenarios   string
	noStatic    bool
	canary      bool
	verbose     bool
}

func (f *cliFlags) register(fs *flag.FlagSet) {
	fs.BoolVar(&f.jsonOut, "json", false, "print one JSON report per line instead of text")
	fs.DurationVar(&f.timeout, "timeout", 60*time.Second, "per-file time limit; exceeding it is reported as a hang")
	fs.StringVar(&f.findingsDir, "findings", "findings", "directory for crash reproducers (empty to disable)")
	fs.StringVar(&f.scenarios, "scenarios", "all", "comma list: resync,update,status,delete,cleanup or all (admit+sync always runs)")
	fs.BoolVar(&f.noStatic, "no-static", false, "skip the static-pod (kubelet manifest dir) path for bare Pods")
	fs.BoolVar(&f.canary, "canary", false, "enable planted test bugs (containers named kfcanary*)")
	fs.BoolVar(&f.verbose, "v", false, "show step timings and kubelet errors for clean results")
}

func parseScenarios(s string) (kubelet.KubeFuzzScenario, error) {
	if s == "" || s == "all" {
		return kubelet.KubeFuzzAll, nil
	}
	sc := kubelet.KubeFuzzAdmitSync
	for _, p := range strings.Split(s, ",") {
		switch strings.TrimSpace(p) {
		case "resync":
			sc |= kubelet.KubeFuzzResync
		case "update":
			sc |= kubelet.KubeFuzzUpdate
		case "status":
			sc |= kubelet.KubeFuzzStatus
		case "delete":
			sc |= kubelet.KubeFuzzDelete
		case "cleanup":
			sc |= kubelet.KubeFuzzCleanup
		case "sync", "admit", "":
		default:
			return 0, fmt.Errorf("unknown scenario %q (want resync,update,status,delete,cleanup,all)", p)
		}
	}
	return sc, nil
}

func usage() {
	fmt.Fprint(os.Stderr, `kubefuzz: run Kubernetes manifests through the real kubelet code and report crashes.

Usage:
  kubefuzz check [flags] FILE...        check manifests once
  kubefuzz watch [flags] PATH...        re-check manifests whenever they are saved
  kubefuzz repro [flags] CRASHFILE...   replay libFuzzer crash/timeout inputs
  kubefuzz export CRASHFILE             print the pod and the objects it needs as JSON
  kubefuzz seed -o DIR FILE...          write fuzzer seeds from manifests

Run "kubefuzz <command> -h" for flags.
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case childCmd:
		err = runChild(args)
	case "check":
		err = cmdCheck(args)
	case "watch":
		err = cmdWatch(args)
	case "repro":
		err = cmdRepro(args)
	case "export":
		err = cmdExport(args)
	case "seed":
		err = cmdSeed(args)
	case "-h", "--help", "help":
		usage()
		return
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		var ex exitErr
		if errors.As(err, &ex) {
			os.Exit(int(ex))
		}
		fmt.Fprintln(os.Stderr, "kubefuzz:", err)
		os.Exit(1)
	}
}

type exitErr int

func (e exitErr) Error() string { return fmt.Sprintf("exit %d", int(e)) }

// ---------------------------------------------------------------- child ---

// childEvent is the line protocol between parent and isolated child.
type childEvent struct {
	Event  string            `json:"event"` // begin | report
	Index  int               `json:"index"`
	Label  string            `json:"label,omitempty"`
	Report *kubefuzz.Report  `json:"report,omitempty"`
	Pod    *v1.Pod           `json:"pod,omitempty"`
	Input  *kubefuzz.Input   `json:"input,omitempty"`
}

func loadInputs(kind, path string, noStatic bool) ([]kubefuzz.Input, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if kind == "proto" {
		fi, err := kubefuzz.DecodeFuzzInput(data)
		if err != nil {
			return nil, err
		}
		in := kubefuzz.InputFromPod(fi.Pod, kubefuzz.FuzzAll)
		in.Label = filepath.Base(path) + " " + in.Label
		return []kubefuzz.Input{in}, nil
	}
	ins, err := kubefuzz.InputsFromYAML(path, data)
	if noStatic {
		var keep []kubefuzz.Input
		for _, in := range ins {
			if in.Origin != kubefuzz.OriginStatic {
				keep = append(keep, in)
			}
		}
		ins = keep
	}
	return ins, err
}

func runChild(args []string) error {
	fs := flag.NewFlagSet(childCmd, flag.ExitOnError)
	kind := fs.String("kind", "yaml", "yaml|proto")
	skip := fs.Int("skip", 0, "skip the first N inputs (resume after a crash)")
	scen := fs.String("scenarios", "all", "")
	noStatic := fs.Bool("no-static", false, "")
	_ = fs.Parse(args)
	kubefuzz.QuietKlog()
	sc, err := parseScenarios(*scen)
	if err != nil {
		return err
	}
	ins, err := loadInputs(*kind, fs.Arg(0), *noStatic)
	if err != nil && len(ins) == 0 {
		return err
	}
	out := bufio.NewWriter(os.Stdout)
	enc := json.NewEncoder(out)
	kubefuzz.StepListener = func(step string) {
		if step != "" {
			fmt.Fprintf(os.Stderr, "KUBEFUZZ-STEP %s\n", step)
		}
	}
	opts := kubefuzz.DefaultOptions()
	opts.Scenarios = sc
	if *kind == "proto" {
		// Run what the fuzzer ran: its node and, unless overridden, its scenarios.
		data, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return err
		}
		fi, err := kubefuzz.DecodeFuzzInput(data)
		if err != nil {
			return err
		}
		if os.Getenv("KUBEFUZZ_NO_NODE") != "1" {
			opts.Node = fi.Node
		}
		if fi.Scenarios != 0 && *scen == "all" {
			opts.Scenarios = kubelet.KubeFuzzScenario(fi.Scenarios) | kubelet.KubeFuzzAdmitSync
		}
	}
	for i, in := range ins {
		if i < *skip {
			continue
		}
		_ = enc.Encode(childEvent{Event: "begin", Index: i, Label: in.Label, Pod: in.Pod, Input: &in})
		_ = out.Flush()
		rep := kubefuzz.RunInput(in, opts)
		_ = enc.Encode(childEvent{Event: "report", Index: i, Report: &rep, Pod: in.Pod})
		_ = out.Flush()
	}
	return nil
}

// --------------------------------------------------------------- parent ---

type checkedInput struct {
	report kubefuzz.Report
	pod    *v1.Pod
}

// checkFile runs one file in isolated children, restarting after hard
// crashes so later documents are still checked.
func checkFile(ctx context.Context, f *cliFlags, kind, path string) ([]checkedInput, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	var results []checkedInput
	skip := 0
	for attempt := 0; attempt < 64; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, f.timeout)
		args := []string{childCmd, "-kind", kind, "-skip", fmt.Sprint(skip), "-scenarios", f.scenarios}
		if f.noStatic {
			args = append(args, "-no-static")
		}
		args = append(args, path)
		cmd := exec.CommandContext(cctx, self, args...)
		env := append(os.Environ(), "GOTRACEBACK=all")
		if f.canary {
			env = append(env, "KUBEFUZZ_CANARY=1")
		}
		cmd.Env = env
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			cancel()
			return results, err
		}
		if err := cmd.Start(); err != nil {
			cancel()
			return results, err
		}
		var inflight *childEvent
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 1<<20), 64<<20)
		for sc.Scan() {
			var ev childEvent
			if json.Unmarshal(sc.Bytes(), &ev) != nil {
				continue
			}
			switch ev.Event {
			case "begin":
				e := ev
				inflight = &e
			case "report":
				results = append(results, checkedInput{report: *ev.Report, pod: ev.Pod})
				inflight = nil
				skip = ev.Index + 1
			}
		}
		waitErr := cmd.Wait()
		timedOut := errors.Is(cctx.Err(), context.DeadlineExceeded)
		cancel()
		if inflight == nil {
			if waitErr != nil && !timedOut && len(results) == 0 {
				msg := strings.TrimSpace(stderr.String())
				if msg == "" {
					msg = waitErr.Error()
				}
				return results, fmt.Errorf("%s: %s", path, lastLines(msg, 5))
			}
			return results, nil
		}
		// The child died (or hung) in the middle of an input.
		rep := kubefuzz.Report{Ran: true}
		if inflight.Input != nil {
			rep.Input = *inflight.Input
		} else {
			rep.Input = kubefuzz.Input{Label: inflight.Label}
		}
		step := lastStep(stderr.String())
		switch {
		case timedOut:
			rep.Findings = append(rep.Findings, kubefuzz.Finding{Kind: kubefuzz.KindTimeout, Step: step,
				Message: fmt.Sprintf("kubelet did not finish within %s (hang or deadlock)", f.timeout), Signature: "timeout-" + step})
		default:
			if fd, ok := kubefuzz.ParseCrashOutput(stderr.String()); ok {
				fd.Step = step
				rep.Findings = append(rep.Findings, fd)
			} else {
				rep.Findings = append(rep.Findings, kubefuzz.Finding{Kind: kubefuzz.KindPanic, Step: step,
					Message: fmt.Sprintf("process died: %v: %s", waitErr, lastLines(stderr.String(), 5)), Signature: "died"})
			}
		}
		results = append(results, checkedInput{report: rep, pod: inflight.Pod})
		skip = inflight.Index + 1
	}
	return results, nil
}

func lastStep(stderr string) string {
	step := ""
	for _, l := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(l, "KUBEFUZZ-STEP ") {
			step = strings.TrimPrefix(l, "KUBEFUZZ-STEP ")
		}
	}
	return step
}

func lastLines(s string, n int) string {
	var keep []string
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if !strings.HasPrefix(l, "KUBEFUZZ-STEP ") {
			keep = append(keep, l)
		}
	}
	if len(keep) > n {
		keep = keep[len(keep)-n:]
	}
	return strings.Join(keep, "\n")
}

// ---------------------------------------------------------------- output ---

var useColor = func() bool {
	st, err := os.Stdout.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == ""
}()

func color(code, s string) string {
	if !useColor {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

func printReport(f *cliFlags, ci checkedInput) {
	r := ci.report
	if f.jsonOut {
		b, _ := json.Marshal(r)
		fmt.Println(string(b))
		return
	}
	origin := map[kubefuzz.Origin]string{
		kubefuzz.OriginAPI:    "kubectl apply path",
		kubefuzz.OriginStatic: "static pod path  ",
		kubefuzz.OriginFuzz:   "fuzz input       ",
	}[r.Input.Origin]
	if origin == "" {
		origin = "input            "
	}
	head := fmt.Sprintf("  %s  %s", origin, r.Input.Label)
	switch {
	case r.Input.Rejected:
		fmt.Println(head)
		fmt.Printf("      %s never reaches the kubelet:\n", color("33", "REJECTED"))
		for i, e := range r.Input.RejectReasons {
			if i == 6 {
				fmt.Printf("        ... %d more\n", len(r.Input.RejectReasons)-i)
				break
			}
			fmt.Printf("        - %s\n", e)
		}
	case r.Crashed():
		fmt.Println(head)
		for _, fd := range r.Findings {
			if fd.Kind == kubefuzz.KindInvariant || fd.Kind == kubefuzz.KindHarnessFail {
				continue
			}
			where := ""
			if fd.InOtherGoroutine {
				where = " (in a kubelet goroutine: this would crash the kubelet process)"
			}
			fmt.Printf("      %s %s during %q%s\n", color("1;31", "CRASH"), fd.Kind, fd.Step, where)
			fmt.Printf("        message: %s\n", fd.Message)
			if fd.TopFrame != "" {
				fmt.Printf("        at:      %s\n", fd.TopFrame)
			}
			if !r.Input.APIValid {
				fmt.Printf("        note:    pod fails API validation, so a real kubelet may never receive it\n")
			}
			if dir := saveFinding(f, ci, fd); dir != "" {
				fmt.Printf("        saved:   %s\n", dir)
			}
		}
		printInvariants(r)
	case len(r.Findings) > 0:
		fmt.Println(head)
		printInvariants(r)
		for _, fd := range r.Findings {
			if fd.Kind == kubefuzz.KindHarnessFail {
				fmt.Printf("      %s %s\n", color("35", "HARNESS ERROR"), fd.Message)
			}
		}
	default:
		phase := ""
		if r.Result != nil && r.Result.FinalPhase != "" {
			phase = " final phase " + string(r.Result.FinalPhase)
		}
		fmt.Printf("%s\n      %s no crash, no nil dereference, no invariant violation (%d ms%s)\n", head, color("32", "OK"), r.DurationMs, phase)
		if r.Result != nil && r.Result.RejectMsg != "" {
			fmt.Printf("        kubelet admission rejected the pod: %s\n", r.Result.RejectMsg)
		}
		if f.verbose && r.Result != nil {
			for _, s := range r.Result.Steps {
				fmt.Printf("        %-10s %6.1f ms  phase=%-9s running=%d", s.Name, float64(s.Duration.Microseconds())/1000, s.Phase, s.Running)
				if len(s.Errors) > 0 {
					fmt.Printf("  kubelet reported: %s", strings.Join(dedupe(s.Errors), "; "))
				}
				fmt.Println()
			}
		}
	}
}

func printInvariants(r kubefuzz.Report) {
	for _, fd := range r.Findings {
		if fd.Kind == kubefuzz.KindInvariant {
			fmt.Printf("      %s %s\n", color("1;35", "INVARIANT"), fd.Message)
		}
	}
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if len(s) > 160 {
			s = s[:160] + "..."
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

var saveMu sync.Mutex

// saveFinding stores one reproducer per unique signature.
func saveFinding(f *cliFlags, ci checkedInput, fd kubefuzz.Finding) string {
	if f.findingsDir == "" {
		return ""
	}
	saveMu.Lock()
	defer saveMu.Unlock()
	dir := filepath.Join(f.findingsDir, fd.Kind+"-"+fd.Signature)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	if ci.pod != nil {
		if b, err := yaml.Marshal(ci.pod); err == nil {
			_ = os.WriteFile(filepath.Join(dir, "pod-as-kubelet-received.yaml"), b, 0o644)
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "stack.txt"), []byte(fd.Message+"\n\n"+fd.Stack), 0o644)
	b, _ := json.MarshalIndent(ci.report, "", "  ")
	_ = os.WriteFile(filepath.Join(dir, "report.json"), b, 0o644)
	return dir
}

// --------------------------------------------------------------- check ---

func cmdCheck(args []string) error {
	var f cliFlags
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	f.register(fs)
	_ = fs.Parse(args)
	if fs.NArg() == 0 {
		return errors.New("check: give at least one manifest file")
	}
	if _, err := parseScenarios(f.scenarios); err != nil {
		return err
	}
	bad := false
	for _, p := range fs.Args() {
		if !f.jsonOut {
			fmt.Println(color("1", p))
		}
		res, err := checkFile(context.Background(), &f, "yaml", p)
		for _, ci := range res {
			printReport(&f, ci)
			if ci.report.Crashed() || len(ci.report.Findings) > 0 {
				bad = true
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "  error:", err)
			bad = true
		}
	}
	if bad {
		return exitErr(1)
	}
	return nil
}

// --------------------------------------------------------------- watch ---

func isManifest(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".yaml", ".yml", ".json":
		return true
	}
	return false
}

func cmdWatch(args []string) error {
	var f cliFlags
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	f.register(fs)
	initial := fs.Bool("initial", true, "check existing files once at startup")
	debounce := fs.Duration("debounce", 300*time.Millisecond, "wait this long after the last write before checking")
	_ = fs.Parse(args)
	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{"."}
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer w.Close()

	// Editors save via rename, which drops a watch on the file itself, so
	// directories are watched and events filtered by name.
	onlyFiles := map[string]bool{}
	var existing []string
	for _, p := range paths {
		abs, _ := filepath.Abs(p)
		st, err := os.Stat(abs)
		if err != nil {
			return err
		}
		if st.IsDir() {
			if err := w.Add(abs); err != nil {
				return err
			}
			entries, _ := os.ReadDir(abs)
			for _, e := range entries {
				if !e.IsDir() && isManifest(e.Name()) {
					existing = append(existing, filepath.Join(abs, e.Name()))
				}
			}
		} else {
			onlyFiles[abs] = true
			if err := w.Add(filepath.Dir(abs)); err != nil {
				return err
			}
			existing = append(existing, abs)
		}
	}
	sort.Strings(existing)
	fmt.Printf("%s watching %s - save a manifest to check it against the kubelet (Ctrl-C to stop)\n", color("1", "kubefuzz"), strings.Join(paths, ", "))

	run := func(p string) {
		data, err := os.ReadFile(p)
		if err != nil || len(bytes.TrimSpace(data)) == 0 {
			return
		}
		rel, err := filepath.Rel(".", p)
		if err != nil || strings.HasPrefix(rel, "..") {
			rel = p
		}
		fmt.Printf("\n%s %s\n", color("2", time.Now().Format("15:04:05")), color("1", rel))
		res, err := checkFile(context.Background(), &f, "yaml", p)
		crashes := 0
		for _, ci := range res {
			printReport(&f, ci)
			if ci.report.Crashed() {
				crashes++
			}
		}
		if err != nil {
			fmt.Println("  ", color("31", "error:"), err)
		}
		if crashes > 0 {
			fmt.Printf("  %s\n", color("1;31", fmt.Sprintf("%d crash(es): this config would break the kubelet", crashes)))
		}
	}
	if *initial {
		for _, p := range existing {
			run(p)
		}
	}

	var mu sync.Mutex
	timers := map[string]*time.Timer{}
	trigger := make(chan string, 64)
	for {
		select {
		case ev, ok := <-w.Events:
			if !ok {
				return nil
			}
			if !isManifest(ev.Name) || strings.HasPrefix(filepath.Base(ev.Name), ".") {
				continue
			}
			if len(onlyFiles) > 0 && !onlyFiles[ev.Name] && !watchedDirHas(paths, ev.Name) {
				continue
			}
			if !ev.Has(fsnotify.Write) && !ev.Has(fsnotify.Create) && !ev.Has(fsnotify.Rename) {
				continue
			}
			name := ev.Name
			mu.Lock()
			if t, ok := timers[name]; ok {
				t.Stop()
			}
			timers[name] = time.AfterFunc(*debounce, func() { trigger <- name })
			mu.Unlock()
		case p := <-trigger:
			if _, err := os.Stat(p); err == nil {
				run(p)
			}
		case err, ok := <-w.Errors:
			if !ok {
				return nil
			}
			fmt.Fprintln(os.Stderr, "watch error:", err)
		}
	}
}

func watchedDirHas(paths []string, file string) bool {
	for _, p := range paths {
		abs, _ := filepath.Abs(p)
		if st, err := os.Stat(abs); err == nil && st.IsDir() && filepath.Dir(file) == abs {
			return true
		}
	}
	return false
}

// --------------------------------------------------------- repro / seed ---

func cmdRepro(args []string) error {
	var f cliFlags
	fs := flag.NewFlagSet("repro", flag.ExitOnError)
	f.register(fs)
	printPod := fs.Bool("print-pod", true, "print the decoded pod as YAML")
	_ = fs.Parse(args)
	if fs.NArg() == 0 {
		return errors.New("repro: give at least one crash file")
	}
	bad := false
	for _, p := range fs.Args() {
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		fi, err := kubefuzz.DecodeFuzzInput(data)
		if err != nil {
			fmt.Printf("%s: %v\n", p, err)
			bad = true
			continue
		}
		fmt.Println(color("1", p))
		if *printPod {
			b, _ := yaml.Marshal(fi.Pod)
			fmt.Println(indent(string(b), "    "))
		}
		res, err := checkFile(context.Background(), &f, "proto", p)
		for _, ci := range res {
			printReport(&f, ci)
			if ci.report.Crashed() || len(ci.report.Findings) > 0 {
				bad = true
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "  error:", err)
			bad = true
		}
	}
	if bad {
		return exitErr(1)
	}
	return nil
}

func indent(s, pfx string) string {
	return pfx + strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n"+pfx)
}

// cmdExport prints what a real cluster needs to replay a fuzzer input.
func cmdExport(args []string) error {
	if len(args) != 1 {
		return errors.New("export: give one crash file")
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	fi, err := kubefuzz.DecodeFuzzInput(data)
	if err != nil {
		return err
	}
	in := kubefuzz.InputFromPod(fi.Pod, kubefuzz.FuzzAll)
	in.Pod.APIVersion, in.Pod.Kind = "v1", "Pod"
	scenarios := kubelet.KubeFuzzScenario(fi.Scenarios)
	return json.NewEncoder(os.Stdout).Encode(map[string]interface{}{
		"pod":           in.Pod,
		"objects":       kubefuzz.ReferencedObjects(in.Pod),
		"apiValid":      in.APIValid,
		"rejectReasons": in.RejectReasons,
		"node":          fi.Node != nil,
		"update":        scenarios == 0 || scenarios&kubelet.KubeFuzzUpdate != 0,
	})
}

func cmdSeed(args []string) error {
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	out := fs.String("o", "corpus", "output directory")
	_ = fs.Parse(args)
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	n := 0
	for _, p := range fs.Args() {
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		ins, err := kubefuzz.InputsFromYAML(p, data)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning:", err)
		}
		for _, in := range ins {
			if in.Pod == nil || in.Origin != kubefuzz.OriginAPI {
				continue
			}
			podBytes, err := in.Pod.Marshal()
			if err != nil {
				return err
			}
			buf := kubefuzz.EncodeFuzzInput(podBytes, nil, 0)
			name := fmt.Sprintf("seed-%s-%d", strings.TrimSuffix(filepath.Base(p), filepath.Ext(p)), n)
			if err := os.WriteFile(filepath.Join(*out, name), buf, 0o644); err != nil {
				return err
			}
			n++
		}
	}
	fmt.Printf("wrote %d seeds to %s\n", n, *out)
	return nil
}
