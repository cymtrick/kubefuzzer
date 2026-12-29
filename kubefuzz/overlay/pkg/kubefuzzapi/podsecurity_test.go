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
	"encoding/json"
	"math/rand"
	"os"
	"reflect"
	"testing"

	v1 "k8s.io/api/core/v1"
	"k8s.io/pod-security-admission/policy"
)

// A new field may need a new rule. This fails when Kubernetes adds one, so that
// somebody looks at it.
func TestJudgeKnowsEveryField(t *testing.T) {
	for _, c := range []struct {
		of    interface{}
		known map[string]bool
	}{
		{v1.SecurityContext{}, set("Capabilities", "Privileged", "SELinuxOptions", "WindowsOptions", "RunAsUser", "RunAsNonRoot",
			"AllowPrivilegeEscalation", "ProcMount", "SeccompProfile", "AppArmorProfile",
			// not restricted by the standard:
			"RunAsGroup", "ReadOnlyRootFilesystem")},
		{v1.PodSecurityContext{}, set("SELinuxOptions", "WindowsOptions", "RunAsUser", "RunAsNonRoot", "Sysctls", "SeccompProfile", "AppArmorProfile",
			"RunAsGroup", "SupplementalGroups", "SupplementalGroupsPolicy", "FSGroup", "FSGroupChangePolicy", "SELinuxChangePolicy")},
		{v1.SELinuxOptions{}, set("User", "Role", "Type", "Level")},
		{v1.LifecycleHandler{}, set("Exec", "HTTPGet", "TCPSocket", "Sleep")},
		{v1.ProbeHandler{}, set("Exec", "HTTPGet", "TCPSocket", "GRPC")},
	} {
		typ := reflect.TypeOf(c.of)
		for i := 0; i < typ.NumField(); i++ {
			if !c.known[typ.Field(i).Name] {
				t.Errorf("%s.%s is new: does the judge need a rule for it?", typ.Name(), typ.Field(i).Name)
			}
		}
	}
}

// Every shape must be allowed before it is attacked, by the policy and the judge.
func TestCompliantPods(t *testing.T) {
	quiet()
	p, err := NewPodSecurity("")
	if err != nil {
		t.Fatal(err)
	}
	for shape := 0; shape < 64; shape++ {
		for path := byte(0); path < 4; path++ {
			if path == 3 && shape&14 == 14 {
				continue // Windows pods cannot be resized
			}
			res := p.Attack(path, nil, []byte{byte(shape)})
			if !res.Valid || !res.Allowed || len(res.Broken) > 0 {
				t.Fatalf("shape %d via %s: valid %v, allowed %v, broken %v %s", shape, res.Path, res.Valid, res.Allowed, res.Broken, res.Reason)
			}
		}
	}
}

// search runs random attacks until stop says so.
func search(t *testing.T, off string, n int, stop func(SecurityResult) bool) (tries int) {
	p, err := NewPodSecurity(off)
	if err != nil {
		t.Fatal(err)
	}
	rnd := rand.New(rand.NewSource(1))
	for tries = 1; tries <= n; tries++ {
		script, update := make([]byte, 4*(1+rnd.Intn(4))), make([]byte, 1)
		rnd.Read(script)
		rnd.Read(update)
		if stop(p.Attack(byte(rnd.Intn(256)), script, update)) {
			return tries
		}
	}
	return 0
}

// covered lists what may be turned off without a bypass, because something else
// refuses the same pods.
var covered = map[string]string{
	"procMount":          "validation only allows Unmasked with hostUsers: false, and then baseline allows it too",
	"windowsHostProcess": "validation asks for hostNetwork, which hostNamespaces refuses; both off is tested",
	"update":             "validation does not let an update change a field that the policy looks at",
}

// Turning off any check of the policy, or its view of a path, must be noticed.
func TestEveryPlantedBypassIsFound(t *testing.T) {
	quiet()
	off := []string{"update", "ephemeralcontainers", "windowsHostProcess+hostNamespaces"}
	for _, c := range policy.DefaultChecks() {
		off = append(off, string(c.ID))
	}
	for _, id := range off {
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			var found SecurityResult
			want := ""
			if id == "windowsHostProcess+hostNamespaces" {
				want = "windowsHostProcess"
			}
			tries := search(t, id, 8000, func(r SecurityResult) bool {
				found = r
				return len(r.Findings) > 0 && (want == "" || set(r.Broken...)[want])
			})
			switch why := covered[id]; {
			case tries == 0 && why != "":
				t.Logf("no bypass, as expected: %s", why)
			case tries == 0:
				t.Fatal("not found")
			case why != "":
				t.Errorf("found, so this is no longer true: %s", why)
			default:
				t.Logf("found after %d tries: %s via %s, %v", tries, found.Level, found.Path, found.Broken)
			}
		})
	}
}

// Details of a mismatch are not printed, since it may be a vulnerability.
func TestPolicyAndJudgeAgree(t *testing.T) {
	quiet()
	valid, refused, strict, bypasses := 0, 0, 0, 0
	search(t, "", 5000, func(r SecurityResult) bool {
		if r.Valid {
			valid++
		}
		if r.Valid && !r.Allowed {
			refused++
			if len(r.Broken) == 0 {
				strict++
			}
		}
		if len(r.Findings) > 0 {
			bypasses++
		}
		return false
	})
	t.Logf("%d valid, %d refused, %d of those only by the policy", valid, refused, strict)
	if bypasses > 0 {
		t.Errorf("%d mismatches; run: make security-fuzz (writes them to private-findings/)", bypasses)
	}
}

// FuzzPodSecurity looks for pods that Pod Security admission allows although the
// container would run with settings that the level forbids.
func FuzzPodSecurity(f *testing.F) {
	quiet()
	for how := 0; how < 8; how++ {
		rnd := rand.New(rand.NewSource(int64(how)))
		for n := 0; n < 8; n++ {
			script, update := make([]byte, 4*(1+n%4)), make([]byte, 4)
			rnd.Read(script)
			rnd.Read(update)
			f.Add(uint8(how), script, update)
		}
	}
	out := os.Getenv("KUBEFUZZ_API_OUT")
	if out == "" {
		out = f.TempDir()
	}
	p, err := NewPodSecurity(os.Getenv("KUBEFUZZ_CANARY_WORD"))
	if err != nil {
		f.Fatal(err)
	}
	rec := NewRecorder(out)
	f.Fuzz(func(t *testing.T, how uint8, script, update []byte) {
		Variants(64, 4, how, script, update, func(script, update []byte) {
			res := p.Attack(how, script, update)
			rec.Lock()
			defer rec.Unlock()
			c := rec.Count(string(res.Level) + " via " + res.Path)
			c.Tried++
			if res.Valid {
				c.Accepted++
				for _, r := range res.Broken { // was each rule really tested?
					rule := rec.Count("rule " + string(res.Level) + "/" + r)
					rule.Tried++
					if !res.Allowed {
						rule.Accepted++
					}
				}
			}
			c.Findings += len(res.Findings)
			for _, fd := range res.Findings {
				b, _ := json.Marshal(res.Pod)
				rec.Save(fd, b, script, update)
			}
			rec.Flush()
		})
	})
}
