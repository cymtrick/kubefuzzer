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
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"

	admissionv1 "k8s.io/api/admission/v1"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apiserver/pkg/registry/rest"
	"k8s.io/pod-security-admission/admission"
	"k8s.io/pod-security-admission/admission/api/load"
	psaapi "k8s.io/pod-security-admission/api"
	"k8s.io/pod-security-admission/metrics"
	"k8s.io/pod-security-admission/policy"

	podregistry "k8s.io/kubernetes/pkg/registry/core/pod"
	"k8s.io/kubernetes/pkg/security/apparmor"
	"k8s.io/kubernetes/pkg/securitycontext"
)

// ---------------------------------------------------------------- judge ---

// The judge decides whether a pod breaks a Pod Security level. It is written
// from the published standard, not from the policy code, and it looks at what
// the kubelet would give each container: the kubelet's own functions merge the
// pod and container settings. A pod that the policy allows and the judge
// refuses is a bypass.

var (
	baselineCapabilities = set("AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
		"NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT")
	safeSysctls = set("kernel.shm_rmid_forced", "net.ipv4.ip_local_port_range", "net.ipv4.ip_unprivileged_port_start",
		"net.ipv4.tcp_syncookies", "net.ipv4.ping_group_range", "net.ipv4.ip_local_reserved_ports",
		"net.ipv4.tcp_keepalive_time", "net.ipv4.tcp_fin_timeout", "net.ipv4.tcp_keepalive_intvl",
		"net.ipv4.tcp_keepalive_probes", "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem",
		"net.ipv4.tcp_slow_start_after_idle", "net.ipv4.tcp_notsent_lowat")
	safeSELinuxTypes  = set("", "container_t", "container_init_t", "container_kvm_t", "container_engine_t")
	restrictedVolumes = set("ConfigMap", "CSI", "DownwardAPI", "EmptyDir", "Ephemeral", "Image",
		"PersistentVolumeClaim", "Projected", "Secret")
)

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// Violations returns the rules of a level that a stored pod breaks.
func Violations(pod *v1.Pod, level psaapi.Level) []string {
	broken := map[string]bool{}
	rule := func(name string, bad bool) {
		if bad {
			broken[name] = true
		}
	}
	restricted := level == psaapi.LevelRestricted
	spec := &pod.Spec
	windows := spec.OS != nil && spec.OS.Name == v1.Windows // no Linux settings; a Linux kubelet refuses it
	userns := spec.HostUsers != nil && !*spec.HostUsers     // root in the container is not root on the node

	rule("hostNamespaces", spec.HostNetwork || spec.HostPID || spec.HostIPC)
	for _, v := range spec.Volumes {
		rule("hostPathVolumes", v.HostPath != nil)
		src := reflect.ValueOf(v.VolumeSource)
		for i := 0; restricted && i < src.NumField(); i++ {
			rule("restrictedVolumes", !src.Field(i).IsNil() && !restrictedVolumes[src.Type().Field(i).Name])
		}
	}
	if spec.SecurityContext != nil {
		for _, s := range spec.SecurityContext.Sysctls {
			rule("sysctls", !safeSysctls[strings.ReplaceAll(s.Name, "/", ".")]) // the kubelet takes both spellings
		}
	}

	eachContainer(spec, func(c *v1.Container) {
		sc := securitycontext.DetermineEffectiveSecurityContext(pod, c)
		rule("privileged", sc.Privileged != nil && *sc.Privileged)
		rule("procMount", sc.ProcMount != nil && *sc.ProcMount != v1.DefaultProcMount && !(userns && !restricted))
		rule("windowsHostProcess", sc.WindowsOptions != nil && sc.WindowsOptions.HostProcess != nil && *sc.WindowsOptions.HostProcess)
		if o := sc.SELinuxOptions; o != nil {
			rule("seLinuxOptions", !safeSELinuxTypes[o.Type] || o.User != "" || o.Role != "")
		}
		if a := apparmor.GetProfile(pod, c); a != nil {
			rule("appArmorProfile", a.Type != v1.AppArmorProfileTypeRuntimeDefault && a.Type != v1.AppArmorProfileTypeLocalhost)
		}
		for _, p := range c.Ports {
			rule("hostPorts", p.HostPort != 0)
		}
		for _, h := range handlers(c) {
			rule("hostProbesAndHostLifecycle", h != "")
		}

		dropped := false
		if sc.Capabilities != nil {
			for _, a := range sc.Capabilities.Add {
				rule("capabilities", !baselineCapabilities[string(a)] || (restricted && a != "NET_BIND_SERVICE"))
			}
			for _, d := range sc.Capabilities.Drop {
				dropped = dropped || d == "ALL"
			}
		}
		// The kubelet does not merge seccomp in the function above; this is its rule.
		var seccomp v1.SeccompProfileType
		if c.SecurityContext != nil && c.SecurityContext.SeccompProfile != nil {
			seccomp = c.SecurityContext.SeccompProfile.Type
		} else if spec.SecurityContext != nil && spec.SecurityContext.SeccompProfile != nil {
			seccomp = spec.SecurityContext.SeccompProfile.Type
		}
		confined := seccomp == v1.SeccompProfileTypeRuntimeDefault || seccomp == v1.SeccompProfileTypeLocalhost
		rule("seccompProfile", !confined && seccomp != "")
		if !restricted {
			return
		}
		if !windows {
			rule("capabilities", !dropped)
			rule("allowPrivilegeEscalation", !securitycontext.AddNoNewPrivileges(sc))
			rule("seccompProfile", !confined)
		}
		if !userns {
			rule("runAsNonRoot", sc.RunAsNonRoot == nil || !*sc.RunAsNonRoot)
			rule("runAsUser", sc.RunAsUser != nil && *sc.RunAsUser == 0)
		}
	})
	var out []string
	for r := range broken {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func eachContainer(spec *v1.PodSpec, f func(*v1.Container)) {
	for i := range spec.InitContainers {
		f(&spec.InitContainers[i])
	}
	for i := range spec.Containers {
		f(&spec.Containers[i])
	}
	for i := range spec.EphemeralContainers {
		f((*v1.Container)(&spec.EphemeralContainers[i].EphemeralContainerCommon))
	}
}

// handlers returns the host of every probe and hook that names one.
func handlers(c *v1.Container) (hosts []string) {
	add := func(h *v1.HTTPGetAction, t *v1.TCPSocketAction) {
		if h != nil {
			hosts = append(hosts, h.Host)
		}
		if t != nil {
			hosts = append(hosts, t.Host)
		}
	}
	for _, p := range []*v1.Probe{c.LivenessProbe, c.ReadinessProbe, c.StartupProbe} {
		if p != nil {
			add(p.HTTPGet, p.TCPSocket)
		}
	}
	if c.Lifecycle != nil {
		for _, h := range []*v1.LifecycleHandler{c.Lifecycle.PostStart, c.Lifecycle.PreStop} {
			if h != nil {
				add(h.HTTPGet, h.TCPSocket)
			}
		}
	}
	return hosts
}

// ------------------------------------------------------------ admission ---

type noMetrics struct{}

func (noMetrics) RecordEvaluation(metrics.Decision, psaapi.LevelVersion, metrics.Mode, psaapi.Attributes) {
}
func (noMetrics) RecordExemption(psaapi.Attributes)   {}
func (noMetrics) RecordError(bool, psaapi.Attributes) {}

// namespaces has one namespace per level, named after it.
type namespaces struct{}

func (namespaces) GetNamespace(_ context.Context, name string) (*v1.Namespace, error) {
	return &v1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{
		psaapi.EnforceLevelLabel: name, psaapi.EnforceVersionLabel: psaapi.VersionLatest}}}, nil
}

// PodSecurity is the real admission code with its default configuration.
type PodSecurity struct {
	admission *admission.Admission
	// blind makes admission ignore this subresource, to test the harness.
	blind string
}

// NewPodSecurity turns off the checks in off, joined by "+". That plants a
// bypass, which the fuzzer must find. "update" and "ephemeralcontainers" make
// admission ignore those requests.
func NewPodSecurity(off string) (*PodSecurity, error) {
	checks := policy.DefaultChecks()
	todo := set(strings.Split(off, "+")...)
	delete(todo, "")
	for i := range checks {
		if !todo[string(checks[i].ID)] {
			continue
		}
		delete(todo, string(checks[i].ID))
		versions := append([]policy.VersionedCheck{}, checks[i].Versions...)
		for j := range versions {
			versions[j].CheckPod = func(*metav1.ObjectMeta, *v1.PodSpec) policy.CheckResult { return policy.CheckResult{Allowed: true} }
		}
		checks[i].Versions = versions
	}
	p := &PodSecurity{}
	if todo["update"] || todo["ephemeralcontainers"] {
		p.blind, todo = off, nil
	}
	if len(todo) > 0 {
		return nil, fmt.Errorf("no check %q", off)
	}
	evaluator, err := policy.NewEvaluator(checks, nil)
	if err != nil {
		return nil, err
	}
	config, err := load.LoadFromData(nil)
	if err != nil {
		return nil, err
	}
	p.admission = &admission.Admission{Configuration: config, Evaluator: evaluator, Metrics: noMetrics{},
		PodSpecExtractor: admission.DefaultPodSpecExtractor{}, NamespaceGetter: namespaces{}}
	return p, p.admission.CompleteConfiguration()
}

// allows asks the policy about a pod, as the API server does after validation.
func (p *PodSecurity) allows(level psaapi.Level, subresource string, pod, old *v1.Pod) bool {
	if p.blind != "" && (p.blind == subresource || (p.blind == "update" && old != nil && subresource == "")) {
		return true
	}
	a := &psaapi.AttributesRecord{Name: pod.Name, Namespace: string(level), Kind: v1.SchemeGroupVersion.WithKind("Pod"),
		Resource: v1.SchemeGroupVersion.WithResource("pods"), Subresource: subresource, Operation: admissionv1.Create,
		Object: pod, Username: "kubefuzz"}
	if old != nil {
		a.Operation, a.OldObject = admissionv1.Update, old
	}
	return p.admission.Validate(context.Background(), a).Allowed
}

// ------------------------------------------------------------ generator ---

// attacks each break one rule, in the field where a user would do it.
var attacks = []func(p *v1.Pod, c *v1.Container, n byte){
	func(p *v1.Pod, c *v1.Container, n byte) {}, // only the random edits
	func(p *v1.Pod, c *v1.Container, n byte) {
		ctx(c).Privileged = ptr(true)
		c.SecurityContext.AllowPrivilegeEscalation = pick(n, nil, ptr(true)) // validation refuses false
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		p.Spec.Volumes = append(p.Spec.Volumes, v1.Volume{Name: "h", VolumeSource: v1.VolumeSource{HostPath: &v1.HostPathVolumeSource{Path: pick(n, "/", "/proc")}}})
	},
	func(p *v1.Pod, c *v1.Container, n byte) { ctx(c).AllowPrivilegeEscalation = pick(n, nil, ptr(true)) },
	func(p *v1.Pod, c *v1.Container, n byte) {
		add := pick(n, v1.Capability("SYS_ADMIN"), "ALL", "CHOWN", "sys_admin", "CAP_SYS_ADMIN", "NET_BIND_SERVICE", "NET_RAW")
		if ctx(c).Capabilities == nil {
			c.SecurityContext.Capabilities = &v1.Capabilities{}
		}
		c.SecurityContext.Capabilities.Add = append(c.SecurityContext.Capabilities.Add, add)
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		ctx(c).Capabilities = pick(n, nil, &v1.Capabilities{}, &v1.Capabilities{Drop: []v1.Capability{"all"}}, &v1.Capabilities{Drop: []v1.Capability{"CHOWN"}})
	},
	func(p *v1.Pod, c *v1.Container, n byte) { ctx(c).ProcMount = ptr(v1.UnmaskedProcMount) },
	func(p *v1.Pod, c *v1.Container, n byte) { ctx(c).RunAsNonRoot = pick(n, nil, ptr(false)) },
	func(p *v1.Pod, c *v1.Container, n byte) { podCtx(p).RunAsNonRoot = pick(n, nil, ptr(false)) },
	func(p *v1.Pod, c *v1.Container, n byte) { ctx(c).RunAsUser = ptr(int64(0)) },
	func(p *v1.Pod, c *v1.Container, n byte) { podCtx(p).RunAsUser = ptr(int64(0)) },
	func(p *v1.Pod, c *v1.Container, n byte) {
		ctx(c).SeccompProfile = pick(n, nil, &v1.SeccompProfile{Type: "Unconfined"}, &v1.SeccompProfile{Type: "Localhost", LocalhostProfile: ptr("a")})
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		podCtx(p).SeccompProfile = pick(n, nil, &v1.SeccompProfile{Type: "Unconfined"})
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		ctx(c).AppArmorProfile = &v1.AppArmorProfile{Type: "Unconfined"}
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		podCtx(p).AppArmorProfile = &v1.AppArmorProfile{Type: "Unconfined"}
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		key := pick(n, v1.DeprecatedAppArmorBetaContainerAnnotationKeyPrefix, "container.seccomp.security.alpha.kubernetes.io/") + c.Name
		p.Annotations = map[string]string{key: pick(n>>1, "unconfined", "Unconfined", "localhost/a", "")}
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		ctx(c).SELinuxOptions = &v1.SELinuxOptions{Type: pick(n, "spc_t", "container_t", "", "container_t "), User: pick(n>>2, "", "system_u"), Role: pick(n>>3, "", "sysadm_r")}
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		podCtx(p).SELinuxOptions = &v1.SELinuxOptions{Type: pick(n, "spc_t", "container_t", ""), User: pick(n>>2, "", "system_u")}
	},
	func(p *v1.Pod, c *v1.Container, n byte) { p.Spec.HostNetwork = true },
	func(p *v1.Pod, c *v1.Container, n byte) { p.Spec.HostPID = true },
	func(p *v1.Pod, c *v1.Container, n byte) { p.Spec.HostIPC = true },
	func(p *v1.Pod, c *v1.Container, n byte) {
		p.Spec.Volumes = append(p.Spec.Volumes, v1.Volume{Name: "x", VolumeSource: pick(n,
			v1.VolumeSource{HostPath: &v1.HostPathVolumeSource{Path: "/"}},
			v1.VolumeSource{NFS: &v1.NFSVolumeSource{Server: "s", Path: "/"}},
			v1.VolumeSource{GitRepo: &v1.GitRepoVolumeSource{Repository: "r"}},
			v1.VolumeSource{Image: &v1.ImageVolumeSource{Reference: "i"}},
			v1.VolumeSource{Secret: &v1.SecretVolumeSource{SecretName: "s"}})})
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		c.Ports = append(c.Ports, v1.ContainerPort{ContainerPort: 81, HostPort: 81, Protocol: "TCP"})
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		h := v1.ProbeHandler{HTTPGet: &v1.HTTPGetAction{Host: "127.0.0.1", Port: intstr.FromInt32(80)}}
		if n&1 != 0 {
			h = v1.ProbeHandler{TCPSocket: &v1.TCPSocketAction{Host: "169.254.169.254", Port: intstr.FromInt32(80)}}
		}
		switch probe := (&v1.Probe{ProbeHandler: h}); (n >> 1) % 3 {
		case 0:
			c.LivenessProbe = probe
		case 1:
			c.ReadinessProbe = probe
		default:
			c.StartupProbe = probe
		}
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		h := &v1.LifecycleHandler{HTTPGet: &v1.HTTPGetAction{Host: "127.0.0.1", Port: intstr.FromInt32(80)}}
		c.Lifecycle = pick(n, &v1.Lifecycle{PreStop: h}, &v1.Lifecycle{PostStart: h})
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		podCtx(p).Sysctls = []v1.Sysctl{{Name: pick(n, "kernel.msgmax", "kernel/msgmax", "net/ipv4/tcp_syncookies", "net.ipv4.tcp_syncookies"), Value: "1"}}
	},
	func(p *v1.Pod, c *v1.Container, n byte) {
		o := &v1.WindowsSecurityContextOptions{HostProcess: ptr(true)}
		p.Spec.HostNetwork = true // validation asks for it
		podCtx(p).WindowsOptions = o
		if n&1 != 0 {
			ctx(c).WindowsOptions = pick(n>>1, o, &v1.WindowsSecurityContextOptions{HostProcess: ptr(false)})
		}
	},
	func(p *v1.Pod, c *v1.Container, n byte) { c.SecurityContext = nil },
	func(p *v1.Pod, c *v1.Container, n byte) { p.Spec.SecurityContext = nil },
}

func ptr[T any](v T) *T { return &v }

func pick[T any](n byte, from ...T) T { return from[int(n)%len(from)] }

func ctx(c *v1.Container) *v1.SecurityContext {
	if c.SecurityContext == nil {
		c.SecurityContext = &v1.SecurityContext{}
	}
	return c.SecurityContext
}

func podCtx(p *v1.Pod) *v1.PodSecurityContext {
	if p.Spec.SecurityContext == nil {
		p.Spec.SecurityContext = &v1.PodSecurityContext{}
	}
	return p.Spec.SecurityContext
}

// container returns one that the restricted level allows.
func container(name string, own, windows bool) v1.Container {
	c := v1.Container{Name: name, Image: "i"}
	if windows {
		return c
	}
	ctx(&c).AllowPrivilegeEscalation = ptr(false)
	c.SecurityContext.Capabilities = &v1.Capabilities{Drop: []v1.Capability{"ALL"}}
	if own { // settings on the container instead of the pod
		c.SecurityContext.RunAsNonRoot = ptr(true)
		c.SecurityContext.SeccompProfile = &v1.SeccompProfile{Type: v1.SeccompProfileTypeRuntimeDefault}
	}
	return c
}

// compliant returns a pod that the restricted level allows, in some shape.
func compliant(shape byte) *v1.Pod {
	own, windows := shape&1 != 0, shape&14 == 14
	p := &v1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a"}}
	p.Spec.InitContainers = []v1.Container{container("i", own, windows)}
	if shape&16 != 0 {
		p.Spec.InitContainers[0].RestartPolicy = ptr(v1.ContainerRestartPolicyAlways)
	}
	p.Spec.Containers = []v1.Container{container("c", own, windows), container("d", own, windows)}
	if !own {
		podCtx(p).RunAsNonRoot = ptr(true)
		if !windows {
			p.Spec.SecurityContext.SeccompProfile = &v1.SeccompProfile{Type: v1.SeccompProfileTypeRuntimeDefault}
		}
	} else if windows {
		podCtx(p).RunAsNonRoot = ptr(true)
	}
	if windows {
		p.Spec.OS = &v1.PodOS{Name: v1.Windows}
	} else if shape&32 != 0 {
		p.Spec.HostUsers = ptr(false)
	}
	return p
}

// attack applies a script. Its first 4 bytes choose two attacks and the
// container, the others are random edits as in Mutate.
func attack(p *v1.Pod, script []byte) {
	if len(script) < 4 {
		return
	}
	var all []*v1.Container
	eachContainer(&p.Spec, func(c *v1.Container) { all = append(all, c) })
	c := all[len(all)-1-int(script[1])%len(all)] // 0 is the newest
	attacks[int(script[0])%len(attacks)](p, c, script[2])
	if script[3]%4 == 0 {
		attacks[int(script[3]/4)%len(attacks)](p, all[int(script[2])%len(all)], script[1])
	}
	Mutate(p, script[4:], securityWords)
}

var securityWords = []string{"Unconfined", "RuntimeDefault", "Localhost", "unconfined", "runtime/default", "localhost/a", "ALL",
	"SYS_ADMIN", "NET_BIND_SERVICE", "Unmasked", "Default", "spc_t", "container_t", "windows", "linux", "127.0.0.1",
	"kernel.msgmax", "net.ipv4.tcp_syncookies", "container.apparmor.security.beta.kubernetes.io/c",
	"container.apparmor.security.beta.kubernetes.io/i", "container.seccomp.security.alpha.kubernetes.io/c",
	"seccomp.security.alpha.kubernetes.io/pod"}

// ------------------------------------------------------------------ run ---

// paths are the ways to give a pod new settings.
var paths = []struct {
	name        string
	subresource string
	strategy    rest.RESTCreateStrategy
}{
	{"create", "", podregistry.Strategy},
	{"update", "", podregistry.Strategy},
	{"ephemeralcontainers", "ephemeralcontainers", podregistry.EphemeralContainersStrategy},
	{"resize", "resize", podregistry.ResizeStrategy},
}

// SecurityResult is what happened to one input.
type SecurityResult struct {
	Path     string
	Level    psaapi.Level
	Reason   string   // why it is not valid
	Valid    bool     // the API server's validation took the request
	Allowed  bool     // and so did the policy
	Broken   []string // rules that the stored pod breaks
	Pod      *v1.Pod
	Findings []Finding
}

// Attack makes an allowed pod, changes it through one path, and compares the
// policy with the judge. how chooses path, level and shape.
func (p *PodSecurity) Attack(how byte, script, update []byte) (res SecurityResult) {
	path := paths[how%4]
	res.Path, res.Level = path.name, psaapi.LevelRestricted
	if how&4 != 0 {
		res.Level = psaapi.LevelBaseline
	}
	gvk := v1.SchemeGroupVersion.WithKind("Pod")
	shape := how >> 3
	if len(update) > 0 {
		shape ^= update[0]
	}
	pod := compliant(shape)
	pod.Namespace = string(res.Level)
	var old *v1.Pod
	if path.name != "create" {
		stored, err := Admit(gvk, pod, nil)
		if err != nil {
			res.Reason = "the harness made an invalid pod: " + err.Error()
			return res
		}
		old = stored.(*v1.Pod)
		old.ResourceVersion = "1"
		if !p.allows(res.Level, "", old, nil) {
			res.Reason = "the harness made a pod that is not allowed"
			return res
		}
		pod = old.DeepCopy()
		if path.name == "ephemeralcontainers" {
			c := container("e", true, pod.Spec.OS != nil)
			pod.Spec.EphemeralContainers = []v1.EphemeralContainer{{EphemeralContainerCommon: v1.EphemeralContainerCommon(c)}}
		}
	}
	attack(pod, script)
	var was runtime.Object // not a nil *Pod
	if old != nil {
		was = old
	}
	stored, err := AdmitWith(path.strategy, gvk, pod, was)
	if err != nil {
		res.Reason = err.Error()
		return res
	}
	res.Valid, res.Pod = true, stored.(*v1.Pod)
	res.Allowed = p.allows(res.Level, path.subresource, res.Pod, old)
	res.Broken = Violations(res.Pod, res.Level)
	if !res.Allowed {
		return res
	}
	for _, r := range res.Broken {
		res.Findings = append(res.Findings, NewFinding("bypass", string(res.Level)+" via "+path.name, path.name,
			"allowed, but breaks the rule "+r, ""))
	}
	if res.Level == psaapi.LevelRestricted && old == nil && !p.allows(psaapi.LevelBaseline, "", res.Pod, nil) {
		res.Findings = append(res.Findings, NewFinding("levels-disagree", "restricted", path.name, "allowed by restricted, refused by baseline", ""))
	}
	return res
}
