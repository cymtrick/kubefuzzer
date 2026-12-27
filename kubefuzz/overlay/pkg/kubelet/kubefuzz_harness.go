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

// KubeFuzz harness (overlay file, not part of upstream Kubernetes).
//
// It lives in package kubelet because a realistic Kubelet can only be wired
// from inside the package. Unlike the upstream unit tests it uses the
// production kuberuntime manager on top of an in-memory CRI, so a pod drives
// real admission, SyncPod, sandbox/container config generation, env and mount
// construction, status generation and termination code. Only the edges (CRI,
// apiserver client, cadvisor, volume attach/mount, probes) are faked.
//
// All identifiers are prefixed with kubeFuzz/KubeFuzz so the file can coexist
// with the package's _test.go helpers.

package kubelet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"

	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/record"
	"k8s.io/client-go/util/flowcontrol"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
	critest "k8s.io/cri-api/pkg/apis/testing"
	"k8s.io/klog/v2"
	kubeletconfiginternal "k8s.io/kubernetes/pkg/kubelet/apis/config"
	"k8s.io/kubernetes/pkg/kubelet/allocation"
	cadvisortest "k8s.io/kubernetes/pkg/kubelet/cadvisor/testing"
	"k8s.io/kubernetes/pkg/kubelet/cm"
	"k8s.io/kubernetes/pkg/kubelet/config"
	"k8s.io/kubernetes/pkg/kubelet/configmap"
	kubecontainer "k8s.io/kubernetes/pkg/kubelet/container"
	containertest "k8s.io/kubernetes/pkg/kubelet/container/testing"
	"k8s.io/kubernetes/pkg/kubelet/eviction"
	"k8s.io/kubernetes/pkg/kubelet/kuberuntime"
	"k8s.io/kubernetes/pkg/kubelet/lifecycle"
	"k8s.io/kubernetes/pkg/kubelet/logs"
	"k8s.io/kubernetes/pkg/kubelet/network/dns"
	"k8s.io/kubernetes/pkg/kubelet/nodeshutdown"
	"k8s.io/kubernetes/pkg/kubelet/pleg"
	kubepod "k8s.io/kubernetes/pkg/kubelet/pod"
	podtest "k8s.io/kubernetes/pkg/kubelet/pod/testing"
	"k8s.io/kubernetes/pkg/kubelet/podcertificate"
	proberesults "k8s.io/kubernetes/pkg/kubelet/prober/results"
	probetest "k8s.io/kubernetes/pkg/kubelet/prober/testing"
	"k8s.io/kubernetes/pkg/kubelet/runtimeclass"
	runtimeclasstest "k8s.io/kubernetes/pkg/kubelet/runtimeclass/testing"
	"k8s.io/kubernetes/pkg/kubelet/secret"
	serverstats "k8s.io/kubernetes/pkg/kubelet/server/stats"
	"k8s.io/kubernetes/pkg/kubelet/stats"
	"k8s.io/kubernetes/pkg/kubelet/status"
	statustest "k8s.io/kubernetes/pkg/kubelet/status/testing"
	"k8s.io/kubernetes/pkg/kubelet/token"
	kubetypes "k8s.io/kubernetes/pkg/kubelet/types"
	"k8s.io/kubernetes/pkg/kubelet/userns"
	kubeletutil "k8s.io/kubernetes/pkg/kubelet/util"
	"k8s.io/kubernetes/pkg/kubelet/util/queue"
	"k8s.io/kubernetes/pkg/kubelet/volumemanager"
	"k8s.io/kubernetes/pkg/volume"
	volumetypes "k8s.io/kubernetes/pkg/volume/util/types"
	"k8s.io/mount-utils"
	"k8s.io/kubernetes/pkg/volume/util/hostutil"
	"k8s.io/kubernetes/pkg/volume/util/subpath"
	testingclock "k8s.io/utils/clock/testing"
	noopoteltrace "go.opentelemetry.io/otel/trace/noop"
)

// KubeFuzzNodeName is the node every harness kubelet believes it runs on.
const KubeFuzzNodeName = "kubefuzz-node"

// KubeFuzzScenario selects which kubelet entry points run after admission.
type KubeFuzzScenario uint32

const (
	// KubeFuzzAdmitSync: HandlePodAdditions -> admission -> SyncPod (always runs).
	KubeFuzzAdmitSync KubeFuzzScenario = 1 << iota
	// KubeFuzzResync: second SyncPod with containers now running in the CRI.
	KubeFuzzResync
	// KubeFuzzUpdate: HandlePodUpdates with a changed image/resources/labels.
	KubeFuzzUpdate
	// KubeFuzzStatus: generateAPIPodStatus against live CRI state.
	KubeFuzzStatus
	// KubeFuzzDelete: deletion -> SyncTerminatingPod -> SyncTerminatedPod.
	KubeFuzzDelete
	// KubeFuzzCleanup: HandlePodCleanups housekeeping pass.
	KubeFuzzCleanup

	KubeFuzzAll = KubeFuzzAdmitSync | KubeFuzzResync | KubeFuzzUpdate | KubeFuzzStatus | KubeFuzzDelete | KubeFuzzCleanup
)

// KubeFuzzStep records one kubelet entry point invocation.
type KubeFuzzStep struct {
	Name     string        `json:"name"`
	Errors   []string      `json:"errors,omitempty"`
	Duration time.Duration `json:"durationNs"`
	// Phase and Running describe kubelet/CRI state after the step, which
	// shows how deep the input got (e.g. whether containers really started).
	Phase   v1.PodPhase `json:"phase,omitempty"`
	Running int         `json:"runningContainers"`
}

// KubeFuzzResult is what the harness observed. Panics are not caught here:
// they propagate to the caller, which owns crash reporting.
type KubeFuzzResult struct {
	Steps      []KubeFuzzStep `json:"steps"`
	Admitted   bool           `json:"admitted"`
	RejectMsg  string         `json:"rejectMessage,omitempty"`
	FinalPhase v1.PodPhase    `json:"finalPhase,omitempty"`
	// Invariants lists kubelet-internal consistency violations (logic bugs that
	// do not crash).
	Invariants []string `json:"invariants,omitempty"`
}

// shared, process-wide fakes whose constructors start goroutines. Creating
// them per input would leak goroutines on every fuzz iteration.
var (
	kubeFuzzSharedOnce      sync.Once
	kubeFuzzRuntimeClassMgr *runtimeclass.Manager
	kubeFuzzTokenMgr        *token.Manager
	kubeFuzzSharedErr       error
)

func kubeFuzzShared() error {
	kubeFuzzSharedOnce.Do(func() {
		kubeFuzzRuntimeClassMgr = runtimeclass.NewManager(runtimeclasstest.NewPopulatedClient())
		runtimeclasstest.StartManagerSync(kubeFuzzRuntimeClassMgr)
		kubeFuzzTokenMgr = token.NewManager(fake.NewClientset())
	})
	return kubeFuzzSharedErr
}

// kubeFuzzErrSink collects errors that kubelet components report through a
// testing-style interface instead of returning them.
type kubeFuzzErrSink struct {
	mu   sync.Mutex
	errs []string
}

func (s *kubeFuzzErrSink) add(format string, args ...interface{}) {
	s.mu.Lock()
	s.errs = append(s.errs, fmt.Sprintf(format, args...))
	s.mu.Unlock()
}

func (s *kubeFuzzErrSink) drain() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.errs
	s.errs = nil
	return out
}

// kubeFuzzPodWorkers runs pod work synchronously so a fuzz iteration is
// deterministic, but unlike the upstream fakePodWorkers it routes kills
// through the real SyncTerminatingPod/SyncTerminatedPod.
type kubeFuzzPodWorkers struct {
	kl   *Kubelet
	sink *kubeFuzzErrSink

	mu                   sync.Mutex
	running              map[types.UID]bool
	terminationRequested map[types.UID]bool
	terminated           map[types.UID]bool
	finished             map[types.UID]bool
}

var _ PodWorkers = &kubeFuzzPodWorkers{}

func (w *kubeFuzzPodWorkers) podStatus(ctx context.Context, pod *v1.Pod) *kubecontainer.PodStatus {
	// GetPodStatus reads sandboxes from the passed Pod, so resolve it from
	// the runtime first, exactly like the kubelet's pod cache does.
	rp, err := w.kl.containerRuntime.GetPod(ctx, pod.UID)
	if err != nil || rp == nil {
		rp = &kubecontainer.Pod{ID: pod.UID, Name: pod.Name, Namespace: pod.Namespace}
	}
	st, err := w.kl.containerRuntime.GetPodStatus(ctx, rp)
	if err != nil {
		w.sink.add("GetPodStatus: %v", err)
		return &kubecontainer.PodStatus{ID: pod.UID, Name: pod.Name, Namespace: pod.Namespace}
	}
	return st
}

func (w *kubeFuzzPodWorkers) UpdatePod(ctx context.Context, options UpdatePodOptions) {
	pod := options.Pod
	if pod == nil {
		if options.RunningPod == nil {
			return
		}
		pod = options.RunningPod.ToAPIPod()
	}
	uid := pod.UID
	if options.UpdateType == kubetypes.SyncPodKill {
		w.terminate(ctx, pod, options.KillPodOptions)
		return
	}
	w.mu.Lock()
	if w.terminationRequested[uid] {
		w.mu.Unlock()
		return
	}
	w.running[uid] = true
	w.mu.Unlock()

	isTerminal, postSync, err := w.kl.SyncPod(ctx, options.UpdateType, pod, options.MirrorPod, w.podStatus(ctx, pod))
	if err != nil {
		w.sink.add("SyncPod: %v", err)
	}
	if postSync != nil {
		postSync()
	}
	if isTerminal {
		w.terminate(ctx, pod, nil)
	}
}

func (w *kubeFuzzPodWorkers) terminate(ctx context.Context, pod *v1.Pod, opts *KillPodOptions) {
	uid := pod.UID
	w.mu.Lock()
	w.terminationRequested[uid] = true
	w.mu.Unlock()

	// A short override keeps preStop sleep hooks from turning every
	// iteration into a timeout; grace-period math itself still runs.
	grace := int64(1)
	var statusFn func(*v1.PodStatus)
	if opts != nil && opts.PodStatusFunc != nil {
		statusFn = func(s *v1.PodStatus) { opts.PodStatusFunc(s) }
	}
	if err := w.kl.SyncTerminatingPod(ctx, pod, w.podStatus(ctx, pod), &grace, statusFn); err != nil {
		w.sink.add("SyncTerminatingPod: %v", err)
	}
	w.mu.Lock()
	w.running[uid] = false
	w.mu.Unlock()
	if err := w.kl.SyncTerminatedPod(ctx, pod, w.podStatus(ctx, pod)); err != nil {
		w.sink.add("SyncTerminatedPod: %v", err)
	}
	w.mu.Lock()
	w.terminated[uid] = true
	w.finished[uid] = true
	w.mu.Unlock()
	if opts != nil && opts.CompletedCh != nil {
		close(opts.CompletedCh)
	}
}

func (w *kubeFuzzPodWorkers) SyncKnownPods(_ klog.Logger, desiredPods []*v1.Pod) map[types.UID]PodWorkerSync {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := map[types.UID]PodWorkerSync{}
	for uid, running := range w.running {
		state := SyncPod
		if w.terminated[uid] {
			state = TerminatedPod
		} else if w.terminationRequested[uid] {
			state = TerminatingPod
		}
		out[uid] = PodWorkerSync{State: state, HasConfig: running}
	}
	return out
}

func (w *kubeFuzzPodWorkers) flag(m map[types.UID]bool, uid types.UID) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return m[uid]
}

func (w *kubeFuzzPodWorkers) IsPodKnownTerminated(uid types.UID) bool { return w.flag(w.terminated, uid) }
func (w *kubeFuzzPodWorkers) CouldHaveRunningContainers(uid types.UID) bool {
	return w.flag(w.running, uid)
}
func (w *kubeFuzzPodWorkers) ShouldPodBeFinished(uid types.UID) bool { return w.flag(w.finished, uid) }
func (w *kubeFuzzPodWorkers) IsPodTerminationRequested(uid types.UID) bool {
	return w.flag(w.terminationRequested, uid)
}
func (w *kubeFuzzPodWorkers) ShouldPodContainersBeTerminating(uid types.UID) bool {
	return w.flag(w.terminationRequested, uid)
}
func (w *kubeFuzzPodWorkers) ShouldPodRuntimeBeRemoved(uid types.UID) bool {
	return w.flag(w.terminated, uid)
}
func (w *kubeFuzzPodWorkers) ShouldPodContentBeRemoved(uid types.UID) bool {
	return w.flag(w.finished, uid)
}
func (w *kubeFuzzPodWorkers) IsPodForMirrorPodTerminatingByFullName(string) bool { return false }

type kubeFuzzServiceLister struct{ services []*v1.Service }

func (l kubeFuzzServiceLister) List(labels.Selector) ([]*v1.Service, error) { return l.services, nil }

type kubeFuzzNodeLister struct{ nodes []*v1.Node }

func (l kubeFuzzNodeLister) Get(name string) (*v1.Node, error) {
	for _, n := range l.nodes {
		if n.Name == name {
			return n, nil
		}
	}
	return nil, fmt.Errorf("node %q not found", name)
}
func (l kubeFuzzNodeLister) List(labels.Selector) ([]*v1.Node, error) { return l.nodes, nil }

// kubeFuzzHTTP answers lifecycle httpGet hooks without touching the network.
type kubeFuzzHTTP struct{}

func (kubeFuzzHTTP) Do(*http.Request) (*http.Response, error) {
	return nil, errors.New("kubefuzz: lifecycle HTTP is disabled")
}

// kubeFuzzHostUtil fills in FakeHostUtil methods that return "not
// implemented", which would otherwise stop every subPath mount early.
type kubeFuzzHostUtil struct{ *hostutil.FakeHostUtil }

func (kubeFuzzHostUtil) GetMode(string) (os.FileMode, error) { return 0o750, nil }
func (kubeFuzzHostUtil) GetOwner(string) (int64, int64, error) { return 0, 0, nil }

// kubeFuzzMounter pretends a volume is mounted under the pod's volume dir.
type kubeFuzzMounter struct {
	volume.MetricsNil
	path string
}

func (m *kubeFuzzMounter) GetPath() string                          { return m.path }
func (m *kubeFuzzMounter) SetUp(volume.MounterArgs) error           { return nil }
func (m *kubeFuzzMounter) SetUpAt(string, volume.MounterArgs) error { return nil }
func (m *kubeFuzzMounter) GetAttributes() volume.Attributes         { return volume.Attributes{} }

// kubeFuzzVolumeManager reports every volume declared in the pod spec as
// mounted. Without this, makeMounts rejects any pod with a volumeMount and
// container creation (where most config handling lives) is never reached.
type kubeFuzzVolumeManager struct {
	*volumemanager.FakeVolumeManager
	kl *Kubelet
}

func (m *kubeFuzzVolumeManager) GetMountedVolumesForPod(podName volumetypes.UniquePodName) kubecontainer.VolumeMap {
	pod, ok := m.kl.podManager.GetPodByUID(types.UID(podName))
	if !ok {
		return nil
	}
	out := kubecontainer.VolumeMap{}
	for _, v := range pod.Spec.Volumes {
		out[v.Name] = kubecontainer.VolumeInfo{
			Mounter:             &kubeFuzzMounter{path: m.kl.getPodVolumeDir(pod.UID, "kubernetes.io~kubefuzz", v.Name)},
			InnerVolumeSpecName: v.Name,
		}
	}
	return out
}

// KubeFuzzDefaultNode is a healthy node with room for typical pods.
func KubeFuzzDefaultNode() *v1.Node {
	res := v1.ResourceList{
		v1.ResourceCPU:              resource.MustParse("8"),
		v1.ResourceMemory:           resource.MustParse("32Gi"),
		v1.ResourcePods:             resource.MustParse("110"),
		v1.ResourceEphemeralStorage: resource.MustParse("100Gi"),
	}
	return &v1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   KubeFuzzNodeName,
			Labels: map[string]string{v1.LabelHostname: KubeFuzzNodeName, v1.LabelOSStable: "linux", v1.LabelArchStable: "amd64"},
		},
		Status: v1.NodeStatus{
			Capacity:    res,
			Allocatable: res,
			Conditions: []v1.NodeCondition{{Type: v1.NodeReady, Status: v1.ConditionTrue, Reason: "Ready"}},
			Addresses: []v1.NodeAddress{
				{Type: v1.NodeInternalIP, Address: "10.0.0.10"},
				{Type: v1.NodeInternalIP, Address: "fd00::10"},
				{Type: v1.NodeHostName, Address: KubeFuzzNodeName},
			},
			NodeInfo: v1.NodeSystemInfo{OperatingSystem: "linux", Architecture: "amd64"},
		},
	}
}

// KubeFuzzEnv is one isolated kubelet. Create one per input; Close it after.
type KubeFuzzEnv struct {
	kl        *Kubelet
	ctx       context.Context
	cancel    context.CancelFunc
	sink      *kubeFuzzErrSink
	runtime   *critest.FakeRuntimeService
	images    *critest.FakeImageService
	client    *fake.Clientset
	tmpDirs   []string
	pluginsCh chan struct{}
}

// NewKubeFuzzEnv wires a kubelet the same way kubelet_test.go does, but with
// the real runtime manager and no testing.T. extraObjects are preloaded into
// the fake apiserver (ConfigMaps/Secrets the pod references, etc).
func NewKubeFuzzEnv(node *v1.Node, extraObjects ...interface{}) (*KubeFuzzEnv, error) {
	if err := kubeFuzzShared(); err != nil {
		return nil, err
	}
	logger := klog.Background()
	ctx, cancel := context.WithCancel(klog.NewContext(context.Background(), logger))
	env := &KubeFuzzEnv{ctx: ctx, cancel: cancel, sink: &kubeFuzzErrSink{}}
	fail := func(err error) (*KubeFuzzEnv, error) {
		env.Close()
		return nil, fmt.Errorf("kubefuzz harness setup: %w", err)
	}

	if node == nil {
		node = KubeFuzzDefaultNode()
	}
	node = node.DeepCopy()
	node.Name = KubeFuzzNodeName

	client := fake.NewClientset(node)
	for _, o := range extraObjects {
		switch obj := o.(type) {
		case *v1.ConfigMap:
			_ = client.Tracker().Add(obj)
		case *v1.Secret:
			_ = client.Tracker().Add(obj)
		case *v1.ServiceAccount:
			_ = client.Tracker().Add(obj)
		}
	}
	env.client = client

	mkTemp := func(prefix string) (string, error) {
		d, err := os.MkdirTemp("", prefix)
		if err == nil {
			env.tmpDirs = append(env.tmpDirs, d)
		}
		return d, err
	}

	recorder := record.NewFakeRecorder(1024)
	kl := &Kubelet{}
	env.kl = kl
	kl.recorder = recorder
	kl.kubeClient = client
	kl.heartbeatClient = client
	kl.os = &containertest.FakeOS{}
	kl.mounter = mount.NewFakeMounter(nil)
	kl.hostutil = kubeFuzzHostUtil{hostutil.NewFakeHostUtil(nil)}
	kl.subpather = &subpath.FakeSubpath{}
	kl.hostname = KubeFuzzNodeName
	kl.nodeName = types.NodeName(KubeFuzzNodeName)
	kl.runtimeState = newRuntimeState(maxWaitForContainerRuntime)
	kl.runtimeState.setNetworkState(nil)
	kl.runtimeState.setRuntimeSync(time.Now())
	var err error
	if kl.rootDirectory, err = mkTemp("kubefuzz-root."); err != nil {
		return fail(err)
	}
	if kl.podLogsDirectory, err = mkTemp("kubefuzz-logs."); err != nil {
		return fail(err)
	}
	kl.sourcesReady = config.NewSourcesReady(func(_ sets.Set[string]) bool { return true })
	kl.serviceLister = kubeFuzzServiceLister{services: []*v1.Service{{
		ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: metav1.NamespaceDefault},
		Spec: v1.ServiceSpec{ClusterIP: "10.96.0.1", Ports: []v1.ServicePort{{Name: "https", Port: 443, Protocol: v1.ProtocolTCP}}},
	}}}
	kl.serviceHasSynced = func() bool { return true }
	kl.nodeHasSynced = func() bool { return true }
	kl.nodeLister = kubeFuzzNodeLister{nodes: []*v1.Node{node}}
	if err := kl.setupDataDirs(logger); err != nil {
		return fail(err)
	}
	kl.daemonEndpoints = &v1.NodeDaemonEndpoints{}
	kl.cadvisor = &cadvisortest.Fake{}
	machineInfo, _ := kl.cadvisor.MachineInfo(logger)
	kl.setCachedMachineInfo(machineInfo)
	tracerProvider := noopoteltrace.NewTracerProvider()
	kl.tracer = tracerProvider.Tracer("")

	nodeRef := &v1.ObjectReference{Kind: "Node", Name: KubeFuzzNodeName, UID: types.UID(KubeFuzzNodeName)}
	// ClusterFirst DNS with a real cluster DNS IP so pod DNS config generation runs.
	kl.dnsConfigurer = dns.NewConfigurer(recorder, nodeRef, []net.IP{net.ParseIP("10.0.0.10")}, []net.IP{net.ParseIP("10.96.0.10")}, "cluster.local", "")

	kl.secretManager = secret.NewSimpleSecretManager(client)
	kl.configMapManager = configmap.NewSimpleConfigMapManager(client)
	kl.mirrorPodClient = podtest.NewFakeMirrorClient()
	kl.podManager = kubepod.NewBasicPodManager()
	kl.podStartupLatencyTracker = kubeletutil.NewPodStartupLatencyTracker()
	kl.statusManager = status.NewManager(client, kl.podManager, &statustest.FakePodDeletionSafetyProvider{}, kl.podStartupLatencyTracker)
	kl.nodeStartupLatencyTracker = kubeletutil.NewNodeStartupLatencyTracker(logger)
	kl.podCertificateManager = &podcertificate.NoOpManager{}
	kl.runtimeClassManager = kubeFuzzRuntimeClassMgr
	kl.reasonCache = NewReasonCache()

	podWorkers := &kubeFuzzPodWorkers{
		kl:                   kl,
		sink:                 env.sink,
		running:              map[types.UID]bool{},
		terminationRequested: map[types.UID]bool{},
		terminated:           map[types.UID]bool{},
		finished:             map[types.UID]bool{},
	}
	kl.podWorkers = podWorkers

	kl.probeManager = probetest.FakeManager{}
	kl.livenessManager = proberesults.NewManager()
	kl.readinessManager = proberesults.NewManager()
	kl.startupManager = proberesults.NewManager()
	kl.containerManager = cm.NewFakeContainerManager(logger)
	kl.containerLogManager = logs.NewStubContainerLogManager()

	fakeClock := testingclock.NewFakeClock(time.Now())
	kl.clock = fakeClock
	kl.crashLoopBackOff = flowcontrol.NewBackOff(time.Second, time.Minute)
	kl.crashLoopBackOff.Clock = fakeClock
	kl.resyncInterval = 10 * time.Second
	kl.workQueue = queue.NewBasicWorkQueue(fakeClock)

	env.runtime = critest.NewFakeRuntimeService()
	env.images = critest.NewFakeImageService()
	var kubeCfg kubeletconfiginternal.KubeletConfiguration
	kubeCfg.MaxPods = 110
	kubeCfg.CPUCFSQuota = true
	kubeCfg.CPUCFSQuotaPeriod = metav1.Duration{Duration: 100 * time.Millisecond}
	kubeCfg.LocalStorageCapacityIsolation = true
	kl.kubeletConfiguration = kubeCfg

	runtime, _, err := kuberuntime.NewKubeGenericRuntimeManager(
		ctx,
		kl.recorder,
		kl.livenessManager,
		kl.readinessManager,
		kl.startupManager,
		kl.rootDirectory,
		kl.podLogsDirectory,
		machineInfo,
		podWorkers,
		kubeCfg.MaxPods,
		kl.os,
		kl,
		kubeFuzzHTTP{},
		flowcontrol.NewBackOff(time.Second, 300*time.Second),
		false, // serializeImagePulls: the serial puller starts a goroutine per manager
		nil,
		0,
		0,
		string(kubeletconfiginternal.NeverVerify),
		nil,
		"",
		"",
		nil,
		kubeCfg.CPUCFSQuota,
		kubeCfg.CPUCFSQuotaPeriod,
		nil,
		env.runtime,
		env.images,
		kl.containerManager,
		kl.containerLogManager,
		kl.runtimeClassManager,
		false,
		"",
		kl.containerManager.GetNodeAllocatableAbsolute,
		nil,
		"",
		kl.podStartupLatencyTracker,
		tracerProvider,
		kubeFuzzTokenMgr,
		func(string, string) (*v1.ServiceAccount, error) { return nil, nil },
		kl.podStartupLatencyTracker,
	)
	if err != nil {
		return fail(fmt.Errorf("runtime manager: %w", err))
	}
	kl.containerRuntime = runtime
	kl.runtimeCache = containertest.NewFakeRuntimeCache(runtime)
	podCache := containertest.NewFakeCache(runtime)
	kl.podCache = podCache

	kl.allocationManager = allocation.NewInMemoryManager(
		logger,
		kl.statusManager,
		func(ctx context.Context, pod *v1.Pod) { kl.HandlePodSyncs(ctx, []*v1.Pod{pod}) },
		kl.GetActivePods,
		kl.podManager.GetPodByUID,
		config.NewSourcesReady(func(_ sets.Set[string]) bool { return true }),
		kl.recorder,
	)
	kl.resourceAnalyzer = serverstats.NewResourceAnalyzer(ctx, kl, 10*time.Second, kl.recorder)
	kl.StatsProvider = stats.NewCadvisorStatsProvider(kl.cadvisor, kl.resourceAnalyzer, kl.podManager, runtime, kl.statusManager, stats.NewFakeHostStatsProvider(&containertest.FakeOS{}), kl.containerManager)

	containerGC, err := kubecontainer.NewContainerGC(runtime, kubecontainer.GCPolicy{MaxPerPodContainer: 1, MaxContainers: -1}, kl.sourcesReady)
	if err != nil {
		return fail(err)
	}
	kl.containerGC = containerGC
	kl.pleg = pleg.NewGenericPLEG(runtime, make(chan *pleg.PodLifecycleEvent, 100), &pleg.RelistDuration{RelistPeriod: time.Hour, RelistThreshold: genericPlegRelistThreshold}, podCache, fakeClock)

	evictionManager, evictionAdmitHandler := eviction.NewManager(kl.resourceAnalyzer, eviction.Config{},
		killPodNow(ctx, kl.podWorkers, recorder), nil, kl.containerGC, recorder, nodeRef, kl.clock, kl.supportLocalStorageCapacityIsolation())
	kl.evictionManager = evictionManager
	shutdownManager := nodeshutdown.NewManager(&nodeshutdown.Config{
		Logger:             logger,
		Recorder:           recorder,
		NodeRef:            nodeRef,
		GetPodsFunc:        kl.podManager.GetPods,
		KillPodFunc:        killPodNow(ctx, kl.podWorkers, recorder),
		SyncNodeStatusFunc: func(context.Context) {},
	})
	kl.shutdownManager = shutdownManager
	if kl.usernsManager, err = userns.MakeUserNsManager(logger, kl, nil); err != nil {
		return fail(fmt.Errorf("userns manager: %w", err))
	}
	kl.allocationManager.AddPodAdmitHandlers([]lifecycle.PodAdmitHandler{
		evictionAdmitHandler,
		allocation.NewPodResizesAdmitHandler(kl.containerManager, runtime, kl.allocationManager),
		shutdownManager,
		lifecycle.NewPredicateAdmitHandler(kl.GetCachedNode, lifecycle.NewAdmissionFailureHandlerStub(), kl.containerManager.UpdatePluginResources),
	})

	// Volume attach/mount needs a running reconciler and real plugins; the
	// fake reports "nothing mounted" so makeMounts still runs its real logic.
	kl.volumeManager = &kubeFuzzVolumeManager{FakeVolumeManager: volumemanager.NewFakeVolumeManager(nil, 0, nil, false), kl: kl}
	env.pluginsCh = make(chan struct{})
	kl.pluginManagerStopCh = env.pluginsCh
	// Node status setters are not wired: the harness never syncs node status.

	activeDeadlineHandler, err := newActiveDeadlineHandler(kl.statusManager, kl.recorder, kl.clock)
	if err != nil {
		return fail(err)
	}
	kl.AddPodSyncLoopHandler(activeDeadlineHandler)
	kl.AddPodSyncHandler(activeDeadlineHandler)
	return env, nil
}

// Close releases temp dirs and goroutines owned by this env.
func (e *KubeFuzzEnv) Close() {
	if e == nil {
		return
	}
	if e.cancel != nil {
		e.cancel()
	}
	for _, d := range e.tmpDirs {
		_ = os.RemoveAll(d)
	}
}

func (e *KubeFuzzEnv) step(res *KubeFuzzResult, uid types.UID, name string, fn func()) {
	start := time.Now()
	fn()
	st := KubeFuzzStep{Name: name, Errors: e.sink.drain(), Duration: time.Since(start), Running: e.runningContainers()}
	if ps, ok := e.kl.statusManager.GetPodStatus(uid); ok {
		st.Phase = ps.Phase
	}
	res.Steps = append(res.Steps, st)
}

func (e *KubeFuzzEnv) runningContainers() int {
	e.runtime.Lock()
	defer e.runtime.Unlock()
	n := 0
	for _, c := range e.runtime.Containers {
		if c.State == runtimeapi.ContainerState_CONTAINER_RUNNING {
			n++
		}
	}
	return n
}

// completeInitContainers makes running regular init containers exit 0, as a
// real runtime eventually would, so the next sync starts the app containers.
// Sidecars (restartPolicy: Always) keep running.
func (e *KubeFuzzEnv) completeInitContainers(pod *v1.Pod) bool {
	initNames := map[string]bool{}
	for _, c := range pod.Spec.InitContainers {
		if c.RestartPolicy == nil || *c.RestartPolicy != v1.ContainerRestartPolicyAlways {
			initNames[c.Name] = true
		}
	}
	e.runtime.Lock()
	defer e.runtime.Unlock()
	changed := false
	now := time.Now().UnixNano()
	for _, c := range e.runtime.Containers {
		if c.State == runtimeapi.ContainerState_CONTAINER_RUNNING && c.Metadata != nil && initNames[c.Metadata.Name] {
			c.State = runtimeapi.ContainerState_CONTAINER_EXITED
			c.ExitCode = 0
			c.FinishedAt = now
			c.Reason = "Completed"
			changed = true
		}
	}
	return changed
}

// KubeFuzzStepHook is called before each step; the runner uses it to know
// which step was executing when a crash happened.
var KubeFuzzStepHook func(step string)

// Run drives the pod through the selected kubelet entry points. The pod must
// already carry UID and NodeName (the apiserver/scheduler set them; see the
// kubefuzz package for the pipelines that do so).
func (e *KubeFuzzEnv) Run(pod *v1.Pod, scenarios KubeFuzzScenario) *KubeFuzzResult {
	res := &KubeFuzzResult{}
	ctx := e.ctx
	kl := e.kl
	pod = pod.DeepCopy()
	mark := func(name string) {
		if KubeFuzzStepHook != nil {
			KubeFuzzStepHook(name)
		}
	}

	mark("admit+sync")
	e.step(res, pod.UID, "admit+sync", func() { kl.HandlePodAdditions(ctx, []*v1.Pod{pod}) })
	if st, ok := kl.statusManager.GetPodStatus(pod.UID); ok {
		res.FinalPhase = st.Phase
		if st.Phase == v1.PodFailed && (st.Reason != "" || st.Message != "") && len(e.runtime.Sandboxes) == 0 {
			res.RejectMsg = st.Reason + ": " + st.Message
		}
	}
	res.Admitted = len(e.runtime.Sandboxes) > 0 || res.RejectMsg == ""
	e.checkInvariants(res, pod, "after admit+sync")

	current := func() *v1.Pod {
		if p, ok := kl.podManager.GetPodByUID(pod.UID); ok {
			return p
		}
		return pod
	}

	if scenarios&KubeFuzzResync != 0 {
		mark("resync")
		e.step(res, pod.UID, "resync", func() {
			kl.HandlePodSyncs(ctx, []*v1.Pod{current()})
			// Walk init containers to completion so app containers start.
			for i := 0; i <= len(pod.Spec.InitContainers) && e.completeInitContainers(pod); i++ {
				kl.HandlePodSyncs(ctx, []*v1.Pod{current()})
			}
			kl.HandlePodSyncs(ctx, []*v1.Pod{current()})
		})
	}
	if scenarios&KubeFuzzStatus != 0 {
		mark("status")
		e.step(res, pod.UID, "status", func() {
			p := current()
			st := kl.generateAPIPodStatus(ctx, p, e.kl.podWorkers.(*kubeFuzzPodWorkers).podStatus(ctx, p), false)
			e.checkStatus(res, p, &st, "generateAPIPodStatus")
		})
	}
	if scenarios&KubeFuzzUpdate != 0 {
		mark("update")
		e.step(res, pod.UID, "update", func() {
			upd := current().DeepCopy()
			upd.ResourceVersion = "2"
			if upd.Labels == nil {
				upd.Labels = map[string]string{}
			}
			upd.Labels["kubefuzz.io/updated"] = "true"
			for i := range upd.Spec.Containers {
				upd.Spec.Containers[i].Image = upd.Spec.Containers[i].Image + "-updated"
			}
			kl.HandlePodUpdates(ctx, []*v1.Pod{upd})
		})
	}
	if scenarios&KubeFuzzDelete != 0 {
		mark("delete")
		e.step(res, pod.UID, "delete", func() {
			del := current().DeepCopy()
			now := metav1.NewTime(kl.clock.Now())
			del.DeletionTimestamp = &now
			grace := int64(0)
			del.DeletionGracePeriodSeconds = &grace
			kl.HandlePodUpdates(ctx, []*v1.Pod{del})
			kl.HandlePodRemoves(ctx, []*v1.Pod{del})
		})
	}
	if scenarios&KubeFuzzCleanup != 0 {
		mark("cleanup")
		e.step(res, pod.UID, "cleanup", func() {
			if err := kl.HandlePodCleanups(ctx); err != nil {
				e.sink.add("HandlePodCleanups: %v", err)
			}
		})
	}
	if st, ok := kl.statusManager.GetPodStatus(pod.UID); ok {
		e.checkStatus(res, pod, &st, "final status")
	}
	for _, s := range res.Steps {
		if s.Phase != "" {
			res.FinalPhase = s.Phase
		}
	}
	mark("")
	return res
}

func (e *KubeFuzzEnv) checkInvariants(res *KubeFuzzResult, pod *v1.Pod, when string) {
	st, ok := e.kl.statusManager.GetPodStatus(pod.UID)
	if !ok {
		res.Invariants = append(res.Invariants, fmt.Sprintf("%s: kubelet has no status for pod %s (admitted or rejected pods must have one)", when, pod.UID))
		return
	}
	e.checkStatus(res, pod, &st, when)
}

// checkStatus verifies properties every status the kubelet publishes must
// satisfy. They only hold for pods that passed API validation, which the
// caller enforces before trusting them.
func (e *KubeFuzzEnv) checkStatus(res *KubeFuzzResult, pod *v1.Pod, st *v1.PodStatus, when string) {
	switch st.Phase {
	case v1.PodPending, v1.PodRunning, v1.PodSucceeded, v1.PodFailed, v1.PodUnknown, "":
	default:
		res.Invariants = append(res.Invariants, fmt.Sprintf("%s: unknown pod phase %q", when, st.Phase))
	}
	check := func(kind string, specNames []string, statuses []v1.ContainerStatus) {
		want := sets.New(specNames...)
		seen := sets.New[string]()
		for _, cs := range statuses {
			if !want.Has(cs.Name) {
				res.Invariants = append(res.Invariants, fmt.Sprintf("%s: %s status for %q which is not in the pod spec", when, kind, cs.Name))
			}
			if seen.Has(cs.Name) {
				res.Invariants = append(res.Invariants, fmt.Sprintf("%s: duplicate %s status for %q", when, kind, cs.Name))
			}
			seen.Insert(cs.Name)
			n := 0
			if cs.State.Waiting != nil {
				n++
			}
			if cs.State.Running != nil {
				n++
			}
			if cs.State.Terminated != nil {
				n++
			}
			if n > 1 {
				res.Invariants = append(res.Invariants, fmt.Sprintf("%s: %s %q has %d states set at once", when, kind, cs.Name, n))
			}
		}
	}
	var names, initNames []string
	for _, c := range pod.Spec.Containers {
		names = append(names, c.Name)
	}
	for _, c := range pod.Spec.InitContainers {
		initNames = append(initNames, c.Name)
	}
	sort.Strings(names)
	check("container", names, st.ContainerStatuses)
	check("init container", initNames, st.InitContainerStatuses)
}
