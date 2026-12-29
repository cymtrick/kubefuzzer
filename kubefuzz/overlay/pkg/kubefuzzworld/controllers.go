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
	"context"
	"fmt"
	"strings"

	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/util/flowcontrol"

	"k8s.io/kubernetes/pkg/controller/cronjob"
	"k8s.io/kubernetes/pkg/controller/daemon"
	"k8s.io/kubernetes/pkg/controller/deployment"
	"k8s.io/kubernetes/pkg/controller/endpointslice"
	"k8s.io/kubernetes/pkg/controller/job"
	"k8s.io/kubernetes/pkg/controller/replicaset"
	"k8s.io/kubernetes/pkg/controller/statefulset"
	"k8s.io/kubernetes/pkg/kubefuzzapi"
)

type syncer interface {
	KubefuzzSync(ctx context.Context, key string) error
}

type builder func(ctx context.Context, c *fake.Clientset, f informers.SharedInformerFactory) (syncer, error)

// The first object in a controller's seed file is the one that is synced.
var controllers = map[string]builder{
	"deployment": func(ctx context.Context, c *fake.Clientset, f informers.SharedInformerFactory) (syncer, error) {
		return deployment.NewDeploymentController(ctx, f.Apps().V1().Deployments(), f.Apps().V1().ReplicaSets(), f.Core().V1().Pods(), c)
	},
	"replicaset": func(ctx context.Context, c *fake.Clientset, f informers.SharedInformerFactory) (syncer, error) {
		return replicaset.NewReplicaSetController(ctx, f.Apps().V1().ReplicaSets(), f.Core().V1().Pods(), c, replicaset.BurstReplicas), nil
	},
	"statefulset": func(ctx context.Context, c *fake.Clientset, f informers.SharedInformerFactory) (syncer, error) {
		return statefulset.NewStatefulSetController(ctx, f.Core().V1().Pods(), f.Apps().V1().StatefulSets(),
			f.Core().V1().PersistentVolumeClaims(), f.Apps().V1().ControllerRevisions(), c), nil
	},
	"daemonset": func(ctx context.Context, c *fake.Clientset, f informers.SharedInformerFactory) (syncer, error) {
		return daemon.NewDaemonSetsController(ctx, f.Apps().V1().DaemonSets(), f.Apps().V1().ControllerRevisions(),
			f.Core().V1().Pods(), f.Core().V1().Nodes(), c, flowcontrol.NewBackOff(1, 1))
	},
	"job": func(ctx context.Context, c *fake.Clientset, f informers.SharedInformerFactory) (syncer, error) {
		return job.NewController(ctx, c, f.Core().V1().Pods(), f.Batch().V1().Jobs(),
			f.Scheduling().V1beta1().Workloads(), f.Scheduling().V1beta1().PodGroups())
	},
	"cronjob": func(ctx context.Context, c *fake.Clientset, f informers.SharedInformerFactory) (syncer, error) {
		return cronjob.NewControllerV2(ctx, f.Batch().V1().Jobs(), f.Batch().V1().CronJobs(), c)
	},
	"endpointslice": func(ctx context.Context, c *fake.Clientset, f informers.SharedInformerFactory) (syncer, error) {
		return endpointslice.NewController(ctx, f.Core().V1().Pods(), f.Core().V1().Services(), f.Core().V1().Nodes(),
			f.Discovery().V1().EndpointSlices(), 2, c, 0), nil
	},
}

func init() {
	for name, b := range controllers {
		components[name] = func(ctx context.Context, w *World) { runController(ctx, w, b) }
	}
}

// kinds a controller here reads or writes.
var kinds = []schema.GroupVersionKind{
	{Version: "v1", Kind: "Pod"}, {Version: "v1", Kind: "Node"}, {Version: "v1", Kind: "Service"},
	{Version: "v1", Kind: "PersistentVolumeClaim"},
	{Group: "apps", Version: "v1", Kind: "Deployment"}, {Group: "apps", Version: "v1", Kind: "ReplicaSet"},
	{Group: "apps", Version: "v1", Kind: "StatefulSet"}, {Group: "apps", Version: "v1", Kind: "DaemonSet"},
	{Group: "apps", Version: "v1", Kind: "ControllerRevision"},
	{Group: "batch", Version: "v1", Kind: "Job"}, {Group: "batch", Version: "v1", Kind: "CronJob"},
	{Group: "discovery.k8s.io", Version: "v1", Kind: "EndpointSlice"},
}

const rounds = 4

// runController syncs the first object a few times. Between syncs the pods make
// progress and the controller is rebuilt from what it wrote, like after a
// restart. Otherwise it would wait for watch events that never come.
func runController(ctx context.Context, w *World, build builder) {
	client := fake.NewSimpleClientset()
	serial := 100
	client.PrependReactor("create", "*", func(a clienttesting.Action) (bool, runtime.Object, error) {
		return create(w, client, &serial, a)
	})
	for _, o := range w.Objects {
		if err := client.Tracker().Add(o.DeepCopyObject()); err != nil {
			w.report("harness", err.Error(), "")
			return
		}
	}
	first, _ := meta.Accessor(w.Objects[0])
	key := first.GetName()
	if first.GetNamespace() != "" {
		key = first.GetNamespace() + "/" + key
	}
	for round := 0; round < rounds; round++ {
		w.step = fmt.Sprintf("sync %d", round+1)
		if round == 2 { // someone edits the objects
			for i, o := range w.Updated {
				if o != nil {
					m, _ := meta.Accessor(o)
					_ = client.Tracker().Update(gvrOf(w.Objects[i]), o.DeepCopyObject(), m.GetNamespace())
				}
			}
		}
		syncOnce(ctx, w, client, build, key)
		progress(client, round)
	}
}

func syncOnce(ctx context.Context, w *World, client *fake.Clientset, build builder, key string) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f := informers.NewSharedInformerFactory(client, 0)
	c, err := build(ctx, client, f)
	if err != nil {
		w.report("harness", err.Error(), "")
		return
	}
	for _, k := range kinds {
		for _, o := range list(client, k) {
			gvr, _ := meta.UnsafeGuessKindToResource(k)
			inf, err := f.ForResource(gvr)
			if err == nil {
				err = inf.Informer().GetIndexer().Add(o)
			}
			if err != nil {
				w.report("harness", err.Error(), "")
			}
		}
	}
	client.ClearActions()
	if err := c.KubefuzzSync(ctx, key); err != nil {
		w.Trace = append(w.Trace, "error: "+err.Error())
	}
	for _, a := range client.Actions() {
		if v := a.GetVerb(); v != "get" && v != "list" && v != "watch" && a.GetResource().Resource != "events" {
			w.Trace = append(w.Trace, v+" "+a.GetResource().Resource)
		}
	}
}

func list(client *fake.Clientset, k schema.GroupVersionKind) []runtime.Object {
	gvr, _ := meta.UnsafeGuessKindToResource(k)
	l, err := client.Tracker().List(gvr, k, "")
	if err != nil {
		return nil
	}
	items, _ := meta.ExtractList(l)
	for i := range items {
		items[i] = items[i].DeepCopyObject()
		items[i].GetObjectKind().SetGroupVersionKind(k)
	}
	return items
}

// create does what the fake API server leaves out: names, UIDs and validation.
func create(w *World, client *fake.Clientset, serial *int, a clienttesting.Action) (bool, runtime.Object, error) {
	if a.GetSubresource() != "" {
		return false, nil, nil
	}
	gvr := a.GetResource()
	for _, k := range kinds {
		if r, _ := meta.UnsafeGuessKindToResource(k); r != gvr {
			continue
		}
		reporting <- struct{}{}
		*serial++
		n := *serial
		<-reporting
		obj := a.(clienttesting.CreateAction).GetObject()
		m, _ := meta.Accessor(obj)
		m.SetUID(types.UID(fmt.Sprintf("00000000-0000-0000-0000-%012d", n)))
		if m.GetName() == "" && m.GetGenerateName() != "" {
			prefix := m.GetGenerateName()
			m.SetName(fmt.Sprintf("%s%05d", prefix[:min(len(prefix), 58)], n)) // the server also cuts it to 63
		}
		stored, err := kubefuzzapi.Admit(k, obj, nil)
		if err != nil {
			// An accepted object made the controller write a refused one.
			if !onlyTemplateMetadata(k.Kind, err) {
				w.report("refused-write", k.Kind+": "+err.Error(), "")
			}
			return true, nil, err
		}
		m, _ = meta.Accessor(stored)
		m.SetResourceVersion("1")
		if err := client.Tracker().Create(gvr, stored, m.GetNamespace()); err != nil {
			if !apierrors.IsAlreadyExists(err) {
				w.report("harness", err.Error(), "")
			}
			return true, nil, err
		}
		return true, stored.DeepCopyObject(), nil
	}
	return false, nil, nil
}

// progress plays the kubelet: pods start, then half succeed and half fail.
func progress(client *fake.Clientset, round int) {
	k := schema.GroupVersionKind{Version: "v1", Kind: "Pod"}
	for i, o := range list(client, k) {
		p := o.(*v1.Pod)
		ready := v1.ConditionFalse
		switch p.Status.Phase {
		case "", v1.PodPending:
			p.Status.Phase, ready = v1.PodRunning, v1.ConditionTrue
			p.Status.PodIP = fmt.Sprintf("10.0.1.%d", i+1)
			p.Status.PodIPs = []v1.PodIP{{IP: p.Status.PodIP}}
			if p.Spec.NodeName == "" {
				p.Spec.NodeName = "node-a"
			}
		case v1.PodRunning:
			if round < 1 {
				continue
			}
			p.Status.Phase = v1.PodSucceeded
			if i%2 == 1 {
				p.Status.Phase = v1.PodFailed
			}
		default:
			continue
		}
		p.Status.Conditions = []v1.PodCondition{{Type: v1.PodReady, Status: ready, LastTransitionTime: born}}
		p.Status.ContainerStatuses = nil
		for _, c := range p.Spec.Containers {
			s := v1.ContainerStatus{Name: c.Name, Ready: ready == v1.ConditionTrue}
			if p.Status.Phase != v1.PodRunning {
				code := int32(0)
				if p.Status.Phase == v1.PodFailed {
					code = 1
				}
				s.State.Terminated = &v1.ContainerStateTerminated{ExitCode: code, FinishedAt: born}
			}
			p.Status.ContainerStatuses = append(p.Status.ContainerStatuses, s)
		}
		_ = client.Tracker().Update(schema.GroupVersionResource{Version: "v1", Resource: "pods"}, p, p.Namespace)
	}
}

// unchecked lists the metadata that a controller copies from a template and that
// the API server does not check in the template. A refusal because of it is known,
// and only the owner's own pods are missing. Labels and annotations of a pod
// template are checked, so a pod refused for those is a finding.
var unchecked = map[string][]string{
	"Pod":                   {"finalizers"},                                                                              // GetPodFromTemplate
	"Job":                   {"labels", "annotations"},                                                                   // getJobFromTemplate2
	"PersistentVolumeClaim": {"finalizers", "labels", "annotations", "ownerReferences", "managedFields", "generateName"}, // copied whole
}

// onlyTemplateMetadata tells whether every reason for a refusal is in unchecked.
func onlyTemplateMetadata(kind string, err error) bool {
	status, ok := err.(apierrors.APIStatus)
	if !ok || status.Status().Details == nil || len(status.Status().Details.Causes) == 0 {
		return false
	}
	for _, c := range status.Status().Details.Causes {
		known := false
		for _, f := range unchecked[kind] {
			known = known || strings.HasPrefix(c.Field, "metadata."+f)
		}
		if !known {
			return false
		}
	}
	return true
}
