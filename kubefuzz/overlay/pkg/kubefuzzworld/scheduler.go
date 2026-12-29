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
	"errors"
	"fmt"
	"sync"
	"time"

	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/events"
	"k8s.io/klog/v2"

	"k8s.io/kubernetes/pkg/scheduler"
	schedcache "k8s.io/kubernetes/pkg/scheduler/backend/cache"
	"k8s.io/kubernetes/pkg/scheduler/framework"
	"k8s.io/kubernetes/pkg/scheduler/profile"
)

func init() { components["scheduler"] = runScheduler }

// sched is one real scheduler per process, fed through a fake API server. Its
// scheduling loop is not started: each pod is scheduled by a direct call.
type schedulerRig struct {
	client   *fake.Clientset
	factory  informers.SharedInformerFactory
	sched    *scheduler.Scheduler
	snapshot *schedcache.Snapshot
}

var rig = sync.OnceValues(func() (*schedulerRig, error) {
	ctx := context.Background()
	r := &schedulerRig{client: fake.NewSimpleClientset(), snapshot: schedcache.NewEmptySnapshot()}
	r.factory = scheduler.NewInformerFactory(r.client, 0, nil)
	b := events.NewBroadcaster(&events.EventSinkImpl{Interface: r.client.EventsV1()})
	var err error
	r.sched, err = scheduler.New(ctx, r.client, r.factory, nil, profile.NewRecorderFactory(b),
		scheduler.WithNodeInfoSnapshot(r.snapshot), scheduler.WithParallelism(2))
	if err != nil {
		return nil, err
	}
	r.factory.Start(ctx.Done())
	r.factory.WaitForCacheSync(ctx.Done())
	return r, r.sched.WaitForHandlersSync(ctx)
})

func gvrOf(o runtime.Object) schema.GroupVersionResource {
	r, _ := meta.UnsafeGuessKindToResource(o.GetObjectKind().GroupVersionKind())
	return r
}

func until(what string, cond func() bool) error {
	for end := time.Now().Add(3 * time.Second); !cond(); time.Sleep(50 * time.Microsecond) {
		if time.Now().After(end) {
			return fmt.Errorf("the scheduler did not see %s", what)
		}
	}
	return nil
}

// settle waits until the scheduler's caches hold exactly these objects.
func (r *schedulerRig) settle(objs []runtime.Object, version string) error {
	// The cache also counts a node that is only named by a pod.
	nodes, bound := map[string]bool{}, 0
	for _, o := range objs {
		switch o := o.(type) {
		case *v1.Node:
			nodes[o.Name] = true
		case *v1.Pod:
			if o.Spec.NodeName != "" {
				bound++
				nodes[o.Spec.NodeName] = true
			}
		}
		inf, err := r.factory.ForResource(gvrOf(o))
		if err != nil {
			return err
		}
		key, _ := cache.MetaNamespaceKeyFunc(o)
		if err := until(key, func() bool { _, ok, _ := inf.Informer().GetIndexer().GetByKey(key); return ok }); err != nil {
			return err
		}
	}
	return until(version, func() bool {
		n, _ := r.sched.Cache.PodCount()
		return r.sched.Cache.NodeCount() == len(nodes) && n == bound
	})
}

func runScheduler(ctx context.Context, w *World) {
	w.step = "set up"
	r, err := rig()
	if err != nil {
		w.report("harness", err.Error(), "")
		return
	}
	logger := klog.FromContext(ctx)
	for _, o := range w.Objects {
		if err := r.client.Tracker().Add(o.DeepCopyObject()); err != nil {
			w.report("harness", err.Error(), "")
		}
	}
	defer func() {
		for _, o := range w.Objects {
			m, _ := meta.Accessor(o)
			_ = r.client.Tracker().Delete(gvrOf(o), m.GetNamespace(), m.GetName())
		}
		_ = until("empty", func() bool {
			n, _ := r.sched.Cache.PodCount()
			return r.sched.Cache.NodeCount() == 0 && n == 0
		})
		r.client.ClearActions()
	}()
	w.step = "event handlers"
	if err := r.settle(w.Objects, "the objects"); err != nil {
		w.report("not-seen", err.Error(), "")
		return
	}
	for _, o := range w.Objects {
		pod, ok := o.(*v1.Pod)
		if !ok || pod.Spec.NodeName != "" {
			continue
		}
		fwk := r.sched.Profiles[pod.Spec.SchedulerName]
		if fwk == nil {
			w.Trace = append(w.Trace, "other scheduler")
			continue
		}
		w.step = "schedule"
		if err := r.sched.Cache.UpdateSnapshot(logger, r.snapshot); err != nil {
			w.report("snapshot", err.Error(), "")
			return
		}
		info, err := framework.NewPodInfo(pod.DeepCopy())
		if err != nil {
			w.Trace = append(w.Trace, "bad pod: "+err.Error())
			continue
		}
		state := framework.NewCycleState()
		res, err := r.sched.SchedulePod(ctx, fwk, state, &framework.QueuedPodInfo{PodInfo: info})
		var fit *framework.FitError
		switch {
		case err == nil:
			w.Trace = append(w.Trace, "node "+res.SuggestedHost)
		case errors.As(err, &fit):
			w.step = "preempt"
			_, status := fwk.RunPostFilterPlugins(ctx, state, pod, fit.Diagnosis.NodeToStatus)
			w.Trace = append(w.Trace, "no node, preemption: "+status.Code().String())
		default:
			w.Trace = append(w.Trace, "error: "+err.Error())
		}
	}
}
