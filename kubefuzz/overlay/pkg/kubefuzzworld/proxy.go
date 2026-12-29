//go:build kubefuzzproxy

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
	"net"
	"sort"
	"strings"

	v1 "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	"sigs.k8s.io/knftables"

	"k8s.io/kubernetes/pkg/proxy/iptables"
	"k8s.io/kubernetes/pkg/proxy/nftables"
	proxytest "k8s.io/kubernetes/pkg/proxy/util/testing"
	utiliptables "k8s.io/kubernetes/pkg/util/iptables"
	ipttest "k8s.io/kubernetes/pkg/util/iptables/testing"
)

func init() {
	components["iptables"] = func(_ context.Context, w *World) {
		ipt := &iptablesErr{FakeIPTables: ipttest.NewFake()}
		p := iptables.NewKubefuzzProxier(ipt, network(), "node-a", nodeIP)
		runProxy(w, p, func() (string, error) { return ipt.Dump.String(), ipt.err })
	}
	components["nftables"] = func(_ context.Context, w *World) {
		nft := &nftablesErr{Fake: knftables.NewFake(knftables.IPv4Family, nftables.KubefuzzTable)}
		p := nftables.NewKubefuzzProxier(nft, network(), "node-a", nodeIP)
		runProxy(w, p, func() (string, error) { return nft.Dump(), nft.err })
	}
}

var nodeIP = net.IPv4(192, 168, 0, 2)

func network() *proxytest.FakeNetwork {
	n := proxytest.NewFakeNetwork()
	n.AddInterfaceAddr(&net.Interface{Name: "lo"}, []net.Addr{&net.IPNet{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(8, 32)}})
	n.AddInterfaceAddr(&net.Interface{Index: 1, Name: "eth0"}, []net.Addr{&net.IPNet{IP: nodeIP, Mask: net.CIDRMask(24, 32)}})
	return n
}

// The proxiers only return "Sync failed", so these keep the reason.
type iptablesErr struct {
	*ipttest.FakeIPTables
	err error
}

func (i *iptablesErr) RestoreAll(data []byte, f utiliptables.FlushFlag, c utiliptables.RestoreCountersFlag) error {
	i.err = i.FakeIPTables.RestoreAll(data, f, c)
	return i.err
}

type nftablesErr struct {
	*knftables.Fake
	err error
}

func (n *nftablesErr) Run(ctx context.Context, tx *knftables.Transaction) error {
	n.err = n.Fake.Run(ctx, tx)
	return n.err
}

type proxier interface {
	OnServiceAdd(*v1.Service)
	OnServiceUpdate(old, now *v1.Service)
	OnServiceDelete(*v1.Service)
	OnEndpointSliceAdd(*discovery.EndpointSlice)
	OnEndpointSliceUpdate(old, now *discovery.EndpointSlice)
	OnEndpointSliceDelete(*discovery.EndpointSlice)
	KubefuzzSync() error
}

// runProxy adds, changes and deletes the objects. The fake iptables and nftables
// refuse malformed rules and jumps to missing chains: on a node, one refused
// rule blocks the updates of every service.
func runProxy(w *World, p proxier, state func() (string, error)) {
	sync := func(step string) string {
		w.step = step
		err := p.KubefuzzSync()
		dump, why := state()
		if err != nil {
			w.report("rules-refused", fmt.Sprintf("%v: %v", err, why), "")
		}
		w.Trace = append(w.Trace, fmt.Sprintf("%s: rules %d bytes", step, len(dump)))
		// Services are written in random order, which is fine.
		lines := strings.Split(dump, "\n")
		sort.Strings(lines)
		return strings.Join(lines, "\n")
	}
	for _, o := range w.Objects {
		switch o := o.(type) {
		case *v1.Service:
			p.OnServiceAdd(o)
		case *discovery.EndpointSlice:
			p.OnEndpointSliceAdd(o)
		}
	}
	first := sync("add")
	if again := sync("add again"); again != first {
		w.report("not-stable", "a second sync without changes wrote different rules", "")
	}
	now := append(w.Objects[:0:0], w.Objects...)
	for i, o := range w.Updated {
		switch n := o.(type) {
		case *v1.Service:
			p.OnServiceUpdate(w.Objects[i].(*v1.Service), n)
			now[i] = n
		case *discovery.EndpointSlice:
			p.OnEndpointSliceUpdate(w.Objects[i].(*discovery.EndpointSlice), n)
			now[i] = n
		}
	}
	sync("update")
	for _, o := range now {
		switch o := o.(type) {
		case *v1.Service:
			p.OnServiceDelete(o)
		case *discovery.EndpointSlice:
			p.OnEndpointSliceDelete(o)
		}
	}
	sync("delete")
}
