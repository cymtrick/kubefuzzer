//go:build linux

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

package nftables

import (
	"net"
	"time"

	"golang.org/x/time/rate"
	v1 "k8s.io/api/core/v1"
	"sigs.k8s.io/knftables"

	"k8s.io/kubernetes/pkg/proxy"
	"k8s.io/kubernetes/pkg/proxy/conntrack"
	"k8s.io/kubernetes/pkg/proxy/healthcheck"
	"k8s.io/kubernetes/pkg/proxy/runner"
	proxyutil "k8s.io/kubernetes/pkg/proxy/util"
)

// KubefuzzTable is the table the proxier owns.
const KubefuzzTable = kubeProxyTable

// NewKubefuzzProxier is the test helper NewFakeProxier, which other packages
// cannot use. Used only by pkg/kubefuzzworld.
func NewKubefuzzProxier(nft knftables.Interface, nw proxyutil.NetworkInterfacer, node string, nodeIP net.IP) *Proxier {
	family := v1.IPv4Protocol
	p := &Proxier{
		ipFamily:                 family,
		svcPortMap:               make(proxy.ServicePortMap),
		serviceChanges:           proxy.NewServiceChangeTracker(family, newServiceInfo, nil),
		endpointsMap:             make(proxy.EndpointsMap),
		endpointsChanges:         proxy.NewEndpointsChangeTracker(family, node, newEndpointInfo, nil),
		needFullSync:             true,
		nftables:                 nft,
		masqueradeMark:           "0x4000",
		masqueradeRule:           "mark set mark or 0x4000",
		conntrack:                conntrack.NewFake(),
		localDetector:            proxyutil.NewDetectLocalByCIDR("10.0.0.0/8"),
		nodeName:                 node,
		serviceHealthServer:      healthcheck.NewFakeServiceHealthServer(),
		nodeIP:                   nodeIP,
		nodePortAddresses:        proxyutil.NewNodePortAddresses(family, []string{nodeIP.String() + "/32"}),
		networkInterfacer:        nw,
		staleChains:              make(map[string]time.Time),
		serviceCIDRs:             "172.30.0.0/16",
		logRateLimiter:           rate.NewLimiter(rate.Every(24*time.Hour), 1),
		clusterIPs:               newNFTElementStorage("set", clusterIPsSet),
		serviceIPs:               newNFTElementStorage("map", serviceIPsMap),
		firewallIPs:              newNFTElementStorage("map", firewallIPsMap),
		noEndpointServices:       newNFTElementStorage("map", noEndpointServicesMap),
		noEndpointNodePorts:      newNFTElementStorage("map", noEndpointNodePortsMap),
		serviceNodePorts:         newNFTElementStorage("map", serviceNodePortsMap),
		hairpinConnections:       newNFTElementStorage("set", hairpinConnectionsSet),
		localhostNodePortRejects: newNFTElementStorage("map", localhostNodePortRejectMap),
	}
	p.setInitialized(true)
	p.syncRunner = runner.NewBoundedFrequencyRunner("kubefuzz", p.syncProxyRules, 0, 30*time.Second, time.Minute)
	return p
}

// KubefuzzSync writes all rules on the caller's goroutine.
func (proxier *Proxier) KubefuzzSync() error { return proxier.syncProxyRules() }
