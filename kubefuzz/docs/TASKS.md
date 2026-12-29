# Tasks

Spec: [SPEC.md](SPEC.md). `[x]` done and tested, `[~]` started, `[ ]` open.

## T0 Safety first
- [x] `private-findings/`: ignored by git, owner-only
- [x] `engine.py` and `api_fuzz.py`: new panics, hangs and restarts go there; public report shows only a count
- [x] Test: a planted panic is not staged by `git add -A`

## T1 API server harness (stage A)
- [x] Table of type -> real registry strategy
- [x] decode, default, BeforeCreate, round trip, BeforeUpdate
- [x] Oracles 1-4 (one exception so far: `apps/v1beta1`)
- [x] Unit test: every type has an object that create accepts (61 of 61)
- [ ] Types whose strategy needs an authorizer or client: ResourceClaim,
      ResourceClaimTemplate, ValidatingAdmissionPolicy, MutatingAdmissionPolicy, their
      bindings, Eviction
- [ ] Status and other subresource strategies (/status, /scale, /approval)

## T2 API server fuzzer
- [x] Coverage-guided target for all types
- [x] Planted panic found by search
- [x] Short test run (60 s, 49,621 objects), triage of every oracle failure
- [x] Run many variants per input: 126,183 objects in 60 s (2026-12-29)
- [ ] Self-test for a panic in a goroutine (the other fuzzer has one)
- [ ] Spread the effort evenly: types got between 18 and 6,477 tries

## T3 Real cluster batches (stage R)
- [~] Export accepted objects, apply in batches, delete (written, not run on a cluster)
- [x] List of excluded kinds with reasons
- [~] Split a failing batch down to one object (tested with a fake cluster only)
- [ ] Run `make cluster-test` and one `make cluster-fuzz`; needs Docker and 5 GB free
- [ ] Update the objects too, not only create and delete

## T4 kube-proxy harness (iptables, nftables)
- [x] Add, sync again, update, delete with fake backends; oracles: panic, refused
      rules, second sync changes nothing
- [ ] Conntrack cleanup and nfacct (need Linux)

## T5 Scheduler harness
- [x] One cycle and preemption with fuzzed pods, nodes and volumes; oracles: panic, hang
- [ ] Oracle: the chosen node passes all filters
- [ ] Dynamic resource allocation, pod groups

## T6 Controllers, one at a time
- [x] Job, CronJob, Deployment, ReplicaSet, StatefulSet, DaemonSet, EndpointSlice
- [x] Oracles: panic, hang, and a write the API server refuses
- [ ] Oracle: repeated syncs reach a fixed point
- [ ] Garbage collector, HPA, disruption, TTL, resource quota, volumes, nodes
- [ ] Job and StatefulSet: only 13-19% of the edited sets are accepted

## T9 Security checks that are not crashes
- [x] Pod Security bypass: 79,611 pods in 60 s, 34,631 valid, no bypass (2026-12-29)
- [x] Every policy check turned off in turn is noticed, or covered by validation
- [ ] More valid updates: only 2% of them pass validation
- [ ] Older policy versions, exemptions
- [ ] RBAC: a user must not gain permissions
- [ ] Volume paths and subPath in the kubelet (needs Linux)

## T7 Scale
- [ ] Linux build (Makefile links macOS frameworks today)
- [ ] Campaign on a Linux host, one corpus per component
- [ ] Corpus minimisation between campaigns
