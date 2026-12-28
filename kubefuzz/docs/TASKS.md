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
- [ ] Spread the effort evenly: types got between 18 and 6,477 tries

## T3 Real cluster batches (stage R)
- [ ] Export accepted objects, apply in batches, delete
- [ ] List of excluded kinds with reasons
- [ ] Split a failing batch down to one object
- [ ] Test: planted component crash is attributed to the right object

## T4 kube-proxy harness (iptables, nftables)
- [ ] One sync with fake backends; oracles: panic, second sync changes nothing

## T5 Scheduler harness
- [ ] One cycle with a fuzzed pod and nodes; oracles: panic, hang, chosen node passes all filters

## T6 Controllers, one at a time
- [ ] Job, CronJob, Deployment, StatefulSet, EndpointSlice, garbage collector, HPA, disruption
- [ ] Oracle: panic, and repeated syncs reach a fixed point

## T7 Scale
- [ ] Linux build (Makefile links macOS frameworks today)
- [ ] Campaign on a Linux host, one corpus per component
- [ ] Corpus minimisation between campaigns
