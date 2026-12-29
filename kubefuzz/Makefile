# KubeFuzz: structure-aware fuzzing and manifest checking for the kubelet.
#
#   make setup        fetch Kubernetes, libFuzzer and libprotobuf-mutator sources
#   make cli          build ./build/kubefuzz (check / watch / repro / seed)
#   make lpm          build ./build/kubefuzz-lpm (libFuzzer + LPM, Go-coverage guided)
#   make fuzz-lpm     run the LPM fuzzer          (FUZZ_TIME=seconds, JOBS=n)
#   make fuzz-go      run the native Go fuzzer baseline
#   make test         regression test on examples/
#   make watch DIR=…  re-check manifests in DIR every time one is saved
#   make api-fuzz TIME=60 JOBS=3  fuzz the API server code for every built-in type
#   make world-fuzz TIME=60 JOBS=3  the same for scheduler, controllers and kube-proxy
#   make security-fuzz TIME=60 JOBS=3  pods that Pod Security should refuse but allows
#   make cluster-fuzz TIME=600    give what the API fuzzer found valid to a real cluster
#   make engine TIME=600    fuzz, then verify every new finding on a real cluster
#   make engine-test  prove the engine tells real findings from false ones
#   make sim FILES=…  run manifests on a real throwaway kind cluster
#   make sim-replay INPUT=…  replay a fuzzer crash input on that cluster
#   make sim-test     prove the simulation detects crashes; make sim-down deletes it

KUBE_VERSION ?= v1.37.2
LPM_VERSION  ?= v1.1
PROTOBUF     ?= /opt/homebrew/opt/protobuf@21
FUZZ_TIME    ?= 600
JOBS         ?= 1
TIME         ?= 600
STATUS       ?= spec
DIR          ?= examples
INPUT        ?= findings-confirmed/status-update-aborted/fuzzer-input.bin
FILES        ?= examples/nginx-pod.yaml examples/web-app.yaml examples/invalid-pod.yaml

ROOT   := $(abspath .)
K8S    := $(ROOT)/third_party/kubernetes
LPMSRC := $(ROOT)/third_party/libprotobuf-mutator
LFSRC  := $(ROOT)/third_party/llvm-project/compiler-rt/lib/fuzzer
B      := $(ROOT)/build
PROTOC := $(PROTOBUF)/bin/protoc
# Apple clang by path: a Homebrew LLVM earlier in PATH fails on its own headers.
CXX    := $(if $(wildcard /usr/bin/clang++),/usr/bin/clang++,clang++)
# -p limits parallel package builds; the kubelet tree is large and the linker
# is memory hungry.
GOBUILD := cd $(K8S) && GOMAXPROCS=3 go build -p 2 -trimpath
# Coverage instrumentation only where we want guidance: kubelet, the pod
# validation gate and the harness. Instrumenting every dependency
# ("all=") doubles the build (~6 GB of cache) for little extra signal.
INSTRUMENT := k8s.io/kubernetes/pkg/kubelet/... k8s.io/kubernetes/pkg/apis/core/... \
              k8s.io/kubernetes/pkg/api/pod k8s.io/kubernetes/pkg/kubefuzz
GCFLAGS_FUZZ := $(foreach p,$(INSTRUMENT),"-gcflags=$(p)=-d=libfuzzer")

COV_FLAGS := -fsanitize-coverage=inline-8bit-counters,pc-table,trace-cmp
CXXFLAGS  := -std=c++17 -O1 -g -isystem $(PROTOBUF)/include -I $(B)/proto -I $(LPMSRC)
LDLIBS    := -framework CoreFoundation -framework Security -lresolv

PROTOS := k8s.io/api/core/v1/generated.proto \
          k8s.io/apimachinery/pkg/api/resource/generated.proto \
          k8s.io/apimachinery/pkg/apis/meta/v1/generated.proto \
          k8s.io/apimachinery/pkg/runtime/generated.proto \
          k8s.io/apimachinery/pkg/runtime/schema/generated.proto \
          k8s.io/apimachinery/pkg/util/intstr/generated.proto

GO_SRCS := $(shell find overlay -name '*.go' 2>/dev/null)

.PHONY: setup overlay cli lpm seeds fuzz-lpm fuzz-go test watch api api-fuzz api-test security-fuzz security-test world world-fuzz world-test cluster-fuzz cluster-test engine engine-test sim sim-replay sim-test sim-down clean

setup:
	KUBE_VERSION=$(KUBE_VERSION) LPM_VERSION=$(LPM_VERSION) ./scripts/setup.sh

# The overlay adds the harness files to a pristine Kubernetes checkout.
overlay: $(K8S)/.overlay-stamp
$(K8S)/.overlay-stamp: $(GO_SRCS)
	rsync -a overlay/ $(K8S)/
	@touch $@

cli: $(B)/kubefuzz
$(B)/kubefuzz: $(K8S)/.overlay-stamp
	$(GOBUILD) -o $@ ./cmd/kubefuzz

# ---- libFuzzer runtime from source (Apple clang ships without it) ----------
$(B)/libfuzzer/libFuzzer.a:
	mkdir -p $(B)/libfuzzer
	cd $(B)/libfuzzer && for f in $(LFSRC)/Fuzzer*.cpp; do \
	  $(CXX) -std=c++17 -O2 -g -fno-omit-frame-pointer -c $$f -o $$(basename $$f .cpp).o || exit 1; done
	ar rcs $@ $(B)/libfuzzer/Fuzzer*.o

# ---- libprotobuf-mutator, compiled directly (its CMake picks up the wrong
# protobuf headers on Homebrew systems with several protobuf versions) -------
$(B)/lpm/liblpm.a:
	mkdir -p $(B)/lpm
	for f in $(LPMSRC)/src/binary_format.cc $(LPMSRC)/src/mutator.cc $(LPMSRC)/src/text_format.cc \
	         $(LPMSRC)/src/utf8_fix.cc $(LPMSRC)/src/libfuzzer/libfuzzer_macro.cc $(LPMSRC)/src/libfuzzer/libfuzzer_mutator.cc; do \
	  $(CXX) $(CXXFLAGS) -O2 -c $$f -o $(B)/lpm/$$(basename $$f .cc).o || exit 1; done
	ar rcs $@ $(B)/lpm/*.o

# ---- C++ classes for the Kubernetes protos (same version as the Go side) ---
$(B)/proto/libkubeprotos.a: cpp/kubefuzz.proto
	mkdir -p $(B)/proto
	$(PROTOC) -I $(K8S)/staging/src -I cpp --cpp_out=$(B)/proto cpp/kubefuzz.proto \
	  $(addprefix $(K8S)/staging/src/,$(PROTOS))
	cd $(B)/proto && for f in $$(find . -name '*.pb.cc'); do \
	  $(CXX) -std=c++17 -O1 -g0 -isystem $(PROTOBUF)/include -I . -c $$f -o $${f%.cc}.o || exit 1; done
	ar rcs $@ $$(find $(B)/proto -name '*.pb.o')

# ---- Go half: kubelet harness with libFuzzer coverage instrumentation ------
$(B)/bridge/libkubefuzz.a: $(K8S)/.overlay-stamp
	mkdir -p $(B)/bridge
	$(GOBUILD) -tags=libfuzzer -buildmode=c-archive $(GCFLAGS_FUZZ) -o $@ ./cmd/kubefuzz-bridge

$(B)/kubefuzz_lpm.o: cpp/kubefuzz_lpm.cc cpp/repair.h cpp/value_mutator.h $(B)/proto/libkubeprotos.a $(B)/bridge/libkubefuzz.a
	$(CXX) $(CXXFLAGS) $(COV_FLAGS) -I $(B)/bridge -I cpp -c $< -o $@

lpm: $(B)/kubefuzz-lpm
$(B)/kubefuzz-lpm: $(B)/kubefuzz_lpm.o $(B)/bridge/libkubefuzz.a $(B)/lpm/liblpm.a $(B)/proto/libkubeprotos.a $(B)/libfuzzer/libFuzzer.a
	$(CXX) -o $@ $(B)/kubefuzz_lpm.o $(B)/bridge/libkubefuzz.a $(B)/lpm/liblpm.a \
	  $(B)/proto/libkubeprotos.a $(PROTOBUF)/lib/libprotobuf.a $(B)/libfuzzer/libFuzzer.a $(LDLIBS) 2>&1 \
	  | grep -v "was built for newer macOS version" || true
	@test -x $@

seeds: cli
	$(B)/kubefuzz seed -o corpus/seeds $(filter-out examples/canary-%,$(wildcard examples/*.yaml))

fuzz-lpm: lpm seeds
	FUZZ_TIME=$(FUZZ_TIME) JOBS=$(JOBS) ./scripts/run-lpm.sh

fuzz-go: overlay
	cd $(K8S) && GOMAXPROCS=4 go test -p 2 ./pkg/kubefuzz/ -run '^$$' -fuzz FuzzKubeletPod -fuzztime $(FUZZ_TIME)s -parallel $(JOBS)

test: overlay
	cd $(K8S) && go test -p 2 ./pkg/kubefuzz/ -run TestExamples -count=1

watch: cli
	$(B)/kubefuzz watch $(DIR)

# ---- API server: every built-in type, in-process ---------------------------
api:
	./scripts/build-api.sh

api-fuzz: api
	./scripts/api_fuzz.py --time $(TIME) --jobs $(JOBS)

api-test: api
	cd private-findings && KUBEFUZZ_API_SEEDS=$(ROOT)/overlay/pkg/kubefuzzapi/testdata/seeds.yaml $(B)/kubefuzz-api.test -test.run Test
	./scripts/api_fuzz.py --self-test

# ---- Pod Security admission: pods that it should refuse but allows ---------
security-fuzz: api
	./scripts/api_fuzz.py --target security --time $(TIME) --jobs $(JOBS)

security-test: api
	cd private-findings && $(B)/kubefuzz-api.test -test.run 'Judge|Compliant|Planted|Agree'
	./scripts/api_fuzz.py --target security --self-test

# ---- Scheduler, controllers and kube-proxy, in-process ----------------------
world:
	./scripts/build-world.sh

world-fuzz: world
	./scripts/api_fuzz.py --target world --time $(TIME) --jobs $(JOBS)

world-test: world
	cd private-findings && KUBEFUZZ_WORLD_SEEDS=$(ROOT)/overlay/pkg/kubefuzzworld/testdata $(B)/kubefuzz-world.test -test.run Test
	./scripts/api_fuzz.py --target world --self-test

# ---- Real cluster: valid objects from api-fuzz, in batches (needs Docker) ---
cluster-fuzz: api
	./scripts/cluster_fuzz.py --time $(TIME)

cluster-test: api
	./scripts/cluster_fuzz.py --logic-test
	./scripts/cluster_fuzz.py --self-test

# ---- Verification engine: fuzz -> triage -> real cluster -> report ---------
engine: cli lpm seeds
	./scripts/engine.py run --time $(TIME) --jobs $(JOBS) --status $(STATUS)

engine-test: cli lpm
	./scripts/engine.py self-test

# ---- Real cluster (kind): real kubelet, containerd and control plane -------
sim:
	./scripts/sim.py $(FILES)

sim-replay: cli
	./scripts/sim.py --replay $(INPUT)

sim-test:
	./scripts/sim.py --self-test

sim-down:
	./scripts/sim.py --down

clean:
	rm -rf $(B)/kubefuzz $(B)/kubefuzz-lpm $(B)/bridge $(B)/*.o
