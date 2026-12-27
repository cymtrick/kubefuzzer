// Structure-aware kubelet fuzzer: libFuzzer + libprotobuf-mutator generate
// k8s.io/api/core/v1 Pods, the Go side (cmd/kubefuzz-bridge) runs them through
// the real kubelet code. Coverage comes from both sides: this file is built
// with -fsanitize-coverage and the Go archive with -d=libfuzzer.
//
// The post-processors below are the main difference from the 2024 harness.
// Without them ~96% of inputs died in protobuf decoding ("quantities must
// match the regular expression") and the rest mostly failed apiserver
// validation, so kubelet code was barely exercised. Each processor repairs
// the fields validation is strict about. With KUBEFUZZ_MODE=all, where invalid
// pods are run as well, 1 in KUBEFUZZ_KEEP (default 8) messages is left
// untouched. In the default mode the Go side skips invalid pods, so everything
// is repaired.

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <set>
#include <string>
#include <vector>

#include "kubefuzz.pb.h"
#include "libkubefuzz.h"
#include "repair.h"
#include "value_mutator.h"
#include "src/libfuzzer/libfuzzer_macro.h"

namespace corev1 = k8s::io::api::core::v1;
namespace metav1 = k8s::io::apimachinery::pkg::apis::meta::v1;
namespace resource = k8s::io::apimachinery::pkg::api::resource;
using google::protobuf::FieldDescriptor;
using google::protobuf::Message;
template <typename T>
using Fix = protobuf_mutator::libfuzzer::PostProcessorRegistration<T>;

namespace {

unsigned KeepOneIn() {
  static unsigned n = [] {
    const char* v = std::getenv("KUBEFUZZ_KEEP");
    const char* mode = std::getenv("KUBEFUZZ_MODE");
    long x = v ? std::strtol(v, nullptr, 10) : mode && std::string(mode) == "all" ? 8 : 0;
    return static_cast<unsigned>(x > 0 ? x : 0);
  }();
  return n;
}

// Leave this message as mutated (no repair)?
bool Untouched(unsigned seed) {
  unsigned n = KeepOneIn();
  return n > 0 && seed % n == 0;
}

using repair::Label;
using repair::Segment;

// Mirrors resource.ParseQuantity closely enough to keep valid mutations.
bool IsQuantity(const std::string& s) {
  size_t i = 0, n = s.size();
  if (i < n && (s[i] == '+' || s[i] == '-')) i++;
  size_t digits = 0;
  while (i < n && std::isdigit(static_cast<unsigned char>(s[i]))) i++, digits++;
  if (i < n && s[i] == '.') {
    i++;
    while (i < n && std::isdigit(static_cast<unsigned char>(s[i]))) i++, digits++;
  }
  if (digits == 0 || digits > 40) return false;
  std::string suf = s.substr(i);
  static const std::set<std::string> kSuffix = {"",   "n",  "u",  "m",  "k",  "M",  "G",  "T",
                                                "P",  "E",  "Ki", "Mi", "Gi", "Ti", "Pi", "Ei"};
  if (kSuffix.count(suf)) return true;
  if (suf.size() >= 2 && (suf[0] == 'e' || suf[0] == 'E')) {
    size_t j = 1;
    if (suf[j] == '+' || suf[j] == '-') j++;
    if (j >= suf.size() || suf.size() - j > 3) return false;
    for (; j < suf.size(); j++)
      if (!std::isdigit(static_cast<unsigned char>(suf[j]))) return false;
    return true;
  }
  return false;
}

// Mix of typical and boundary values (zero, tiny, huge, negative).
const char* const kQuantities[] = {"0",   "1",     "2",      "100m", "250m",    "1500m", "64Mi",
                                   "128Mi", "1Gi", "2Gi",    "1G",   "500M",    "0.5",   "1e3",
                                   "10Ki", "1n",   "999Ei",  "-1",   "1m",      "3.5Gi", "4294967296",
                                   "9223372036854775807",     "0.000001", "16Ei"};

void OneOf(Message* m, unsigned seed) {
  const auto* r = m->GetReflection();
  std::vector<const FieldDescriptor*> set;
  r->ListFields(*m, &set);
  if (set.size() <= 1) return;
  const FieldDescriptor* keep = set[seed % set.size()];
  for (const auto* f : set)
    if (f != keep) r->ClearField(m, f);
}

bool Empty(const Message& m) {
  std::vector<const FieldDescriptor*> set;
  m.GetReflection()->ListFields(m, &set);
  return set.empty();
}

template <typename Container>
void RepairContainer(Container* c, unsigned seed, int idx) {
  c->set_name(Label(c->name(), "app") );
  if (c->image().empty() || c->image().find_first_of(" \t\r\n") != std::string::npos)
    c->set_image(seed % 2 ? "registry.k8s.io/pause:3.10" : "busybox:1.36");
  static const char* const kPull[] = {"", "Always", "IfNotPresent", "Never"};
  if (c->has_imagepullpolicy() && c->imagepullpolicy() != "Always" && c->imagepullpolicy() != "IfNotPresent" &&
      c->imagepullpolicy() != "Never")
    c->set_imagepullpolicy(kPull[seed % 4]);
  if (c->has_terminationmessagepolicy() && c->terminationmessagepolicy() != "File" &&
      c->terminationmessagepolicy() != "FallbackToLogsOnError")
    c->set_terminationmessagepolicy(seed % 2 ? "File" : "FallbackToLogsOnError");
  if (c->has_terminationmessagepath() && (c->terminationmessagepath().empty() || c->terminationmessagepath()[0] != '/'))
    c->set_terminationmessagepath("/dev/termination-log");
  std::set<std::string> portNames;
  for (auto& p : *c->mutable_ports()) {
    int port = p.containerport();
    if (port < 1 || port > 65535) p.set_containerport(1 + (static_cast<unsigned>(port) + idx) % 65535);
    if (p.hostport() < 0 || p.hostport() > 65535) p.set_hostport(0);
    if (p.has_protocol() && p.protocol() != "TCP" && p.protocol() != "UDP" && p.protocol() != "SCTP")
      p.set_protocol("TCP");
    if (p.has_name()) {
      std::string n = Label(p.name(), "p", 15);
      if (n.find_first_not_of("0123456789-") == std::string::npos) n = "p" + n.substr(0, 14);
      while (portNames.count(n)) n = n.substr(0, 13) + std::to_string(portNames.size() % 10);
      portNames.insert(n);
      p.set_name(n);
    }
    p.clear_hostip();
  }
  for (auto& e : *c->mutable_env()) {
    std::string n;
    for (char ch : e.name())
      if (ch > 32 && ch < 127 && ch != '=') n += ch;
    e.set_name(n.empty() ? "VAR" : n);
    if (e.has_valuefrom() && e.has_value()) e.clear_value();
  }
  if (c->has_resources()) repair::Resources(c->mutable_resources(), seed);
  repair::ContainerFields(c, seed);
}

}  // namespace

// --- post-processors, applied by LPM after every mutation -----------------

static Fix<resource::Quantity> fix_quantity = {
    [](resource::Quantity* q, unsigned seed) {
      // Invalid quantities fail Go decoding outright, so this one always applies.
      if (!IsQuantity(q->string())) q->set_string(kQuantities[seed % (sizeof(kQuantities) / sizeof(*kQuantities))]);
    }};

static Fix<metav1::FieldsV1> fix_fields = {
    [](metav1::FieldsV1* f, unsigned seed) {
      if (!Untouched(seed)) f->set_raw("{}");
    }};

static Fix<metav1::ObjectMeta> fix_meta = {
    [](metav1::ObjectMeta* m, unsigned seed) {
      if (Untouched(seed)) return;
      m->set_name(Label(m->name(), "kf-pod"));
      m->set_namespace_(Label(m->namespace_(), "default"));
      m->clear_generatename();
      m->clear_managedfields();
      m->clear_ownerreferences();
      m->clear_finalizers();
      if (m->generation() < 0) m->clear_generation();
      if (m->deletiongraceperiodseconds() < 0) m->clear_deletiongraceperiodseconds();
      auto sanitize = [](google::protobuf::Map<std::string, std::string>* in, bool isLabel) {
        std::vector<std::pair<std::string, std::string>> kv;
        for (auto& e : *in) {
          std::string key = e.first;
          std::string val = isLabel ? (e.second.empty() ? "" : Segment(e.second, "v")) : e.second.substr(0, 4096);
          kv.emplace_back(repair::QualifiedName(key, "k"), val);
        }
        in->clear();
        for (auto& e : kv) (*in)[e.first] = e.second;
      };
      sanitize(m->mutable_labels(), true);
      sanitize(m->mutable_annotations(), false);
      // The kubelet ignores a mirror pod without its static pod by design, so
      // such a pod tests nothing and has no status.
      m->mutable_annotations()->erase("kubernetes.io/config.mirror");
    }};

static Fix<corev1::Container> fix_container = {
    [](corev1::Container* c, unsigned seed) {
      if (!Untouched(seed)) RepairContainer(c, seed, 0);
    }};

static Fix<corev1::EphemeralContainerCommon> fix_ephemeral = {
    [](corev1::EphemeralContainerCommon* c, unsigned seed) {
      if (Untouched(seed)) return;
      RepairContainer(c, seed, 0);
      c->clear_ports();  // ephemeral containers may not declare ports
      c->clear_resources();
      c->clear_livenessprobe();
      c->clear_readinessprobe();
      c->clear_startupprobe();
      c->clear_lifecycle();
    }};

// "exactly one source/handler" types.
static Fix<corev1::VolumeSource> fix_volsrc = {
    [](corev1::VolumeSource* v, unsigned seed) {
      repair::Volume(v, seed);
      OneOf(v, seed);
      if (Empty(*v)) v->mutable_emptydir();
    }};
static Fix<corev1::ProbeHandler> fix_probe = {
    [](corev1::ProbeHandler* h, unsigned seed) {
      OneOf(h, seed);
      if (Empty(*h)) h->mutable_exec()->add_command("true");
    }};
static Fix<corev1::LifecycleHandler> fix_lifecycle = {
    [](corev1::LifecycleHandler* h, unsigned seed) {
      OneOf(h, seed);
      if (Empty(*h)) h->mutable_exec()->add_command("true");
    }};
static Fix<corev1::EnvVarSource> fix_envsrc = {
    [](corev1::EnvVarSource* s, unsigned seed) {
      OneOf(s, seed);
      if (Empty(*s)) s->mutable_fieldref()->set_fieldpath("metadata.name");
    }};
static Fix<corev1::ContainerState> fix_cstate = {
    [](corev1::ContainerState* s, unsigned seed) { OneOf(s, seed); }};

// Without KUBEFUZZ_STATUS=status the Go side drops the fuzzed status, so
// mutating it would be wasted.
static Fix<corev1::Pod> fix_pod = {
    [](corev1::Pod* p, unsigned) {
      static const char* mode = std::getenv("KUBEFUZZ_STATUS");
      if (!mode || std::string(mode) != "status") p->clear_status();
    }};

static Fix<corev1::PodSpec> fix_spec = {
    [](corev1::PodSpec* s, unsigned seed) {
      if (s->containers_size() == 0) {
        auto* c = s->add_containers();
        c->set_name("app");
        c->set_image("busybox:1.36");
      }
      if (Untouched(seed)) return;
      static const char* const kRestart[] = {"Always", "OnFailure", "Never"};
      if (s->restartpolicy() != "Always" && s->restartpolicy() != "OnFailure" && s->restartpolicy() != "Never")
        s->set_restartpolicy(kRestart[seed % 3]);
      static const char* const kDNS[] = {"ClusterFirst", "ClusterFirstWithHostNet", "Default", "None"};
      std::string dns = s->dnspolicy();
      if (dns != kDNS[0] && dns != kDNS[1] && dns != kDNS[2] && dns != kDNS[3]) s->set_dnspolicy(kDNS[seed % 3]);
      if (s->dnspolicy() == "None" && (!s->has_dnsconfig() || s->dnsconfig().nameservers_size() == 0))
        s->mutable_dnsconfig()->add_nameservers("10.96.0.10");
      if (s->has_preemptionpolicy() && s->preemptionpolicy() != "PreemptLowerPriority" && s->preemptionpolicy() != "Never")
        s->clear_preemptionpolicy();
      if (s->has_hostname()) s->set_hostname(Label(s->hostname(), "host"));
      if (s->has_subdomain()) s->set_subdomain(Label(s->subdomain(), "sub"));
      if (s->has_serviceaccountname()) s->set_serviceaccountname(Label(s->serviceaccountname(), "default"));
      if (s->has_serviceaccount()) s->set_serviceaccount(s->serviceaccountname());
      if (s->has_priorityclassname()) s->clear_priorityclassname();
      if (s->has_terminationgraceperiodseconds() && s->terminationgraceperiodseconds() < 0)
        s->set_terminationgraceperiodseconds(0);
      if (s->has_activedeadlineseconds() && s->activedeadlineseconds() <= 0) s->set_activedeadlineseconds(1);
      if (s->has_os() && s->os().name() != "linux" && s->os().name() != "windows") s->mutable_os()->set_name("linux");
      s->clear_resourceclaims();
      s->clear_schedulinggates();

      // Unique volume names; every mount must reference a volume.
      std::set<std::string> vols;
      for (auto& v : *s->mutable_volumes()) {
        std::string n = Label(v.name(), "vol");
        while (vols.count(n)) n = Label(n.substr(0, 58) + "-" + std::to_string(vols.size()), "vol");
        vols.insert(n);
        v.set_name(n);
      }
      // Container names are unique across init, app and ephemeral containers.
      std::set<std::string> names;
      auto uniq = [&](std::string n) {
        n = Label(n, "app");
        while (names.count(n)) n = Label(n.substr(0, 58) + "-" + std::to_string(names.size()), "app");
        names.insert(n);
        return n;
      };
      auto fixMounts = [&](auto* mounts) {
        std::set<std::string> paths;
        for (auto& m : *mounts) {
          if (!vols.count(m.name())) m.set_name(vols.empty() ? "" : *vols.begin());
          if (m.mountpath().empty() || m.mountpath()[0] != '/' || paths.count(m.mountpath()))
            m.set_mountpath("/mnt/kf" + std::to_string(paths.size()));
          paths.insert(m.mountpath());
          m.clear_mountpropagation();
          if (m.has_recursivereadonly()) m.clear_recursivereadonly();
        }
        if (vols.empty()) mounts->Clear();
      };
      for (auto& c : *s->mutable_initcontainers()) {
        c.set_name(uniq(c.name()));
        fixMounts(c.mutable_volumemounts());
        c.clear_volumedevices();
      }
      for (auto& c : *s->mutable_containers()) {
        c.set_name(uniq(c.name()));
        fixMounts(c.mutable_volumemounts());
        c.clear_volumedevices();
      }
      for (auto& e : *s->mutable_ephemeralcontainers()) {
        auto* c = e.mutable_ephemeralcontainercommon();
        c->set_name(uniq(c->name()));
        fixMounts(c->mutable_volumemounts());
        c->clear_volumedevices();
        e.clear_targetcontainername();
      }
      repair::PodSpec(s, seed);
    }};

// --- the fuzz target --------------------------------------------------------

static std::vector<std::string>* Words() {
  static std::vector<std::string> words;
  return &words;
}

// The value mutator uses the same -dict= file as libFuzzer.
extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  for (int i = 1; i < *argc; i++) {
    std::string arg = (*argv)[i];
    if (arg.rfind("-dict=", 0) == 0) *Words() = value_mutator::LoadDictionary(arg.substr(6));
  }
  return 0;
}

// Percentage of mutations made by the value mutator instead of LPM.
static unsigned ValueShare() {
  static unsigned share = [] {
    const char* v = std::getenv("KUBEFUZZ_VALUE_SHARE");
    return v ? static_cast<unsigned>(std::strtoul(v, nullptr, 10)) : 50u;
  }();
  return share;
}

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t max_size, unsigned int seed) {
  namespace lpm = protobuf_mutator::libfuzzer;
  kubefuzz::FuzzInput input;
  if (seed % 100 < ValueShare() && input.ParsePartialFromArray(data, static_cast<int>(size)) && input.has_pod() &&
      value_mutator::ValueMutator(*Words(), seed).Mutate(input.mutable_pod())) {
    // Load it again to run the post-processors, so that the bytes libFuzzer
    // saves are the pod that is run.
    std::string bytes = input.SerializePartialAsString();
    kubefuzz::FuzzInput repaired;
    if (lpm::LoadProtoInput(true, reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size(), &repaired) &&
        repaired.ByteSizeLong() <= max_size) {
      size_t n = repaired.ByteSizeLong();
      repaired.SerializePartialToArray(data, static_cast<int>(n));
      return n;
    }
  }
  input.Clear();
  return lpm::CustomProtoMutator(true, data, size, max_size, seed / 100, &input);
}

static void TestOneProtoInput(const kubefuzz::FuzzInput& input);
DEFINE_CUSTOM_PROTO_CROSSOVER_IMPL(true, kubefuzz::FuzzInput)
DEFINE_TEST_ONE_PROTO_INPUT_IMPL(true, kubefuzz::FuzzInput)

static void TestOneProtoInput(const kubefuzz::FuzzInput& input) {
  static bool initialized = [] {
    KubeFuzzInit();
    return true;
  }();
  (void)initialized;
  if (!input.has_pod()) return;
  std::string pod = input.pod().SerializeAsString();
  std::string node = input.has_node() ? input.node().SerializeAsString() : std::string();
  KubeFuzzRun(const_cast<char*>(pod.data()), pod.size(), const_cast<char*>(node.data()), node.size(),
              input.scenarios());
}
