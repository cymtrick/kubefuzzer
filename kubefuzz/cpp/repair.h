// Repairs for pod fields that API validation is strict about.
//
// libprotobuf-mutator mostly mutates by setting an unset field to an empty
// message or a random value, and one invalid field is enough to have the whole
// pod refused. Each repair changes a value only if it is invalid, so repairing
// twice gives the same pod. That matters: crash files are repaired again when
// they are loaded.
#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <initializer_list>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "kubefuzz.pb.h"

namespace repair {

namespace corev1 = k8s::io::api::core::v1;
namespace metav1 = k8s::io::apimachinery::pkg::apis::meta::v1;
namespace resource = k8s::io::apimachinery::pkg::api::resource;
namespace intstr = k8s::io::apimachinery::pkg::util::intstr;

using Words = std::initializer_list<const char*>;

// The value if it is allowed, else one of the allowed values.
inline std::string OneOfWords(const std::string& v, Words allowed, unsigned seed) {
  for (const char* a : allowed)
    if (v == a) return v;
  return *(allowed.begin() + seed % allowed.size());
}

template <typename T>
T Clamp(T v, T lo, T hi) {
  return v < lo ? lo : v > hi ? hi : v;
}

// RFC 1123 label: [a-z0-9]([-a-z0-9]*[a-z0-9])?, max 63.
inline std::string Label(const std::string& in, const char* fallback, size_t max = 63) {
  std::string out;
  for (char c : in) {
    unsigned char u = static_cast<unsigned char>(c);
    if (u < 128 && std::isalnum(u)) {
      out += static_cast<char>(std::tolower(u));
    } else if (!out.empty() && out.back() != '-') {
      out += '-';
    }
    if (out.size() >= max) break;
  }
  while (!out.empty() && out.back() == '-') out.pop_back();
  return out.empty() ? fallback : out;
}

// Label value / qualified-name segment: [A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?
inline std::string Segment(const std::string& in, const char* fallback) {
  std::string out;
  for (char c : in) {
    unsigned char u = static_cast<unsigned char>(c);
    if ((u < 128 && std::isalnum(u)) || ((c == '-' || c == '_' || c == '.') && !out.empty())) out += c;
    if (out.size() >= 63) break;
  }
  while (!out.empty() && !std::isalnum(static_cast<unsigned char>(out.back()))) out.pop_back();
  return out.empty() ? fallback : out;
}

// [prefix/]name
inline std::string QualifiedName(const std::string& in, const char* fallback) {
  auto slash = in.find('/');
  if (slash == std::string::npos) return Segment(in, fallback);
  std::string prefix;  // dots separate the labels of a DNS subdomain
  size_t start = 0;
  std::string dns = in.substr(0, slash);
  while (start <= dns.size()) {
    size_t dot = std::min(dns.find('.', start), dns.size());
    std::string l = Label(dns.substr(start, dot - start), "");
    if (!l.empty()) prefix += (prefix.empty() ? "" : ".") + l;
    start = dot + 1;
  }
  return (prefix.empty() ? "kubefuzz.io" : prefix.substr(0, 63)) + "/" + Segment(in.substr(slash + 1), fallback);
}

// Relative path without "..".
inline std::string RelPath(const std::string& in, const char* fallback) {
  std::string out;
  for (char c : in)
    if (c > 32 && c < 127 && c != ':' && !(c == '/' && (out.empty() || out.back() == '/')) && !(c == '.' && !out.empty() && out.back() == '.'))
      out += c;
  while (!out.empty() && out.back() == '/') out.pop_back();
  return out.empty() || out == "." ? fallback : out.substr(0, 200);
}

inline std::string AbsPath(const std::string& in, const char* fallback) {
  std::string rel = RelPath(in, "");
  return rel.empty() ? fallback : "/" + rel;
}

inline std::string IPv4(const std::string& in, const char* fallback) {
  int parts = 0, value = -1;
  for (size_t i = 0; i <= in.size(); i++) {
    if (i == in.size() || in[i] == '.') {
      if (value < 0) return fallback;
      parts++, value = -1;
    } else if (std::isdigit(static_cast<unsigned char>(in[i])) && value != 0) {  // no leading zeros
      value = std::max(value, 0) * 10 + (in[i] - '0');
      if (value > 255) return fallback;
    } else {
      return fallback;
    }
  }
  return parts == 4 ? in : fallback;
}

inline void Labels(google::protobuf::Map<std::string, std::string>* m) {
  std::vector<std::pair<std::string, std::string>> kv;
  for (auto& e : *m) kv.emplace_back(QualifiedName(e.first, "k"), e.second.empty() ? "" : Segment(e.second, "v"));
  m->clear();
  for (auto& e : kv) (*m)[e.first] = e.second;
}

inline void Resources(corev1::ResourceRequirements* res, unsigned seed) {
  static const char* const kNames[] = {"cpu", "memory", "ephemeral-storage"};
  auto fix = [&](google::protobuf::Map<std::string, resource::Quantity>* m) {
    std::vector<std::pair<std::string, resource::Quantity>> kept;
    for (auto& kv : *m) {
      std::string k = kv.first;
      if (k != "cpu" && k != "memory" && k != "ephemeral-storage") k = kNames[(seed + kept.size()) % 3];
      kept.emplace_back(k, kv.second);
      std::string q = kv.second.string();
      if (!q.empty() && q[0] == '-') kept.back().second.set_string(q.substr(1));
    }
    m->clear();
    for (auto& kv : kept) (*m)[kv.first] = kv.second;
  };
  fix(res->mutable_requests());
  fix(res->mutable_limits());
  // requests must not exceed limits; equal is always valid.
  for (auto& kv : *res->mutable_requests()) {
    auto it = res->limits().find(kv.first);
    if (it != res->limits().end()) kv.second = it->second;
  }
  res->clear_claims();
}

inline void Port(intstr::IntOrString* p) {
  if (p->type() == 1) {
    std::string n = Label(p->strval(), "http", 15);
    if (n.find_first_not_of("0123456789-") == std::string::npos) n = "p" + n.substr(0, 14);
    p->set_strval(n);
  } else {
    p->set_type(0);
    p->set_intval(Clamp(p->intval(), 1, 65535));
  }
}

template <typename Handler>  // ProbeHandler or LifecycleHandler
void Handlers(Handler* h, unsigned seed) {
  if (h->has_httpget()) {
    auto* g = h->mutable_httpget();
    Port(g->mutable_port());
    if (g->path().empty()) g->set_path("/");
    if (g->has_scheme()) g->set_scheme(OneOfWords(g->scheme(), {"HTTP", "HTTPS"}, seed));
    g->clear_protocol();
    for (auto& hd : *g->mutable_httpheaders()) hd.set_name(Segment(hd.name(), "X-Kf"));
  }
  if (h->has_tcpsocket()) Port(h->mutable_tcpsocket()->mutable_port());
  if (h->has_exec() && h->exec().command_size() == 0) h->mutable_exec()->add_command("true");
}

inline void Probe(corev1::Probe* p, bool readiness, unsigned seed) {
  auto* h = p->mutable_handler();
  if (!h->has_exec() && !h->has_httpget() && !h->has_tcpsocket() && !h->has_grpc()) h->mutable_exec()->add_command("true");
  Handlers(h, seed);
  if (h->has_grpc()) {
    h->mutable_grpc()->set_port(Clamp(h->grpc().port(), 1, 65535));
    h->mutable_grpc()->clear_mode();
  }
  if (p->initialdelayseconds() < 0) p->set_initialdelayseconds(0);
  if (p->timeoutseconds() < 0) p->set_timeoutseconds(1);
  if (p->periodseconds() < 0) p->set_periodseconds(1);
  if (p->failurethreshold() < 0) p->set_failurethreshold(1);
  if (p->successthreshold() < 0 || (!readiness && p->successthreshold() > 1)) p->set_successthreshold(1);
  if (readiness || p->terminationgraceperiodseconds() <= 0) p->clear_terminationgraceperiodseconds();
}

template <typename Profile>  // SeccompProfile or AppArmorProfile
void SecurityProfile(Profile* p, unsigned seed) {
  p->set_type(OneOfWords(p->type(), {"RuntimeDefault", "Unconfined", "Localhost"}, seed));
  if (p->type() == "Localhost")
    p->set_localhostprofile(RelPath(p->localhostprofile(), "profile"));
  else
    p->clear_localhostprofile();
}

template <typename Ctx>
void UserIds(Ctx* s, unsigned seed) {
  const int64_t max = 2147483647;
  if (s->has_runasuser()) s->set_runasuser(Clamp<int64_t>(s->runasuser(), 0, max));
  if (s->has_runasgroup()) s->set_runasgroup(Clamp<int64_t>(s->runasgroup(), 0, max));
  s->clear_windowsoptions();
  if (s->has_seccompprofile()) SecurityProfile(s->mutable_seccompprofile(), seed);
  if (s->has_apparmorprofile()) SecurityProfile(s->mutable_apparmorprofile(), seed >> 4);
}

inline void ObjectRef(corev1::LocalObjectReference* r, const char* fallback) { r->set_name(Label(r->name(), fallback)); }

inline void FieldRef(corev1::ObjectFieldSelector* f, bool volume, unsigned seed) {
  f->set_apiversion("v1");
  const std::string& p = f->fieldpath();
  bool subscript = (p.rfind("metadata.labels['", 0) == 0 || p.rfind("metadata.annotations['", 0) == 0) &&
                   p.size() > 24 && p.substr(p.size() - 2) == "']";
  if (subscript) {
    size_t q = p.find('\'');
    std::string key = p.substr(q + 1, p.size() - q - 3);
    if (key == QualifiedName(key, "k")) return;
  }
  f->set_fieldpath(volume ? OneOfWords(p, {"metadata.name", "metadata.namespace", "metadata.uid", "metadata.labels", "metadata.annotations"}, seed)
                          : OneOfWords(p, {"metadata.name", "metadata.namespace", "metadata.uid", "spec.nodeName", "spec.serviceAccountName",
                                           "status.hostIP", "status.hostIPs", "status.podIP", "status.podIPs", "metadata.labels['app']",
                                           "metadata.annotations['kubefuzz.io/a']"}, seed));
}

inline void ResourceRef(corev1::ResourceFieldSelector* r, unsigned seed) {
  r->set_resource(OneOfWords(r->resource(), {"limits.cpu", "limits.memory", "limits.ephemeral-storage", "requests.cpu", "requests.memory", "requests.ephemeral-storage"}, seed));
  r->clear_divisor();
}

template <typename Item>
void Mode(Item* i) {
  if (i->has_mode()) i->set_mode(Clamp(i->mode(), 0, 0777));
  i->clear_user();
}

template <typename Source>
void DefaultMode(Source* s) {
  if (s->has_defaultmode()) s->set_defaultmode(Clamp(s->defaultmode(), 0, 0777));
  s->clear_defaultuser();
}

// Paths of one volume must be unique.
class Paths {
 public:
  std::string Unique(const std::string& in) {
    std::string p = RelPath(in, "file");
    while (!seen_.insert(p).second) p = p.substr(0, 180) + "-" + std::to_string(seen_.size());
    return p;
  }

 private:
  std::set<std::string> seen_;
};

template <typename Items>
void KeyPaths(Items* items, Paths* paths) {
  for (auto& i : *items) {
    i.set_key(Segment(i.key(), "key"));
    i.set_path(paths->Unique(i.path()));
    Mode(&i);
  }
}

template <typename Items>
void DownwardItems(Items* items, Paths* paths, unsigned seed) {
  for (auto& i : *items) {
    i.set_path(paths->Unique(i.path()));
    Mode(&i);
    if (i.has_resourcefieldref()) {
      i.clear_fieldref();
      ResourceRef(i.mutable_resourcefieldref(), seed);
    } else {
      FieldRef(i.mutable_fieldref(), true, seed);
    }
  }
}

// Keeps the sources that the kubelet itself handles. The others need a
// storage backend and fail validation with an empty value.
inline void Volume(corev1::VolumeSource* v, unsigned seed) {
  v->clear_gcepersistentdisk();
  v->clear_awselasticblockstore();
  v->clear_gitrepo();
  v->clear_iscsi();
  v->clear_glusterfs();
  v->clear_rbd();
  v->clear_flexvolume();
  v->clear_cinder();
  v->clear_cephfs();
  v->clear_flocker();
  v->clear_fc();
  v->clear_azurefile();
  v->clear_vspherevolume();
  v->clear_quobyte();
  v->clear_azuredisk();
  v->clear_photonpersistentdisk();
  v->clear_portworxvolume();
  v->clear_scaleio();
  v->clear_storageos();
  v->clear_ephemeral();
  Paths paths;
  if (v->has_hostpath()) {
    auto* h = v->mutable_hostpath();
    h->set_path(AbsPath(h->path(), "/tmp"));
    if (h->has_type())
      h->set_type(OneOfWords(h->type(), {"", "DirectoryOrCreate", "Directory", "FileOrCreate", "File", "Socket", "CharDevice", "BlockDevice"}, seed));
  }
  if (v->has_emptydir()) {
    auto* e = v->mutable_emptydir();
    if (e->has_medium()) e->set_medium(OneOfWords(e->medium(), {"", "Memory"}, seed));
    if (e->has_sizelimit() && !e->sizelimit().string().empty() && e->sizelimit().string()[0] == '-')
      e->mutable_sizelimit()->set_string(e->sizelimit().string().substr(1));
    e->clear_mode();
  }
  if (v->has_secret()) {
    v->mutable_secret()->set_secretname(Label(v->secret().secretname(), "secret"));
    DefaultMode(v->mutable_secret());
    KeyPaths(v->mutable_secret()->mutable_items(), &paths);
  }
  if (v->has_configmap()) {
    ObjectRef(v->mutable_configmap()->mutable_localobjectreference(), "config");
    DefaultMode(v->mutable_configmap());
    KeyPaths(v->mutable_configmap()->mutable_items(), &paths);
  }
  if (v->has_downwardapi()) {
    DefaultMode(v->mutable_downwardapi());
    DownwardItems(v->mutable_downwardapi()->mutable_items(), &paths, seed);
  }
  if (v->has_projected()) {
    DefaultMode(v->mutable_projected());
    for (auto& s : *v->mutable_projected()->mutable_sources()) {
      s.clear_clustertrustbundle();
      s.clear_podcertificate();
      if (s.has_secret()) {
        s.clear_configmap(), s.clear_downwardapi(), s.clear_serviceaccounttoken();
        ObjectRef(s.mutable_secret()->mutable_localobjectreference(), "secret");
        KeyPaths(s.mutable_secret()->mutable_items(), &paths);
      } else if (s.has_configmap()) {
        s.clear_downwardapi(), s.clear_serviceaccounttoken();
        ObjectRef(s.mutable_configmap()->mutable_localobjectreference(), "config");
        KeyPaths(s.mutable_configmap()->mutable_items(), &paths);
      } else if (s.has_serviceaccounttoken()) {
        s.clear_downwardapi();
        auto* t = s.mutable_serviceaccounttoken();
        t->set_path(paths.Unique(t->path()));
        if (t->has_expirationseconds()) t->set_expirationseconds(Clamp<int64_t>(t->expirationseconds(), 600, 1LL << 32));
        t->clear_user();
      } else {
        DownwardItems(s.mutable_downwardapi()->mutable_items(), &paths, seed);
      }
    }
  }
  if (v->has_nfs()) {
    v->mutable_nfs()->set_server(Label(v->nfs().server(), "nfs"));
    v->mutable_nfs()->set_path(AbsPath(v->nfs().path(), "/export"));
  }
  if (v->has_persistentvolumeclaim())
    v->mutable_persistentvolumeclaim()->set_claimname(Label(v->persistentvolumeclaim().claimname(), "claim"));
  if (v->has_csi()) {
    v->mutable_csi()->set_driver(Label(v->csi().driver(), "csi"));
    if (v->csi().has_nodepublishsecretref()) ObjectRef(v->mutable_csi()->mutable_nodepublishsecretref(), "secret");
  }
  if (v->has_image()) {
    auto* i = v->mutable_image();
    if (i->reference().empty() || i->reference().find_first_of(" \t\r\n") != std::string::npos) i->set_reference("busybox:1.36");
    if (i->has_pullpolicy()) i->set_pullpolicy(OneOfWords(i->pullpolicy(), {"Always", "IfNotPresent", "Never"}, seed));
  }
}

inline void Env(corev1::EnvVar* e, unsigned seed) {
  if (!e->has_valuefrom()) return;
  auto* s = e->mutable_valuefrom();
  if (s->has_fieldref()) FieldRef(s->mutable_fieldref(), false, seed);
  if (s->has_resourcefieldref()) ResourceRef(s->mutable_resourcefieldref(), seed);
  if (s->has_configmapkeyref()) {
    ObjectRef(s->mutable_configmapkeyref()->mutable_localobjectreference(), "config");
    s->mutable_configmapkeyref()->set_key(Segment(s->configmapkeyref().key(), "key"));
  }
  if (s->has_secretkeyref()) {
    ObjectRef(s->mutable_secretkeyref()->mutable_localobjectreference(), "secret");
    s->mutable_secretkeyref()->set_key(Segment(s->secretkeyref().key(), "key"));
  }
  if (s->has_filekeyref()) {  // the volume name is set in PodSpec
    s->mutable_filekeyref()->set_path(RelPath(s->filekeyref().path(), "env"));
    s->mutable_filekeyref()->set_key(Label(s->filekeyref().key(), "KEY"));
  }
}

// The rules shared by app, init and ephemeral containers.
template <typename Container>
void ContainerFields(Container* c, unsigned seed) {
  for (auto& e : *c->mutable_env()) Env(&e, seed++);
  for (auto& e : *c->mutable_envfrom()) {
    if (e.has_secretref()) {
      e.clear_configmapref();
      ObjectRef(e.mutable_secretref()->mutable_localobjectreference(), "secret");
    } else {
      ObjectRef(e.mutable_configmapref()->mutable_localobjectreference(), "config");
    }
    if (e.has_prefix()) e.set_prefix(Segment(e.prefix(), "P"));
  }
  if (c->has_livenessprobe()) Probe(c->mutable_livenessprobe(), false, seed);
  if (c->has_readinessprobe()) Probe(c->mutable_readinessprobe(), true, seed);
  if (c->has_startupprobe()) Probe(c->mutable_startupprobe(), false, seed);
  std::set<std::string> resized;
  auto* policies = c->mutable_resizepolicy();
  for (int i = policies->size() - 1; i >= 0; i--) {
    auto* p = policies->Mutable(i);
    p->set_resourcename(OneOfWords(p->resourcename(), {"cpu", "memory"}, seed));
    p->set_restartpolicy(OneOfWords(p->restartpolicy(), {"NotRequired", "RestartContainer"}, seed));
    if (!resized.insert(p->resourcename()).second) policies->DeleteSubrange(i, 1);
  }
  for (auto& r : *c->mutable_restartpolicyrules()) {
    r.set_action("Restart");
    auto* x = r.mutable_exitcodes();
    x->set_operator_(OneOfWords(x->operator_(), {"In", "NotIn"}, seed));
    std::set<int> codes;
    for (int v : x->values()) codes.insert(Clamp(v, 0, 255));
    if (codes.empty()) codes.insert(static_cast<int>(seed % 256));
    x->clear_values();
    for (int v : codes) x->add_values(v);
  }
  if (c->has_securitycontext()) {
    auto* s = c->mutable_securitycontext();
    UserIds(s, seed);
    if (s->has_procmount()) s->set_procmount("Default");
    bool admin = s->privileged();
    for (auto& a : s->capabilities().add()) admin |= a == "CAP_SYS_ADMIN" || a == "SYS_ADMIN" || a == "ALL";
    if (admin && s->has_allowprivilegeescalation()) s->clear_allowprivilegeescalation();
  }
}

inline void Selector(metav1::LabelSelector* s, unsigned seed) {
  Labels(s->mutable_matchlabels());
  for (auto& e : *s->mutable_matchexpressions()) {
    e.set_key(QualifiedName(e.key(), "k"));
    e.set_operator_(OneOfWords(e.operator_(), {"In", "NotIn", "Exists", "DoesNotExist"}, seed));
    bool values = e.operator_() == "In" || e.operator_() == "NotIn";
    if (!values) e.clear_values();
    if (values && e.values_size() == 0) e.add_values("v");
    for (auto& v : *e.mutable_values()) v = v.empty() ? "" : Segment(v, "v");
  }
}

inline void NodeTerm(corev1::NodeSelectorTerm* t, unsigned seed) {
  t->clear_matchfields();
  for (auto& e : *t->mutable_matchexpressions()) {
    e.set_key(QualifiedName(e.key(), "k"));
    e.set_operator_(OneOfWords(e.operator_(), {"In", "NotIn", "Exists", "DoesNotExist", "Gt", "Lt"}, seed));
    if (e.operator_() == "Exists" || e.operator_() == "DoesNotExist") {
      e.clear_values();
      continue;
    }
    if (e.values_size() == 0) e.add_values("1");
    for (auto& v : *e.mutable_values()) v = v.empty() ? "" : Segment(v, "v");
    if (e.operator_() == "Gt" || e.operator_() == "Lt") {
      std::string v = e.values(0);
      if (v.empty() || v.size() > 9 || v.find_first_not_of("0123456789") != std::string::npos) v = "1";
      e.clear_values();
      e.add_values(v);
    }
  }
}

inline void PodSpec(corev1::PodSpec* s, unsigned seed) {
  // Not allowed on create, refused by default admission, or irrelevant to the
  // kubelet and hard to satisfy.
  s->clear_ephemeralcontainers();
  s->clear_overhead();
  s->clear_priority();
  s->clear_resources();
  s->clear_schedulinggroup();
  s->clear_evictionresponders();
  if (s->has_os()) s->mutable_os()->set_name("linux");
  if (s->has_nodename()) s->set_nodename(Label(s->nodename(), "node"));
  if (s->has_schedulername()) s->set_schedulername(Label(s->schedulername(), "default-scheduler"));
  if (s->has_runtimeclassname()) s->set_runtimeclassname(Label(s->runtimeclassname(), "runc"));
  if (s->has_terminationgraceperiodseconds())
    s->set_terminationgraceperiodseconds(Clamp<int64_t>(s->terminationgraceperiodseconds(), 0, 2147483647));
  if (s->has_activedeadlineseconds()) s->set_activedeadlineseconds(Clamp<int64_t>(s->activedeadlineseconds(), 1, 2147483647));
  Labels(s->mutable_nodeselector());
  for (auto& r : *s->mutable_imagepullsecrets()) ObjectRef(&r, "pull");
  for (auto& g : *s->mutable_readinessgates()) g.set_conditiontype(QualifiedName(g.conditiontype(), "Gate"));
  for (auto& a : *s->mutable_hostaliases()) {
    a.set_ip(IPv4(a.ip(), "127.0.0.1"));
    for (auto& h : *a.mutable_hostnames()) h = Label(h, "alias");
  }
  if (s->hostnetwork() || s->sethostnameasfqdn()) s->clear_hostnameoverride();
  if (s->has_hostnameoverride()) s->set_hostnameoverride(Label(s->hostnameoverride(), "override"));
  if (s->hostpid()) s->clear_shareprocessnamespace();
  if (s->hostnetwork() || s->hostpid() || s->hostipc()) s->clear_hostusers();
  if (s->has_dnsconfig()) {
    auto* d = s->mutable_dnsconfig();
    while (d->nameservers_size() > 3) d->mutable_nameservers()->RemoveLast();
    for (auto& n : *d->mutable_nameservers()) n = IPv4(n, "10.96.0.10");
    for (auto& n : *d->mutable_searches()) n = Label(n, "local");
    for (auto& o : *d->mutable_options()) o.set_name(Segment(o.name(), "ndots"));
  }
  for (auto& t : *s->mutable_tolerations()) {
    if (!t.key().empty()) t.set_key(QualifiedName(t.key(), "k"));
    t.set_operator_(t.key().empty() ? "Exists" : OneOfWords(t.operator_(), {"Equal", "Exists"}, seed));
    if (t.operator_() == "Exists") t.clear_value();
    if (t.has_value()) t.set_value(t.value().empty() ? "" : Segment(t.value(), "v"));
    if (t.has_effect()) t.set_effect(OneOfWords(t.effect(), {"", "NoSchedule", "PreferNoSchedule", "NoExecute"}, seed));
    if (t.has_tolerationseconds()) t.set_effect("NoExecute");
  }
  std::set<std::string> spread;
  auto* spreads = s->mutable_topologyspreadconstraints();
  for (int i = spreads->size() - 1; i >= 0; i--) {
    auto* t = spreads->Mutable(i);
    if (t->maxskew() < 1) t->set_maxskew(1);
    t->set_topologykey(QualifiedName(t->topologykey(), "zone"));
    t->set_whenunsatisfiable(OneOfWords(t->whenunsatisfiable(), {"DoNotSchedule", "ScheduleAnyway"}, seed));
    t->clear_mindomains();
    t->clear_matchlabelkeys();
    if (t->has_nodeaffinitypolicy()) t->set_nodeaffinitypolicy(OneOfWords(t->nodeaffinitypolicy(), {"Honor", "Ignore"}, seed));
    if (t->has_nodetaintspolicy()) t->set_nodetaintspolicy(OneOfWords(t->nodetaintspolicy(), {"Honor", "Ignore"}, seed));
    if (t->has_labelselector()) Selector(t->mutable_labelselector(), seed);
    if (!spread.insert(t->topologykey() + "|" + t->whenunsatisfiable()).second) spreads->DeleteSubrange(i, 1);
  }
  if (s->has_affinity()) {
    // Only node affinity is evaluated by the kubelet.
    s->mutable_affinity()->clear_podaffinity();
    s->mutable_affinity()->clear_podantiaffinity();
    if (s->affinity().has_nodeaffinity()) {
      auto* n = s->mutable_affinity()->mutable_nodeaffinity();
      if (n->has_requiredduringschedulingignoredduringexecution()) {
        auto* req = n->mutable_requiredduringschedulingignoredduringexecution();
        if (req->nodeselectorterms_size() == 0) req->add_nodeselectorterms();
        for (auto& t : *req->mutable_nodeselectorterms()) NodeTerm(&t, seed);
      }
      for (auto& p : *n->mutable_preferredduringschedulingignoredduringexecution()) {
        p.set_weight(Clamp(p.weight(), 1, 100));
        NodeTerm(p.mutable_preference(), seed);
      }
    }
  }
  if (s->has_securitycontext()) {
    auto* c = s->mutable_securitycontext();
    UserIds(c, seed);
    if (c->has_fsgroup()) c->set_fsgroup(Clamp<int64_t>(c->fsgroup(), 0, 2147483647));
    for (auto& g : *c->mutable_supplementalgroups()) g = Clamp<int64_t>(g, 0, 2147483647);
    if (c->has_supplementalgroupspolicy()) c->set_supplementalgroupspolicy(OneOfWords(c->supplementalgroupspolicy(), {"Merge", "Strict"}, seed));
    if (c->has_fsgroupchangepolicy()) c->set_fsgroupchangepolicy(OneOfWords(c->fsgroupchangepolicy(), {"OnRootMismatch", "Always"}, seed));
    if (c->has_selinuxchangepolicy()) c->set_selinuxchangepolicy(OneOfWords(c->selinuxchangepolicy(), {"Recursive", "MountOption"}, seed));
    while (c->sysctls_size() > 1) c->mutable_sysctls()->RemoveLast();
    for (auto& y : *c->mutable_sysctls())
      y.set_name(s->hostnetwork() || s->hostipc() ? "kernel.shm_rmid_forced" : OneOfWords(y.name(), {"kernel.shm_rmid_forced", "net.ipv4.tcp_syncookies"}, seed));
    if (s->hostipc() || s->hostnetwork()) c->clear_sysctls();
  }

  // Volumes that containers refer to.
  std::string envVolume;
  for (auto& v : s->volumes())
    if (v.volumesource().has_emptydir()) envVolume = v.name();
  std::set<std::string> hostPorts;
  auto container = [&](corev1::Container* c, bool init) {
    for (auto& e : *c->mutable_env()) {
      if (!e.valuefrom().has_filekeyref()) continue;
      if (envVolume.empty()) {
        auto* v = s->add_volumes();
        envVolume = "kf-env";
        v->set_name(envVolume);
        v->mutable_volumesource()->mutable_emptydir();
      }
      e.mutable_valuefrom()->mutable_filekeyref()->set_volumename(envVolume);
    }
    for (auto& p : *c->mutable_ports()) {
      if (s->hostnetwork()) p.set_hostport(p.containerport());
      if (p.hostport() && !hostPorts.insert(std::to_string(p.hostport()) + (p.protocol().empty() ? "TCP" : p.protocol())).second) {
        p.clear_hostport();
        if (s->hostnetwork()) p.set_containerport(0);  // removed below
      }
    }
    for (int i = c->ports_size() - 1; i >= 0; i--)
      if (c->ports(i).containerport() == 0) c->mutable_ports()->DeleteSubrange(i, 1);
    for (auto& m : *c->mutable_volumemounts()) {
      m.set_mountpath(AbsPath(m.mountpath(), "/mnt/kf"));
      m.clear_bindmountoptions();
      if (m.has_subpath()) m.set_subpath(RelPath(m.subpath(), ""));
      if (m.has_subpathexpr()) m.set_subpathexpr(RelPath(m.subpathexpr(), ""));
      if (!m.subpath().empty()) m.clear_subpathexpr();
    }
    if (c->has_restartpolicy()) c->set_restartpolicy(OneOfWords(c->restartpolicy(), {"Always", "OnFailure", "Never"}, seed));
    if (c->restartpolicyrules_size() > 0 && (!c->has_restartpolicy() || c->restartpolicy() == "Always")) c->set_restartpolicy("Never");
    if (init && c->restartpolicy() != "Always") {  // only sidecars have these
      c->clear_livenessprobe();
      c->clear_readinessprobe();
      c->clear_startupprobe();
      c->clear_lifecycle();
    }
    if (c->has_lifecycle()) {
      auto* l = c->mutable_lifecycle();
      if (l->has_stopsignal()) {
        s->mutable_os()->set_name("linux");
        l->set_stopsignal(OneOfWords(l->stopsignal(), {"SIGTERM", "SIGINT", "SIGKILL", "SIGUSR1", "SIGRTMAX-2"}, seed));
      }
      for (auto* h : {l->has_poststart() ? l->mutable_poststart() : nullptr, l->has_prestop() ? l->mutable_prestop() : nullptr}) {
        if (!h) continue;
        if (!h->has_exec() && !h->has_httpget() && !h->has_sleep()) {
          h->clear_tcpsocket();
          h->mutable_exec()->add_command("true");
        }
        Handlers(h, seed);
        int64_t grace = s->has_terminationgraceperiodseconds() ? s->terminationgraceperiodseconds() : 30;
        if (h->has_sleep()) h->mutable_sleep()->set_seconds(Clamp<int64_t>(h->sleep().seconds(), 0, grace));
      }
    }
    if (s->restartpolicy() == "Never")
      for (auto& p : *c->mutable_resizepolicy()) p.set_restartpolicy("NotRequired");
    if (c->securitycontext().runasnonroot() && c->securitycontext().has_runasuser() && c->securitycontext().runasuser() == 0)
      c->mutable_securitycontext()->clear_runasnonroot();
  };
  for (auto& c : *s->mutable_initcontainers()) container(&c, true);
  for (auto& c : *s->mutable_containers()) container(&c, false);

  // A volume file that shows container resources names an existing container.
  auto name = [&](corev1::DownwardAPIVolumeFile* f) {
    if (!f->has_resourcefieldref()) return;
    for (auto& c : s->containers())
      if (c.name() == f->resourcefieldref().containername()) return;
    f->mutable_resourcefieldref()->set_containername(s->containers(0).name());
  };
  for (auto& v : *s->mutable_volumes()) {
    if (v.volumesource().has_downwardapi())
      for (auto& f : *v.mutable_volumesource()->mutable_downwardapi()->mutable_items()) name(&f);
    if (v.volumesource().has_projected())
      for (auto& p : *v.mutable_volumesource()->mutable_projected()->mutable_sources())
        if (p.has_downwardapi())
          for (auto& f : *p.mutable_downwardapi()->mutable_items()) name(&f);
  }
}

}  // namespace repair
