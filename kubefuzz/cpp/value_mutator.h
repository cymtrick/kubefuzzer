// A second mutator next to libprotobuf-mutator's own.
//
// LPM picks one of all possible edits at random. A pod has 400-1200 of them,
// and most add an unset field or delete or copy a set one, so an existing
// value such as a container name changes in under 1% of all mutations, and to
// a given dictionary word in about 1 of 250,000. This mutator only changes
// values that are set, and mostly to values that mean something.
#pragma once

#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <random>
#include <string>
#include <vector>

#include "google/protobuf/message.h"

extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t max_size);

namespace value_mutator {

using google::protobuf::FieldDescriptor;
using google::protobuf::Message;

struct Leaf {
  Message* message;
  const FieldDescriptor* field;
  int index;  // -1 if not repeated
};

// Collects every scalar that is set.
inline void Collect(Message* m, std::vector<Leaf>* out) {
  const auto* r = m->GetReflection();
  std::vector<const FieldDescriptor*> set;
  r->ListFields(*m, &set);
  for (const auto* f : set) {
    bool message = f->cpp_type() == FieldDescriptor::CPPTYPE_MESSAGE;
    int n = f->is_repeated() ? r->FieldSize(*m, f) : 1;
    for (int i = 0; i < n; i++) {
      if (!message)
        out->push_back({m, f, f->is_repeated() ? i : -1});
      else
        Collect(f->is_repeated() ? r->MutableRepeatedMessage(m, f, i) : r->MutableMessage(m, f), out);
    }
  }
}

inline std::string GetString(const Leaf& l) {
  const auto* r = l.message->GetReflection();
  return l.index < 0 ? r->GetString(*l.message, l.field) : r->GetRepeatedString(*l.message, l.field, l.index);
}

// Reads a libFuzzer dictionary: one "word" per line, with \xAB, \\ and \".
inline std::vector<std::string> LoadDictionary(const std::string& path) {
  std::vector<std::string> words;
  std::ifstream in(path);
  std::string line;
  while (std::getline(in, line)) {
    size_t a = line.find('"'), b = line.rfind('"');
    if (line.empty() || line[0] == '#' || a == std::string::npos || b <= a) continue;
    std::string w;
    for (size_t i = a + 1; i < b; i++) {
      if (line[i] == '\\' && line[i + 1] == 'x' && i + 3 < b) {
        w += static_cast<char>(std::strtol(line.substr(i + 2, 2).c_str(), nullptr, 16));
        i += 3;
      } else {
        if (line[i] == '\\') i++;
        w += line[i];
      }
    }
    if (!w.empty()) words.push_back(w);
  }
  return words;
}

class ValueMutator {
 public:
  ValueMutator(std::vector<std::string> words, unsigned seed) : words_(std::move(words)), random_(seed) {}

  // Changes one to three values. Returns false if none is set.
  bool Mutate(Message* m) {
    std::vector<Leaf> leaves;
    Collect(m, &leaves);
    if (leaves.empty()) return false;
    for (unsigned n = 1 + Below(3); n > 0; n--) Change(leaves[Below(leaves.size())], leaves);
    return true;
  }

 private:
  size_t Below(size_t n) { return std::uniform_int_distribution<size_t>(0, n - 1)(random_); }

  std::string String(const std::string& old, const std::vector<Leaf>& leaves) {
    size_t kind = Below(10);
    if (kind < 5 && !words_.empty()) return words_[Below(words_.size())];
    if (kind < 7) {  // a value from elsewhere in the pod: collisions, wrong references
      const Leaf& other = leaves[Below(leaves.size())];
      if (other.field->cpp_type() == FieldDescriptor::CPPTYPE_STRING) return GetString(other);
    }
    if (kind == 7) return "";
    std::string s = old;
    s.resize(old.size() + 16);
    s.resize(LLVMFuzzerMutate(reinterpret_cast<uint8_t*>(&s[0]), old.size(), s.size()));
    return s;
  }

  template <typename T>
  T Integer(T old) {
    static const int64_t kValues[] = {0, 1, 2, -1, 10, 255, 256, 1000, 1023, 1024, 65535, 65536, 2147483647, 2147483648LL,
                                      std::numeric_limits<int64_t>::max(), std::numeric_limits<int64_t>::min()};
    size_t kind = Below(4);
    if (kind == 0) return static_cast<T>(static_cast<uint64_t>(old) + 1);
    if (kind == 1) return static_cast<T>(static_cast<uint64_t>(old) - 1);
    return static_cast<T>(kValues[Below(sizeof(kValues) / sizeof(*kValues))]);
  }

  void Change(const Leaf& l, const std::vector<Leaf>& leaves) {
    const auto* r = l.message->GetReflection();
    Message* m = l.message;
    const auto* f = l.field;
    int i = l.index;
    switch (f->cpp_type()) {
      case FieldDescriptor::CPPTYPE_STRING: {
        std::string s = String(GetString(l), leaves);
        i < 0 ? r->SetString(m, f, s) : r->SetRepeatedString(m, f, i, s);
        break;
      }
      case FieldDescriptor::CPPTYPE_INT32:
        i < 0 ? r->SetInt32(m, f, Integer(r->GetInt32(*m, f))) : r->SetRepeatedInt32(m, f, i, Integer(r->GetRepeatedInt32(*m, f, i)));
        break;
      case FieldDescriptor::CPPTYPE_INT64:
        i < 0 ? r->SetInt64(m, f, Integer(r->GetInt64(*m, f))) : r->SetRepeatedInt64(m, f, i, Integer(r->GetRepeatedInt64(*m, f, i)));
        break;
      case FieldDescriptor::CPPTYPE_BOOL:
        if (i < 0) r->SetBool(m, f, !r->GetBool(*m, f));
        break;
      default:
        break;
    }
  }

  std::vector<std::string> words_;
  std::mt19937 random_;
};

}  // namespace value_mutator
