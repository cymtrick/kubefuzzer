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

// Package kubefuzzapi runs objects of every built-in type through the code the
// API server uses to create and update them. It does not import the kubelet.
package kubefuzzapi

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"runtime/debug"
	"strings"

	"github.com/google/go-cmp/cmp"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/authentication/user"
	genericapirequest "k8s.io/apiserver/pkg/endpoints/request"
	"k8s.io/apiserver/pkg/registry/rest"

	"k8s.io/kubernetes/pkg/api/legacyscheme"
)

// Finding is one broken expectation.
type Finding struct {
	Kind      string `json:"kind"` // panic, recovered-panic, round-trip, default-twice, no-op-update
	Type      string `json:"type"`
	Step      string `json:"step"`
	Message   string `json:"message"`
	Stack     string `json:"stack,omitempty"`
	Signature string `json:"signature"`
}

// Result is what happened to one object.
type Result struct {
	Accepted bool
	Reason   string // why it was refused
	Findings []Finding
	Object   []byte // the object as sent, as JSON
}

var noise = regexp.MustCompile(`"[^"]*"|0x[0-9a-f]+|[0-9]+|[0-9a-f]{8}-[0-9a-f-]{27}`)

// origin drops the frames above the first panic: the crash handlers, which are
// the same for every bug. Go prints the newest call first and a handler may
// panic again, so the last panic( line is the original one.
func origin(stack string) string {
	if i := strings.LastIndex(stack, "\npanic("); i >= 0 {
		return stack[i+1:]
	}
	return stack
}

// NewFinding names a finding by the code that failed, so that one bug found
// through many objects is reported once.
func NewFinding(kind, typ, step, msg, stack string) Finding {
	var top []string
	stack = origin(stack)
	for _, l := range strings.Split(stack, "\n") {
		if strings.HasPrefix(l, "k8s.io/") && !strings.Contains(l, "pkg/kubefuzz") && len(top) < 3 {
			if i := strings.LastIndex(l, "("); i > 0 {
				l = l[:i]
			}
			top = append(top, l)
		}
	}
	id := strings.Join(top, "|")
	if id == "" { // not a panic: the type and the shape of the message identify it
		id = typ + "|" + noise.ReplaceAllString(msg, "_")
	}
	h := sha1.Sum([]byte(kind + "|" + id))
	return Finding{Kind: kind, Type: typ, Step: step, Message: msg, Stack: stack, Signature: hex.EncodeToString(h[:6])}
}

// Strategy returns the create strategy of a type, or nil.
func Strategy(gk schema.GroupKind) rest.RESTCreateStrategy { return strategies[gk] }

func requestContext(gvk schema.GroupVersionKind, namespace, verb string) context.Context {
	ctx := genericapirequest.WithNamespace(genericapirequest.NewContext(), namespace)
	ctx = genericapirequest.WithUser(ctx, &user.DefaultInfo{Name: "kubefuzz", Groups: []string{"system:authenticated"}})
	plural, _ := meta.UnsafeGuessKindToResource(gvk)
	return genericapirequest.WithRequestInfo(ctx, &genericapirequest.RequestInfo{IsResourceRequest: true, Verb: verb,
		APIGroup: gvk.Group, APIVersion: gvk.Version, Resource: plural.Resource, Namespace: namespace})
}

func internal(obj runtime.Object, group string) (runtime.Object, error) {
	return legacyscheme.Scheme.ConvertToVersion(obj, schema.GroupVersion{Group: group, Version: runtime.APIVersionInternal})
}

// hidden reports panics that declarative validation recovers and returns as an
// ordinary error (rest.runDeclarativeValidationWithRecover).
func hidden(err error) bool {
	return err != nil && strings.Contains(err.Error(), "panic during declarative validation")
}

// Run sends an object, given in an external version, through create and update.
// update edits the created object before the last step.
func Run(gvk schema.GroupVersionKind, obj runtime.Object, canary string, update func(runtime.Object)) (res Result) {
	scheme := legacyscheme.Scheme
	typ, step := gvk.GroupKind().String(), "encode"
	report := func(kind, msg, stack string) {
		res.Findings = append(res.Findings, NewFinding(kind, typ, step, msg, stack))
	}
	defer func() {
		if r := recover(); r != nil {
			report("panic", fmt.Sprint(r), string(debug.Stack()))
		}
	}()

	// The object must survive the wire format, like a real request.
	obj.GetObjectKind().SetGroupVersionKind(gvk)
	var err error
	if res.Object, err = json.Marshal(obj); err != nil {
		res.Reason = "encode: " + err.Error()
		return res
	}
	step = "decode"
	decode := func(data []byte, gvk schema.GroupVersionKind) (runtime.Object, error) {
		o, _, err := legacyscheme.Codecs.UniversalDeserializer().Decode(data, &gvk, nil)
		return o, err
	}
	if obj, err = decode(res.Object, gvk); err != nil {
		res.Reason = "decode: " + err.Error()
		return res
	}
	step = "default"
	scheme.Default(obj)
	twice := obj.DeepCopyObject()
	scheme.Default(twice)
	defaultsStable := apiequality.Semantic.DeepEqual(obj, twice)
	defaultsDiff := ""
	if !defaultsStable {
		defaultsDiff = diff(obj, twice)
	}
	step = "convert"
	in, err := internal(obj, gvk.Group)
	if err != nil {
		res.Reason = "convert: " + err.Error()
		return res
	}

	step = "create"
	strategy := strategies[gvk.GroupKind()]
	m, err := meta.Accessor(in)
	if err != nil {
		res.Reason = err.Error()
		return res
	}
	namespace := ""
	if strategy.NamespaceScoped() {
		if namespace = m.GetNamespace(); namespace == "" {
			namespace = "default"
			m.SetNamespace(namespace)
		}
	}
	rest.FillObjectMetaSystemFields(m)
	if m.GetGenerateName() != "" && m.GetName() == "" {
		m.SetName(strategy.GenerateName(m.GetGenerateName()))
	}
	ctx := requestContext(gvk, namespace, "create")
	err = rest.BeforeCreate(strategy, ctx, in)
	if hidden(err) {
		report("recovered-panic", err.Error(), "")
	}
	if err != nil {
		res.Reason = err.Error()
		if !apierrors.IsInvalid(err) {
			res.Reason = "not a validation error: " + res.Reason
		}
		return res
	}
	res.Accepted = true
	if canary != "" {
		for _, v := range m.GetLabels() {
			if strings.Contains(v, canary) {
				var planted *Result
				_ = planted.Accepted
			}
		}
	}
	if !defaultsStable {
		step = "default"
		report("default-twice", defaultsDiff, "")
	}

	// trip writes an object in one version and reads it back.
	trip := func(o runtime.Object, gv schema.GroupVersion) (runtime.Object, error) {
		v := gv.WithKind(gvk.Kind)
		ext, err := scheme.ConvertToVersion(o.DeepCopyObject(), gv)
		if err != nil {
			return nil, fmt.Errorf("to version: %w", err)
		}
		ext.GetObjectKind().SetGroupVersionKind(v)
		data, err := json.Marshal(ext)
		if err != nil {
			return nil, fmt.Errorf("encode: %w", err)
		}
		back, err := decode(data, v)
		if err != nil {
			return nil, fmt.Errorf("decode: %w", err)
		}
		scheme.Default(back)
		return internal(back, gvk.Group)
	}

	// The first write may still fill in defaults. After that, reading the
	// stored object in any version must not change it.
	step = "round trip"
	m.SetResourceVersion("1")
	stored, err := trip(in, gvk.GroupVersion())
	if err != nil {
		report("round-trip", "accepted, but cannot be stored: "+err.Error(), "")
		return res
	}
	in = stored
	for _, gv := range scheme.PrioritizedVersionsForGroup(gvk.Group) {
		// apps/v1beta1 copies template labels to the object by design. It is
		// registered but no longer served.
		if !scheme.Recognizes(gv.WithKind(gvk.Kind)) || gv.String() == "apps/v1beta1" {
			continue
		}
		back, err := trip(in, gv)
		if err != nil {
			report("round-trip", gv.Version+": "+err.Error(), "")
		} else if !apiequality.Semantic.DeepEqual(in, back) {
			report("round-trip", gv.Version+": "+diff(in, back), "")
		}
	}

	// Writing the object back unchanged must work.
	updater, ok := strategy.(rest.RESTUpdateStrategy)
	if !ok {
		return res
	}
	step = "no-op update"
	ctx = requestContext(gvk, namespace, "update")
	if err := rest.BeforeUpdate(updater, ctx, in.DeepCopyObject(), in.DeepCopyObject()); err != nil {
		kind := "no-op-update"
		if hidden(err) {
			kind = "recovered-panic"
		}
		report(kind, err.Error(), "")
	}
	if update == nil {
		return res
	}
	step = "update"
	ext, err := scheme.ConvertToVersion(in.DeepCopyObject(), gvk.GroupVersion())
	if err != nil {
		return res
	}
	update(ext)
	scheme.Default(ext)
	changed, err := internal(ext, gvk.Group)
	if err != nil {
		return res
	}
	if err := rest.BeforeUpdate(updater, ctx, changed, in.DeepCopyObject()); hidden(err) {
		report("recovered-panic", err.Error(), "")
	}
	return res
}

func diff(a, b interface{}) (out string) {
	defer func() { // cmp refuses some unexported fields
		if r := recover(); r != nil {
			out = fmt.Sprint("differs, no diff available: ", r)
		}
	}()
	var lines []string
	for _, l := range strings.Split(cmp.Diff(a, b), "\n") {
		if strings.HasPrefix(l, "-") || strings.HasPrefix(l, "+") {
			lines = append(lines, strings.Join(strings.Fields(strings.ReplaceAll(l, "\u00a0", " ")), " "))
		}
	}
	if s := strings.Join(lines, "; "); len(s) < 1500 {
		return s
	} else {
		return s[:1500]
	}
}
