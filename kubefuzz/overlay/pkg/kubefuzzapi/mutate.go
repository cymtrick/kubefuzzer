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

package kubefuzzapi

import (
	"math"
	"reflect"
	"sort"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// words are values with a meaning somewhere in the API.
var words = []string{
	"", "a", "default", "kube-system", "Always", "Never", "OnFailure", "IfNotPresent", "Recreate", "RollingUpdate", "OnDelete",
	"Parallel", "OrderedReady", "Allow", "Forbid", "Replace", "Indexed", "NonIndexed", "Terminating", "Failed", "FailJob",
	"FailIndex", "Ignore", "Count", "ClusterIP", "NodePort", "LoadBalancer", "ExternalName", "None", "Local", "Cluster",
	"IPv4", "IPv6", "SingleStack", "PreferDualStack", "RequireDualStack", "10.0.0.1", "10.0.0.0/24", "0.0.0.0/0", "::/0",
	"fd00::1", "::ffff:10.0.0.1", "256.1.1.1", "TCP", "UDP", "SCTP", "http", "80", "Exact", "Prefix", "ImplementationSpecific",
	"/", "/a/../b", "*", "*.example.com", "example.com", "example.com/a", "kubernetes.io/tls", "kubernetes.io/dockerconfigjson",
	"kubernetes.io/service-account-token", "Opaque", "{}", "[]", "null", "Retain", "Delete", "Recycle", "Immediate",
	"WaitForFirstConsumer", "ReadWriteOnce", "ReadWriteMany", "ReadWriteOncePod", "Block", "Filesystem", "cpu", "memory",
	"pods", "requests.cpu", "limits.memory", "hugepages-2Mi", "nvidia.com/gpu", "Container", "Pod", "In", "NotIn", "Exists",
	"DoesNotExist", "Gt", "NoSchedule", "NoExecute", "Resource", "Pods", "Object", "External", "Utilization", "AverageValue",
	"Value", "Max", "Min", "Disabled", "Percent", "ClusterRole", "Role", "User", "Group", "ServiceAccount",
	"rbac.authorization.k8s.io", "system:masters", "Exempt", "Limited", "Queue", "Reject", "* * * * *", "@every 1s", "TZ=UTC 0 0 * * *",
	"0 0 31 2 *", "Etc/UTC", "Local", "50%", "100%", "101%", "-1", "true == false", "self.a", "object.metadata.name == 'x'",
	"\x00", "\u00e9", "0123456789012345678901234567890123456789012345678901234567890123456789",
}

var ints = []int64{0, 1, -1, 2, 3, 10, 80, 100, 101, 255, 256, 1000, 32768, 65535, 65536, math.MaxInt32, math.MinInt32, math.MaxInt64, math.MinInt64}

var quantities = []string{"0", "1", "-1", "100m", "1n", "1Gi", "0.5", "1e3", "9223372036854775807", "16Ei", "999999999999999999999", "1Ki"}

var (
	timeType      = reflect.TypeOf(metav1.Time{})
	microTimeType = reflect.TypeOf(metav1.MicroTime{})
	quantityType  = reflect.TypeOf(resource.Quantity{})
	intstrType    = reflect.TypeOf(intstr.IntOrString{})
	rawType       = reflect.TypeOf(runtime.RawExtension{})
	fieldsType    = reflect.TypeOf(metav1.FieldsV1{})
	typeMetaType  = reflect.TypeOf(metav1.TypeMeta{})
)

// slot is a place in an object that an edit can change.
type slot struct {
	v   reflect.Value
	set func(reflect.Value) // for map values, which are not addressable
}

func leaf(t reflect.Type) bool {
	switch t {
	case timeType, microTimeType, quantityType, intstrType, rawType, fieldsType:
		return true
	}
	switch t.Kind() {
	case reflect.Struct, reflect.Pointer, reflect.Slice, reflect.Map, reflect.Interface:
		return t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8
	}
	return true
}

// slots lists every value, unset optional field, list and map in a fixed order.
func slots(v reflect.Value, set func(reflect.Value), out *[]slot) {
	if v.Type() == typeMetaType || v.Type() == fieldsType {
		return
	}
	if leaf(v.Type()) {
		*out = append(*out, slot{v, set})
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		*out = append(*out, slot{v, set})
		if !v.IsNil() {
			slots(v.Elem(), nil, out)
		}
	case reflect.Slice:
		*out = append(*out, slot{v, set})
		for i := 0; i < v.Len(); i++ {
			slots(v.Index(i), nil, out)
		}
	case reflect.Map:
		*out = append(*out, slot{v, set})
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		for _, k := range keys {
			slots(v.MapIndex(k), func(n reflect.Value) { v.SetMapIndex(k, n) }, out)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				if set != nil { // a struct inside a map: edit a copy, then store it
					parent := reflect.New(v.Type()).Elem()
					parent.Set(v)
					slots(parent.Field(i), func(n reflect.Value) { parent.Field(i).Set(n); set(parent) }, out)
				} else {
					slots(v.Field(i), nil, out)
				}
			}
		}
	}
}

// Mutate applies an edit script to an object. Every 4 bytes are one edit:
// where (2 bytes), what kind, and which value. The same script always gives
// the same object.
func Mutate(obj runtime.Object, script []byte, extraWords []string) {
	dict := append(append([]string{}, words...), extraWords...)
	for n := 0; len(script) >= 4 && n < 24; n, script = n+1, script[4:] {
		var all []slot
		slots(reflect.ValueOf(obj).Elem(), nil, &all)
		if len(all) == 0 {
			return
		}
		s := all[(int(script[0])<<8|int(script[1]))%len(all)]
		edit(s, script[2], script[3], all, dict)
	}
}

func edit(s slot, op, arg byte, all []slot, dict []string) {
	t := s.v.Type()
	put := func(n reflect.Value) {
		if s.set != nil {
			s.set(n)
		} else if s.v.CanSet() {
			s.v.Set(n)
		}
	}
	if leaf(t) {
		put(value(t, s.v, op, arg, all, dict))
		return
	}
	switch t.Kind() {
	case reflect.Pointer:
		if !s.v.IsNil() && op%4 == 0 {
			put(reflect.Zero(t))
		} else if s.v.IsNil() || leaf(t.Elem()) {
			p := reflect.New(t.Elem())
			if leaf(t.Elem()) {
				p.Elem().Set(value(t.Elem(), p.Elem(), op, arg, all, dict))
			}
			put(p)
		}
	case reflect.Slice:
		n := s.v.Len()
		switch {
		case n > 0 && op%4 == 0: // remove one
			i := int(arg) % n
			c := reflect.MakeSlice(t, 0, n-1)
			c = reflect.AppendSlice(c, s.v.Slice(0, i))
			put(reflect.AppendSlice(c, s.v.Slice(i+1, n)))
		case n > 0 && n < 64 && op%4 == 1: // duplicate one
			c := reflect.MakeSlice(t, 0, n+1)
			c = reflect.AppendSlice(c, s.v)
			put(reflect.Append(c, s.v.Index(int(arg)%n)))
		case n < 64: // add an empty one
			e := reflect.New(t.Elem()).Elem()
			if leaf(t.Elem()) {
				e.Set(value(t.Elem(), e, op, arg, all, dict))
			}
			c := reflect.MakeSlice(t, 0, n+1)
			c = reflect.AppendSlice(c, s.v)
			put(reflect.Append(c, e))
		}
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return
		}
		c := reflect.MakeMap(t)
		for _, k := range s.v.MapKeys() {
			c.SetMapIndex(k, s.v.MapIndex(k))
		}
		e := reflect.New(t.Elem()).Elem()
		if leaf(t.Elem()) {
			e.Set(value(t.Elem(), e, op, op, all, dict))
		}
		c.SetMapIndex(reflect.ValueOf(dict[int(arg)%len(dict)]).Convert(t.Key()), e)
		put(c)
	}
}

func value(t reflect.Type, old reflect.Value, op, arg byte, all []slot, dict []string) reflect.Value {
	n := reflect.New(t).Elem()
	i := ints[int(arg)%len(ints)]
	word := dict[int(arg)%len(dict)]
	switch t {
	case timeType:
		n.Set(reflect.ValueOf(metav1.Time{Time: time.Unix(i%(1<<33), 0).UTC()}))
		return n
	case microTimeType:
		n.Set(reflect.ValueOf(metav1.MicroTime{Time: time.Unix(i%(1<<33), 0).UTC()}))
		return n
	case quantityType:
		n.Set(reflect.ValueOf(resource.MustParse(quantities[int(arg)%len(quantities)])))
		return n
	case intstrType:
		if op%2 == 0 {
			n.Set(reflect.ValueOf(intstr.FromInt32(int32(i))))
		} else {
			n.Set(reflect.ValueOf(intstr.FromString(word)))
		}
		return n
	case rawType:
		n.Set(reflect.ValueOf(runtime.RawExtension{Raw: []byte([]string{"{}", "null", `{"a":1}`, `{"kind":"Pod","apiVersion":"v1"}`, "[]"}[int(arg)%5])}))
		return n
	}
	switch t.Kind() {
	case reflect.String:
		switch op % 4 {
		case 0: // a value from elsewhere in the object
			if o := all[int(arg)%len(all)].v; o.Kind() == reflect.String {
				word = o.String()
			}
		case 1:
			word = old.String() + word
		}
		n.SetString(word)
	case reflect.Bool:
		n.SetBool(!old.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if op%4 == 0 {
			i = old.Int() + int64(int8(arg))
		}
		n.SetInt(i)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n.SetUint(uint64(i))
	case reflect.Float32, reflect.Float64:
		n.SetFloat(float64(i))
	case reflect.Slice: // []byte
		n.SetBytes([]byte(word))
	}
	return n
}
