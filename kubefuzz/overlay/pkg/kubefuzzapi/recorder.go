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
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Count is what happened to one type or component.
type Count struct{ Tried, Accepted, Findings int }

// Recorder writes numbers and findings of one fuzz worker to a private folder.
type Recorder struct {
	sync.Mutex
	Dir    string
	Counts map[string]*Count
	last   time.Time
}

func NewRecorder(dir string) *Recorder { return &Recorder{Dir: dir, Counts: map[string]*Count{}} }

// Count returns the numbers of name. The caller holds the lock.
func (r *Recorder) Count(name string) *Count {
	c := r.Counts[name]
	if c == nil {
		c = &Count{}
		r.Counts[name] = c
	}
	return c
}

// Flush writes this worker's numbers at most once a second; the coordinator
// kills workers at the end. The caller holds the lock.
func (r *Recorder) Flush() {
	if time.Since(r.last) < time.Second {
		return
	}
	r.last = time.Now()
	b, _ := json.Marshal(r.Counts)
	tmp := filepath.Join(r.Dir, fmt.Sprintf(".stats-%d", os.Getpid()))
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, filepath.Join(r.Dir, fmt.Sprintf("stats-%d.json", os.Getpid())))
	}
}

// Save keeps the first input of each finding.
func (r *Recorder) Save(f Finding, object, script, update []byte) {
	dir := filepath.Join(r.Dir, "findings", f.Kind+"-"+f.Signature)
	if os.MkdirAll(filepath.Dir(dir), 0o700) != nil || os.Mkdir(dir, 0o700) != nil {
		return // already known
	}
	_ = os.WriteFile(filepath.Join(dir, "object.json"), object, 0o600)
	b, _ := json.MarshalIndent(map[string]interface{}{"finding": f, "script": script, "update": update}, "", "  ")
	_ = os.WriteFile(filepath.Join(dir, "report.json"), b, 0o600)
}
