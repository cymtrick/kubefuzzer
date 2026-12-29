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

package endpointslice

import (
	"context"

	"k8s.io/klog/v2"
)

// KubefuzzSync runs one sync on the caller's goroutine. Used only by pkg/kubefuzzworld.
func (c *Controller) KubefuzzSync(ctx context.Context, key string) error {
	return c.syncService(klog.FromContext(ctx), key)
}
