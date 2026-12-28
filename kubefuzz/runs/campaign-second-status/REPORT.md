# Fuzzing campaign campaign-second-status

Harness: Kubernetes v1.37.2.

| Pods generated | Reached the kubelet | Code edges | Workers | Restarts after a crash |
|---|---|---|---|---|
| 28,747 | 18,443 | 6,779 | 3 | 0 |

| Verdict | Finding | Why | Input |
|---|---|---|---|
| KNOWN | invariant-violation-5d5037ad25a4-known: after admit+sync: kubelet has no status for pod 50ade8d1-dbe6-7c8c-d1b9-54d244a23321 (admitted or rejected pods must have one) | kubernetes/kubernetes#145407: no-status seen on the cluster; the control pod was fine | `runs/campaign-first-status/findings/invariant-violation-5d5037ad25a4-known/input-12f3de4acdfe.bin` |
