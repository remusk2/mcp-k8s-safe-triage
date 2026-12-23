#!/usr/bin/env bash
# Create the pod that logs every case. Usage: apply.sh CONTEXT
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
k() { kubectl --context "$1" "${@:2}"; }
lines="$(cd "$here" && python3 -c 'from cases import CASES; print("\n".join(c[1] for c in CASES))')"
k "$1" create namespace leak-test --dry-run=client -o yaml | k "$1" apply -f -
k "$1" -n leak-test create configmap lines --from-literal=app.log="$lines" --dry-run=client -o yaml | k "$1" apply -f -
k "$1" -n leak-test apply -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata: {name: leaky-app}
spec:
  restartPolicy: Never
  containers:
    - name: app
      image: busybox:1.37
      command: [cat, /lines/app.log]
      volumeMounts: [{name: lines, mountPath: /lines}]
  volumes: [{name: lines, configMap: {name: lines}}]
YAML
k "$1" -n leak-test wait --for=jsonpath='{.status.phase}'=Succeeded pod/leaky-app --timeout=60s
