#!/usr/bin/env bash
# Prints the routes.yaml the chart ships (routes.yaml) with a local upstream for identity and the
# descriptor set (descriptors.binpb, identity does not serve gRPC reflection), for local runs and the
# e2e scripts. Usage: scripts/routes.sh [identity gRPC target] [dictionary gRPC target] [courier gRPC target] [workspace gRPC target] [finance gRPC target]
set -euo pipefail
dir=$(cd "$(dirname "$0")/.." && pwd)
printf 'descriptors: %s/descriptors.binpb\nupstreams:\n  identity: {target: "%s"}\n  dictionary: {target: "%s"}\n  courier: {target: "%s"}\n  workspace: {target: "%s"}\n  finance: {target: "%s"}\n' "$dir" "${1:-localhost:9090}" "${2:-localhost:9092}" "${3:-localhost:9091}" "${4:-localhost:9094}" "${5:-localhost:9093}"
cat "$dir/routes.yaml"
