#!/usr/bin/env bash
set -euo pipefail

WINDOW_SECONDS="${WINDOW_SECONDS:-45}"
STARTUP_SECONDS="${STARTUP_SECONDS:-15}"
ARTIFACT_DIR="${ARTIFACT_DIR:-./kpi-demo-artifacts}"
IDENTITY_MODE="${IDENTITY_MODE:-workload}"

MANIFEST_FILE="${MANIFEST_FILE:-./kpi-5-window-demo.yaml}"
BUILD_FLOW_GRAPH="${BUILD_FLOW_GRAPH:-../scripts/build_flow_graph.py}"
BUILD_POLICY_GRAPH="${BUILD_POLICY_GRAPH:-../scripts/build_policy_graph.py}"
COMPARE_GRAPHS="${COMPARE_GRAPHS:-../scripts/compare_graphs.py}"
AGGREGATE_WINDOWS="${AGGREGATE_WINDOWS:-../scripts/aggregate_windows.py}"
GENERATE_RECOMMENDATIONS="${GENERATE_RECOMMENDATIONS:-../scripts/generate_recommendations.py}"

COMPARE_RESULTS_DIR="$ARTIFACT_DIR/compare-results"
AGGREGATE_DIR="$ARTIFACT_DIR/aggregate"
VALIDATION_DIR="$ARTIFACT_DIR/validation"

mkdir -p "$ARTIFACT_DIR" "$COMPARE_RESULTS_DIR" "$AGGREGATE_DIR" "$VALIDATION_DIR"

api_pod() {
  kubectl get pod -n team-a -l app=api-a -o jsonpath='{.items[0].metadata.name}'
}

wait_for_api() {
  kubectl rollout status deployment/api-a -n team-a --timeout=180s
  kubectl wait --for=condition=Ready pod -n team-a -l app=api-a --timeout=180s
}

scale_all_zero() {
  kubectl scale deployment client-a   -n team-a --replicas=0 >/dev/null || true
  kubectl scale deployment monitor-b  -n team-b --replicas=0 >/dev/null || true
  kubectl scale deployment reporter-b -n team-b --replicas=0 >/dev/null || true
  kubectl scale deployment batch-d    -n team-d --replicas=0 >/dev/null || true
  kubectl scale deployment outsider-c -n team-c --replicas=0 >/dev/null || true
}

set_window() {
  local client="$1"
  local monitor="$2"
  local reporter="$3"
  local batch="$4"
  local outsider="$5"

  kubectl scale deployment client-a   -n team-a --replicas="$client" >/dev/null
  kubectl scale deployment monitor-b  -n team-b --replicas="$monitor" >/dev/null
  kubectl scale deployment reporter-b -n team-b --replicas="$reporter" >/dev/null
  kubectl scale deployment batch-d    -n team-d --replicas="$batch" >/dev/null
  kubectl scale deployment outsider-c -n team-c --replicas="$outsider" >/dev/null
}

wait_scaled() {
  kubectl wait --for=condition=Available deployment/client-a   -n team-a --timeout=120s 2>/dev/null || true
  kubectl wait --for=condition=Available deployment/monitor-b  -n team-b --timeout=120s 2>/dev/null || true
  kubectl wait --for=condition=Available deployment/reporter-b -n team-b --timeout=120s 2>/dev/null || true
  kubectl wait --for=condition=Available deployment/batch-d    -n team-d --timeout=120s 2>/dev/null || true
  kubectl wait --for=condition=Available deployment/outsider-c -n team-c --timeout=120s 2>/dev/null || true
}

set_probe_mode() {
  local mode="$1"
  local pod
  pod="$(api_pod)"
  kubectl exec -n team-a "$pod" -c debug -- sh -c "echo '$mode' > /data/probe-mode"
}

reset_capture() {
  local pod
  pod="$(api_pod)"
  kubectl exec -n team-a "$pod" -c debug -- sh -c '
    mkdir -p /data/raw /data/normalized
    touch \
      /data/raw/flows.ndjson \
      /data/normalized/flows.ndjson \
      /data/normalized/flows.filtered.ndjson \
      /data/normalized/flows.noise.ndjson \
      /data/normalized/flows.noise_summary.json \
      /data/normalized/.filter_done \
      /data/probe-mode

    : > /data/normalized/flows.ndjson
    : > /data/normalized/flows.filtered.ndjson
    : > /data/normalized/flows.noise.ndjson
    : > /data/normalized/flows.noise_summary.json
    rm -f /data/normalized/.filter_done
    : > /data/raw/flows.ndjson
  '
  sleep 5
}

snapshot_window() {
  local name="$1"
  local pod
  local window_dir
  local compare_dir
  pod="$(api_pod)"
  window_dir="$ARTIFACT_DIR/$name"
  compare_dir="$window_dir/compare"

  mkdir -p "$window_dir" "$compare_dir"

  kubectl get pods -A -o wide > "$window_dir/pods.txt"
  kubectl get pods -A -o json > "$window_dir/pods.json"
  kubectl get ns -o wide > "$window_dir/namespaces.txt"
  kubectl get ns -o json > "$window_dir/namespaces.json"
  kubectl get netpol -A -o wide > "$window_dir/netpol.txt"
  kubectl get netpol -A -o yaml > "$window_dir/netpol-all.yaml"
  kubectl get netpol -n team-a -o yaml > "$window_dir/team-a-netpol.yaml"

  kubectl exec -n team-a "$pod" -c debug -- sh -c 'tar czf - -C /data raw normalized probe-mode 2>/dev/null || true' > "$window_dir/flow-data.tgz"

  mkdir -p "$window_dir/extracted"
  tar xzf "$window_dir/flow-data.tgz" -C "$window_dir/extracted"

  kubectl logs -n team-a deploy/api-a -c collector --tail=200 > "$window_dir/collector.log" 2>&1 || true
  kubectl logs -n team-a deploy/api-a -c normalizer --tail=200 > "$window_dir/normalizer.log" 2>&1 || true
  kubectl logs -n team-a deploy/api-a -c flow-filter --tail=200 > "$window_dir/flow-filter.log" 2>&1 || true
  kubectl logs -n team-a deploy/api-a -c probe --tail=200 > "$window_dir/probe.log" 2>&1 || true
  kubectl logs -n team-a deploy/client-a   --tail=80 > "$window_dir/client-a.log" 2>&1 || true
  kubectl logs -n team-b deploy/monitor-b  --tail=80 > "$window_dir/monitor-b.log" 2>&1 || true
  kubectl logs -n team-b deploy/reporter-b --tail=80 > "$window_dir/reporter-b.log" 2>&1 || true
  kubectl logs -n team-d deploy/batch-d    --tail=80 > "$window_dir/batch-d.log" 2>&1 || true
  kubectl logs -n team-c deploy/outsider-c --tail=80 > "$window_dir/outsider-c.log" 2>&1 || true

  local observed_flows
  observed_flows="$window_dir/extracted/normalized/flows.ndjson"

  python3 "$BUILD_FLOW_GRAPH" \
    "$observed_flows" \
    --pods-only \
    --pods-json "$window_dir/pods.json" \
    --identity-mode "$IDENTITY_MODE" \
    --output "$window_dir/flow-graph.json" \
    > "$window_dir/build_flow_graph.out" 2>&1

  python3 "$BUILD_POLICY_GRAPH" \
    --policies "$MANIFEST_FILE" \
    --pods-json "$window_dir/pods.json" \
    --namespaces-json "$window_dir/namespaces.json" \
    --identity-mode "$IDENTITY_MODE" \
    --output "$window_dir/policy-graph.json" \
    > "$window_dir/build_policy_graph.out" 2>&1

  python3 "$COMPARE_GRAPHS" \
    --observed "$window_dir/flow-graph.json" \
    --allowed "$window_dir/policy-graph.json" \
    --output "$compare_dir/compare.json" \
    > "$compare_dir/compare.out" 2>&1

  cp "$compare_dir/compare.json" "$COMPARE_RESULTS_DIR/${name}.json"

  python3 "$GENERATE_RECOMMENDATIONS" \
    --compare "$compare_dir/compare.json" \
    --allowed "$window_dir/policy-graph.json" \
    --output-json "$window_dir/recommendations.json" \
    --output-yaml "$window_dir/recommended-policies.yaml" \
    > "$window_dir/generate_recommendations.out" 2>&1 || true
}

rerun_recommendations_with_aggregate() {
  local name="$1"
  local window_dir="$ARTIFACT_DIR/$name"
  local compare_dir="$window_dir/compare"

  python3 "$GENERATE_RECOMMENDATIONS" \
    --compare "$compare_dir/compare.json" \
    --allowed "$window_dir/policy-graph.json" \
    --aggregate "$AGGREGATE_DIR/aggregated_windows.json" \
    --output-json "$window_dir/recommendations.json" \
    --output-yaml "$window_dir/recommended-policies.yaml" \
    > "$window_dir/generate_recommendations.out" 2>&1 || true
}

run_window() {
  local name="$1"
  local client="$2"
  local monitor="$3"
  local reporter="$4"
  local batch="$5"
  local outsider="$6"
  local probe_mode="$7"

  echo "===== $name ====="
  scale_all_zero
  sleep 5
  set_window "$client" "$monitor" "$reporter" "$batch" "$outsider"
  wait_scaled
  set_probe_mode "$probe_mode"
  reset_capture
  set_probe_mode "$probe_mode"
  echo "waiting ${STARTUP_SECONDS}s for traffic generators to settle"
  sleep "$STARTUP_SECONDS"
  echo "capturing ${WINDOW_SECONDS}s of traffic"
  sleep "$WINDOW_SECONDS"
  snapshot_window "$name"
}

build_acceptance_report() {
  python3 - <<'PY' "$ARTIFACT_DIR" "$VALIDATION_DIR"
import json
import sys
from pathlib import Path

artifact_dir = Path(sys.argv[1])
validation_dir = Path(sys.argv[2])
validation_dir.mkdir(parents=True, exist_ok=True)

expectations = {
    "window1-client-baseline": {
        "notes": "client-a should match explicit allow-client-egress and allow-api-ingress rules",
        "min_explicit": 1,
        "max_unmatched": 0,
    },
    "window2-quiet": {
        "notes": "quiet window should have no meaningful traffic matches from demo clients",
        "min_explicit": 0,
        "max_unmatched": 0,
    },
    "window3-monitor-allowed": {
        "notes": "monitor-b should hit broad shared ingress rule",
        "min_explicit": 1,
        "max_unmatched": 0,
    },
    "window4-batch-missing": {
        "notes": "api-a to batch-d should appear as unmatched or missing-allow style dependency",
        "min_explicit": 0,
        "min_unmatched": 1,
    },
    "window5-reporter-drift": {
        "notes": "reporter-b should appear as a new dependency and outsider-c should remain denied if observed",
        "min_explicit": 1,
        "max_unmatched": 5,
    },
}

rows = []
for window_name, expected in expectations.items():
    compare_path = artifact_dir / window_name / "compare" / "compare.json"
    if not compare_path.exists():
        rows.append({
            "window": window_name,
            "status": "missing_artifact",
            "notes": expected["notes"],
        })
        continue

    obj = json.loads(compare_path.read_text())
    summary = obj.get("summary", {})
    explicit = summary.get("matched_by_explicit_rule", 0)
    default_allow = summary.get("matched_by_default_allow", 0)
    unmatched = summary.get("unmatched_observed_edges", 0)

    passed = True
    if explicit < expected.get("min_explicit", 0):
        passed = False
    if unmatched < expected.get("min_unmatched", 0):
        passed = False
    if unmatched > expected.get("max_unmatched", unmatched):
        passed = False

    rows.append({
        "window": window_name,
        "status": "pass" if passed else "review",
        "notes": expected["notes"],
        "matched_by_explicit_rule": explicit,
        "matched_by_default_allow": default_allow,
        "unmatched_observed_edges": unmatched,
    })

json_path = validation_dir / "acceptance-report.json"
json_path.write_text(json.dumps(rows, indent=2))

md_lines = ["# KPI 5-window acceptance report", ""]
md_lines.append("| Window | Status | Explicit Matches | Default-Allow Matches | Unmatched | Notes |")
md_lines.append("|---|---|---:|---:|---:|---|")
for row in rows:
    md_lines.append(
        f"| {row['window']} | {row['status']} | {row.get('matched_by_explicit_rule', '')} | {row.get('matched_by_default_allow', '')} | {row.get('unmatched_observed_edges', '')} | {row['notes']} |"
    )

(validation_dir / "acceptance-report.md").write_text("\n".join(md_lines) + "\n")
print(f"Wrote acceptance report to {json_path}")
PY
}

echo "Applying environment YAML"
kubectl apply -f "$MANIFEST_FILE"
wait_for_api

echo "Running 5 capture windows"
run_window window1-client-baseline 1 0 0 0 0 idle
run_window window2-quiet           0 0 0 0 0 idle
run_window window3-monitor-allowed 0 1 0 0 0 idle
run_window window4-batch-missing   0 0 0 1 0 batch-missing
run_window window5-reporter-drift  0 0 1 0 1 idle

scale_all_zero
set_probe_mode idle

echo "Aggregating window compare outputs"
python3 "$AGGREGATE_WINDOWS" \
  "$COMPARE_RESULTS_DIR" \
  --output "$AGGREGATE_DIR/aggregated_windows.json" \
  > "$AGGREGATE_DIR/aggregate_windows.out" 2>&1

rerun_recommendations_with_aggregate window1-client-baseline
rerun_recommendations_with_aggregate window2-quiet
rerun_recommendations_with_aggregate window3-monitor-allowed
rerun_recommendations_with_aggregate window4-batch-missing
rerun_recommendations_with_aggregate window5-reporter-drift

build_acceptance_report

echo
echo "Artifacts written to: $ARTIFACT_DIR"
echo "Acceptance report: $VALIDATION_DIR/acceptance-report.md"
echo "Demo intent:"
echo "  window1 = used client rule + extra unused shared-scope egress"
echo "  window2 = quiet / currently unused"
echo "  window3 = broad shared ingress used by monitor"
echo "  window4 = direct pod-to-pod observed dependency from api-a to batch-d"
echo "  window5 = reporter appears as a new dependency; outsider remains denied"
