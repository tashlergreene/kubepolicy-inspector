#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS_DIR="${ROOT_DIR}/../scripts"
HIT_COUNTS_DIR="${ROOT_DIR}/hit_counts"

PYTHON_BIN="${PYTHON_BIN:-python}"

WINDOWS=(1 2 3 4 5)

echo "Root directory:    ${ROOT_DIR}"
echo "Scripts directory: ${SCRIPTS_DIR}"
echo "Python:            ${PYTHON_BIN}"
echo

mkdir -p "${HIT_COUNTS_DIR}"

for N in "${WINDOWS[@]}"; do
    WINDOW_DIR="${ROOT_DIR}/window_${N}"
    MANIFEST_PATH="${ROOT_DIR}/manifests/1-manifest.yaml"

    echo "============================================================"
    echo "Processing window_${N}"
    echo "Window dir: ${WINDOW_DIR}"
    echo "Manifest:   ${MANIFEST_PATH}"
    echo "============================================================"

    if [[ ! -d "${WINDOW_DIR}" ]]; then
        echo "ERROR: Missing directory ${WINDOW_DIR}" >&2
        exit 1
    fi

    if [[ ! -f "${MANIFEST_PATH}" ]]; then
        echo "ERROR: Missing manifest ${MANIFEST_PATH}" >&2
        exit 1
    fi

    if [[ ! -f "${WINDOW_DIR}/flows.ndjson" ]]; then
        echo "ERROR: Missing ${WINDOW_DIR}/flows.ndjson" >&2
        exit 1
    fi

    if [[ ! -f "${WINDOW_DIR}/pods.json" ]]; then
        echo "ERROR: Missing ${WINDOW_DIR}/pods.json" >&2
        exit 1
    fi

    if [[ ! -f "${WINDOW_DIR}/namespaces.json" ]]; then
        echo "ERROR: Missing ${WINDOW_DIR}/namespaces.json" >&2
        exit 1
    fi

    echo
    echo "[1/4] Building observed flow graph for window_${N}"
    "${PYTHON_BIN}" "${SCRIPTS_DIR}/build_flow_graph.py" \
        "${WINDOW_DIR}/flows.ndjson" \
        --output "${WINDOW_DIR}/observed.json"

    echo
    echo "[2/4] Building policy-allowed graph for window_${N}"
    "${PYTHON_BIN}" "${SCRIPTS_DIR}/build_policy_graph.py" \
        --policies "${MANIFEST_PATH}" \
        --pods-json "${WINDOW_DIR}/pods.json" \
        --namespaces-json "${WINDOW_DIR}/namespaces.json" \
        --output "${WINDOW_DIR}/policy_allowed.json" \

    echo
    echo "[3/4] Comparing observed vs allowed for window_${N}"
    "${PYTHON_BIN}" "${SCRIPTS_DIR}/compare_graphs.py" \
        --observed "${WINDOW_DIR}/observed.json" \
        --allowed "${WINDOW_DIR}/policy_allowed.json" \
        --output "${WINDOW_DIR}/hit_counts.json"

    echo
    echo "[4/4] Copying hit_counts.json for window_${N}"
    cp "${WINDOW_DIR}/hit_counts.json" "${HIT_COUNTS_DIR}/hit_counts_window_${N}.json"

    echo
done

echo "============================================================"
echo "Running aggregate_windows.py"
echo "============================================================"
"${PYTHON_BIN}" "${SCRIPTS_DIR}/aggregate_windows.py" \
    "${HIT_COUNTS_DIR}" \
    --output "${ROOT_DIR}/aggregated_windows.json"

echo
echo "============================================================"
echo "Running generate_recommendations.py"
echo "============================================================"
"${PYTHON_BIN}" "${SCRIPTS_DIR}/generate_recommendations.py" \
    --compare "${ROOT_DIR}/window_5/hit_counts.json" \
    --allowed "${ROOT_DIR}/window_5/policy_allowed.json" \
    --aggregate "${ROOT_DIR}/aggregated_windows.json" \
    --output-json "${ROOT_DIR}/recommendations.json" \
    --output-yaml "${ROOT_DIR}/recommended-policies.yaml"

echo
echo "Done."
echo "Generated:"
echo "  ${ROOT_DIR}/aggregated_windows.json"
echo "  ${ROOT_DIR}/recommendations.json"
echo "  ${ROOT_DIR}/recommended-policies.yaml"
