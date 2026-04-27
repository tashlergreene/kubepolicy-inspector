#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from typing import Any, Dict, Optional, Tuple


NOISE_CFG: Dict[str, Any] = {
    "exclude_namespaces": {
        "kube-system",
        "kube-public",
        "kube-node-lease",
        # optional: "default" can be noisy, but don't exclude by default.
    },

    "exclude_service_keys": {
        "default/kubernetes",
    },

    "dns_ports": {53},  # UDP/TCP 53

    "control_plane_ports": {443, 6443, 10256, 10257, 10259},
    "kubelet_ports": {10250, 10255},
    "etcd_ports": {2379, 2380},

    "metrics_ports": {9090, 9100, 9153, 10249, 10254},

    "health_path_prefixes": {"/healthz", "/readyz", "/livez"},

    "exclude_label_kv": {
        ("k8s-app", "kube-dns"),
        ("k8s-app", "coredns"),
        ("k8s-app", "metrics-server"),
        ("app", "node-local-dns"),
        ("k8s-app", "kube-proxy"),
    },

    "allow_if_any_end_has_label_kv": set(),

    "keep_if_both_end_in_namespaces": set(),
}


def _get(d: Dict[str, Any], path: str, default=None):
    cur: Any = d
    for part in path.split("."):
        if not isinstance(cur, dict):
            return default
        cur = cur.get(part)
    return default if cur is None else cur

def _labels(flow_end: Dict[str, Any]) -> Dict[str, str]:
    labels = flow_end.get("labels")
    return labels if isinstance(labels, dict) else {}

def _has_label_kv(labels: Dict[str, str], kv_set: set[tuple[str, str]]) -> bool:
    if not labels or not kv_set:
        return False
    for k, v in kv_set:
        if labels.get(k) == v:
            return True
    return False

def _end_id(end: Dict[str, Any]) -> str:
    ns = end.get("namespace")
    name = end.get("name")
    kind = end.get("kind")
    ip = end.get("ip")
    if ns and name:
        return f"{ns}/{name}"
    if kind and ip:
        return f"{kind}:{ip}"
    return str(end)


def classify_noise(flow: Dict[str, Any], cfg: Dict[str, Any] = NOISE_CFG) -> Tuple[bool, Optional[str]]:
    src = flow.get("src") or {}
    dst = flow.get("dst") or {}

    src_ns = src.get("namespace")
    dst_ns = dst.get("namespace")
    src_kind = src.get("kind")
    dst_kind = dst.get("kind")

    proto = (flow.get("proto") or "").lower()
    sp = int(flow.get("src_port") or 0)
    dp = int(flow.get("dst_port") or 0)

    src_labels = _labels(src)
    dst_labels = _labels(dst)

    keep_both = cfg.get("keep_if_both_end_in_namespaces") or set()
    if keep_both and src_ns in keep_both and dst_ns in keep_both:
        return True, None

    allow_kv = cfg.get("allow_if_any_end_has_label_kv") or set()
    if allow_kv and (_has_label_kv(src_labels, allow_kv) or _has_label_kv(dst_labels, allow_kv)):
        return True, None

    if sp in cfg["dns_ports"] or dp in cfg["dns_ports"]:
        return False, "dns"

    if sp in cfg["control_plane_ports"] or dp in cfg["control_plane_ports"]:
        return False, "control-plane-port"
    if sp in cfg["kubelet_ports"] or dp in cfg["kubelet_ports"]:
        return False, "kubelet-port"
    if sp in cfg["etcd_ports"] or dp in cfg["etcd_ports"]:
        return False, "etcd-port"
    if sp in cfg["metrics_ports"] or dp in cfg["metrics_ports"]:
        return False, "metrics-port"

    src_svc_key = src.get("service_key")
    dst_svc_key = dst.get("service_key")
    if (src_svc_key in cfg["exclude_service_keys"]) or (dst_svc_key in cfg["exclude_service_keys"]):
        return False, "kubernetes-service"

    excl_ns = cfg["exclude_namespaces"]
    if src_ns in excl_ns or dst_ns in excl_ns:
        return False, "system-namespace"

    if _has_label_kv(src_labels, cfg["exclude_label_kv"]) or _has_label_kv(dst_labels, cfg["exclude_label_kv"]):
        return False, "system-label"

    http_path = _get(flow, "http.path", None) or flow.get("http_path")
    if isinstance(http_path, str) and http_path:
        for pfx in cfg["health_path_prefixes"]:
            if http_path.startswith(pfx):
                return False, "health-check"

    if (src_kind == "service" and dst_kind == "pod" and src_svc_key == "default/kubernetes") or \
       (dst_kind == "service" and src_kind == "pod" and dst_svc_key == "default/kubernetes"):
        return False, "kubernetes-service"

    return True, None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("input_ndjson", help="Path to flows.ndjson")
    ap.add_argument("--out-prefix", default=None, help="Output prefix (default: input path minus extension)")
    args = ap.parse_args()

    in_path = args.input_ndjson
    out_prefix = args.out_prefix
    if not out_prefix:
        if in_path.endswith(".ndjson"):
            out_prefix = in_path[:-6]
        else:
            out_prefix = in_path

    kept_path = f"{out_prefix}.filtered.ndjson"
    noise_path = f"{out_prefix}.noise.ndjson"
    summary_path = f"{out_prefix}.noise_summary.json"

    reason_counts = Counter()
    noise_top_pairs = Counter()
    kept_top_pairs = Counter()

    total = 0
    kept = 0
    dropped = 0

    with open(in_path, "r", encoding="utf-8") as fin, \
         open(kept_path, "w", encoding="utf-8") as f_kept, \
         open(noise_path, "w", encoding="utf-8") as f_noise:

        for line in fin:
            line = line.strip()
            if not line:
                continue
            total += 1
            try:
                flow = json.loads(line)
            except json.JSONDecodeError:
                # If you want: log bad lines to a file
                continue

            keep, reason = classify_noise(flow, NOISE_CFG)

            src = flow.get("src") or {}
            dst = flow.get("dst") or {}
            pair = ( _end_id(src), _end_id(dst) )

            if keep:
                kept += 1
                kept_top_pairs[pair] += 1
                f_kept.write(json.dumps(flow, separators=(",", ":")) + "\n")
            else:
                dropped += 1
                r = reason or "noise"
                reason_counts[r] += 1
                noise_top_pairs[pair] += 1
                flow["noise_reason"] = r
                f_noise.write(json.dumps(flow, separators=(",", ":")) + "\n")

    summary = {
        "input": in_path,
        "total": total,
        "kept": kept,
        "dropped": dropped,
        "drop_rate": (dropped / total) if total else 0.0,
        "reasons": dict(reason_counts.most_common()),
        "top_noise_pairs": [
            {"src": k[0], "dst": k[1], "count": c}
            for k, c in noise_top_pairs.most_common(25)
        ],
        "top_kept_pairs": [
            {"src": k[0], "dst": k[1], "count": c}
            for k, c in kept_top_pairs.most_common(25)
        ],
        "config_snapshot": {
            # keep this small—just enough to document evaluation
            "exclude_namespaces": sorted(NOISE_CFG["exclude_namespaces"]),
            "exclude_service_keys": sorted(NOISE_CFG["exclude_service_keys"]),
            "dns_ports": sorted(NOISE_CFG["dns_ports"]),
            "control_plane_ports": sorted(NOISE_CFG["control_plane_ports"]),
            "kubelet_ports": sorted(NOISE_CFG["kubelet_ports"]),
            "etcd_ports": sorted(NOISE_CFG["etcd_ports"]),
            "metrics_ports": sorted(NOISE_CFG["metrics_ports"]),
        },
    }

    with open(summary_path, "w", encoding="utf-8") as fsum:
        json.dump(summary, fsum, indent=2)

    print(f"[ok] total={total} kept={kept} dropped={dropped} drop_rate={summary['drop_rate']:.3f}")
    print(f"[ok] wrote: {kept_path}")
    print(f"[ok] wrote: {noise_path}")
    print(f"[ok] wrote: {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
