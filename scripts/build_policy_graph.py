#!/usr/bin/env python3

import argparse
import json
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

import yaml


DEPLOYMENT_HASH_RE = re.compile(r"^(?P<base>.+)-[a-f0-9]{9,10}-[a-z0-9]{5}$")
REPLICASET_HASH_RE = re.compile(r"^(?P<base>.+)-[a-f0-9]{9,10}$")
STATEFULSET_ORDINAL_RE = re.compile(r"^(?P<base>.+)-\d+$")


@dataclass(frozen=True)
class Selector:
    match_labels: Dict[str, str]

    def is_all(self) -> bool:
        return len(self.match_labels) == 0


@dataclass(frozen=True)
class PodInfo:
    namespace: str
    name: str
    stable_name: str
    labels: Dict[str, str]

    def node_id(self, identity_mode: str) -> str:
        if identity_mode == "workload":
            return f"pod:{self.namespace}/{self.stable_name}"
        return f"pod:{self.namespace}/{self.name}"


@dataclass(frozen=True)
class WorkloadInfo:
    namespace: str
    stable_name: str
    labels: Dict[str, str]

    def node_id(self) -> str:
        return f"pod:{self.namespace}/{self.stable_name}"


@dataclass(frozen=True)
class PortMatcher:
    protocol: str
    port: Optional[int]


def labels_match(selector: Selector, labels: Dict[str, str]) -> bool:
    for k, v in selector.match_labels.items():
        if labels.get(k) != v:
            return False
    return True


def selector_from_obj(obj: Optional[dict]) -> Selector:
    if not obj:
        return Selector({})
    return Selector(dict(obj.get("matchLabels") or {}))


def best_workload_name(pod_name: Optional[str], labels: Dict[str, str], owner_refs: List[dict]) -> Optional[str]:
    if labels.get("app.kubernetes.io/name"):
        return labels["app.kubernetes.io/name"]
    if labels.get("app"):
        return labels["app"]
    if labels.get("k8s-app"):
        return labels["k8s-app"]

    if owner_refs:
        owner = owner_refs[0] or {}
        name = owner.get("name")
        kind = str(owner.get("kind", ""))
        if name:
            if kind == "ReplicaSet":
                m = REPLICASET_HASH_RE.match(name)
                return m.group("base") if m else name
            return name

    if pod_name:
        for regex in (DEPLOYMENT_HASH_RE, REPLICASET_HASH_RE, STATEFULSET_ORDINAL_RE):
            m = regex.match(pod_name)
            if m:
                return m.group("base")
        return pod_name

    return None


def load_pods_from_kubectl_json(path: str) -> List[PodInfo]:
    with open(path, "r", encoding="utf-8") as f:
        obj = json.load(f)

    pods: List[PodInfo] = []
    for item in obj.get("items", []):
        meta = item.get("metadata", {}) or {}
        ns = meta.get("namespace", "default")
        name = meta.get("name")
        labels = dict(meta.get("labels", {}) or {})
        owner_refs = list(meta.get("ownerReferences", []) or [])
        if name:
            stable_name = best_workload_name(name, labels, owner_refs) or name
            pods.append(PodInfo(namespace=ns, name=name, stable_name=stable_name, labels=labels))
    return pods


def load_ns_labels_from_kubectl_json(path: Optional[str]) -> Dict[str, Dict[str, str]]:
    if not path:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        obj = json.load(f)
    out: Dict[str, Dict[str, str]] = {}
    for item in obj.get("items", []):
        meta = item.get("metadata", {}) or {}
        name = meta.get("name")
        if name:
            out[name] = dict(meta.get("labels", {}) or {})
    return out


def namespaces_matching_selector(ns_labels: Dict[str, Dict[str, str]], ns_selector: Selector, pods: List[PodInfo]) -> Set[str]:
    if ns_selector.is_all():
        return {p.namespace for p in pods}
    matched = set()
    for ns_name, labels in ns_labels.items():
        if labels_match(ns_selector, labels):
            matched.add(ns_name)
    return matched


def expand_peer_to_pods(policy_namespace: str, peer: Optional[dict], pods: List[PodInfo], ns_labels: Dict[str, Dict[str, str]]) -> List[PodInfo]:
    if peer is None:
        return list(pods)
    if "ipBlock" in peer:
        return []

    pod_sel = selector_from_obj(peer.get("podSelector"))
    ns_sel_obj = peer.get("namespaceSelector")
    has_ns_sel = ns_sel_obj is not None
    if has_ns_sel:
        namespaces = namespaces_matching_selector(ns_labels, selector_from_obj(ns_sel_obj), pods)
    else:
        namespaces = {policy_namespace}

    selected: List[PodInfo] = []
    for p in pods:
        if p.namespace not in namespaces:
            continue
        if labels_match(pod_sel, p.labels):
            selected.append(p)
    return selected


def portspecs_to_matchers(ports: List[dict]) -> List[PortMatcher]:
    if not ports:
        return [PortMatcher("ANY", None)]
    out: List[PortMatcher] = []
    for p in ports:
        proto = str(p.get("protocol", "TCP")).upper()
        port_val = p.get("port")
        if port_val is None:
            out.append(PortMatcher(proto, None))
        elif isinstance(port_val, int):
            out.append(PortMatcher(proto, int(port_val)))
    return out or [PortMatcher("ANY", None)]


def summarize_peer_scope(policy_namespace: str, peer: Optional[dict], resolved_pods: List[PodInfo]) -> dict:
    if peer is None:
        broad_reasons = ["all_namespaces_all_pods"]
        if len(resolved_pods) >= 5:
            broad_reasons.append("resolves_to_many_pods")
        return {
            "scope_type": "all_namespaces_all_pods",
            "resolved_peer_count": len(resolved_pods),
            "has_fixed_namespace": False,
            "has_namespace_selector": False,
            "namespace_selector_is_all": True,
            "pod_selector_is_all": True,
            "broad_reasons": broad_reasons,
            "is_broad_scope": True,
        }

    has_ns_sel = peer.get("namespaceSelector") is not None
    pod_sel = selector_from_obj(peer.get("podSelector"))
    pod_selector_is_all = pod_sel.is_all()
    namespace_selector_is_all = False
    has_fixed_namespace = not has_ns_sel
    if has_ns_sel:
        namespace_selector_is_all = selector_from_obj(peer.get("namespaceSelector")).is_all()

    if has_fixed_namespace and not pod_selector_is_all:
        scope_type = "fixed_namespace_pod_selector"
    elif has_fixed_namespace and pod_selector_is_all:
        scope_type = "fixed_namespace_all_pods"
    elif has_ns_sel and namespace_selector_is_all and pod_selector_is_all:
        scope_type = "all_namespaces_all_pods"
    elif has_ns_sel and namespace_selector_is_all and not pod_selector_is_all:
        scope_type = "all_namespaces_pod_selector"
    elif has_ns_sel and not namespace_selector_is_all and pod_selector_is_all:
        scope_type = "namespace_selector_all_pods"
    else:
        scope_type = "namespace_selector_pod_selector"

    broad_reasons: List[str] = []
    if scope_type in {
        "all_namespaces_all_pods",
        "all_namespaces_pod_selector",
        "namespace_selector_all_pods",
        "fixed_namespace_all_pods",
    }:
        broad_reasons.append(scope_type)
    if len(resolved_pods) >= 5:
        broad_reasons.append("resolves_to_many_pods")

    return {
        "scope_type": scope_type,
        "resolved_peer_count": len(resolved_pods),
        "has_fixed_namespace": has_fixed_namespace,
        "has_namespace_selector": has_ns_sel,
        "namespace_selector_is_all": namespace_selector_is_all,
        "pod_selector_is_all": pod_selector_is_all,
        "broad_reasons": broad_reasons,
        "is_broad_scope": bool(broad_reasons),
    }


def summarize_port_scope(port_matchers: List[PortMatcher]) -> dict:
    if len(port_matchers) == 1 and port_matchers[0].protocol == "ANY" and port_matchers[0].port is None:
        return {
            "port_scope_type": "all_ports_all_protocols",
            "is_broad_port_scope": True,
            "port_broad_reasons": ["all_ports_all_protocols"],
        }
    has_any_port = any(m.port is None for m in port_matchers)
    protocols = sorted({m.protocol for m in port_matchers})
    reasons: List[str] = []
    port_scope_type = "specific_ports"
    if has_any_port:
        port_scope_type = "all_ports_for_protocol"
        reasons.append("all_ports_for_protocol")
    if len(protocols) > 1:
        reasons.append("multiple_protocols")
    return {
        "port_scope_type": port_scope_type,
        "is_broad_port_scope": bool(reasons),
        "port_broad_reasons": reasons,
    }


def filter_supported_network_policies(yaml_path: str) -> List[dict]:
    with open(yaml_path, "r", encoding="utf-8") as f:
        docs = list(yaml.safe_load_all(f))
    np_docs: List[dict] = []
    skipped_ipblocks = 0
    for d in docs:
        if not isinstance(d, dict) or d.get("kind") != "NetworkPolicy":
            continue
        if not str(d.get("apiVersion", "")).startswith("networking.k8s.io/"):
            continue
        spec = d.setdefault("spec", {})
        for rule in spec.get("ingress", []) or []:
            if isinstance(rule.get("from"), list):
                kept = []
                for peer in rule["from"]:
                    if isinstance(peer, dict) and "ipBlock" in peer:
                        skipped_ipblocks += 1
                        continue
                    kept.append(peer)
                rule["from"] = kept
        for rule in spec.get("egress", []) or []:
            if isinstance(rule.get("to"), list):
                kept = []
                for peer in rule["to"]:
                    if isinstance(peer, dict) and "ipBlock" in peer:
                        skipped_ipblocks += 1
                        continue
                    kept.append(peer)
                rule["to"] = kept
        np_docs.append(d)
    print(f"Processing {len(np_docs)} NetworkPolicies from manifest")
    if skipped_ipblocks:
        print(f"Skipped {skipped_ipblocks} ipBlock peer entries (unsupported)")
    return np_docs


def normalize_policy_types(spec: dict) -> List[str]:
    policy_types = list(spec.get("policyTypes", []) or [])
    if policy_types:
        return policy_types
    inferred: List[str] = []
    if "ingress" in spec:
        inferred.append("Ingress")
    if "egress" in spec:
        inferred.append("Egress")
    if not inferred:
        inferred.append("Ingress")
    return inferred


def build_policy_inventory(np_docs: List[dict]) -> List[dict]:
    inventory = []
    for doc in np_docs:
        meta = doc.get("metadata", {}) or {}
        spec = doc.get("spec", {}) or {}
        namespace = meta.get("namespace", "default")
        name = meta.get("name")
        policy_types = normalize_policy_types(spec)
        item = {
            "policy_namespace": namespace,
            "policy_name": name,
            "policy_uid": meta.get("uid"),
            "policy_kind": doc.get("kind", "NetworkPolicy"),
            "api_version": doc.get("apiVersion", "networking.k8s.io/v1"),
            "pod_selector": spec.get("podSelector", {}),
            "policy_types": policy_types,
            "original_doc": doc,
            "ingress_rules": [],
            "egress_rules": [],
        }
        for idx, rule in enumerate(spec.get("ingress", []) or []):
            item["ingress_rules"].append(
                {
                    "source_rule_key": f"{namespace}/{name}:ingress:{idx}",
                    "rule_id": f"{namespace}/{name}:ingress:{idx}",
                    "direction": "Ingress",
                    "source_rule_index": idx,
                    "raw_rule": rule,
                }
            )
        for idx, rule in enumerate(spec.get("egress", []) or []):
            item["egress_rules"].append(
                {
                    "source_rule_key": f"{namespace}/{name}:egress:{idx}",
                    "rule_id": f"{namespace}/{name}:egress:{idx}",
                    "direction": "Egress",
                    "source_rule_index": idx,
                    "raw_rule": rule,
                }
            )
        inventory.append(item)
    return inventory


def dedupe_workloads(pods: List[PodInfo]) -> List[WorkloadInfo]:
    by_key: Dict[Tuple[str, str], WorkloadInfo] = {}
    for p in pods:
        key = (p.namespace, p.stable_name)
        by_key.setdefault(key, WorkloadInfo(namespace=p.namespace, stable_name=p.stable_name, labels=p.labels))
    return list(by_key.values())


def add_edge(edges: Dict[Tuple[str, str, str, Optional[int]], dict], src_id: str, dst_id: str, proto: str, port: Optional[int], rule_meta: dict):
    key = (src_id, dst_id, proto, port)
    if key not in edges:
        edges[key] = {
            "src": src_id,
            "dst": dst_id,
            "protocol": proto,
            "dst_port": port,
            "rule_ids": [],
            "rules": [],
        }
    if rule_meta["rule_id"] not in edges[key]["rule_ids"]:
        edges[key]["rule_ids"].append(rule_meta["rule_id"])
        edges[key]["rules"].append(rule_meta)


def build_allowed_edges_and_coverage(policy_inventory: List[dict], pods: List[PodInfo], ns_labels: Dict[str, Dict[str, str]], identity_mode: str) -> Tuple[List[dict], dict]:
    edges: Dict[Tuple[str, str, str, Optional[int]], dict] = {}
    ingress_selected_workloads: Set[str] = set()
    egress_selected_workloads: Set[str] = set()
    ingress_policy_details: Dict[str, List[str]] = {}
    egress_policy_details: Dict[str, List[str]] = {}

    for policy in policy_inventory:
        namespace = policy["policy_namespace"]
        name = policy["policy_name"]
        pod_selector = selector_from_obj(policy.get("pod_selector"))
        selected_pods = [p for p in pods if p.namespace == namespace and labels_match(pod_selector, p.labels)]
        selected_ids = sorted({p.node_id(identity_mode) for p in selected_pods})

        if "Ingress" in policy.get("policy_types", []):
            for wid in selected_ids:
                ingress_selected_workloads.add(wid)
                ingress_policy_details.setdefault(wid, []).append(f"{namespace}/{name}")

        if "Egress" in policy.get("policy_types", []):
            for wid in selected_ids:
                egress_selected_workloads.add(wid)
                egress_policy_details.setdefault(wid, []).append(f"{namespace}/{name}")

        for rule_info in policy.get("ingress_rules", []):
            raw_rule = rule_info["raw_rule"]
            peer_entries = raw_rule.get("from") if isinstance(raw_rule.get("from"), list) and raw_rule.get("from") else [None]
            port_matchers = portspecs_to_matchers(raw_rule.get("ports", []) or [])
            port_scope_meta = summarize_port_scope(port_matchers)

            for peer in peer_entries:
                src_pods = expand_peer_to_pods(namespace, peer, pods, ns_labels)
                peer_scope_meta = summarize_peer_scope(namespace, peer, src_pods)

                rule_meta = {
                    "rule_id": rule_info["rule_id"],
                    "source_rule_key": rule_info["source_rule_key"],
                    "source_rule_index": rule_info["source_rule_index"],
                    "direction": "Ingress",
                    "policy_name": name,
                    "policy_namespace": namespace,
                    "policy_uid": policy.get("policy_uid"),
                    "policy_kind": policy.get("policy_kind"),
                    "policy_types": policy.get("policy_types", []),
                    "peer_scope_type": peer_scope_meta["scope_type"],
                    "peer_resolved_count": peer_scope_meta["resolved_peer_count"],
                    "peer_has_fixed_namespace": peer_scope_meta["has_fixed_namespace"],
                    "peer_has_namespace_selector": peer_scope_meta["has_namespace_selector"],
                    "peer_namespace_selector_is_all": peer_scope_meta["namespace_selector_is_all"],
                    "peer_pod_selector_is_all": peer_scope_meta["pod_selector_is_all"],
                    "is_broad_peer_scope": peer_scope_meta["is_broad_scope"],
                    "peer_broad_reasons": peer_scope_meta["broad_reasons"],
                    "port_scope_type": port_scope_meta["port_scope_type"],
                    "is_broad_port_scope": port_scope_meta["is_broad_port_scope"],
                    "port_broad_reasons": port_scope_meta["port_broad_reasons"],
                }

                for sp in src_pods:
                    for dp in selected_pods:
                        for matcher in port_matchers:
                            add_edge(
                                edges,
                                sp.node_id(identity_mode),
                                dp.node_id(identity_mode),
                                matcher.protocol,
                                matcher.port,
                                rule_meta,
                            )

        for rule_info in policy.get("egress_rules", []):
            raw_rule = rule_info["raw_rule"]
            peer_entries = raw_rule.get("to") if isinstance(raw_rule.get("to"), list) and raw_rule.get("to") else [None]
            port_matchers = portspecs_to_matchers(raw_rule.get("ports", []) or [])
            port_scope_meta = summarize_port_scope(port_matchers)

            for peer in peer_entries:
                dst_pods = expand_peer_to_pods(namespace, peer, pods, ns_labels)
                peer_scope_meta = summarize_peer_scope(namespace, peer, dst_pods)

                rule_meta = {
                    "rule_id": rule_info["rule_id"],
                    "source_rule_key": rule_info["source_rule_key"],
                    "source_rule_index": rule_info["source_rule_index"],
                    "direction": "Egress",
                    "policy_name": name,
                    "policy_namespace": namespace,
                    "policy_uid": policy.get("policy_uid"),
                    "policy_kind": policy.get("policy_kind"),
                    "policy_types": policy.get("policy_types", []),
                    "peer_scope_type": peer_scope_meta["scope_type"],
                    "peer_resolved_count": peer_scope_meta["resolved_peer_count"],
                    "peer_has_fixed_namespace": peer_scope_meta["has_fixed_namespace"],
                    "peer_has_namespace_selector": peer_scope_meta["has_namespace_selector"],
                    "peer_namespace_selector_is_all": peer_scope_meta["namespace_selector_is_all"],
                    "peer_pod_selector_is_all": peer_scope_meta["pod_selector_is_all"],
                    "is_broad_peer_scope": peer_scope_meta["is_broad_scope"],
                    "peer_broad_reasons": peer_scope_meta["broad_reasons"],
                    "port_scope_type": port_scope_meta["port_scope_type"],
                    "is_broad_port_scope": port_scope_meta["is_broad_port_scope"],
                    "port_broad_reasons": port_scope_meta["port_broad_reasons"],
                }

                for sp in selected_pods:
                    for dp in dst_pods:
                        for matcher in port_matchers:
                            add_edge(
                                edges,
                                sp.node_id(identity_mode),
                                dp.node_id(identity_mode),
                                matcher.protocol,
                                matcher.port,
                                rule_meta,
                            )

    coverage = {
        "ingress_selected_workloads": sorted(ingress_selected_workloads),
        "egress_selected_workloads": sorted(egress_selected_workloads),
        "ingress_policy_details": {k: sorted(v) for k, v in ingress_policy_details.items()},
        "egress_policy_details": {k: sorted(v) for k, v in egress_policy_details.items()},
    }
    return list(edges.values()), coverage


def make_json_safe_policy_inventory(policy_inventory: List[dict]) -> List[dict]:
    out = []
    for item in policy_inventory:
        out.append(
            {
                "policy_namespace": item["policy_namespace"],
                "policy_name": item["policy_name"],
                "policy_uid": item.get("policy_uid"),
                "policy_kind": item.get("policy_kind"),
                "api_version": item.get("api_version"),
                "pod_selector": item.get("pod_selector", {}),
                "policy_types": item.get("policy_types", []),
                "original_doc": item.get("original_doc", {}),
                "ingress_rules": item.get("ingress_rules", []),
                "egress_rules": item.get("egress_rules", []),
            }
        )
    return out


def main():
    ap = argparse.ArgumentParser(
        description="Build policy allowed graph and policy coverage model from NetworkPolicy YAML + inventory"
    )
    ap.add_argument("--policies", required=True, help="Path to YAML containing NetworkPolicy objects or full manifest")
    ap.add_argument("--pods-json", required=True, help="Path to `kubectl get pods -A -o json`")
    ap.add_argument("--namespaces-json", help="Path to `kubectl get ns -o json`")
    ap.add_argument("--output", required=True, help="Output JSON path for policy allowed edges")
    ap.add_argument("--identity-mode", choices=["pod", "workload"], default="workload")
    args = ap.parse_args()

    pods = load_pods_from_kubectl_json(args.pods_json)
    workloads = dedupe_workloads(pods)
    ns_labels = load_ns_labels_from_kubectl_json(args.namespaces_json)

    np_docs = filter_supported_network_policies(args.policies)
    if not np_docs:
        out = {
            "schema_version": "policy_allowed_graph.v3",
            "identity_mode": args.identity_mode,
            "edges": [],
            "policy_inventory": [],
            "coverage": {
                "ingress_selected_workloads": [],
                "egress_selected_workloads": [],
                "ingress_policy_details": {},
                "egress_policy_details": {},
            },
            "workloads": [
                {"id": w.node_id(), "namespace": w.namespace, "stable_name": w.stable_name, "labels": w.labels}
                for w in sorted(workloads, key=lambda x: (x.namespace, x.stable_name))
            ],
        }
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)
        print("No supported NetworkPolicy objects found in input.")
        return

    policy_inventory = build_policy_inventory(np_docs)
    edges, coverage = build_allowed_edges_and_coverage(policy_inventory, pods, ns_labels, args.identity_mode)
    edges.sort(
        key=lambda e: (
            e["src"],
            e["dst"],
            e.get("dst_port") is None,
            e.get("dst_port") or -1,
            e.get("protocol") or "",
        )
    )

    out = {
        "schema_version": "policy_allowed_graph.v3",
        "identity_mode": args.identity_mode,
        "edges": edges,
        "policy_inventory": make_json_safe_policy_inventory(policy_inventory),
        "coverage": coverage,
        "workloads": [
            {"id": w.node_id(), "namespace": w.namespace, "stable_name": w.stable_name, "labels": w.labels}
            for w in sorted(workloads, key=lambda x: (x.namespace, x.stable_name))
        ],
    }

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

    print(f"Wrote {len(edges)} policy-allowed edges to {args.output}")
    print(f"Ingress-selected workloads: {len(coverage['ingress_selected_workloads'])}")
    print(f"Egress-selected workloads: {len(coverage['egress_selected_workloads'])}")

    if args.namespaces_json is None:
        print("NOTE: namespaces-json not provided; namespaceSelector rules may resolve conservatively.")


if __name__ == "__main__":
    main()
