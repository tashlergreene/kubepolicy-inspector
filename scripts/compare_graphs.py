#!/usr/bin/env python3

import argparse
import json
from typing import Dict, List, Optional, Set, Tuple


def observed_port(edge: dict) -> Optional[int]:
    return edge.get("dst_port", edge.get("port"))


def allowed_port(edge: dict) -> Optional[int]:
    return edge.get("dst_port", edge.get("port"))


def edge_matches(observed: dict, allowed: dict) -> bool:
    if observed["src"] != allowed["src"] or observed["dst"] != allowed["dst"]:
        return False

    o_proto = str(observed.get("protocol", "UNKNOWN")).upper()
    o_port = observed_port(observed)

    a_proto = str(allowed.get("protocol", "ANY")).upper()
    a_port = allowed_port(allowed)

    proto_ok = (a_proto == "ANY") or (a_proto == o_proto)
    port_ok = (a_port is None) or (a_port == o_port)
    return proto_ok and port_ok


def edge_identity(edge: dict) -> str:
    proto = str(edge.get("protocol", "ANY")).upper()
    port = allowed_port(edge)
    return f"{edge['src']} -> {edge['dst']}:{port}/{proto}"


def index_allowed(allowed_edges: List[dict]) -> Dict[Tuple[str, str], List[dict]]:
    idx: Dict[Tuple[str, str], List[dict]] = {}
    for e in allowed_edges:
        idx.setdefault((e["src"], e["dst"]), []).append(e)
    return idx


def extract_peer_for_rule(edge: dict, direction: Optional[str]) -> str:
    if direction == "Ingress":
        return edge["src"]
    if direction == "Egress":
        return edge["dst"]
    return f"{edge['src']} -> {edge['dst']}"


def extract_port_proto(edge: dict) -> str:
    proto = str(edge.get("protocol", "ANY")).upper()
    port = allowed_port(edge)
    return f"{port}/{proto}"


def extract_dependency_for_rule(edge: dict, direction: Optional[str]) -> str:
    return f"{extract_peer_for_rule(edge, direction)}|{extract_port_proto(edge)}"


def init_rule_hits_from_allowed_edges(allowed_edges: List[dict]) -> Dict[str, dict]:
    rule_hits: Dict[str, dict] = {}

    for ae in allowed_edges:
        for rule in ae.get("rules", []):
            rule_id = rule["rule_id"]
            direction = rule.get("direction")

            if rule_id not in rule_hits:
                rule_hits[rule_id] = {
                    "rule_id": rule_id,
                    "source_rule_key": rule.get("source_rule_key"),
                    "source_rule_index": rule.get("source_rule_index"),
                    "direction": direction,
                    "policy_name": rule.get("policy_name"),
                    "policy_namespace": rule.get("policy_namespace"),
                    "policy_uid": rule.get("policy_uid"),
                    "policy_kind": rule.get("policy_kind"),
                    "policy_types": rule.get("policy_types", []),
                    "hit_count": 0,
                    "matched_edges": set(),
                    "allowed_edges": set(),
                    "allowed_peers": set(),
                    "observed_peers": set(),
                    "allowed_ports": set(),
                    "observed_ports": set(),
                    "allowed_dependencies": set(),
                    "observed_dependencies": set(),
                    "peer_scope_type": rule.get("peer_scope_type"),
                    "peer_resolved_count": rule.get("peer_resolved_count", 0),
                    "peer_has_fixed_namespace": rule.get("peer_has_fixed_namespace", False),
                    "peer_has_namespace_selector": rule.get("peer_has_namespace_selector", False),
                    "peer_namespace_selector_is_all": rule.get("peer_namespace_selector_is_all", False),
                    "peer_pod_selector_is_all": rule.get("peer_pod_selector_is_all", False),
                    "is_broad_peer_scope": rule.get("is_broad_peer_scope", False),
                    "peer_broad_reasons": list(rule.get("peer_broad_reasons", [])),
                    "port_scope_type": rule.get("port_scope_type"),
                    "is_broad_port_scope": rule.get("is_broad_port_scope", False),
                    "port_broad_reasons": list(rule.get("port_broad_reasons", [])),
                }

            item = rule_hits[rule_id]
            item["allowed_edges"].add(edge_identity(ae))
            item["allowed_peers"].add(extract_peer_for_rule(ae, direction))
            item["allowed_ports"].add(extract_port_proto(ae))
            item["allowed_dependencies"].add(extract_dependency_for_rule(ae, direction))

    return rule_hits


def classify_rule_findings(
    rule: dict,
    broad_peer_threshold: float,
    broad_peer_min_size: int,
    high_risk_peer_threshold: float,
    high_risk_peer_min_size: int,
) -> dict:
    allowed_edges = set(rule.get("allowed_edges", []))
    matched_edges = set(rule.get("matched_edges", []))
    unused_allowed_edges = sorted(allowed_edges - matched_edges)

    allowed_peers = set(rule.get("allowed_peers", []))
    observed_peers = set(rule.get("observed_peers", []))
    unused_peers = sorted(allowed_peers - observed_peers)

    allowed_ports = set(rule.get("allowed_ports", []))
    observed_ports = set(rule.get("observed_ports", []))
    unused_ports = sorted(allowed_ports - observed_ports)

    allowed_dependencies = set(rule.get("allowed_dependencies", []))
    observed_dependencies = set(rule.get("observed_dependencies", []))
    unused_dependencies = sorted(allowed_dependencies - observed_dependencies)

    allowed_peer_count = len(allowed_peers)
    observed_peer_count = len(observed_peers)

    peer_usage_ratio = None if allowed_peer_count == 0 else observed_peer_count / allowed_peer_count
    port_usage_ratio = None if len(allowed_ports) == 0 else len(observed_ports) / len(allowed_ports)
    dependency_usage_ratio = None if len(allowed_dependencies) == 0 else len(observed_dependencies) / len(allowed_dependencies)

    findings: List[str] = []

    if rule["hit_count"] == 0:
        findings.append("unused_rule")
    if unused_peers:
        findings.append("unused_peer_scope")
    if unused_ports:
        findings.append("unused_port_scope")
    if rule["hit_count"] > 0 and (unused_peers or unused_ports):
        findings.append("partially_over_permissive")

    broad_scope_candidate = False
    if allowed_peer_count >= broad_peer_min_size and peer_usage_ratio is not None and peer_usage_ratio < broad_peer_threshold:
        broad_scope_candidate = True
        findings.append("broad_scope_candidate")

    high_risk_broad_permission = False
    high_risk_reasons: List[str] = []

    if rule.get("is_broad_peer_scope"):
        high_risk_reasons.extend(rule.get("peer_broad_reasons", []))
    if rule.get("is_broad_port_scope"):
        high_risk_reasons.extend(rule.get("port_broad_reasons", []))

    if rule.get("is_broad_peer_scope") and allowed_peer_count >= high_risk_peer_min_size and peer_usage_ratio is not None and peer_usage_ratio < high_risk_peer_threshold:
        high_risk_broad_permission = True
        high_risk_reasons.append("narrow_observed_usage_relative_to_broad_peer_scope")

    if rule.get("is_broad_port_scope") and port_usage_ratio is not None and port_usage_ratio < 1.0:
        high_risk_broad_permission = True
        high_risk_reasons.append("narrow_observed_usage_relative_to_broad_port_scope")

    if rule.get("is_broad_peer_scope") and rule["hit_count"] == 0 and allowed_peer_count >= high_risk_peer_min_size:
        high_risk_broad_permission = True
        high_risk_reasons.append("broad_scope_with_zero_observed_use")

    if high_risk_broad_permission:
        findings.append("high_risk_broad_permission")

    return {
        "unused_allowed_edges": unused_allowed_edges,
        "unused_peers": unused_peers,
        "unused_ports": unused_ports,
        "unused_dependencies": unused_dependencies,
        "allowed_peer_count": allowed_peer_count,
        "observed_peer_count": observed_peer_count,
        "allowed_port_count": len(allowed_ports),
        "observed_port_count": len(observed_ports),
        "allowed_dependency_count": len(allowed_dependencies),
        "observed_dependency_count": len(observed_dependencies),
        "peer_usage_ratio": peer_usage_ratio,
        "port_usage_ratio": port_usage_ratio,
        "dependency_usage_ratio": dependency_usage_ratio,
        "broad_scope_candidate": broad_scope_candidate,
        "high_risk_broad_permission": high_risk_broad_permission,
        "high_risk_broad_reasons": sorted(set(high_risk_reasons)),
        "findings": findings,
        "unused": rule["hit_count"] == 0,
        "partially_over_permissive": rule["hit_count"] > 0 and (len(unused_peers) > 0 or len(unused_ports) > 0),
    }


def build_rule_record(rule: dict) -> dict:
    return {
        "rule_id": rule["rule_id"],
        "source_rule_key": rule.get("source_rule_key"),
        "source_rule_index": rule.get("source_rule_index"),
        "direction": rule.get("direction"),
        "policy_name": rule.get("policy_name"),
        "policy_namespace": rule.get("policy_namespace"),
        "policy_uid": rule.get("policy_uid"),
        "policy_kind": rule.get("policy_kind"),
        "policy_types": rule.get("policy_types", []),
        "hit_count": rule["hit_count"],
        "allowed_edges": rule.get("allowed_edges", []),
        "matched_edges": rule.get("matched_edges", []),
        "unused_allowed_edges": rule.get("unused_allowed_edges", []),
        "allowed_peers": rule.get("allowed_peers", []),
        "observed_peers": rule.get("observed_peers", []),
        "unused_peers": rule.get("unused_peers", []),
        "allowed_ports": rule.get("allowed_ports", []),
        "observed_ports": rule.get("observed_ports", []),
        "unused_ports": rule.get("unused_ports", []),
        "allowed_dependencies": rule.get("allowed_dependencies", []),
        "observed_dependencies": rule.get("observed_dependencies", []),
        "unused_dependencies": rule.get("unused_dependencies", []),
        "peer_usage_ratio": rule.get("peer_usage_ratio"),
        "port_usage_ratio": rule.get("port_usage_ratio"),
        "dependency_usage_ratio": rule.get("dependency_usage_ratio"),
        "findings": rule.get("findings", []),
        "unused": rule.get("unused", False),
        "partially_over_permissive": rule.get("partially_over_permissive", False),
        "broad_scope_candidate": rule.get("broad_scope_candidate", False),
        "high_risk_broad_permission": rule.get("high_risk_broad_permission", False),
        "high_risk_broad_reasons": rule.get("high_risk_broad_reasons", []),
    }


def semantic_decision(
    observed: dict,
    allowed_idx: Dict[Tuple[str, str], List[dict]],
    ingress_selected: Set[str],
    egress_selected: Set[str],
) -> dict:
    key = (observed["src"], observed["dst"])
    candidates = allowed_idx.get(key, [])
    explicit_matches = [ae for ae in candidates if edge_matches(observed, ae)]

    if explicit_matches:
        return {
            "allowed": True,
            "match_type": "explicit_rule",
            "matched_edges": explicit_matches,
            "ingress_selected": observed["dst"] in ingress_selected,
            "egress_selected": observed["src"] in egress_selected,
            "ingress_decision": "explicit_allow",
            "egress_decision": "explicit_allow",
            "reason": "matched explicit policy edge",
        }

    ingress_is_selected = observed["dst"] in ingress_selected
    egress_is_selected = observed["src"] in egress_selected

    ingress_allowed = not ingress_is_selected
    egress_allowed = not egress_is_selected

    ingress_decision = "default_allow" if ingress_allowed else "default_deny"
    egress_decision = "default_allow" if egress_allowed else "default_deny"

    if ingress_allowed and egress_allowed:
        return {
            "allowed": True,
            "match_type": "default_allow",
            "matched_edges": [],
            "ingress_selected": ingress_is_selected,
            "egress_selected": egress_is_selected,
            "ingress_decision": ingress_decision,
            "egress_decision": egress_decision,
            "reason": "both directions were outside policy coverage, so Kubernetes default allow applies",
        }

    reasons: List[str] = []
    if not ingress_allowed:
        reasons.append("destination is selected by an ingress policy, but no ingress rule matched")
    if not egress_allowed:
        reasons.append("source is selected by an egress policy, but no egress rule matched")

    return {
        "allowed": False,
        "match_type": "policy_denied",
        "matched_edges": [],
        "ingress_selected": ingress_is_selected,
        "egress_selected": egress_is_selected,
        "ingress_decision": ingress_decision,
        "egress_decision": egress_decision,
        "reason": "; ".join(reasons),
    }


def unmatched_record(observed: dict, decision: dict) -> dict:
    return {
        "src": observed["src"],
        "dst": observed["dst"],
        "protocol": observed.get("protocol"),
        "dst_port": observed_port(observed),
        "match_type": decision["match_type"],
        "reason": decision["reason"],
        "ingress_selected": decision["ingress_selected"],
        "egress_selected": decision["egress_selected"],
        "ingress_decision": decision["ingress_decision"],
        "egress_decision": decision["egress_decision"],
    }


def default_allow_record(observed: dict, decision: dict) -> dict:
    return {
        "src": observed["src"],
        "dst": observed["dst"],
        "protocol": observed.get("protocol"),
        "dst_port": observed_port(observed),
        "match_type": decision["match_type"],
        "reason": decision["reason"],
        "ingress_selected": decision["ingress_selected"],
        "egress_selected": decision["egress_selected"],
        "ingress_decision": decision["ingress_decision"],
        "egress_decision": decision["egress_decision"],
    }


def main():
    ap = argparse.ArgumentParser(
        description="Compare observed connectivity vs policy-allowed connectivity and apply Kubernetes default semantics"
    )
    ap.add_argument("--observed", required=True)
    ap.add_argument("--allowed", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--broad-peer-threshold", type=float, default=0.5)
    ap.add_argument("--broad-peer-min-size", type=int, default=3)
    ap.add_argument("--high-risk-peer-threshold", type=float, default=0.34)
    ap.add_argument("--high-risk-peer-min-size", type=int, default=5)
    args = ap.parse_args()

    with open(args.observed, "r", encoding="utf-8") as f:
        observed_obj = json.load(f)

    with open(args.allowed, "r", encoding="utf-8") as f:
        allowed_obj = json.load(f)

    observed_edges = observed_obj.get("edges", [])
    allowed_edges = allowed_obj.get("edges", [])
    coverage = allowed_obj.get("coverage", {})
    ingress_selected = set(coverage.get("ingress_selected_workloads", []))
    egress_selected = set(coverage.get("egress_selected_workloads", []))
    allowed_idx = index_allowed(allowed_edges)

    for ae in allowed_edges:
        ae["hit_count"] = 0

    rule_hits = init_rule_hits_from_allowed_edges(allowed_edges)
    unmatched_observed: List[dict] = []
    semantically_allowed_default: List[dict] = []
    matched_observed_edges = 0
    matched_by_explicit_rule = 0
    matched_by_default_allow = 0

    observed_dependency_records: Set[str] = set()
    unmatched_observed_dependency_records: Set[str] = set()

    for oe in observed_edges:
        oe_identity = edge_identity(oe)
        observed_dependency_records.add(oe_identity)

        decision = semantic_decision(oe, allowed_idx, ingress_selected, egress_selected)

        if decision["allowed"]:
            matched_observed_edges += 1

            if decision["match_type"] == "explicit_rule":
                matched_by_explicit_rule += 1
                for ae in decision["matched_edges"]:
                    ae["hit_count"] += 1
                    for rule in ae.get("rules", []):
                        rule_id = rule["rule_id"]
                        direction = rule.get("direction")
                        item = rule_hits[rule_id]
                        item["hit_count"] += 1
                        item["matched_edges"].add(edge_identity(ae))
                        item["observed_peers"].add(extract_peer_for_rule(ae, direction))
                        item["observed_ports"].add(extract_port_proto(ae))
                        item["observed_dependencies"].add(extract_dependency_for_rule(ae, direction))
            else:
                matched_by_default_allow += 1
                semantically_allowed_default.append(default_allow_record(oe, decision))
        else:
            unmatched_observed.append(unmatched_record(oe, decision))
            unmatched_observed_dependency_records.add(oe_identity)

    rule_hits_list = []
    for item in rule_hits.values():
        item["matched_edges"] = sorted(item["matched_edges"])
        item["allowed_edges"] = sorted(item["allowed_edges"])
        item["allowed_peers"] = sorted(item["allowed_peers"])
        item["observed_peers"] = sorted(item["observed_peers"])
        item["allowed_ports"] = sorted(item["allowed_ports"])
        item["observed_ports"] = sorted(item["observed_ports"])
        item["allowed_dependencies"] = sorted(item["allowed_dependencies"])
        item["observed_dependencies"] = sorted(item["observed_dependencies"])
        item.update(
            classify_rule_findings(
                item,
                args.broad_peer_threshold,
                args.broad_peer_min_size,
                args.high_risk_peer_threshold,
                args.high_risk_peer_min_size,
            )
        )
        rule_hits_list.append(item)

    rule_hits_list.sort(
        key=lambda x: (
            x["unused"],
            not x.get("high_risk_broad_permission", False),
            not x["partially_over_permissive"],
            x.get("direction") or "",
            -x["hit_count"],
            x["rule_id"],
        )
    )

    edge_hits = [
        {
            "src": ae["src"],
            "dst": ae["dst"],
            "protocol": ae.get("protocol"),
            "dst_port": allowed_port(ae),
            "hit_count": ae["hit_count"],
            "rule_ids": ae.get("rule_ids", []),
            "rules": ae.get("rules", []),
        }
        for ae in allowed_edges
    ]

    unused_rules = [build_rule_record(r) for r in rule_hits_list if r["unused"]]
    partially_over_permissive_rules = [build_rule_record(r) for r in rule_hits_list if r["partially_over_permissive"]]
    broad_scope_candidates = [build_rule_record(r) for r in rule_hits_list if r.get("broad_scope_candidate")]
    high_risk_broad_permissions = [build_rule_record(r) for r in rule_hits_list if r.get("high_risk_broad_permission")]
    used_rules = [r for r in rule_hits_list if not r["unused"]]

    out = {
        "summary": {
            "observed_edges": len(observed_edges),
            "allowed_edges": len(allowed_edges),
            "matched_observed_edges": matched_observed_edges,
            "matched_by_explicit_rule": matched_by_explicit_rule,
            "matched_by_default_allow": matched_by_default_allow,
            "unmatched_observed_edges": len(unmatched_observed),
            "rules_total": len(rule_hits_list),
            "rules_with_hits": len(used_rules),
            "rules_without_hits": len(unused_rules),
            "unused_rules_total": len(unused_rules),
            "partially_over_permissive_rules_total": len(partially_over_permissive_rules),
            "broad_scope_candidates_total": len(broad_scope_candidates),
            "high_risk_broad_permissions_total": len(high_risk_broad_permissions),
        },
        "default_semantics": {
            "ingress_selected_workloads": sorted(ingress_selected),
            "egress_selected_workloads": sorted(egress_selected),
        },
        "rule_hits": [build_rule_record(r) for r in rule_hits_list],
        "edge_hits": edge_hits,
        "unused_rules": unused_rules,
        "partially_over_permissive_rules": partially_over_permissive_rules,
        "broad_scope_candidates": broad_scope_candidates,
        "high_risk_broad_permissions": high_risk_broad_permissions,
        "semantically_allowed_default": semantically_allowed_default,
        "unmatched_observed": unmatched_observed,
        "observed_dependency_records": sorted(observed_dependency_records),
        "unmatched_observed_dependency_records": sorted(unmatched_observed_dependency_records),
        "parameters": {
            "broad_peer_threshold": args.broad_peer_threshold,
            "broad_peer_min_size": args.broad_peer_min_size,
            "high_risk_peer_threshold": args.high_risk_peer_threshold,
            "high_risk_peer_min_size": args.high_risk_peer_min_size,
        },
    }

    print(f"Observed edges:                        {out['summary']['observed_edges']}")
    print(f"Allowed edges:                         {out['summary']['allowed_edges']}")
    print(f"Matched observed edges:                {out['summary']['matched_observed_edges']}")
    print(f"Matched by explicit rule:              {out['summary']['matched_by_explicit_rule']}")
    print(f"Matched by default allow:              {out['summary']['matched_by_default_allow']}")
    print(f"Unmatched observed edges:              {out['summary']['unmatched_observed_edges']}")
    print(f"Rules total:                           {out['summary']['rules_total']}")
    print(f"Rules with hits:                       {out['summary']['rules_with_hits']}")
    print(f"Rules without hits:                    {out['summary']['rules_without_hits']}")
    print(f"Partially over-permissive rules total: {out['summary']['partially_over_permissive_rules_total']}")
    print(f"Broad scope candidates total:          {out['summary']['broad_scope_candidates_total']}")
    print(f"High-risk broad permissions total:     {out['summary']['high_risk_broad_permissions_total']}")

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

    print(f"\nWrote hit-count summary to {args.output}")


if __name__ == "__main__":
    main()
