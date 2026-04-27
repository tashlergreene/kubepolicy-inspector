
#!/usr/bin/env python3

import argparse
import copy
import hashlib
import json
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

import yaml


def stable_id(parts: List[str]) -> str:
    raw = "|".join(str(p) for p in parts)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:12]


def load_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def parse_port_proto(port_proto: str) -> Tuple[Optional[int], str]:
    if "/" not in port_proto:
        return None, "ANY"

    port_text, proto = port_proto.split("/", 1)
    if port_text in ("None", "", "null"):
        port = None
    else:
        port = int(port_text)

    return port, proto.upper()


def parse_peer_node(peer: str) -> dict:
    if ":" not in peer:
        return {"raw": peer, "kind": "unknown", "namespace": None, "name": peer}

    kind, rest = peer.split(":", 1)
    if "/" in rest:
        namespace, name = rest.split("/", 1)
    else:
        namespace, name = None, rest

    return {
        "raw": peer,
        "kind": kind,
        "namespace": namespace,
        "name": name,
    }


def edge_to_string(edge: dict) -> str:
    proto = str(edge.get("protocol", "ANY")).upper()
    port = edge.get("dst_port", edge.get("port"))
    return f"{edge.get('src')} -> {edge.get('dst')}:{port}/{proto}"


def build_recommendation(
    rec_type: str,
    title: str,
    severity: str,
    confidence: str,
    action: str,
    rationale: str,
    evidence: dict,
    policy_namespace: Optional[str] = None,
    policy_name: Optional[str] = None,
    rule_id: Optional[str] = None,
    direction: Optional[str] = None,
    proposed_change: Optional[dict] = None,
    yaml_preview: Optional[str] = None,
) -> dict:
    rec_id = stable_id([
        rec_type,
        policy_namespace or "",
        policy_name or "",
        rule_id or "",
        action,
        json.dumps(proposed_change or {}, sort_keys=True),
    ])

    return {
        "recommendation_id": rec_id,
        "type": rec_type,
        "title": title,
        "severity": severity,
        "confidence": confidence,
        "action": action,
        "policy_namespace": policy_namespace,
        "policy_name": policy_name,
        "rule_id": rule_id,
        "direction": direction,
        "rationale": rationale,
        "evidence": evidence,
        "proposed_change": proposed_change or {},
        "yaml_preview": yaml_preview,
    }


def aggregated_rule_index(aggregated_obj: Optional[dict]) -> Dict[str, dict]:
    if not aggregated_obj:
        return {}
    return {r["rule_id"]: r for r in aggregated_obj.get("rules", [])}


def confidence_from_aggregate(rule_id: str, agg_idx: Dict[str, dict], fallback: str = "medium") -> str:
    if rule_id in agg_idx:
        return agg_idx[rule_id].get("confidence", fallback)
    return fallback


def severity_from_rule(rule: dict) -> str:
    if rule.get("high_risk_broad_permission"):
        return "high"
    if rule.get("partially_over_permissive"):
        return "medium"
    if rule.get("unused"):
        return "low"
    return "medium"


def parse_observed_dependencies(rule: dict) -> List[dict]:
    out = []
    seen = set()

    for dep in rule.get("observed_dependencies", []):
        if "|" not in dep:
            continue
        peer, port_proto = dep.split("|", 1)
        port, proto = parse_port_proto(port_proto)
        key = (peer, port, proto)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "peer": peer,
            "port": port,
            "protocol": proto,
        })

    out.sort(key=lambda x: (x["peer"], x["port"] is None, x["port"] or -1, x["protocol"]))
    return out


def peer_to_np_peer(peer: str) -> Optional[dict]:
    info = parse_peer_node(peer)
    if info["kind"] != "pod":
        return None

    namespace = info["namespace"]
    name = info["name"]
    if not namespace or not name:
        return None

    return {
        "namespaceSelector": {
            "matchLabels": {
                "kubernetes.io/metadata.name": namespace
            }
        },
        "podSelector": {
            "matchLabels": {
                "app.kubernetes.io/name": name
            }
        }
    }


def ports_to_np_ports(observed_dependencies: List[dict]) -> List[dict]:
    ports = []
    seen = set()

    for dep in observed_dependencies:
        port = dep["port"]
        proto = dep["protocol"]
        key = (port, proto)
        if key in seen:
            continue
        seen.add(key)

        entry = {"protocol": proto}
        if port is not None:
            entry["port"] = port
        ports.append(entry)

    ports.sort(key=lambda x: (x.get("port") is None, x.get("port", -1), x.get("protocol", "")))
    return ports


def peers_to_np_peers(observed_dependencies: List[dict]) -> List[dict]:
    peers = []
    seen = set()

    for dep in observed_dependencies:
        peer_block = peer_to_np_peer(dep["peer"])
        if not peer_block:
            continue

        key = json.dumps(peer_block, sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        peers.append(peer_block)

    return peers


def build_tightened_rule_spec(rule: dict) -> dict:
    observed_deps = parse_observed_dependencies(rule)
    peers = peers_to_np_peers(observed_deps)
    ports = ports_to_np_ports(observed_deps)

    replacement_rule = {}
    direction = rule.get("direction")

    if direction == "Ingress":
        replacement_rule["from"] = peers
        if ports:
            replacement_rule["ports"] = ports
    elif direction == "Egress":
        replacement_rule["to"] = peers
        if ports:
            replacement_rule["ports"] = ports
    else:
        if ports:
            replacement_rule["ports"] = ports

    return {
        "rule_id": rule.get("rule_id"),
        "source_rule_key": rule.get("source_rule_key"),
        "source_rule_index": rule.get("source_rule_index"),
        "direction": direction,
        "observed_dependency_count": len(observed_deps),
        "peer_entries": peers,
        "port_entries": ports,
        "replacement_rule": replacement_rule,
        "unresolved_observed_peers": sorted(
            dep["peer"]
            for dep in observed_deps
            if peer_to_np_peer(dep["peer"]) is None
        ),
    }


def build_rule_level_tightening_recommendations(compare_obj: dict, agg_idx: Dict[str, dict]) -> List[dict]:
    recommendations: List[dict] = []

    for rule in compare_obj.get("rule_hits", []):
        rule_id = rule["rule_id"]
        direction = rule.get("direction")
        policy_namespace = rule.get("policy_namespace")
        policy_name = rule.get("policy_name")

        confidence = confidence_from_aggregate(rule_id, agg_idx, fallback="medium")
        severity = severity_from_rule(rule)

        unused = rule.get("unused", False)
        partially_over_permissive = rule.get("partially_over_permissive", False)
        has_unused_peers = bool(rule.get("unused_peers", []))
        has_unused_ports = bool(rule.get("unused_ports", []))

        if not unused and not partially_over_permissive and not has_unused_peers and not has_unused_ports:
            continue

        tightened_spec = build_tightened_rule_spec(rule)

        if unused:
            recommendations.append(
                build_recommendation(
                    rec_type="remove_unused_rule",
                    title=f"Remove unused {direction.lower() if direction else 'policy'} rule {rule_id}",
                    severity="medium" if rule.get("high_risk_broad_permission") else "low",
                    confidence=confidence,
                    action="remove_rule",
                    policy_namespace=policy_namespace,
                    policy_name=policy_name,
                    rule_id=rule_id,
                    direction=direction,
                    rationale=f"Rule {rule_id} had zero observed hits and appears unused in the current observation set.",
                    evidence={
                        "hit_count": rule.get("hit_count", 0),
                        "allowed_peers": rule.get("allowed_peers", []),
                        "observed_peers": rule.get("observed_peers", []),
                        "allowed_ports": rule.get("allowed_ports", []),
                        "observed_ports": rule.get("observed_ports", []),
                        "findings": rule.get("findings", []),
                    },
                    proposed_change={
                        "operation": "remove_rule",
                        "source_rule_key": rule.get("source_rule_key"),
                        "source_rule_index": rule.get("source_rule_index"),
                    },
                )
            )
            continue

        recommendations.append(
            build_recommendation(
                rec_type="tighten_existing_rule",
                title=f"Tighten {direction.lower() if direction else 'policy'} rule {rule_id} to observed usage",
                severity=severity,
                confidence=confidence,
                action="replace_rule_with_tightened_scope",
                policy_namespace=policy_namespace,
                policy_name=policy_name,
                rule_id=rule_id,
                direction=direction,
                rationale=f"Rule {rule_id} appears broader than necessary. A tighter replacement can be derived from observed dependency use.",
                evidence={
                    "hit_count": rule.get("hit_count", 0),
                    "allowed_peers": rule.get("allowed_peers", []),
                    "observed_peers": rule.get("observed_peers", []),
                    "unused_peers": rule.get("unused_peers", []),
                    "allowed_ports": rule.get("allowed_ports", []),
                    "observed_ports": rule.get("observed_ports", []),
                    "unused_ports": rule.get("unused_ports", []),
                    "observed_dependencies": rule.get("observed_dependencies", []),
                    "peer_usage_ratio": rule.get("peer_usage_ratio"),
                    "port_usage_ratio": rule.get("port_usage_ratio"),
                    "findings": rule.get("findings", []),
                },
                proposed_change={
                    "operation": "replace_rule",
                    "source_rule_key": rule.get("source_rule_key"),
                    "source_rule_index": rule.get("source_rule_index"),
                    "tightened_rule_spec": tightened_spec,
                },
            )
        )

    return recommendations


def policy_inventory_index(allowed_obj: dict) -> Dict[Tuple[str, str], dict]:
    idx = {}
    for p in allowed_obj.get("policy_inventory", []):
        idx[(p["policy_namespace"], p["policy_name"])] = p
    return idx


def conservative_replacement_rule(original_rule: dict, tightened_spec: dict, direction: str) -> dict:
    replacement = copy.deepcopy(original_rule)
    proposed = copy.deepcopy(tightened_spec.get("replacement_rule", {}))
    unresolved = tightened_spec.get("unresolved_observed_peers", [])

    if direction == "Ingress":
        if proposed.get("from"):
            replacement["from"] = proposed["from"]
        elif "from" in replacement and not unresolved:
            replacement.pop("from", None)

        if "ports" in proposed and proposed["ports"]:
            replacement["ports"] = proposed["ports"]
        elif "ports" in replacement and tightened_spec.get("port_entries") == []:
            replacement.pop("ports", None)

    elif direction == "Egress":
        if proposed.get("to"):
            replacement["to"] = proposed["to"]
        elif "to" in replacement and not unresolved:
            replacement.pop("to", None)

        if "ports" in proposed and proposed["ports"]:
            replacement["ports"] = proposed["ports"]
        elif "ports" in replacement and tightened_spec.get("port_entries") == []:
            replacement.pop("ports", None)

    return replacement


def render_tightened_policy_yaml(policy_obj: dict, rule_change_map: Dict[str, dict]) -> Optional[dict]:
    doc = copy.deepcopy(policy_obj["original_doc"])
    spec = doc.setdefault("spec", {})
    namespace = policy_obj["policy_namespace"]
    name = policy_obj["policy_name"]

    annotations = doc.setdefault("metadata", {}).setdefault("annotations", {})
    annotations["kube-policy-inspector/generated"] = "true"
    annotations["kube-policy-inspector/recommendation-type"] = "tightening"

    modified = False

    new_ingress = []
    for rule_info in policy_obj.get("ingress_rules", []):
        source_rule_key = rule_info["source_rule_key"]
        original_rule = copy.deepcopy(rule_info["raw_rule"])
        change = rule_change_map.get(source_rule_key)

        if not change:
            new_ingress.append(original_rule)
            continue

        op = change["operation"]
        if op == "remove_rule":
            modified = True
            continue

        if op == "replace_rule":
            tightened_spec = change["tightened_rule_spec"]
            replacement = conservative_replacement_rule(original_rule, tightened_spec, "Ingress")
            new_ingress.append(replacement)
            modified = True
            continue

        new_ingress.append(original_rule)

    if "ingress" in spec or new_ingress:
        spec["ingress"] = new_ingress

    new_egress = []
    for rule_info in policy_obj.get("egress_rules", []):
        source_rule_key = rule_info["source_rule_key"]
        original_rule = copy.deepcopy(rule_info["raw_rule"])
        change = rule_change_map.get(source_rule_key)

        if not change:
            new_egress.append(original_rule)
            continue

        op = change["operation"]
        if op == "remove_rule":
            modified = True
            continue

        if op == "replace_rule":
            tightened_spec = change["tightened_rule_spec"]
            replacement = conservative_replacement_rule(original_rule, tightened_spec, "Egress")
            new_egress.append(replacement)
            modified = True
            continue

        new_egress.append(original_rule)

    if "egress" in spec or new_egress:
        spec["egress"] = new_egress

    if not modified:
        return None

    if len(spec.get("ingress", [])) == 0 and len(spec.get("egress", [])) == 0:
        return None

    doc["metadata"]["name"] = f"{name}-kpi-tightened"
    doc["metadata"]["namespace"] = namespace

    labels = doc["metadata"].setdefault("labels", {})
    labels["app.kubernetes.io/managed-by"] = "kube-policy-inspector"

    return doc


def build_tightened_policy_documents(allowed_obj: dict, rule_recommendations: List[dict]) -> Tuple[List[dict], List[dict]]:
    pol_idx = policy_inventory_index(allowed_obj)

    changes_by_policy: Dict[Tuple[str, str], Dict[str, dict]] = defaultdict(dict)
    for rec in rule_recommendations:
        ns = rec.get("policy_namespace")
        name = rec.get("policy_name")
        if not ns or not name:
            continue

        change = rec.get("proposed_change", {})
        source_rule_key = change.get("source_rule_key")
        if not source_rule_key:
            continue

        changes_by_policy[(ns, name)][source_rule_key] = change

    tightened_docs = []
    bundle_recommendations = []

    for policy_key, rule_change_map in changes_by_policy.items():
        policy_obj = pol_idx.get(policy_key)
        if not policy_obj:
            continue

        doc = render_tightened_policy_yaml(policy_obj, rule_change_map)
        if doc is None:
            continue

        yaml_preview = yaml.safe_dump(doc, sort_keys=False)
        ns, name = policy_key

        tightened_docs.append(doc)
        bundle_recommendations.append(
            build_recommendation(
                rec_type="tightened_policy_yaml",
                title=f"Generate tightened GitOps-ready YAML for policy {ns}/{name}",
                severity="medium",
                confidence="medium",
                action="render_tightened_policy_yaml",
                policy_namespace=ns,
                policy_name=name,
                rationale=f"A rewritten tightened policy manifest was generated for {ns}/{name} based on rule-level recommendations.",
                evidence={"rules_changed": sorted(rule_change_map.keys())},
                proposed_change={
                    "generated_policy_name": doc["metadata"]["name"],
                    "generated_policy_namespace": doc["metadata"]["namespace"],
                },
                yaml_preview=yaml_preview,
            )
        )

    return tightened_docs, bundle_recommendations


def group_unmatched_observed_edges(unmatched_edges: List[dict]) -> Dict[Tuple[str, str, Optional[int], str], List[dict]]:
    grouped: Dict[Tuple[str, str, Optional[int], str], List[dict]] = defaultdict(list)

    for e in unmatched_edges:
        src = e.get("src")
        dst = e.get("dst")
        proto = str(e.get("protocol", "ANY")).upper()
        port = e.get("dst_port", e.get("port"))
        grouped[(src, dst, port, proto)].append(e)

    return grouped


def build_missing_allow_doc(src_peer: str, dst_peer: str, port: Optional[int], proto: str, recommendation_name: str, policy_namespace: str) -> Optional[dict]:
    src_info = parse_peer_node(src_peer)
    dst_info = parse_peer_node(dst_peer)

    if dst_info["kind"] != "pod":
        return None

    if src_info["kind"] != "pod":
        from_clause = [{"namespaceSelector": {}, "podSelector": {}}]
    else:
        from_clause = [{
            "namespaceSelector": {
                "matchLabels": {
                    "kubernetes.io/metadata.name": src_info["namespace"]
                }
            },
            "podSelector": {
                "matchLabels": {
                    "app.kubernetes.io/name": src_info["name"]
                }
            }
        }]

    ingress_rule = {"from": from_clause}
    if port is not None:
        ingress_rule["ports"] = [{"protocol": proto, "port": port}]

    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": recommendation_name,
            "namespace": policy_namespace,
            "labels": {
                "app.kubernetes.io/managed-by": "kube-policy-inspector"
            },
            "annotations": {
                "kube-policy-inspector/generated": "true",
                "kube-policy-inspector/recommendation-type": "missing-allow",
            },
        },
        "spec": {
            "podSelector": {
                "matchLabels": {
                    "app.kubernetes.io/name": dst_info["name"]
                }
            },
            "policyTypes": ["Ingress"],
            "ingress": [ingress_rule],
        },
    }


def build_missing_allow_recommendations(compare_obj: dict, min_unmatched_edge_count: int) -> Tuple[List[dict], List[dict]]:
    recommendations: List[dict] = []
    docs: List[dict] = []

    grouped = group_unmatched_observed_edges(compare_obj.get("unmatched_observed", []))

    for (src, dst, port, proto), edges in grouped.items():
        if len(edges) < min_unmatched_edge_count:
            continue

        dst_info = parse_peer_node(dst)
        if dst_info["kind"] != "pod":
            continue

        policy_namespace = dst_info["namespace"] or "default"
        rec_name = f"allow-{stable_id([src, dst, port, proto])}"

        doc = build_missing_allow_doc(src_peer=src, dst_peer=dst, port=port, proto=proto, recommendation_name=rec_name, policy_namespace=policy_namespace)
        if doc is None:
            continue

        yaml_preview = yaml.safe_dump(doc, sort_keys=False)

        recommendations.append(
            build_recommendation(
                rec_type="missing_allow_for_observed_dependency",
                title="Add allow rule for newly observed or currently blocked dependency",
                severity="high",
                confidence="medium",
                action="create_networkpolicy_allow",
                policy_namespace=policy_namespace,
                policy_name=None,
                rule_id=None,
                direction="Ingress",
                rationale=f"Observed traffic from {src} to {dst} on {port}/{proto} did not match any allowed policy edge. If this dependency is legitimate, add an explicit allow policy.",
                evidence={
                    "unmatched_observed_count": len(edges),
                    "src": src,
                    "dst": dst,
                    "port": port,
                    "protocol": proto,
                    "sample_edges": [edge_to_string(e) for e in edges[:5]],
                },
                proposed_change={
                    "operation": "create_networkpolicy_allow",
                    "src": src,
                    "dst": dst,
                    "port": port,
                    "protocol": proto,
                    "generated_policy_name": rec_name,
                    "generated_policy_namespace": policy_namespace,
                },
                yaml_preview=yaml_preview,
            )
        )
        docs.append(doc)

    return recommendations, docs


def sort_recommendations(recommendations: List[dict]) -> List[dict]:
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    conf_rank = {"high": 0, "medium": 1, "low": 2}

    return sorted(
        recommendations,
        key=lambda r: (
            sev_rank.get(r.get("severity", "medium"), 99),
            conf_rank.get(r.get("confidence", "medium"), 99),
            r.get("type", ""),
            r.get("policy_namespace") or "",
            r.get("policy_name") or "",
            r.get("rule_id") or "",
            r.get("recommendation_id"),
        ),
    )


def build_summary(recommendations: List[dict], yaml_docs_count: int) -> dict:
    summary = {
        "recommendations_total": len(recommendations),
        "high_severity_total": 0,
        "medium_severity_total": 0,
        "low_severity_total": 0,
        "remove_unused_rule_total": 0,
        "tighten_existing_rule_total": 0,
        "tightened_policy_yaml_total": 0,
        "missing_allow_total": 0,
        "yaml_documents_total": yaml_docs_count,
    }

    for r in recommendations:
        sev = r.get("severity")
        if sev == "high":
            summary["high_severity_total"] += 1
        elif sev == "medium":
            summary["medium_severity_total"] += 1
        elif sev == "low":
            summary["low_severity_total"] += 1

        rec_type = r.get("type")
        if rec_type == "remove_unused_rule":
            summary["remove_unused_rule_total"] += 1
        elif rec_type == "tighten_existing_rule":
            summary["tighten_existing_rule_total"] += 1
        elif rec_type == "tightened_policy_yaml":
            summary["tightened_policy_yaml_total"] += 1
        elif rec_type == "missing_allow_for_observed_dependency":
            summary["missing_allow_total"] += 1

    return summary


def write_yaml_bundle(path: str, docs: List[dict]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        if not docs:
            f.write("# No generated YAML recommendations\n")
            return

        yaml.safe_dump_all(docs, f, sort_keys=False)


def main():
    parser = argparse.ArgumentParser(description="Generate KPI recommendation bundle and GitOps-ready YAML")
    parser.add_argument("--compare", required=True, help="Path to compare_graphs JSON output")
    parser.add_argument("--allowed", required=True, help="Path to build_policy_graph JSON output")
    parser.add_argument("--aggregate", help="Optional path to aggregate_windows JSON output")
    parser.add_argument("--output-json", default="recommendations.json")
    parser.add_argument("--output-yaml", default="recommended-policies.yaml")
    parser.add_argument("--min-unmatched-edge-count", type=int, default=1)
    args = parser.parse_args()

    compare_obj = load_json(args.compare)
    allowed_obj = load_json(args.allowed)
    aggregate_obj = load_json(args.aggregate) if args.aggregate else None
    agg_idx = aggregated_rule_index(aggregate_obj)

    rule_tightening_recs = build_rule_level_tightening_recommendations(compare_obj, agg_idx)
    tightened_policy_docs, tightened_policy_yaml_recs = build_tightened_policy_documents(allowed_obj, rule_tightening_recs)
    missing_allow_recs, missing_allow_docs = build_missing_allow_recommendations(compare_obj, min_unmatched_edge_count=args.min_unmatched_edge_count)

    yaml_docs: List[dict] = []
    yaml_docs.extend(tightened_policy_docs)
    yaml_docs.extend(missing_allow_docs)

    recommendations: List[dict] = []
    recommendations.extend(rule_tightening_recs)
    recommendations.extend(tightened_policy_yaml_recs)
    recommendations.extend(missing_allow_recs)
    recommendations = sort_recommendations(recommendations)

    out = {
        "schema_version": "kpi_recommendation_bundle.v3",
        "summary": build_summary(recommendations, len(yaml_docs)),
        "inputs": {
            "compare_graphs_used": args.compare,
            "allowed_graph_used": args.allowed,
            "aggregate_windows_used": args.aggregate,
        },
        "recommendations": recommendations,
    }

    with open(args.output_json, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

    write_yaml_bundle(args.output_yaml, yaml_docs)

    print(f"Recommendations total:         {out['summary']['recommendations_total']}")
    print(f"High severity total:           {out['summary']['high_severity_total']}")
    print(f"Medium severity total:         {out['summary']['medium_severity_total']}")
    print(f"Low severity total:            {out['summary']['low_severity_total']}")
    print(f"Remove unused rule total:      {out['summary']['remove_unused_rule_total']}")
    print(f"Tighten existing rule total:   {out['summary']['tighten_existing_rule_total']}")
    print(f"Tightened policy YAML total:   {out['summary']['tightened_policy_yaml_total']}")
    print(f"Missing allow total:           {out['summary']['missing_allow_total']}")
    print(f"YAML documents total:          {out['summary']['yaml_documents_total']}")
    print(f"\nWrote recommendation bundle to {args.output_json}")
    print(f"Wrote YAML bundle to           {args.output_yaml}")


if __name__ == "__main__":
    main()

