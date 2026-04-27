#!/usr/bin/env python3

import argparse
import json
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple


def load_hit_count_files(input_dir: Path) -> List[dict]:
    files = sorted(input_dir.glob("*.json"))
    windows = []

    for path in files:
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)

        windows.append({
            "window_name": path.stem,
            "file_name": path.name,
            "path": str(path),
            "data": obj,
        })

    return windows


def max_consecutive_true(values: List[bool]) -> int:
    best = 0
    current = 0
    for v in values:
        if v:
            current += 1
            if current > best:
                best = current
        else:
            current = 0
    return best


def trailing_consecutive_true(values: List[bool]) -> int:
    count = 0
    for v in reversed(values):
        if v:
            count += 1
        else:
            break
    return count


def safe_ratio(num: int, den: int):
    if den == 0:
        return None
    return num / den


def jaccard_similarity(left: Set[str], right: Set[str]) -> Optional[float]:
    if not left and not right:
        return 1.0
    union = left | right
    if not union:
        return None
    return len(left & right) / len(union)


def classify_confidence(rule: dict) -> Tuple[str, List[str]]:
    reasons: List[str] = []
    confidence = "medium"

    allowed_edges = rule.get("allowed_edges_union", [])
    status = rule.get("status")
    total_hit_count = rule.get("total_hit_count", 0)

    allowed_text = " ".join(allowed_edges).lower()

    has_dns = ":53/" in allowed_text
    has_kube_system = "pod:kube-system/" in allowed_text
    has_6443 = ":6443/" in allowed_text
    has_8080 = ":8080/" in allowed_text

    if has_dns:
        reasons.append("rule includes port 53 traffic, which may be under-observed if DNS is filtered")
    if has_6443:
        reasons.append("rule includes port 6443 traffic, which may be affected by current policy-parsing limitations around ipBlock-based intent")
    if has_kube_system:
        reasons.append("rule expands into kube-system destinations, which can lower confidence because infra traffic may be noisy or environment-dependent")

    if status == "dead_candidate":
        if has_dns or has_6443 or has_kube_system:
            confidence = "low"
        elif has_8080:
            confidence = "high"
            reasons.append("rule targets application traffic and was never observed across all windows")
        else:
            confidence = "medium"
    elif status == "previously_used_now_unused":
        confidence = "medium"
        reasons.append("rule was observed previously but is unused in the latest windows")
    elif status == "intermittently_used":
        confidence = "medium"
        reasons.append("rule was used in some windows but not others")
    elif status == "consistently_used":
        confidence = "high"
        reasons.append("rule was observed in every window")
    else:
        confidence = "medium"

    peer_usage_ratio = rule.get("peer_usage_ratio_union")
    if peer_usage_ratio is not None and peer_usage_ratio < 0.5:
        reasons.append("observed peer usage ratio is low relative to allowed peer scope")

    port_usage_ratio = rule.get("port_usage_ratio_union")
    if port_usage_ratio is not None and port_usage_ratio < 0.5:
        reasons.append("observed port usage ratio is low relative to allowed port scope")

    if rule.get("high_risk_broad_permission"):
        reasons.append("rule was flagged as a high-risk broad permission across observation windows")

    if total_hit_count == 0 and not reasons:
        reasons.append("rule had zero hits across the observation set")

    return confidence, sorted(set(reasons))


def build_explanation(rule: dict) -> str:
    status = rule["status"]
    rid = rule["rule_id"]
    direction = rule.get("direction") or "Unknown"
    hits = rule["total_hit_count"]
    total = rule["windows_total"]
    with_hits = rule["windows_with_hits"]
    without_hits = rule["windows_without_hits"]
    trailing_unused = rule["trailing_consecutive_unused_windows"]
    confidence = rule["confidence"]

    unused_peers_count = len(rule.get("unused_peers_union", []))
    unused_ports_count = len(rule.get("unused_ports_union", []))
    peer_usage_ratio = rule.get("peer_usage_ratio_union")
    port_usage_ratio = rule.get("port_usage_ratio_union")
    high_risk = rule.get("high_risk_broad_permission", False)
    high_risk_windows = rule.get("windows_with_high_risk_broad_permission", 0)

    if status == "dead_candidate":
        base = (
            f"{rid} is a dead rule candidate ({direction}) because it had zero hits "
            f"across all {total} observation windows."
        )
        if high_risk:
            base += (
                f" It was also flagged as a high-risk broad permission in "
                f"{high_risk_windows} window(s)."
            )
        base += f" Confidence is {confidence}."
        return base

    if status == "previously_used_now_unused":
        base = (
            f"{rid} was used in {with_hits} of {total} windows but is currently unused, "
            f"with {trailing_unused} trailing unused windows."
        )
        if high_risk:
            base += (
                f" It was also flagged as a high-risk broad permission in "
                f"{high_risk_windows} window(s)."
            )
        base += f" Confidence is {confidence}."
        return base

    if status == "intermittently_used":
        base = (
            f"{rid} was used intermittently across the observation set "
            f"({with_hits} windows with hits, {without_hits} without hits, {hits} total hits)."
        )
        if unused_peers_count or unused_ports_count:
            base += (
                f" It also shows partial over-permissiveness "
                f"({unused_peers_count} unused peers, {unused_ports_count} unused ports"
            )
            if peer_usage_ratio is not None:
                base += f", peer usage ratio={peer_usage_ratio:.2f}"
            if port_usage_ratio is not None:
                base += f", port usage ratio={port_usage_ratio:.2f}"
            base += ")."
        if high_risk:
            base += (
                f" It was flagged as a high-risk broad permission in "
                f"{high_risk_windows} window(s)."
            )
        base += f" Confidence is {confidence}."
        return base

    if status == "consistently_used":
        base = (
            f"{rid} was observed in all {total} windows and appears consistently used."
        )
        if unused_peers_count or unused_ports_count:
            base += (
                f" Even so, it appears broader than necessary "
                f"({unused_peers_count} unused peers, {unused_ports_count} unused ports"
            )
            if peer_usage_ratio is not None:
                base += f", peer usage ratio={peer_usage_ratio:.2f}"
            if port_usage_ratio is not None:
                base += f", port usage ratio={port_usage_ratio:.2f}"
            base += ")."
        if high_risk:
            base += (
                f" It was flagged as a high-risk broad permission in "
                f"{high_risk_windows} window(s)."
            )
        base += f" Confidence is {confidence}."
        return base

    return f"{rid} has status {status}. Confidence is {confidence}."


def build_drift_explanation(rule: dict) -> str:
    rid = rule["rule_id"]
    if not rule.get("drift_detected"):
        return f"{rid} shows no drift according to the current formal criteria."

    parts: List[str] = []

    if rule.get("rule_became_active_latest"):
        parts.append("the rule became active in the latest window after being inactive previously")

    if rule.get("rule_became_inactive_latest"):
        parts.append("the rule became inactive in the latest window after prior activity")

    if rule.get("new_dependency_drift"):
        parts.append(
            f"{len(rule.get('new_dependencies_latest', []))} new dependency/dependencies appeared in the latest window"
        )

    if rule.get("missing_dependency_drift"):
        parts.append(
            f"{len(rule.get('persistently_missing_dependencies_latest', []))} previously observed dependency/dependencies are now missing for the configured trailing threshold"
        )

    similarity = rule.get("latest_dependency_jaccard_vs_previous_union")
    if rule.get("dependency_shape_drift") and similarity is not None:
        parts.append(f"the latest dependency set changed materially (Jaccard={similarity:.2f})")

    explanation = f"{rid} is classified as {rule['drift_classification']} drift because " + "; ".join(parts) + "."

    if rule.get("drift_severity"):
        explanation += f" Severity is {rule['drift_severity']}."

    return explanation


def build_dependency_presence_timeline(
    ordered_window_names: List[str],
    dependency_sets_by_window: Dict[str, Set[str]],
) -> Dict[str, List[bool]]:
    all_dependencies: Set[str] = set()
    for dep_set in dependency_sets_by_window.values():
        all_dependencies.update(dep_set)

    timeline: Dict[str, List[bool]] = {}
    for dep in sorted(all_dependencies):
        timeline[dep] = [dep in dependency_sets_by_window.get(window_name, set()) for window_name in ordered_window_names]
    return timeline


def trailing_missing_after_last_seen(presence: List[bool]) -> int:
    if not presence:
        return 0

    if presence[-1]:
        return 0

    try:
        last_seen_index = max(i for i, value in enumerate(presence) if value)
    except ValueError:
        return 0

    return len(presence) - 1 - last_seen_index


def classify_rule_drift(
    rule: dict,
    ordered_window_names: List[str],
    min_new_dependencies: int,
    min_missing_dependency_windows: int,
    drift_jaccard_threshold: float,
) -> dict:
    dependency_sets_by_window = {
        window_name: set(rule["observed_dependencies_by_window"].get(window_name, []))
        for window_name in ordered_window_names
    }

    if not ordered_window_names:
        return {
            "baseline_window_names": [],
            "latest_window_name": None,
            "previous_window_names": [],
            "new_dependencies_latest": [],
            "missing_dependencies_latest": [],
            "persistently_missing_dependencies_latest": [],
            "latest_dependency_jaccard_vs_previous_union": None,
            "new_dependency_drift": False,
            "missing_dependency_drift": False,
            "dependency_shape_drift": False,
            "rule_became_active_latest": False,
            "rule_became_inactive_latest": False,
            "drift_findings": [],
            "drift_detected": False,
            "drift_classification": "none",
            "drift_severity": "none",
            "dependency_presence_timeline": {},
            "drift_explanation": f"{rule['rule_id']} shows no drift because there are no windows to compare.",
        }

    latest_window_name = ordered_window_names[-1]
    previous_window_names = ordered_window_names[:-1]

    latest_deps = dependency_sets_by_window.get(latest_window_name, set())
    previous_union: Set[str] = set()
    for window_name in previous_window_names:
        previous_union.update(dependency_sets_by_window.get(window_name, set()))

    new_dependencies_latest = sorted(latest_deps - previous_union)
    missing_dependencies_latest = sorted(previous_union - latest_deps)

    presence_timeline = build_dependency_presence_timeline(ordered_window_names, dependency_sets_by_window)

    persistently_missing_dependencies_latest: List[str] = []
    for dep, presence in presence_timeline.items():
        if dep in latest_deps:
            continue
        missing_run = trailing_missing_after_last_seen(presence)
        if missing_run >= min_missing_dependency_windows:
            persistently_missing_dependencies_latest.append(dep)

    latest_similarity = jaccard_similarity(latest_deps, previous_union)

    latest_hit_count = rule["window_hit_counts"].get(latest_window_name, 0)
    previous_any_activity = any(rule["window_hit_counts"].get(w, 0) > 0 for w in previous_window_names)
    previous_all_inactive = all(rule["window_hit_counts"].get(w, 0) == 0 for w in previous_window_names) if previous_window_names else True

    rule_became_active_latest = latest_hit_count > 0 and previous_all_inactive and len(previous_window_names) > 0
    rule_became_inactive_latest = latest_hit_count == 0 and previous_any_activity

    new_dependency_drift = len(new_dependencies_latest) >= min_new_dependencies
    missing_dependency_drift = len(persistently_missing_dependencies_latest) > 0
    dependency_shape_drift = (
        latest_similarity is not None
        and latest_similarity < drift_jaccard_threshold
        and bool(previous_window_names)
        and (bool(previous_union) or bool(latest_deps))
    )

    drift_findings: List[str] = []
    if rule_became_active_latest:
        drift_findings.append("rule_became_active_latest")
    if rule_became_inactive_latest:
        drift_findings.append("rule_became_inactive_latest")
    if new_dependency_drift:
        drift_findings.append("new_dependency_drift")
    if missing_dependency_drift:
        drift_findings.append("missing_dependency_drift")
    if dependency_shape_drift:
        drift_findings.append("dependency_shape_drift")

    drift_detected = len(drift_findings) > 0

    high_risk = rule.get("high_risk_broad_permission", False)
    broad_scope = rule.get("broad_scope_candidate", False)

    if not drift_detected:
        drift_classification = "none"
        drift_severity = "none"
    elif new_dependency_drift and (high_risk or broad_scope):
        drift_classification = "security_relevant"
        drift_severity = "high"
    elif dependency_shape_drift and high_risk:
        drift_classification = "security_relevant"
        drift_severity = "high"
    elif new_dependency_drift or dependency_shape_drift:
        drift_classification = "review_required"
        drift_severity = "medium"
    elif rule_became_active_latest and (high_risk or broad_scope):
        drift_classification = "review_required"
        drift_severity = "medium"
    elif missing_dependency_drift or rule_became_inactive_latest:
        drift_classification = "likely_benign_or_operational"
        drift_severity = "low"
    else:
        drift_classification = "review_required"
        drift_severity = "low"

    result = {
        "baseline_window_names": ordered_window_names,
        "latest_window_name": latest_window_name,
        "previous_window_names": previous_window_names,
        "new_dependencies_latest": new_dependencies_latest,
        "missing_dependencies_latest": missing_dependencies_latest,
        "persistently_missing_dependencies_latest": persistently_missing_dependencies_latest,
        "latest_dependency_jaccard_vs_previous_union": latest_similarity,
        "new_dependency_drift": new_dependency_drift,
        "missing_dependency_drift": missing_dependency_drift,
        "dependency_shape_drift": dependency_shape_drift,
        "rule_became_active_latest": rule_became_active_latest,
        "rule_became_inactive_latest": rule_became_inactive_latest,
        "drift_findings": drift_findings,
        "drift_detected": drift_detected,
        "drift_classification": drift_classification,
        "drift_severity": drift_severity,
        "dependency_presence_timeline": {
            dep: [ordered_window_names[i] for i, present in enumerate(presence) if present]
            for dep, presence in presence_timeline.items()
        },
    }
    result["drift_explanation"] = build_drift_explanation({**rule, **result})
    return result


def aggregate_rules(
    windows: List[dict],
    min_dead_trailing_windows: int,
    min_broad_scope_windows: int,
    min_high_risk_windows: int,
    min_new_dependencies: int,
    min_missing_dependency_windows: int,
    drift_jaccard_threshold: float,
) -> Dict[str, dict]:
    
    aggregated: Dict[str, dict] = {}
    ordered_window_names = [w["window_name"] for w in windows]

    for window in windows:
        window_name = window["window_name"]
        data = window["data"]

        rule_hits = data.get("rule_hits", [])

        for rule in rule_hits:
            rule_id = rule["rule_id"]

            if rule_id not in aggregated:
                aggregated[rule_id] = {
                    "rule_id": rule_id,
                    "direction": rule.get("direction"),
                    "policy_name": rule.get("policy_name"),
                    "policy_namespace": rule.get("policy_namespace"),
                    "policy_uid": rule.get("policy_uid"),
                    "policy_kind": rule.get("policy_kind"),
                    "windows_total": 0,
                    "windows_with_hits": 0,
                    "windows_without_hits": 0,
                    "total_hit_count": 0,
                    "window_hit_counts": {},
                    "used_windows": [],
                    "unused_windows": [],
                    "allowed_edges_union": set(),
                    "matched_edges_union": set(),
                    "unused_allowed_edges_union": set(),
                    "allowed_peers_union": set(),
                    "observed_peers_union": set(),
                    "unused_peers_union": set(),
                    "allowed_ports_union": set(),
                    "observed_ports_union": set(),
                    "unused_ports_union": set(),
                    "allowed_dependencies_union": set(),
                    "observed_dependencies_union": set(),
                    "unused_dependencies_union": set(),
                    "observed_dependencies_by_window": {},
                    "findings_union": set(),
                    "high_risk_broad_reasons_union": set(),
                    "windows_with_partial_over_permissive": 0,
                    "windows_with_broad_scope_candidate": 0,
                    "windows_with_high_risk_broad_permission": 0,
                    "partial_over_permissive_windows": [],
                    "broad_scope_candidate_windows": [],
                    "high_risk_broad_permission_windows": [],
                    "peer_scope_type": rule.get("peer_scope_type"),
                    "port_scope_type": rule.get("port_scope_type"),
                    "is_broad_peer_scope": rule.get("is_broad_peer_scope", False),
                    "is_broad_port_scope": rule.get("is_broad_port_scope", False),
                    "peer_broad_reasons": list(rule.get("peer_broad_reasons", [])),
                    "port_broad_reasons": list(rule.get("port_broad_reasons", [])),
                }

            agg = aggregated[rule_id]
            hit_count = int(rule.get("hit_count", 0))

            agg["windows_total"] += 1
            agg["total_hit_count"] += hit_count
            agg["window_hit_counts"][window_name] = hit_count

            if hit_count > 0:
                agg["windows_with_hits"] += 1
                agg["used_windows"].append(window_name)
            else:
                agg["windows_without_hits"] += 1
                agg["unused_windows"].append(window_name)

            window_observed_dependencies = set(rule.get("observed_dependencies", []))
            agg["observed_dependencies_by_window"][window_name] = sorted(window_observed_dependencies)

            for edge in rule.get("allowed_edges", []):
                agg["allowed_edges_union"].add(edge)

            for edge in rule.get("matched_edges", []):
                agg["matched_edges_union"].add(edge)

            for edge in rule.get("unused_allowed_edges", []):
                agg["unused_allowed_edges_union"].add(edge)

            for peer in rule.get("allowed_peers", []):
                agg["allowed_peers_union"].add(peer)

            for peer in rule.get("observed_peers", []):
                agg["observed_peers_union"].add(peer)

            for peer in rule.get("unused_peers", []):
                agg["unused_peers_union"].add(peer)

            for port in rule.get("allowed_ports", []):
                agg["allowed_ports_union"].add(port)

            for port in rule.get("observed_ports", []):
                agg["observed_ports_union"].add(port)

            for port in rule.get("unused_ports", []):
                agg["unused_ports_union"].add(port)

            for dep in rule.get("allowed_dependencies", []):
                agg["allowed_dependencies_union"].add(dep)

            for dep in rule.get("observed_dependencies", []):
                agg["observed_dependencies_union"].add(dep)

            for dep in rule.get("unused_dependencies", []):
                agg["unused_dependencies_union"].add(dep)

            for finding in rule.get("findings", []):
                agg["findings_union"].add(finding)

            for reason in rule.get("high_risk_broad_reasons", []):
                agg["high_risk_broad_reasons_union"].add(reason)

            if rule.get("partially_over_permissive"):
                agg["windows_with_partial_over_permissive"] += 1
                agg["partial_over_permissive_windows"].append(window_name)

            if rule.get("broad_scope_candidate"):
                agg["windows_with_broad_scope_candidate"] += 1
                agg["broad_scope_candidate_windows"].append(window_name)

            if rule.get("high_risk_broad_permission"):
                agg["windows_with_high_risk_broad_permission"] += 1
                agg["high_risk_broad_permission_windows"].append(window_name)

    for _, agg in aggregated.items():
        unused_pattern: List[bool] = []
        timeline_parts: List[str] = []

        for window_name in ordered_window_names:
            hit_count = agg["window_hit_counts"].get(window_name, 0)
            unused = hit_count == 0
            unused_pattern.append(unused)
            timeline_parts.append(f"{window_name}:{hit_count}")
            agg["observed_dependencies_by_window"].setdefault(window_name, [])

        agg["currently_unused"] = (
            agg["window_hit_counts"].get(ordered_window_names[-1], 0) == 0
            if ordered_window_names
            else False
        )
        agg["max_consecutive_unused_windows"] = max_consecutive_true(unused_pattern)
        agg["trailing_consecutive_unused_windows"] = trailing_consecutive_true(unused_pattern)
        agg["timeline"] = " | ".join(timeline_parts)
        agg["unused_pattern"] = unused_pattern

        agg["dead_rule_candidate"] = agg["windows_with_hits"] == 0
        agg["dead_rule_candidate_by_trailing_threshold"] = (
            agg["trailing_consecutive_unused_windows"] >= min_dead_trailing_windows
        )

        if agg["windows_with_hits"] == 0:
            agg["status"] = "dead_candidate"
        elif agg["currently_unused"]:
            agg["status"] = "previously_used_now_unused"
        elif agg["windows_without_hits"] > 0:
            agg["status"] = "intermittently_used"
        else:
            agg["status"] = "consistently_used"

        agg["allowed_edges_union"] = sorted(agg["allowed_edges_union"])
        agg["matched_edges_union"] = sorted(agg["matched_edges_union"])
        agg["unused_allowed_edges_union"] = sorted(agg["unused_allowed_edges_union"])
        agg["allowed_peers_union"] = sorted(agg["allowed_peers_union"])
        agg["observed_peers_union"] = sorted(agg["observed_peers_union"])
        agg["unused_peers_union"] = sorted(agg["unused_peers_union"])
        agg["allowed_ports_union"] = sorted(agg["allowed_ports_union"])
        agg["observed_ports_union"] = sorted(agg["observed_ports_union"])
        agg["unused_ports_union"] = sorted(agg["unused_ports_union"])
        agg["allowed_dependencies_union"] = sorted(agg["allowed_dependencies_union"])
        agg["observed_dependencies_union"] = sorted(agg["observed_dependencies_union"])
        agg["unused_dependencies_union"] = sorted(agg["unused_dependencies_union"])
        agg["findings_union"] = sorted(agg["findings_union"])
        agg["high_risk_broad_reasons_union"] = sorted(agg["high_risk_broad_reasons_union"])

        agg["allowed_peer_count_union"] = len(agg["allowed_peers_union"])
        agg["observed_peer_count_union"] = len(agg["observed_peers_union"])
        agg["allowed_port_count_union"] = len(agg["allowed_ports_union"])
        agg["observed_port_count_union"] = len(agg["observed_ports_union"])
        agg["allowed_dependency_count_union"] = len(agg["allowed_dependencies_union"])
        agg["observed_dependency_count_union"] = len(agg["observed_dependencies_union"])

        agg["peer_usage_ratio_union"] = safe_ratio(
            agg["observed_peer_count_union"],
            agg["allowed_peer_count_union"],
        )
        agg["port_usage_ratio_union"] = safe_ratio(
            agg["observed_port_count_union"],
            agg["allowed_port_count_union"],
        )
        agg["dependency_usage_ratio_union"] = safe_ratio(
            agg["observed_dependency_count_union"],
            agg["allowed_dependency_count_union"],
        )

        agg["partially_over_permissive"] = agg["windows_with_partial_over_permissive"] > 0
        agg["broad_scope_candidate"] = (
            agg["windows_with_broad_scope_candidate"] >= min_broad_scope_windows
        )
        agg["high_risk_broad_permission"] = (
            agg["windows_with_high_risk_broad_permission"] >= min_high_risk_windows
        )

        confidence, confidence_reasons = classify_confidence(agg)
        agg["confidence"] = confidence
        agg["confidence_reasons"] = confidence_reasons
        agg["explanation"] = build_explanation(agg)

        drift = classify_rule_drift(
            agg,
            ordered_window_names=ordered_window_names,
            min_new_dependencies=min_new_dependencies,
            min_missing_dependency_windows=min_missing_dependency_windows,
            drift_jaccard_threshold=drift_jaccard_threshold,
        )
        agg.update(drift)

    return aggregated


def aggregate_global_drift(
    windows: List[dict],
    min_new_dependencies: int,
    min_missing_dependency_windows: int,
    drift_jaccard_threshold: float,
    min_unexpected_dependencies: int,
) -> dict:
    ordered_window_names = [w["window_name"] for w in windows]
    observed_by_window: Dict[str, Set[str]] = {}
    unmatched_by_window: Dict[str, Set[str]] = {}

    for window in windows:
        window_name = window["window_name"]
        data = window["data"]
        observed_by_window[window_name] = set(data.get("observed_dependency_records", []))
        unmatched_by_window[window_name] = set(data.get("unmatched_observed_dependency_records", []))

    if not ordered_window_names:
        return {
            "windows_total": 0,
            "baseline_window_names": [],
            "latest_window_name": None,
            "new_observed_dependencies_latest": [],
            "missing_observed_dependencies_latest": [],
            "persistently_missing_observed_dependencies_latest": [],
            "new_unexpected_dependencies_latest": [],
            "latest_observed_dependency_jaccard_vs_previous_union": None,
            "observed_dependency_drift_detected": False,
            "unexpected_dependency_drift_detected": False,
            "global_drift_detected": False,
            "global_drift_classification": "none",
            "global_drift_explanation": "No windows were available for global drift analysis.",
            "observed_dependencies_by_window": {},
            "unmatched_dependencies_by_window": {},
        }

    latest_window_name = ordered_window_names[-1]
    previous_window_names = ordered_window_names[:-1]

    latest_observed = observed_by_window.get(latest_window_name, set())
    latest_unmatched = unmatched_by_window.get(latest_window_name, set())

    previous_observed_union: Set[str] = set()
    previous_unmatched_union: Set[str] = set()
    for name in previous_window_names:
        previous_observed_union.update(observed_by_window.get(name, set()))
        previous_unmatched_union.update(unmatched_by_window.get(name, set()))

    new_observed_dependencies_latest = sorted(latest_observed - previous_observed_union)
    missing_observed_dependencies_latest = sorted(previous_observed_union - latest_observed)
    new_unexpected_dependencies_latest = sorted(latest_unmatched - previous_unmatched_union)

    presence_timeline = build_dependency_presence_timeline(ordered_window_names, observed_by_window)
    persistently_missing_observed_dependencies_latest: List[str] = []
    for dep, presence in presence_timeline.items():
        if dep in latest_observed:
            continue
        missing_run = trailing_missing_after_last_seen(presence)
        if missing_run >= min_missing_dependency_windows:
            persistently_missing_observed_dependencies_latest.append(dep)

    latest_similarity = jaccard_similarity(latest_observed, previous_observed_union)

    observed_dependency_drift_detected = (
        len(new_observed_dependencies_latest) >= min_new_dependencies
        or len(persistently_missing_observed_dependencies_latest) > 0
        or (
            latest_similarity is not None
            and latest_similarity < drift_jaccard_threshold
            and bool(previous_window_names)
            and (bool(previous_observed_union) or bool(latest_observed))
        )
    )

    unexpected_dependency_drift_detected = len(new_unexpected_dependencies_latest) >= min_unexpected_dependencies
    global_drift_detected = observed_dependency_drift_detected or unexpected_dependency_drift_detected

    if unexpected_dependency_drift_detected:
        global_drift_classification = "security_relevant"
    elif observed_dependency_drift_detected:
        global_drift_classification = "review_required"
    else:
        global_drift_classification = "none"

    explanation_parts: List[str] = []
    if len(new_observed_dependencies_latest) >= min_new_dependencies:
        explanation_parts.append(f"{len(new_observed_dependencies_latest)} new observed dependency/dependencies appeared in the latest window")
    if len(persistently_missing_observed_dependencies_latest) > 0:
        explanation_parts.append(
            f"{len(persistently_missing_observed_dependencies_latest)} dependency/dependencies disappeared for the configured trailing threshold"
        )
    if latest_similarity is not None and latest_similarity < drift_jaccard_threshold and bool(previous_window_names):
        explanation_parts.append(f"the overall dependency set changed materially (Jaccard={latest_similarity:.2f})")
    if unexpected_dependency_drift_detected:
        explanation_parts.append(f"{len(new_unexpected_dependencies_latest)} newly unexpected dependency/dependencies were observed")

    if explanation_parts:
        global_drift_explanation = (
            f"Global drift is classified as {global_drift_classification} because " + "; ".join(explanation_parts) + "."
        )
    else:
        global_drift_explanation = "No global drift was detected according to the current formal criteria."

    return {
        "windows_total": len(windows),
        "baseline_window_names": ordered_window_names,
        "latest_window_name": latest_window_name,
        "new_observed_dependencies_latest": new_observed_dependencies_latest,
        "missing_observed_dependencies_latest": missing_observed_dependencies_latest,
        "persistently_missing_observed_dependencies_latest": persistently_missing_observed_dependencies_latest,
        "new_unexpected_dependencies_latest": new_unexpected_dependencies_latest,
        "latest_observed_dependency_jaccard_vs_previous_union": latest_similarity,
        "observed_dependency_drift_detected": observed_dependency_drift_detected,
        "unexpected_dependency_drift_detected": unexpected_dependency_drift_detected,
        "global_drift_detected": global_drift_detected,
        "global_drift_classification": global_drift_classification,
        "global_drift_explanation": global_drift_explanation,
        "observed_dependencies_by_window": {
            name: sorted(values) for name, values in observed_by_window.items()
        },
        "unmatched_dependencies_by_window": {
            name: sorted(values) for name, values in unmatched_by_window.items()
        },
    }


def build_summary(windows: List[dict], aggregated: Dict[str, dict], global_drift: dict) -> dict:
    rules = list(aggregated.values())

    return {
        "windows_total": len(windows),
        "window_names": [w["window_name"] for w in windows],
        "rules_total": len(rules),
        "ingress_rules_total": sum(1 for r in rules if r.get("direction") == "Ingress"),
        "egress_rules_total": sum(1 for r in rules if r.get("direction") == "Egress"),
        "dead_rule_candidates_total": sum(1 for r in rules if r["dead_rule_candidate"]),
        "dead_rule_candidates_high_confidence_total": sum(
            1 for r in rules if r["dead_rule_candidate"] and r["confidence"] == "high"
        ),
        "dead_rule_candidates_low_confidence_total": sum(
            1 for r in rules if r["dead_rule_candidate"] and r["confidence"] == "low"
        ),
        "currently_unused_rules_total": sum(1 for r in rules if r["currently_unused"]),
        "consistently_used_rules_total": sum(1 for r in rules if r["status"] == "consistently_used"),
        "intermittently_used_rules_total": sum(1 for r in rules if r["status"] == "intermittently_used"),
        "previously_used_now_unused_total": sum(
            1 for r in rules if r["status"] == "previously_used_now_unused"
        ),
        "partially_over_permissive_rules_total": sum(
            1 for r in rules if r["partially_over_permissive"]
        ),
        "broad_scope_candidates_total": sum(
            1 for r in rules if r["broad_scope_candidate"]
        ),
        "high_risk_broad_permissions_total": sum(
            1 for r in rules if r["high_risk_broad_permission"]
        ),
        "rules_with_drift_total": sum(1 for r in rules if r.get("drift_detected")),
        "security_relevant_drift_rules_total": sum(
            1 for r in rules if r.get("drift_classification") == "security_relevant"
        ),
        "review_required_drift_rules_total": sum(
            1 for r in rules if r.get("drift_classification") == "review_required"
        ),
        "likely_benign_drift_rules_total": sum(
            1 for r in rules if r.get("drift_classification") == "likely_benign_or_operational"
        ),
        "global_drift_detected": global_drift.get("global_drift_detected", False),
        "global_drift_classification": global_drift.get("global_drift_classification"),
    }


def sort_rules(rules: List[dict]) -> List[dict]:
    priority = {
        "dead_candidate": 0,
        "previously_used_now_unused": 1,
        "intermittently_used": 2,
        "consistently_used": 3,
    }
    confidence_rank = {
        "high": 0,
        "medium": 1,
        "low": 2,
    }
    drift_rank = {
        "security_relevant": 0,
        "review_required": 1,
        "likely_benign_or_operational": 2,
        "none": 3,
    }

    return sorted(
        rules,
        key=lambda r: (
            drift_rank.get(r.get("drift_classification", "none"), 99),
            priority.get(r["status"], 99),
            not r.get("high_risk_broad_permission", False),
            not r.get("partially_over_permissive", False),
            not r.get("broad_scope_candidate", False),
            confidence_rank.get(r.get("confidence", "medium"), 99),
            r.get("direction") or "",
            r["windows_with_hits"],
            r["rule_id"],
        )
    )


def slim_rule_record(rule: dict) -> dict:
    return {
        "rule_id": rule["rule_id"],
        "direction": rule.get("direction"),
        "policy_name": rule.get("policy_name"),
        "policy_namespace": rule.get("policy_namespace"),
        "windows_total": rule["windows_total"],
        "windows_with_hits": rule["windows_with_hits"],
        "windows_without_hits": rule["windows_without_hits"],
        "total_hit_count": rule["total_hit_count"],
        "currently_unused": rule["currently_unused"],
        "max_consecutive_unused_windows": rule["max_consecutive_unused_windows"],
        "trailing_consecutive_unused_windows": rule["trailing_consecutive_unused_windows"],
        "status": rule["status"],
        "confidence": rule["confidence"],
        "timeline": rule["timeline"],
        "partially_over_permissive": rule["partially_over_permissive"],
        "broad_scope_candidate": rule["broad_scope_candidate"],
        "high_risk_broad_permission": rule["high_risk_broad_permission"],
        "windows_with_high_risk_broad_permission": rule["windows_with_high_risk_broad_permission"],
        "high_risk_broad_permission_windows": rule["high_risk_broad_permission_windows"],
        "high_risk_broad_reasons_union": rule["high_risk_broad_reasons_union"],
        "allowed_peer_count_union": rule["allowed_peer_count_union"],
        "observed_peer_count_union": rule["observed_peer_count_union"],
        "allowed_port_count_union": rule["allowed_port_count_union"],
        "observed_port_count_union": rule["observed_port_count_union"],
        "allowed_dependency_count_union": rule["allowed_dependency_count_union"],
        "observed_dependency_count_union": rule["observed_dependency_count_union"],
        "peer_usage_ratio_union": rule["peer_usage_ratio_union"],
        "port_usage_ratio_union": rule["port_usage_ratio_union"],
        "dependency_usage_ratio_union": rule["dependency_usage_ratio_union"],
        "unused_peers_union": rule["unused_peers_union"],
        "unused_ports_union": rule["unused_ports_union"],
        "unused_dependencies_union": rule["unused_dependencies_union"],
        "findings_union": rule["findings_union"],
        "explanation": rule["explanation"],
        "confidence_reasons": rule["confidence_reasons"],
        "drift_detected": rule.get("drift_detected"),
        "drift_findings": rule.get("drift_findings", []),
        "drift_classification": rule.get("drift_classification"),
        "drift_severity": rule.get("drift_severity"),
        "new_dependencies_latest": rule.get("new_dependencies_latest", []),
        "persistently_missing_dependencies_latest": rule.get("persistently_missing_dependencies_latest", []),
        "latest_dependency_jaccard_vs_previous_union": rule.get("latest_dependency_jaccard_vs_previous_union"),
        "drift_explanation": rule.get("drift_explanation"),
    }


def main():
    parser = argparse.ArgumentParser(
        description="Aggregate KPI compare_graphs artifacts across multiple observation windows"
    )
    parser.add_argument(
        "input_dir",
        help="Directory containing compare_graphs output JSON files for multiple windows",
    )
    parser.add_argument(
        "--output",
        default="aggregated_windows.json",
        help="Path to write aggregated JSON output (default: aggregated_windows.json)",
    )
    parser.add_argument(
        "--min-dead-trailing-windows",
        type=int,
        default=3,
        help="Trailing unused window threshold for dead-rule-style scoring (default: 3)",
    )
    parser.add_argument(
        "--min-broad-scope-windows",
        type=int,
        default=1,
        help="Minimum number of windows with broad scope evidence before aggregated rule is flagged (default: 1)",
    )
    parser.add_argument(
        "--min-high-risk-windows",
        type=int,
        default=1,
        help="Minimum number of windows with high-risk broad permission evidence before aggregated rule is flagged (default: 1)",
    )
    parser.add_argument(
        "--min-new-dependencies",
        type=int,
        default=1,
        help="Minimum number of newly observed dependencies in the latest window before drift is flagged (default: 1)",
    )
    parser.add_argument(
        "--min-missing-dependency-windows",
        type=int,
        default=2,
        help="Trailing absent-window threshold before a previously observed dependency is classified as missing drift (default: 2)",
    )
    parser.add_argument(
        "--drift-jaccard-threshold",
        type=float,
        default=0.50,
        help="Jaccard similarity threshold below which latest dependency shape is treated as drift (default: 0.50)",
    )
    parser.add_argument(
        "--min-unexpected-dependencies",
        type=int,
        default=1,
        help="Minimum number of newly unexpected dependencies in the latest window before global unexpected drift is flagged (default: 1)",
    )
    args = parser.parse_args()

    input_dir = Path(args.input_dir)
    if not input_dir.is_dir():
        raise SystemExit(f"ERROR: input_dir is not a directory: {input_dir}")

    windows = load_hit_count_files(input_dir)
    if not windows:
        raise SystemExit(f"ERROR: no JSON files found in directory: {input_dir}")

    aggregated = aggregate_rules(
        windows,
        min_dead_trailing_windows=args.min_dead_trailing_windows,
        min_broad_scope_windows=args.min_broad_scope_windows,
        min_high_risk_windows=args.min_high_risk_windows,
        min_new_dependencies=args.min_new_dependencies,
        min_missing_dependency_windows=args.min_missing_dependency_windows,
        drift_jaccard_threshold=args.drift_jaccard_threshold,
    )
    global_drift = aggregate_global_drift(
        windows,
        min_new_dependencies=args.min_new_dependencies,
        min_missing_dependency_windows=args.min_missing_dependency_windows,
        drift_jaccard_threshold=args.drift_jaccard_threshold,
        min_unexpected_dependencies=args.min_unexpected_dependencies,
    )
    rules = sort_rules(list(aggregated.values()))
    summary = build_summary(windows, aggregated, global_drift)

    dead_rule_candidates = [slim_rule_record(r) for r in rules if r["dead_rule_candidate"]]
    currently_unused_rules = [slim_rule_record(r) for r in rules if r["currently_unused"]]
    previously_used_now_unused_rules = [
        slim_rule_record(r) for r in rules if r["status"] == "previously_used_now_unused"
    ]
    consistently_used_rules = [
        slim_rule_record(r) for r in rules if r["status"] == "consistently_used"
    ]
    intermittently_used_rules = [
        slim_rule_record(r) for r in rules if r["status"] == "intermittently_used"
    ]
    partially_over_permissive_rules = [
        slim_rule_record(r) for r in rules if r["partially_over_permissive"]
    ]
    broad_scope_candidates = [
        slim_rule_record(r) for r in rules if r["broad_scope_candidate"]
    ]
    high_risk_broad_permissions = [
        slim_rule_record(r) for r in rules if r["high_risk_broad_permission"]
    ]
    drift_rules = [
        slim_rule_record(r) for r in rules if r.get("drift_detected")
    ]
    security_relevant_drift_rules = [
        slim_rule_record(r) for r in rules if r.get("drift_classification") == "security_relevant"
    ]

    out = {
        "summary": summary,
        "drift_summary": global_drift,
        "dead_rule_candidates": dead_rule_candidates,
        "currently_unused_rules": currently_unused_rules,
        "previously_used_now_unused_rules": previously_used_now_unused_rules,
        "intermittently_used_rules": intermittently_used_rules,
        "consistently_used_rules": consistently_used_rules,
        "partially_over_permissive_rules": partially_over_permissive_rules,
        "broad_scope_candidates": broad_scope_candidates,
        "high_risk_broad_permissions": high_risk_broad_permissions,
        "drift_rules": drift_rules,
        "security_relevant_drift_rules": security_relevant_drift_rules,
        "rules": rules,
        "parameters": {
            "min_dead_trailing_windows": args.min_dead_trailing_windows,
            "min_broad_scope_windows": args.min_broad_scope_windows,
            "min_high_risk_windows": args.min_high_risk_windows,
            "min_new_dependencies": args.min_new_dependencies,
            "min_missing_dependency_windows": args.min_missing_dependency_windows,
            "drift_jaccard_threshold": args.drift_jaccard_threshold,
            "min_unexpected_dependencies": args.min_unexpected_dependencies,
        },
    }

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)

    print(f"Windows processed:                      {summary['windows_total']}")
    print(f"Rules total:                            {summary['rules_total']}")
    print(f"Ingress rules total:                    {summary['ingress_rules_total']}")
    print(f"Egress rules total:                     {summary['egress_rules_total']}")
    print(f"Dead rule candidates total:             {summary['dead_rule_candidates_total']}")
    print(f"Dead high-confidence candidates total:  {summary['dead_rule_candidates_high_confidence_total']}")
    print(f"Dead low-confidence candidates total:   {summary['dead_rule_candidates_low_confidence_total']}")
    print(f"Currently unused rules total:           {summary['currently_unused_rules_total']}")
    print(f"Consistently used rules total:          {summary['consistently_used_rules_total']}")
    print(f"Intermittently used rules total:        {summary['intermittently_used_rules_total']}")
    print(f"Previously used now unused total:       {summary['previously_used_now_unused_total']}")
    print(f"Partially over-permissive rules total:  {summary['partially_over_permissive_rules_total']}")
    print(f"Broad scope candidates total:           {summary['broad_scope_candidates_total']}")
    print(f"High-risk broad permissions total:      {summary['high_risk_broad_permissions_total']}")
    print(f"Rules with drift total:                 {summary['rules_with_drift_total']}")
    print(f"Security-relevant drift rules total:    {summary['security_relevant_drift_rules_total']}")
    print(f"Review-required drift rules total:      {summary['review_required_drift_rules_total']}")
    print(f"Likely benign drift rules total:        {summary['likely_benign_drift_rules_total']}")
    print(f"Global drift detected:                  {summary['global_drift_detected']}")
    print(f"Global drift classification:            {summary['global_drift_classification']}")

    print("\nGlobal drift summary:")
    print(f"  Latest window: {global_drift['latest_window_name']}")
    print(f"  New observed dependencies: {len(global_drift.get('new_observed_dependencies_latest', []))}")
    print(f"  Persistently missing dependencies: {len(global_drift.get('persistently_missing_observed_dependencies_latest', []))}")
    print(f"  New unexpected dependencies: {len(global_drift.get('new_unexpected_dependencies_latest', []))}")
    print(f"  Explanation: {global_drift.get('global_drift_explanation')}")

    print("\nHigh-risk broad permissions:")
    if high_risk_broad_permissions:
        for rule in high_risk_broad_permissions:
            print(
                f"  {rule['rule_id']} "
                f"(direction={rule.get('direction')}, "
                f"windows={rule.get('windows_with_high_risk_broad_permission')}, "
                f"peer_usage_ratio={rule.get('peer_usage_ratio_union')}, "
                f"port_usage_ratio={rule.get('port_usage_ratio_union')}, "
                f"reasons={rule.get('high_risk_broad_reasons_union', [])})"
            )
    else:
        print("  None")

    print("\nSecurity-relevant drift rules:")
    if security_relevant_drift_rules:
        for rule in security_relevant_drift_rules:
            print(
                f"  {rule['rule_id']} "
                f"(direction={rule.get('direction')}, "
                f"new_dependencies={len(rule.get('new_dependencies_latest', []))}, "
                f"missing_dependencies={len(rule.get('persistently_missing_dependencies_latest', []))}, "
                f"classification={rule.get('drift_classification')}, "
                f"severity={rule.get('drift_severity')})"
            )
    else:
        print("  None")

    print(f"\nWrote aggregated output to {args.output}")


if __name__ == "__main__":
    main()

