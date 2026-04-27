#!/usr/bin/env python3

from __future__ import annotations

import difflib
import json
import math
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

import streamlit as st

try:
    import networkx as nx
except Exception:
    nx = None

try:
    import pandas as pd
except Exception:
    pd = None

try:
    import plotly.graph_objects as go
except Exception:
    go = None

try:
    import plotly.express as px
except Exception:
    px = None

try:
    from streamlit_plotly_events import plotly_events
except Exception:
    plotly_events = None


WINDOW_NAMES = [
    "window1-client-baseline",
    "window2-quiet",
    "window3-monitor-allowed",
    "window4-batch-missing",
    "window5-reporter-drift",
]

GRAPH_MODES = [
    "Observed flow graph",
    "Policy graph",
    "Unmatched observed edges",
    "Default-allow edges",
    "Combined observed + policy",
]

APP_PAGES = [
    "Overview",
    "Window graphs",
    "Window trends",
    "Compare windows",
    "Recommendations",
    "Aggregate",
    "Logs",
    "Help",
]

PHASE_PATTERNS = [
    (re.compile(r"Applying environment YAML", re.I), "Applying environment"),
    (re.compile(r"Running 5 capture windows", re.I), "Starting capture windows"),
    (re.compile(r"=====\s+(window\S+)", re.I), "Running window"),
    (re.compile(r"waiting \d+s for traffic generators to settle", re.I), "Traffic settling"),
    (re.compile(r"capturing \d+s of traffic", re.I), "Capturing traffic"),
    (re.compile(r"Aggregating window compare outputs", re.I), "Aggregating windows"),
    (re.compile(r"Wrote acceptance report", re.I), "Writing acceptance report"),
    (re.compile(r"Artifacts written to:", re.I), "Run complete"),
]

DEFAULT_MAX_GRAPH_EDGES = 180
DEFAULT_MAX_TABLE_ROWS = 500


@dataclass
class WindowPaths:
    root: Path
    flow_graph: Path
    policy_graph: Path
    compare_json: Path
    recommendations_json: Path
    recommendations_yaml: Path
    build_flow_log: Path
    build_policy_log: Path
    compare_log: Path
    pods_json: Path
    namespaces_json: Path


def init_state() -> None:
    defaults = {
        "demo_process": None,
        "demo_pid": None,
        "demo_running": False,
        "run_log_path": "",
        "run_started_at": None,
        "selected_node": "",
        "compare_left": WINDOW_NAMES[0],
        "compare_right": WINDOW_NAMES[1],
        "active_page": APP_PAGES[0],
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def window_paths(artifact_dir: Path, window_name: str) -> WindowPaths:
    root = artifact_dir / window_name
    return WindowPaths(
        root=root,
        flow_graph=root / "flow-graph.json",
        policy_graph=root / "policy-graph.json",
        compare_json=root / "compare" / "compare.json",
        recommendations_json=root / "recommendations.json",
        recommendations_yaml=root / "recommended-policies.yaml",
        build_flow_log=root / "build_flow_graph.out",
        build_policy_log=root / "build_policy_graph.out",
        compare_log=root / "compare" / "compare.out",
        pods_json=root / "pods.json",
        namespaces_json=root / "namespaces.json",
    )


def safe_int(value: object, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def file_mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except Exception:
        return 0.0


def file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except Exception:
        return 0


@st.cache_data(show_spinner=False, ttl=2)
def read_json_cached(path_str: str, mtime: float, size: int) -> Optional[dict]:
    path = Path(path_str)
    if not path.exists() or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def read_json(path: Path) -> Optional[dict]:
    if not path.exists() or not path.is_file():
        return None
    return read_json_cached(str(path), file_mtime(path), file_size(path))


@st.cache_data(show_spinner=False, ttl=2)
def tail_text_cached(path_str: str, mtime: float, size: int, max_chars: int) -> str:
    path = Path(path_str)
    if not path.exists() or not path.is_file():
        return ""
    try:
        with open(path, "rb") as f:
            if size > max_chars * 2:
                f.seek(max(0, size - max_chars * 2))
            data = f.read()
        text = data.decode("utf-8", errors="replace")
        return text[-max_chars:] if len(text) > max_chars else text
    except Exception as exc:
        return f"<error reading {path}: {exc}>"


def read_text_tail(path: Path, max_chars: int = 12000) -> str:
    if not path.exists() or not path.is_file():
        return ""
    return tail_text_cached(str(path), file_mtime(path), file_size(path), max_chars)


@st.cache_data(show_spinner=False, ttl=2)
def read_acceptance_rows(path_str: str, mtime: float, size: int) -> List[dict]:
    path = Path(path_str)
    if not path.exists() or not path.is_file():
        return []
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
        return obj if isinstance(obj, list) else []
    except Exception:
        return []


def namespace_of_node(node_id: str) -> Optional[str]:
    if not isinstance(node_id, str) or ":" not in node_id:
        return None
    _, rest = node_id.split(":", 1)
    if "/" not in rest:
        return None
    return rest.split("/", 1)[0]


def name_of_node(node_id: str) -> str:
    if not isinstance(node_id, str) or ":" not in node_id:
        return str(node_id)
    return node_id.split(":", 1)[1]


def kind_of_node(node_id: str) -> str:
    if not isinstance(node_id, str) or ":" not in node_id:
        return "unknown"
    return node_id.split(":", 1)[0]


def edge_port(edge: dict) -> Optional[int]:
    return edge.get("dst_port", edge.get("port"))


def edge_protocol(edge: dict) -> str:
    return str(edge.get("protocol", "ANY")).upper()


def edge_label(edge: dict) -> str:
    return f"{edge_port(edge)}/{edge_protocol(edge)}"


def edge_weight(edge: dict) -> float:
    return float(edge.get("count", edge.get("hit_count", 1)) or 1)


def collect_namespaces_from_edges(edges: Sequence[dict]) -> List[str]:
    namespaces: Set[str] = set()
    for e in edges:
        for side in ("src", "dst"):
            ns = namespace_of_node(str(e.get(side, "")))
            if ns:
                namespaces.add(ns)
    return sorted(namespaces)


@st.cache_data(show_spinner=False, ttl=2)
def get_window_objects_cached(
    flow_path: str,
    flow_mtime: float,
    policy_path: str,
    policy_mtime: float,
    compare_path: str,
    compare_mtime: float,
    rec_path: str,
    rec_mtime: float,
) -> dict:
    def _load(path_str: str):
        path = Path(path_str)
        if not path.exists() or not path.is_file():
            return {}
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    return {
        "flow": _load(flow_path),
        "policy": _load(policy_path),
        "compare": _load(compare_path),
        "recommendations": _load(rec_path),
    }


def get_window_objects(artifact_dir: Path, window_name: str) -> dict:
    wp = window_paths(artifact_dir, window_name)
    objs = get_window_objects_cached(
        str(wp.flow_graph), file_mtime(wp.flow_graph),
        str(wp.policy_graph), file_mtime(wp.policy_graph),
        str(wp.compare_json), file_mtime(wp.compare_json),
        str(wp.recommendations_json), file_mtime(wp.recommendations_json),
    )
    objs["paths"] = wp
    return objs


@st.cache_data(show_spinner=False, ttl=2)
def artifact_status_summary_cached(
    artifact_dir_str: str,
    compare_mtimes: Tuple[Tuple[str, float], ...],
) -> List[dict]:
    artifact_dir = Path(artifact_dir_str)
    rows = []
    for window in WINDOW_NAMES:
        wp = window_paths(artifact_dir, window)
        compare_obj = read_json(wp.compare_json) or {}
        summary = compare_obj.get("summary", {})
        rows.append({
            "window": window,
            "flow_graph": wp.flow_graph.exists(),
            "policy_graph": wp.policy_graph.exists(),
            "compare": wp.compare_json.exists(),
            "recommendations": wp.recommendations_json.exists(),
            "observed_edges": safe_int(summary.get("observed_edges")),
            "explicit_matches": safe_int(summary.get("matched_by_explicit_rule", summary.get("matched_observed_edges", 0))),
            "default_allow_matches": safe_int(summary.get("matched_by_default_allow", 0)),
            "unmatched": safe_int(summary.get("unmatched_observed_edges")),
            "rules_with_hits": safe_int(summary.get("rules_with_hits")),
            "rules_without_hits": safe_int(summary.get("rules_without_hits")),
        })
    return rows


def artifact_status_summary(artifact_dir: Path) -> List[dict]:
    mtimes = tuple(
        (w, file_mtime(window_paths(artifact_dir, w).compare_json))
        for w in WINDOW_NAMES
    )
    return artifact_status_summary_cached(str(artifact_dir), mtimes)


def start_demo(script_path: Path, artifact_dir: Path, extra_env: Dict[str, str]) -> Tuple[bool, str]:
    if st.session_state.demo_running:
        return False, "A demo run is already active in this UI session."
    if not script_path.exists():
        return False, f"Script not found: {script_path}"

    artifact_dir.mkdir(parents=True, exist_ok=True)
    run_log = artifact_dir / "frontend-demo-run.log"
    env = os.environ.copy()
    env["ARTIFACT_DIR"] = str(artifact_dir)
    env.update(extra_env)

    log_handle = open(run_log, "w", encoding="utf-8")
    process = subprocess.Popen(
        ["bash", str(script_path)],
        cwd=str(script_path.parent),
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        env=env,
        start_new_session=True,
    )

    st.session_state.demo_process = process
    st.session_state.demo_pid = process.pid
    st.session_state.demo_running = True
    st.session_state.run_log_path = str(run_log)
    st.session_state.run_started_at = time.time()

    def watcher(proc: subprocess.Popen, handle):
        proc.wait()
        try:
            handle.flush()
            handle.close()
        except Exception:
            pass
        st.session_state.demo_running = False

    threading.Thread(target=watcher, args=(process, log_handle), daemon=True).start()
    return True, f"Started demo run with PID {process.pid}."


def check_demo_process() -> None:
    proc = st.session_state.get("demo_process")
    if proc is not None and proc.poll() is not None:
        st.session_state.demo_running = False


@st.cache_data(show_spinner=False, ttl=2)
def parse_run_phases_cached(run_log_text: str) -> List[dict]:
    rows: List[dict] = []
    current_window = None
    seen = 0
    for raw_line in run_log_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        for pattern, phase in PHASE_PATTERNS:
            match = pattern.search(line)
            if match:
                row = {"phase": phase, "line": line, "seq": seen}
                if phase == "Running window":
                    current_window = match.group(1)
                    row["window"] = current_window
                    row["phase"] = f"Running {current_window}"
                elif current_window and phase in {"Traffic settling", "Capturing traffic"}:
                    row["window"] = current_window
                rows.append(row)
                seen += 1
                break
    return rows


def parse_run_phases(run_log_text: str) -> List[dict]:
    return parse_run_phases_cached(run_log_text)


def active_phase(rows: List[dict]) -> str:
    if not rows:
        return "Not started"
    return str(rows[-1].get("phase", "Unknown"))


def progress_value(rows: List[dict]) -> float:
    if not rows:
        return 0.0
    phase = active_phase(rows)
    if phase == "Applying environment":
        return 0.05
    if phase == "Starting capture windows":
        return 0.1
    for idx, window in enumerate(WINDOW_NAMES, start=1):
        if window in phase:
            return min(0.15 + (idx - 1) * 0.15, 0.85)
    if phase == "Aggregating windows":
        return 0.92
    if phase == "Writing acceptance report":
        return 0.97
    if phase == "Run complete":
        return 1.0
    return 0.02


def node_color(node_id: str) -> str:
    if kind_of_node(node_id) == "service":
        return "#f59e0b"
    palette = {
        "team-a": "#2563eb",
        "team-b": "#16a34a",
        "team-c": "#dc2626",
        "team-d": "#7c3aed",
        "kube-system": "#6b7280",
        "default": "#0891b2",
    }
    return palette.get(namespace_of_node(node_id) or "", "#334155")


@st.cache_data(show_spinner=False, ttl=2)
def filter_edges_cached(
    edges_json: str,
    namespaces: Tuple[str, ...],
    node_text_filter: str,
    include_services: bool,
    max_edges: int,
) -> List[dict]:
    try:
        edges = json.loads(edges_json)
    except Exception:
        return []

    selected_ns = set(namespaces)
    text_filter = node_text_filter.strip().lower()

    filtered: List[dict] = []
    for e in edges:
        src = str(e.get("src", ""))
        dst = str(e.get("dst", ""))
        if not include_services and (kind_of_node(src) == "service" or kind_of_node(dst) == "service"):
            continue
        if selected_ns:
            if namespace_of_node(src) not in selected_ns and namespace_of_node(dst) not in selected_ns:
                continue
        if text_filter and text_filter not in src.lower() and text_filter not in dst.lower() and text_filter not in edge_label(e).lower():
            continue
        filtered.append(e)

    filtered.sort(
        key=lambda e: (
            str(e.get("src", "")),
            str(e.get("dst", "")),
            edge_port(e) is None,
            edge_port(e) or -1,
            edge_protocol(e),
        )
    )
    return filtered[:max_edges]


def filter_edges(
    edges: Sequence[dict],
    namespaces: Sequence[str],
    node_text_filter: str,
    include_services: bool,
    max_edges: int,
) -> List[dict]:
    return filter_edges_cached(
        json.dumps(list(edges), sort_keys=True),
        tuple(namespaces),
        node_text_filter,
        include_services,
        max_edges,
    )


def edge_table_rows(edge_sources: List[Tuple[dict, str]], max_rows: int) -> List[dict]:
    rows = []
    for edge, edge_type in edge_sources:
        rows.append({
            "type": edge_type,
            "src": edge.get("src"),
            "dst": edge.get("dst"),
            "protocol": edge_protocol(edge),
            "dst_port": edge_port(edge),
            "weight": edge_weight(edge),
            "reason": edge.get("reason", ""),
        })
    rows.sort(key=lambda r: (r["type"], str(r["src"]), str(r["dst"]), r["dst_port"] is None, r["dst_port"] or -1, r["protocol"]))
    return rows[:max_rows]


def build_nx_graph(edge_sources: List[Tuple[dict, str]]):
    g = nx.DiGraph()
    for edge, edge_type in edge_sources:
        src = edge.get("src")
        dst = edge.get("dst")
        if not src or not dst:
            continue
        label = edge_label(edge)
        weight = edge_weight(edge)
        g.add_node(src)
        g.add_node(dst)
        if g.has_edge(src, dst):
            existing = g[src][dst]
            existing["weight"] = existing.get("weight", 0.0) + weight
            existing.setdefault("labels", set()).add(label)
            existing.setdefault("types", set()).add(edge_type)
        else:
            g.add_edge(src, dst, weight=weight, labels={label}, types={edge_type})
    return g


@st.cache_data(show_spinner=False, ttl=2)
def graph_figure_cached(edge_sources_json: str, title: str):
    if nx is None or go is None:
        return None, []

    try:
        raw = json.loads(edge_sources_json)
    except Exception:
        return None, []

    edge_sources: List[Tuple[dict, str]] = [(item["edge"], item["edge_type"]) for item in raw]
    if not edge_sources:
        return None, []

    g = build_nx_graph(edge_sources)
    if not g.nodes:
        return None, []

    pos = nx.spring_layout(g, seed=7, k=1.3 / max(1, math.sqrt(len(g.nodes))))
    fig = go.Figure()
    node_order = []

    for src, dst, data in g.edges(data=True):
        x0, y0 = pos[src]
        x1, y1 = pos[dst]
        types = sorted(data.get("types", set()))
        labels = sorted(data.get("labels", set()))
        weight = data.get("weight", 1.0)

        if "unmatched" in types:
            color, dash = "#dc2626", "solid"
        elif "default_allow" in types:
            color, dash = "#f59e0b", "dot"
        elif "policy" in types and "observed" in types:
            color, dash = "#16a34a", "solid"
        elif "policy" in types:
            color, dash = "#6366f1", "dash"
        else:
            color, dash = "#0f766e", "solid"

        hover = "<br>".join([
            f"{src} → {dst}",
            f"types: {', '.join(types)}",
            f"ports: {', '.join(labels[:6])}",
            f"weight: {weight}",
        ])

        fig.add_trace(
            go.Scatter(
                x=[x0, x1, None],
                y=[y0, y1, None],
                mode="lines",
                line=dict(
                    width=max(1.0, min(5.0, 1.0 + math.log2(1.0 + weight))),
                    color=color,
                    dash=dash,
                ),
                hoverinfo="text",
                text=[hover, hover, ""],
                showlegend=False,
            )
        )

    node_x, node_y, node_text, node_hover, node_colors, node_sizes = [], [], [], [], [], []
    for node in g.nodes():
        node_order.append(node)
        x, y = pos[node]
        node_x.append(x)
        node_y.append(y)
        node_text.append(name_of_node(node))
        node_hover.append("<br>".join([
            node,
            f"kind: {kind_of_node(node)}",
            f"namespace: {namespace_of_node(node)}",
            f"in-degree: {g.in_degree(node)}",
            f"out-degree: {g.out_degree(node)}",
        ]))
        node_colors.append(node_color(node))
        degree = g.in_degree(node) + g.out_degree(node)
        node_sizes.append(18 + min(18, degree * 2))

    fig.add_trace(
        go.Scatter(
            x=node_x,
            y=node_y,
            mode="markers+text",
            text=node_text,
            textposition="top center",
            marker=dict(size=node_sizes, color=node_colors, line=dict(width=1, color="#ffffff")),
            hovertext=node_hover,
            hoverinfo="text",
            showlegend=False,
            customdata=node_order,
        )
    )

    fig.update_layout(
        title=title,
        margin=dict(l=10, r=10, t=40, b=10),
        xaxis=dict(showgrid=False, zeroline=False, visible=False),
        yaxis=dict(showgrid=False, zeroline=False, visible=False),
        height=640,
        clickmode="event+select",
    )
    return fig, node_order


def graph_figure(edge_sources: List[Tuple[dict, str]], title: str):
    serializable = [{"edge": edge, "edge_type": edge_type} for edge, edge_type in edge_sources]
    return graph_figure_cached(json.dumps(serializable, sort_keys=True), title)


def build_node_detail(node_id: str, edge_sources: List[Tuple[dict, str]], max_rows: int) -> dict:
    incoming, outgoing = [], []
    for edge, edge_type in edge_sources:
        row = {
            "type": edge_type,
            "src": edge.get("src"),
            "dst": edge.get("dst"),
            "protocol": edge_protocol(edge),
            "dst_port": edge_port(edge),
            "weight": edge_weight(edge),
            "reason": edge.get("reason", ""),
        }
        if edge.get("src") == node_id:
            outgoing.append(row)
        if edge.get("dst") == node_id:
            incoming.append(row)

    incoming = incoming[:max_rows]
    outgoing = outgoing[:max_rows]

    return {
        "node": node_id,
        "kind": kind_of_node(node_id),
        "namespace": namespace_of_node(node_id),
        "incoming": incoming,
        "outgoing": outgoing,
    }


def filtered_edge_sources(
    objs: dict,
    graph_mode: str,
    namespaces: Sequence[str],
    node_text_filter: str,
    include_services: bool,
    max_edges: int,
) -> List[Tuple[dict, str]]:
    out: List[Tuple[dict, str]] = []
    if graph_mode == "Observed flow graph":
        for e in filter_edges(objs["flow"].get("edges", []), namespaces, node_text_filter, include_services, max_edges):
            out.append((e, "observed"))
    elif graph_mode == "Policy graph":
        for e in filter_edges(objs["policy"].get("edges", []), namespaces, node_text_filter, include_services, max_edges):
            out.append((e, "policy"))
    elif graph_mode == "Unmatched observed edges":
        for e in filter_edges(objs["compare"].get("unmatched_observed", []), namespaces, node_text_filter, include_services, max_edges):
            out.append((e, "unmatched"))
    elif graph_mode == "Default-allow edges":
        for e in filter_edges(objs["compare"].get("semantically_allowed_default", []), namespaces, node_text_filter, include_services, max_edges):
            out.append((e, "default_allow"))
    else:
        each_cap = max(25, max_edges // 4)
        for e in filter_edges(objs["policy"].get("edges", []), namespaces, node_text_filter, include_services, each_cap):
            out.append((e, "policy"))
        for e in filter_edges(objs["flow"].get("edges", []), namespaces, node_text_filter, include_services, each_cap):
            out.append((e, "observed"))
        for e in filter_edges(objs["compare"].get("unmatched_observed", []), namespaces, node_text_filter, include_services, each_cap):
            out.append((e, "unmatched"))
        for e in filter_edges(objs["compare"].get("semantically_allowed_default", []), namespaces, node_text_filter, include_services, each_cap):
            out.append((e, "default_allow"))
    return out


@st.cache_data(show_spinner=False, ttl=2)
def diff_text_cached(left: str, right: str, left_label: str, right_label: str) -> str:
    left_lines = left.splitlines()
    right_lines = right.splitlines()
    return "\n".join(difflib.unified_diff(left_lines, right_lines, fromfile=left_label, tofile=right_label, lineterm=""))


def diff_text(left: str, right: str, left_label: str, right_label: str) -> str:
    return diff_text_cached(left, right, left_label, right_label)


def recommendation_index(recommendation_obj: dict) -> Dict[str, dict]:
    out = {}
    for rec in recommendation_obj.get("recommendations", []):
        rec_id = rec.get("recommendation_id") or rec.get("title")
        if rec_id:
            out[rec_id] = rec
    return out


@st.cache_data(show_spinner=False, ttl=2)
def compare_recommendations_cached(left_json: str, right_json: str) -> dict:
    try:
        left_obj = json.loads(left_json)
    except Exception:
        left_obj = {}
    try:
        right_obj = json.loads(right_json)
    except Exception:
        right_obj = {}

    left_idx = recommendation_index(left_obj)
    right_idx = recommendation_index(right_obj)
    left_keys = set(left_idx)
    right_keys = set(right_idx)

    added = sorted(right_keys - left_keys)
    removed = sorted(left_keys - right_keys)
    common = sorted(left_keys & right_keys)
    changed = []
    for key in common:
        if json.dumps(left_idx[key], sort_keys=True) != json.dumps(right_idx[key], sort_keys=True):
            changed.append(key)

    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "left_index": left_idx,
        "right_index": right_idx,
    }


def compare_recommendations(left_obj: dict, right_obj: dict) -> dict:
    return compare_recommendations_cached(
        json.dumps(left_obj, sort_keys=True),
        json.dumps(right_obj, sort_keys=True),
    )


def sidebar_controls() -> Tuple[Path, Path, bool, int, str, int, int]:
    with st.sidebar:
        st.header("Demo controls")
        script_path = Path(st.text_input("Run demo script", value="./run-kpi-5-window-demo.sh")).expanduser().resolve()
        artifact_dir = Path(st.text_input("Artifact directory", value="./kpi-demo-artifacts")).expanduser().resolve()
        refresh_seconds = st.slider("Auto-refresh seconds", min_value=2, max_value=20, value=5)
        auto_refresh = st.checkbox("Auto-refresh", value=True)
        identity_mode = st.selectbox("Identity mode", ["workload", "pod"], index=0)

        st.divider()
        st.header("Performance")
        max_graph_edges = st.slider("Max edges rendered in graph views", min_value=50, max_value=500, value=DEFAULT_MAX_GRAPH_EDGES, step=10)
        max_table_rows = st.slider("Max table rows rendered", min_value=50, max_value=1500, value=DEFAULT_MAX_TABLE_ROWS, step=50)

        st.divider()
        st.header("Navigation")
        active_page = st.radio("View", APP_PAGES, index=APP_PAGES.index(st.session_state.active_page))
        st.session_state.active_page = active_page

        if st.button("Start demo", use_container_width=True):
            ok, msg = start_demo(script_path, artifact_dir, {"IDENTITY_MODE": identity_mode})
            st.success(msg) if ok else st.error(msg)

        check_demo_process()
        st.caption(f"Running: {st.session_state.demo_running}")
        if st.session_state.demo_pid:
            st.caption(f"PID: {st.session_state.demo_pid}")
        if st.session_state.run_started_at:
            elapsed = int(time.time() - st.session_state.run_started_at)
            st.caption(f"Elapsed: {elapsed}s")

    return script_path, artifact_dir, auto_refresh, refresh_seconds, identity_mode, max_graph_edges, max_table_rows


def render_phase_tracker(artifact_dir: Path) -> None:
    run_log = Path(st.session_state.run_log_path) if st.session_state.run_log_path else artifact_dir / "frontend-demo-run.log"
    log_text = read_text_tail(run_log, max_chars=12000)
    rows = parse_run_phases(log_text)

    st.subheader("Live phase tracker")
    st.progress(progress_value(rows))
    c1, c2 = st.columns([1, 2])
    c1.metric("Current phase", active_phase(rows))
    c2.metric("Phases seen", len(rows))

    if rows:
        recent = rows[-12:]
        if pd is not None:
            st.dataframe(pd.DataFrame(recent), use_container_width=True, hide_index=True)
        else:
            st.dataframe(recent, use_container_width=True, hide_index=True)


def render_overview_page(artifact_dir: Path) -> None:
    render_phase_tracker(artifact_dir)

    rows = artifact_status_summary(artifact_dir)
    st.subheader("Window artifact status")
    if pd is not None:
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    else:
        st.dataframe(rows, use_container_width=True, hide_index=True)

    total_observed = sum(r["observed_edges"] for r in rows)
    total_explicit = sum(r["explicit_matches"] for r in rows)
    total_default = sum(r["default_allow_matches"] for r in rows)
    total_unmatched = sum(r["unmatched"] for r in rows)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Observed edges total", total_observed)
    c2.metric("Explicit matches total", total_explicit)
    c3.metric("Default-allow total", total_default)
    c4.metric("Unmatched total", total_unmatched)

    aggregate_obj = read_json(artifact_dir / "aggregate" / "aggregated_windows.json") or {}
    summary = aggregate_obj.get("summary", {})
    if summary:
        st.subheader("Aggregate KPI cards")
        k1, k2, k3, k4, k5 = st.columns(5)
        k1.metric("Windows processed", summary.get("windows_total", 0))
        k2.metric("Rules total", summary.get("rules_total", 0))
        k3.metric("Dead candidates", summary.get("dead_rule_candidates_total", 0))
        k4.metric("Rules with drift", summary.get("rules_with_drift_total", 0))
        k5.metric("High-risk broad", summary.get("high_risk_broad_permissions_total", 0))

    acceptance_json = artifact_dir / "validation" / "acceptance-report.json"
    if acceptance_json.exists():
        rows = read_acceptance_rows(str(acceptance_json), file_mtime(acceptance_json), file_size(acceptance_json))
        if rows:
            st.subheader("Acceptance report")
            st.dataframe(pd.DataFrame(rows) if pd is not None else rows, use_container_width=True, hide_index=True)


def render_window_graphs_page(artifact_dir: Path, max_graph_edges: int, max_table_rows: int) -> None:
    selected_window = st.selectbox("Window", WINDOW_NAMES, key="window_graphs_window")
    objs = get_window_objects(artifact_dir, selected_window)
    compare_obj = objs["compare"]
    summary = compare_obj.get("summary", {})

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Observed edges", summary.get("observed_edges", 0))
    c2.metric("Explicit matches", summary.get("matched_by_explicit_rule", summary.get("matched_observed_edges", 0)))
    c3.metric("Default allow", summary.get("matched_by_default_allow", 0))
    c4.metric("Unmatched", summary.get("unmatched_observed_edges", 0))

    available_ns = sorted(set(
        collect_namespaces_from_edges(objs["flow"].get("edges", []))
        + collect_namespaces_from_edges(objs["policy"].get("edges", []))
        + collect_namespaces_from_edges(compare_obj.get("unmatched_observed", []))
        + collect_namespaces_from_edges(compare_obj.get("semantically_allowed_default", []))
    ))

    top_left, top_mid, top_right = st.columns([1.5, 1.5, 1])
    graph_mode = top_left.selectbox("Graph mode", GRAPH_MODES)
    selected_ns = top_mid.multiselect("Namespaces", options=available_ns, default=[])
    include_services = top_right.checkbox("Include services", value=True)
    node_text_filter = st.text_input("Filter nodes or ports", value="", key="node_text_filter")

    edge_sources = filtered_edge_sources(
        objs,
        graph_mode,
        selected_ns,
        node_text_filter,
        include_services,
        max_graph_edges,
    )

    fig, node_order = graph_figure(edge_sources, f"{graph_mode}: {selected_window}")
    if fig is not None:
        if plotly_events is not None:
            selected = plotly_events(
                fig,
                click_event=True,
                hover_event=False,
                select_event=False,
                override_height=640,
                key=f"graph_{selected_window}_{graph_mode}",
            )
            if selected:
                point_index = selected[0].get("pointIndex")
                if isinstance(point_index, int) and 0 <= point_index < len(node_order):
                    st.session_state.selected_node = node_order[point_index]
        else:
            st.plotly_chart(fig, use_container_width=True)
    else:
        st.warning("No graph data available yet for this selection, or plotting libraries are missing.")

    edge_rows = edge_table_rows(edge_sources, max_table_rows)

    left, right = st.columns([1.25, 1])
    with left:
        st.subheader("Edges in current view")
        st.caption(f"Showing up to {max_table_rows} rows")
        st.dataframe(pd.DataFrame(edge_rows) if pd is not None else edge_rows, use_container_width=True, hide_index=True)

    with right:
        nodes = sorted({row["src"] for row in edge_rows} | {row["dst"] for row in edge_rows})
        default_idx = 0
        if st.session_state.selected_node and st.session_state.selected_node in nodes:
            default_idx = nodes.index(st.session_state.selected_node) + 1
        selected_node = st.selectbox("Node details", [""] + nodes, index=default_idx)
        if selected_node:
            details = build_node_detail(selected_node, edge_sources, max_table_rows)
            st.json({
                "node": details["node"],
                "kind": details["kind"],
                "namespace": details["namespace"],
                "incoming_count": len(details["incoming"]),
                "outgoing_count": len(details["outgoing"]),
            })
            with st.expander("Incoming edges", expanded=False):
                st.dataframe(pd.DataFrame(details["incoming"]) if pd is not None else details["incoming"], use_container_width=True, hide_index=True)
            with st.expander("Outgoing edges", expanded=False):
                st.dataframe(pd.DataFrame(details["outgoing"]) if pd is not None else details["outgoing"], use_container_width=True, hide_index=True)


def render_trends_page(artifact_dir: Path) -> None:
    rows = artifact_status_summary(artifact_dir)
    if not rows:
        st.info("No window artifacts yet.")
        return

    st.subheader("Window trends")
    if pd is not None:
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True, hide_index=True)
        if px is not None:
            metric = st.selectbox(
                "Metric",
                ["observed_edges", "explicit_matches", "default_allow_matches", "unmatched", "rules_with_hits", "rules_without_hits"],
                index=1,
            )
            st.plotly_chart(px.bar(df, x="window", y=metric, title=f"{metric} by window"), use_container_width=True)
            if go is not None:
                fig = go.Figure()
                for metric_name in ["explicit_matches", "default_allow_matches", "unmatched"]:
                    fig.add_trace(go.Scatter(x=df["window"], y=df[metric_name], mode="lines+markers", name=metric_name))
                fig.update_layout(title="Comparison outcomes by window", height=420)
                st.plotly_chart(fig, use_container_width=True)
    else:
        st.dataframe(rows, use_container_width=True, hide_index=True)


def render_compare_windows_page(artifact_dir: Path, max_table_rows: int, max_graph_edges: int) -> None:
    st.subheader("Side-by-side window comparison")
    col1, col2 = st.columns(2)
    with col1:
        left_window = st.selectbox("Left window", WINDOW_NAMES, index=WINDOW_NAMES.index(st.session_state.compare_left))
    with col2:
        right_window = st.selectbox("Right window", WINDOW_NAMES, index=WINDOW_NAMES.index(st.session_state.compare_right))

    st.session_state.compare_left = left_window
    st.session_state.compare_right = right_window

    left_objs = get_window_objects(artifact_dir, left_window)
    right_objs = get_window_objects(artifact_dir, right_window)
    left_summary = left_objs["compare"].get("summary", {})
    right_summary = right_objs["compare"].get("summary", {})

    metric_names = [
        ("observed_edges", "Observed"),
        ("matched_by_explicit_rule", "Explicit"),
        ("matched_by_default_allow", "Default allow"),
        ("unmatched_observed_edges", "Unmatched"),
        ("rules_with_hits", "Rules with hits"),
    ]

    cards = st.columns(len(metric_names))
    for c, (key, label) in zip(cards, metric_names):
        left_val = safe_int(left_summary.get(key, left_summary.get("matched_observed_edges", 0) if key == "matched_by_explicit_rule" else 0))
        right_val = safe_int(right_summary.get(key, right_summary.get("matched_observed_edges", 0) if key == "matched_by_explicit_rule" else 0))
        c.metric(label, right_val, delta=right_val - left_val)

    compare_mode = st.selectbox(
        "Comparison dataset",
        ["Combined observed + policy", "Observed flow graph", "Policy graph", "Unmatched observed edges", "Default-allow edges"],
        index=0,
    )

    left_edges = edge_table_rows(
        filtered_edge_sources(left_objs, compare_mode, [], "", True, max_graph_edges),
        max_table_rows,
    )
    right_edges = edge_table_rows(
        filtered_edge_sources(right_objs, compare_mode, [], "", True, max_graph_edges),
        max_table_rows,
    )

    lset = {f"{r['type']}|{r['src']}|{r['dst']}|{r['dst_port']}|{r['protocol']}" for r in left_edges}
    rset = {f"{r['type']}|{r['src']}|{r['dst']}|{r['dst_port']}|{r['protocol']}" for r in right_edges}
    st.caption(f"Edges added on right: {len(rset - lset)} | Edges removed on right: {len(lset - rset)}")

    lc, rc = st.columns(2)
    with lc:
        st.markdown(f"**{left_window}**")
        st.dataframe(pd.DataFrame(left_edges) if pd is not None else left_edges, use_container_width=True, hide_index=True)
    with rc:
        st.markdown(f"**{right_window}**")
        st.dataframe(pd.DataFrame(right_edges) if pd is not None else right_edges, use_container_width=True, hide_index=True)


def render_recommendations_page(artifact_dir: Path) -> None:
    st.subheader("Recommendation comparison and diffs")
    col1, col2 = st.columns(2)
    with col1:
        left_window = st.selectbox("Left recommendation window", WINDOW_NAMES, key="rec_left")
    with col2:
        right_window = st.selectbox("Right recommendation window", WINDOW_NAMES, index=1, key="rec_right")

    left_objs = get_window_objects(artifact_dir, left_window)
    right_objs = get_window_objects(artifact_dir, right_window)
    diff = compare_recommendations(left_objs["recommendations"], right_objs["recommendations"])

    c1, c2, c3 = st.columns(3)
    c1.metric("Added on right", len(diff["added"]))
    c2.metric("Removed on right", len(diff["removed"]))
    c3.metric("Changed", len(diff["changed"]))

    cat = st.radio("Review set", ["Added", "Removed", "Changed"], horizontal=True)
    if cat == "Added":
        items = diff["added"]
        index = diff["right_index"]
    elif cat == "Removed":
        items = diff["removed"]
        index = diff["left_index"]
    else:
        items = diff["changed"]
        index = diff["right_index"]

    if items:
        selected = st.selectbox("Recommendation", items)
        st.json(index[selected])
        if cat == "Changed":
            show_json_diff = st.checkbox("Show JSON diff", value=False)
            if show_json_diff:
                left_text = json.dumps(diff["left_index"][selected], indent=2, sort_keys=True)
                right_text = json.dumps(diff["right_index"][selected], indent=2, sort_keys=True)
                st.code(diff_text(left_text, right_text, left_window, right_window), language="diff")
    else:
        st.info("No recommendations in this category.")

    show_yaml_diff = st.checkbox("Show generated YAML diff", value=False)
    if show_yaml_diff:
        left_yaml = read_text_tail(left_objs["paths"].recommendations_yaml, max_chars=50000)
        right_yaml = read_text_tail(right_objs["paths"].recommendations_yaml, max_chars=50000)
        if left_yaml or right_yaml:
            st.code(diff_text(left_yaml, right_yaml, left_window, right_window), language="diff")
        else:
            st.info("No YAML recommendation bundles found for the selected windows.")


def render_aggregate_page(artifact_dir: Path, max_table_rows: int) -> None:
    aggregate_obj = read_json(artifact_dir / "aggregate" / "aggregated_windows.json") or {}
    if not aggregate_obj:
        st.info("Aggregate output not available yet.")
        return

    summary = aggregate_obj.get("summary", {})
    st.subheader("Aggregate summary")
    st.json(summary)

    groups = [
        "high_risk_broad_permissions",
        "drift_rules",
        "dead_rule_candidates",
        "currently_unused_rules",
        "intermittently_used_rules",
        "consistently_used_rules",
        "rules",
    ]
    rule_view = st.selectbox("Rule group", groups)
    records = aggregate_obj.get(rule_view, [])
    limited_records = records[:max_table_rows] if isinstance(records, list) else []
    st.caption(f"Showing up to {max_table_rows} records")
    st.dataframe(pd.DataFrame(limited_records) if pd is not None else limited_records, use_container_width=True, hide_index=True)

    if isinstance(records, list) and records:
        rule_ids = [r.get("rule_id", "") for r in records if isinstance(r, dict)]
        selected_rule = st.selectbox("Rule details", [""] + rule_ids)
        if selected_rule:
            match = next((r for r in records if r.get("rule_id") == selected_rule), None)
            if match:
                st.json(match)


def render_logs_page(artifact_dir: Path) -> None:
    selected_window = st.selectbox("Window for logs", WINDOW_NAMES, key="logs_window")
    wp = window_paths(artifact_dir, selected_window)

    c1, c2 = st.columns(2)
    with c1:
        st.caption("build_flow_graph.out")
        st.code(read_text_tail(wp.build_flow_log, max_chars=8000) or "No log yet.")
    with c2:
        st.caption("build_policy_graph.out")
        st.code(read_text_tail(wp.build_policy_log, max_chars=8000) or "No log yet.")

    st.caption("compare.out")
    st.code(read_text_tail(wp.compare_log, max_chars=8000) or "No log yet.")

    run_log = Path(st.session_state.run_log_path) if st.session_state.run_log_path else artifact_dir / "frontend-demo-run.log"
    st.caption("frontend-demo-run.log")
    st.code(read_text_tail(run_log, max_chars=12000) or "Run log not available yet.", language="bash")


def render_help_page() -> None:
    st.markdown(
        """
### Install
```bash
python3 -m pip install -r kpi_demo_frontend_requirements.txt
```

### Launch
```bash
streamlit run kpi_demo_frontend.py
```

### Notes
- This still wraps your existing shell script and artifact layout.
- Clickable node events are enabled only when `streamlit-plotly-events` is available.
- Best experience is still with `IDENTITY_MODE=workload`.
"""
    )


def main() -> None:
    st.set_page_config(page_title="KPI Demo Frontend", layout="wide")
    init_state()

    st.title("KubePolicy Inspector Demo Frontend")
    st.caption("Launch the 5-window demo, track live phases, compare windows side by side, and diff recommendation output.")

    _, artifact_dir, auto_refresh, refresh_seconds, _, max_graph_edges, max_table_rows = sidebar_controls()
    active_page = st.session_state.active_page

    if active_page == "Overview":
        render_overview_page(artifact_dir)
    elif active_page == "Window graphs":
        render_window_graphs_page(artifact_dir, max_graph_edges, max_table_rows)
    elif active_page == "Window trends":
        render_trends_page(artifact_dir)
    elif active_page == "Compare windows":
        render_compare_windows_page(artifact_dir, max_table_rows, max_graph_edges)
    elif active_page == "Recommendations":
        render_recommendations_page(artifact_dir)
    elif active_page == "Aggregate":
        render_aggregate_page(artifact_dir, max_table_rows)
    elif active_page == "Logs":
        render_logs_page(artifact_dir)
    else:
        render_help_page()

    if auto_refresh:
        time.sleep(refresh_seconds)
        st.rerun()


if __name__ == "__main__":
    main()

