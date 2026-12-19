from __future__ import annotations

import base64
import json
from collections import Counter
from pathlib import Path
from typing import Any, cast

from jinja2 import Environment, FileSystemLoader, select_autoescape

from tmh.domain.models import Mode
from tmh.domain.validation import defang
from tmh.network.timeline import Timeline
from tmh.network.topology import NetworkGraph
from tmh.reporting.charts import RISK_COLORS

TEMPLATE_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"


def safe_json_for_html(data: Any) -> str:
    return (
        json.dumps(data, ensure_ascii=False, allow_nan=False, default=str)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["defang"] = defang
    return env


def _read_static(relative: str) -> str:
    return (STATIC_DIR / relative).read_text(encoding="utf-8")


def load_world() -> dict[str, Any]:
    path = STATIC_DIR / "data" / "world_110m.json"
    if not path.is_file():
        return {"features": []}
    return cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))


def _b64(path: Path) -> str:
    if not path.is_file():
        return ""
    return base64.b64encode(path.read_bytes()).decode("ascii")


def render_geo_svg(markers: list[dict[str, Any]], arcs: list[dict[str, Any]]) -> str:
    env = _env()
    macro_tpl = env.get_template("_macros.html.j2")
    return cast(str, macro_tpl.module.svg_world_map(markers, arcs, load_world(), RISK_COLORS))  # type: ignore[attr-defined]


def render_report_html(
    *,
    report: dict[str, Any],
    findings: list[Any],
    graph: NetworkGraph,
    timeline: Timeline,
    geo_markers: list[dict[str, Any]],
    geo_arcs: list[dict[str, Any]],
    artifacts: list[dict[str, Any]],
    generated_paths: set[str] | None = None,
    charts_dir: Path,
    input_checksums: dict[str, Any],
    source_stats: list[dict[str, Any]],
    version: str,
    generated_at: str,
) -> str:
    env = _env()
    all_relationships = [r.to_dict() for f in findings for r in f.relationships]
    return env.get_template("report.html.j2").render(
        report=report,
        findings=findings,
        all_relationships=all_relationships,
        graph=graph,
        timeline=timeline,
        geo_markers=geo_markers,
        geo_svg=render_geo_svg(geo_markers, geo_arcs),
        charts={
            "top_indicators": _b64(charts_dir / "top_indicators.png"),
            "risk_levels": _b64(charts_dir / "risk_levels.png"),
            "sources": _b64(charts_dir / "sources.png"),
            "correlation": _b64(charts_dir / "correlation.png"),
            "threat_map": _b64(charts_dir.parent / "network" / "threat_map.png"),
        },
        artifacts=artifacts,
        generated_paths=generated_paths or set(),
        input_checksums=input_checksums,
        source_stats=source_stats,
        source_stats_json=safe_json_for_html(source_stats),
        report_json=safe_json_for_html(report),
        timeline_json=safe_json_for_html(timeline.to_dict()),
        css=_read_static("css/app.css"),
        js=_read_static("js/app.js"),
        version=version,
        generated_at=generated_at,
    )


def render_network_html(graph: NetworkGraph, *, case_id: str, mode: Mode) -> str:
    return (
        _env()
        .get_template("network.html.j2")
        .render(
            graph=graph,
            graph_json=safe_json_for_html(graph.to_dict()),
            case_id=case_id,
            mode=mode.value,
            css=_read_static("css/app.css"),
            js=_read_static("js/app.js"),
        )
    )


def render_ioc_graph_html(graph_data: dict[str, Any], *, case_id: str) -> str:
    return (
        _env()
        .get_template("ioc_graph.html.j2")
        .render(
            graph_json=safe_json_for_html(graph_data),
            case_id=case_id,
            css=_read_static("css/app.css"),
            js=_read_static("js/app.js"),
        )
    )


def render_global_map_html(
    markers: list[dict[str, Any]],
    arcs: list[dict[str, Any]],
    *,
    case_id: str,
    mode: Mode,
    missing_geo: list[str],
) -> str:
    country_stats = Counter(m.get("country") or "unknown" for m in markers)
    return (
        _env()
        .get_template("global_map.html.j2")
        .render(
            geo_svg=render_geo_svg(markers, arcs),
            geo_json=safe_json_for_html({"markers": markers, "arcs": arcs}),
            country_stats=dict(sorted(country_stats.items())),
            missing_geo=missing_geo,
            case_id=case_id,
            mode=mode.value,
            css=_read_static("css/app.css"),
            js=_read_static("js/app.js"),
        )
    )


def render_globe_html(
    markers: list[dict[str, Any]],
    arcs: list[dict[str, Any]],
    *,
    case_id: str,
    mode: Mode,
) -> str:
    return (
        _env()
        .get_template("globe.html.j2")
        .render(
            geo_svg=render_geo_svg(markers, arcs),
            geo_json=safe_json_for_html({"markers": markers, "arcs": arcs}),
            world_json=safe_json_for_html(load_world()),
            case_id=case_id,
            mode=mode.value,
            css=_read_static("css/app.css"),
            js=_read_static("js/app.js"),
        )
    )


def render_timeline_html(timeline: Timeline, *, case_id: str) -> str:
    return (
        _env()
        .get_template("timeline.html.j2")
        .render(
            timeline=timeline,
            timeline_json=safe_json_for_html(timeline.to_dict()),
            case_id=case_id,
            css=_read_static("css/app.css"),
            js=_read_static("js/app.js"),
        )
    )
