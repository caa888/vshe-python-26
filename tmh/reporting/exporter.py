from __future__ import annotations

import logging
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tmh import __version__
from tmh.application.pipeline import CaseResult
from tmh.domain.models import SCHEMA_VERSION
from tmh.reporting.atomic import atomic_write_text, file_sha256
from tmh.reporting.charts import (
    plot_activity_heatmap,
    plot_activity_timeline,
    plot_correlation,
    plot_global_map,
    plot_ioc_graph,
    plot_network,
    plot_risk_levels,
    plot_sources,
    plot_top_indicators,
    render_global_timelapse_gif,
    render_timelapse_gif,
)
from tmh.reporting.diagrams import render_drawio, render_network_svg
from tmh.reporting.html import (
    STATIC_DIR,
    render_global_map_html,
    render_globe_html,
    render_ioc_graph_html,
    render_network_html,
    render_report_html,
    render_timeline_html,
    safe_json_for_html,
)
from tmh.reporting.tables import (
    render_analyst_markdown,
    render_connections_csv,
    render_csv,
    render_hosts_csv,
    render_hunting_markdown,
    render_json,
    render_references_markdown,
    render_timeline_csv,
)


class Reporter:
    def __init__(self, *, world_map_path: Path | None = None) -> None:
        self.world_map_path = world_map_path or STATIC_DIR / "data" / "world_110m.json"
        self.logger = logging.getLogger(__name__)

    def write(
        self,
        case: CaseResult,
        output_dir: Path,
        *,
        output_format: str = "both",
        include_full_visuals: bool = True,
        include_topology: bool = True,
        include_timeline: bool = True,
        include_geo: bool = True,
        include_timelapse: bool = True,
        max_gif_frames: int = 30,
    ) -> dict[str, Any]:
        output_dir.mkdir(parents=True, exist_ok=True)
        artifacts: list[dict[str, Any]] = []
        want_topology = include_full_visuals or include_topology
        want_timeline = include_full_visuals or include_timeline
        want_geo = include_full_visuals or include_geo
        want_timelapse = include_full_visuals or include_timelapse
        gif_budget = max(1, min(30, max_gif_frames))
        window_label = f"{case.time_range.get('risk_window_start', '')[:19]}..{case.time_range.get('risk_window_end', '')[:19]}"

        def generate(
            rel_path: str,
            fn: Any,
            *,
            required: bool = False,
            enabled: bool = True,
            skip_reason: str = "",
        ) -> None:
            target = output_dir / rel_path
            if not enabled:
                artifacts.append(
                    {
                        "path": rel_path,
                        "status": "skipped",
                        "reason": skip_reason,
                        "size_bytes": None,
                        "sha256": None,
                        "required": required,
                    }
                )
                return
            try:
                result = fn(target)
                if isinstance(result, str):
                    atomic_write_text(target, result)
                size = target.stat().st_size if target.is_file() else None
                artifacts.append(
                    {
                        "path": rel_path,
                        "status": "generated",
                        "reason": None,
                        "size_bytes": size,
                        "sha256": file_sha256(target) if target.is_file() else None,
                        "required": required,
                    }
                )
            except Exception as exc:  # noqa: BLE001 - изоляция отказа опционального рендерера (NFR-01)
                self.logger.error("artifact_failed path=%s error=%s", rel_path, type(exc).__name__)
                artifacts.append(
                    {
                        "path": rel_path,
                        "status": "failed",
                        "reason": f"{type(exc).__name__}: {exc}"[:200],
                        "size_bytes": None,
                        "sha256": None,
                        "required": required,
                    }
                )

        findings = case.findings
        report = case.report_dict
        charts_dir = output_dir / "charts"

        generate(
            "report.json",
            lambda _: render_json(report),
            required=output_format in {"json", "both"},
            enabled=output_format in {"json", "both"},
            skip_reason="формат не выбран",
        )
        generate(
            "report.csv",
            lambda _: render_csv(findings, report),
            required=output_format in {"csv", "both"},
            enabled=output_format in {"csv", "both"},
            skip_reason="формат не выбран",
        )
        generate("analyst_report.md", lambda _: render_analyst_markdown(report, findings))
        generate("hunting_recommendations.md", lambda _: render_hunting_markdown(findings))
        generate(
            "intelligence/ioc_details.json", lambda _: render_json([f.to_dict() for f in findings])
        )
        generate(
            "intelligence/sightings.json",
            lambda _: render_json([s.to_dict() for f in findings for s in f.sightings]),
        )
        generate(
            "intelligence/relationships.json",
            lambda _: render_json([r.to_dict() for f in findings for r in f.relationships]),
        )
        generate("intelligence/references.md", lambda _: render_references_markdown(findings))

        for kind, sub in (
            ("ip", "ip.txt"),
            ("domain", "domains.txt"),
            ("url", "urls.txt"),
            ("hash", "hashes.txt"),
        ):

            def write_ioc_list(_: Path, k: str = kind) -> str:
                lines = [
                    f"{f.ioc.value} # origin={f.ioc.origin.value}"
                    for f in findings
                    if (f.ioc.type.is_hash if k == "hash" else f.ioc.type.value == k)
                ]
                return "\n".join(lines) + ("\n" if lines else "")

            generate(f"ioc/{sub}", write_ioc_list)
        generate(
            "ioc/indicators.json",
            lambda _: render_json(
                {
                    "observed": [
                        f.ioc.to_dict() for f in findings if f.ioc.origin.value == "observed"
                    ],
                    "manual": [f.ioc.to_dict() for f in findings if f.ioc.origin.value == "manual"],
                    "related": [
                        r.to_id
                        for f in findings
                        for r in f.relationships
                        if not r.to_id.startswith("host:")
                    ],
                }
            ),
        )

        generate(
            "charts/top_indicators.png",
            lambda p: plot_top_indicators(
                findings, p, mode=case.mode.value, window_label=window_label
            ),
            required=True,
        )
        generate(
            "charts/risk_levels.png",
            lambda p: plot_risk_levels(
                findings, p, mode=case.mode.value, window_label=window_label
            ),
            required=True,
        )
        generate(
            "charts/sources.png",
            lambda p: plot_sources(findings, p, mode=case.mode.value, window_label=window_label),
        )
        generate(
            "charts/correlation.png",
            lambda p: plot_correlation(
                findings, p, mode=case.mode.value, window_label=window_label
            ),
        )
        generate(
            "timeline/activity_heatmap.png",
            lambda p: plot_activity_heatmap(
                case.events, p, mode=case.mode.value, window_label=window_label
            ),
            enabled=want_timeline,
            skip_reason="требуется --timeline или --full",
        )
        generate(
            "timeline/activity_timeline.png",
            lambda p: plot_activity_timeline(
                case.timeline, p, mode=case.mode.value, window_label=window_label
            ),
            enabled=want_timeline,
            skip_reason="требуется --timeline или --full",
        )
        generate(
            "network/threat_map.png",
            lambda p: plot_network(case.graph, p, mode=case.mode.value, window_label=window_label),
            enabled=want_topology,
            skip_reason="требуется --topology или --full",
        )
        generate(
            "intelligence/ioc_graph.png",
            lambda p: plot_ioc_graph(
                case.ioc_graph, p, mode=case.mode.value, window_label=window_label
            ),
            enabled=include_full_visuals,
            skip_reason="требуется --full",
        )
        generate(
            "geo/global_map.png",
            lambda p: plot_global_map(
                case.geo_markers,
                case.geo_arcs,
                self.world_map_path,
                p,
                mode=case.mode.value,
                window_label=window_label,
            ),
            enabled=want_geo,
            skip_reason="требуется --geo или --full",
        )

        generate(
            "network/topology.json",
            lambda _: render_json(case.graph.to_dict()),
            enabled=want_topology,
            skip_reason="требуется --topology или --full",
        )
        generate(
            "network/hosts.csv",
            lambda _: render_hosts_csv(case.graph),
            enabled=want_topology,
            skip_reason="требуется --topology или --full",
        )
        generate(
            "network/connections.csv",
            lambda _: render_connections_csv(case.graph),
            enabled=want_topology,
            skip_reason="требуется --topology или --full",
        )
        generate(
            "network/network.svg",
            lambda _: render_network_svg(case.graph),
            enabled=want_topology,
            skip_reason="требуется --topology или --full",
        )
        generate(
            "network/network.drawio",
            lambda _: render_drawio(case.graph),
            enabled=include_full_visuals,
            skip_reason="требуется --full",
        )
        generate(
            "timeline/events.json",
            lambda _: render_json(case.timeline.to_dict()),
            enabled=want_timeline,
            skip_reason="требуется --timeline или --full",
        )
        generate(
            "timeline/events.csv",
            lambda _: render_timeline_csv(case.timeline),
            enabled=want_timeline,
            skip_reason="требуется --timeline или --full",
        )

        def write_assets(_: Path) -> None:
            dest = output_dir / "assets"
            if dest.exists():
                shutil.rmtree(dest)
            shutil.copytree(STATIC_DIR, dest)

        generate("assets", write_assets)

        generated_at = datetime.now(UTC).isoformat()

        def write_main_html(_: Path) -> str:
            prelim = [a for a in artifacts if a["path"] != "report.html"]
            generated_paths = {a["path"] for a in prelim if a["status"] == "generated"}
            return render_report_html(
                report=report,
                findings=findings,
                graph=case.graph,
                timeline=case.timeline,
                geo_markers=case.geo_markers,
                geo_arcs=case.geo_arcs,
                artifacts=prelim,
                generated_paths=generated_paths,
                charts_dir=charts_dir,
                input_checksums=case.input_checksums,
                source_stats=case.source_stats,
                version=__version__,
                generated_at=generated_at,
            )

        generate("report.html", write_main_html)
        generate(
            "network/network.html",
            lambda _: render_network_html(case.graph, case_id=case.case_id, mode=case.mode),
            enabled=want_topology,
            skip_reason="требуется --topology или --full",
        )
        generate(
            "intelligence/ioc_graph.html",
            lambda _: render_ioc_graph_html(case.ioc_graph, case_id=case.case_id),
            enabled=include_full_visuals,
            skip_reason="требуется --full",
        )
        generate(
            "geo/global_map.html",
            lambda _: render_global_map_html(
                case.geo_markers,
                case.geo_arcs,
                case_id=case.case_id,
                mode=case.mode,
                missing_geo=case.missing_geo,
            ),
            enabled=want_geo,
            skip_reason="требуется --geo или --full",
        )
        generate(
            "geo/globe.html",
            lambda _: render_globe_html(
                case.geo_markers, case.geo_arcs, case_id=case.case_id, mode=case.mode
            ),
            enabled=include_full_visuals,
            skip_reason="3D-глобус требуется --full",
        )
        generate(
            "timeline/timeline.html",
            lambda _: render_timeline_html(case.timeline, case_id=case.case_id),
            enabled=want_timeline,
            skip_reason="требуется --timeline или --full",
        )
        generate(
            "timeline/timelapse.gif",
            lambda p: render_timelapse_gif(
                case.timeline, p, mode=case.mode.value, max_frames=gif_budget
            ),
            enabled=want_timelapse,
            skip_reason="требуется --timelapse или --full",
        )
        if case.geo_markers:
            generate(
                "geo/global_timelapse.gif",
                lambda p: render_global_timelapse_gif(
                    case.timeline,
                    case.geo_markers,
                    self.world_map_path,
                    p,
                    mode=case.mode.value,
                    max_frames=min(25, gif_budget),
                ),
                enabled=want_timelapse and want_geo,
                skip_reason="требуется --timelapse и --geo или --full",
            )
        else:
            generate(
                "geo/global_timelapse.gif",
                lambda _: None,
                enabled=False,
                skip_reason="нет геолокационных маркеров",
            )

        required_failed = [a for a in artifacts if a["required"] and a["status"] != "generated"]
        optional_failed = [a for a in artifacts if not a["required"] and a["status"] == "failed"]
        status = case.status
        manifest_reasons = list(case.reasons)
        if required_failed:
            status = "failed"
            manifest_reasons.append(
                f"Обязательные артефакты не сформированы: {[a['path'] for a in required_failed]}"
            )
        elif optional_failed and status == "complete":
            status = "partial"
            manifest_reasons.append(
                f"Часть опциональных артефактов не сформирована: {[a['path'] for a in optional_failed]}"
            )

        manifest = {
            "schema_version": SCHEMA_VERSION,
            "case_id": case.case_id,
            "run_id": case.run_id,
            "mode": case.mode.value,
            "status": status,
            "reasons": manifest_reasons,
            "generated_at": generated_at,
            "input_checksums": case.input_checksums,
            "settings_digest": case.settings_digest,
            "time_range": case.time_range,
            "tool_versions": case.tool_versions,
            "counters": case.counters,
            "detection_methods": case.detection_methods,
            "anomalies": case.anomalies,
            "source_stats": case.source_stats,
            "artifacts": artifacts,
            "malware_demo": case.report_dict.get("malware_demo"),
        }
        atomic_write_text(output_dir / "manifest.json", safe_json_for_html(manifest))
        return manifest
