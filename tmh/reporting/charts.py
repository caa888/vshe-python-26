from __future__ import annotations

import io
import json
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, cast

import matplotlib

matplotlib.use("Agg")
import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import networkx as nx
import numpy as np
from matplotlib.figure import Figure
from matplotlib.lines import Line2D
from matplotlib.patches import FancyArrowPatch, Polygon
from PIL import Image

from tmh.domain.models import Finding, RiskLevel
from tmh.domain.risk import ALL_PROVIDERS
from tmh.domain.validation import defang
from tmh.network.timeline import Timeline, TimelineItem
from tmh.network.topology import NetworkGraph
from tmh.reporting.atomic import atomic_write_bytes

RISK_COLORS = {
    "low": "#2e9e5b",
    "medium": "#d4a017",
    "high": "#e67e22",
    "critical": "#d64545",
}
HOST_COLORS = {
    "ioc_observed": "#d64545",
    "potentially_affected": "#e67e22",
    "related_host": "#d4c017",
    "confirmed_compromise": "#8e44ad",
    "no_matches": "#2e9e5b",
    "unknown": "#7f8c8d",
}
plt.rcParams.update(
    {
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.titlesize": 12,
        "axes.labelsize": 10,
        "figure.facecolor": "white",
        "axes.facecolor": "#f8f9fa",
    }
)


def _dated_items(
    items: list[TimelineItem], *, external: bool
) -> list[tuple[datetime, TimelineItem]]:
    return [
        (item.timestamp, item)
        for item in items
        if item.is_external_analysis == external and item.timestamp is not None
    ]


def _save_figure(fig: Figure, path: Path, dpi: int = 160) -> None:
    buffer = io.BytesIO()
    fig.savefig(buffer, format="png", dpi=dpi, bbox_inches="tight", facecolor=fig.get_facecolor())
    plt.close(fig)
    atomic_write_bytes(path, buffer.getvalue())


def _subtitle(mode: str, window_label: str, unit: str) -> str:
    return f"Режим: {mode} | Окно: {window_label} | Единица: {unit}"


def plot_top_indicators(
    findings: list[Finding], path: Path, *, mode: str, window_label: str
) -> None:
    positive = [f for f in findings if f.suspicious_observations > 0]
    top = sorted(positive, key=lambda f: (-f.suspicious_observations, -len(f.event_ids), f.ioc.id))[
        :5
    ]
    fig, ax = plt.subplots(figsize=(10, 5))
    if not top:
        ax.text(
            0.5,
            0.5,
            "Нет данных: подозрительные наблюдения отсутствуют",
            ha="center",
            va="center",
            fontsize=13,
        )
        ax.set_axis_off()
    else:
        labels = [f"{defang(f.ioc.value)} ({f.ioc.type.value})" for f in reversed(top)]
        values = [f.suspicious_observations for f in reversed(top)]
        colors = [RISK_COLORS[f.risk.level.value if f.risk else "low"] for f in reversed(top)]
        bars = ax.barh(labels, values, color=colors, edgecolor="#333333")
        for bar, val in zip(bars, values, strict=True):
            ax.text(
                bar.get_width() + 0.1, bar.get_y() + bar.get_height() / 2, str(val), va="center"
            )
        ax.set_xlabel("Уникальные подозрительные наблюдения (alert + DNS-аномалии)")
        ax.set_title("Топ-5 подозрительных IOC по числу наблюдений")
        ax.set_xlim(0, max(values) * 1.15 + 1)
    fig.text(0.01, 0.01, _subtitle(mode, window_label, "наблюдения"), fontsize=8, color="#555555")
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    _save_figure(fig, path)


def plot_risk_levels(findings: list[Finding], path: Path, *, mode: str, window_label: str) -> None:
    counts = Counter(f.risk.level.value if f.risk else "low" for f in findings)
    states = Counter(f.risk.assessment_state.value if f.risk else "insufficient" for f in findings)
    levels = [level.value for level in RiskLevel]
    values = [counts[level] for level in levels]
    fig, ax = plt.subplots(figsize=(8, 5))
    bars = ax.bar(
        levels, values, color=[RISK_COLORS[level] for level in levels], edgecolor="#333333"
    )
    for bar, val in zip(bars, values, strict=True):
        ax.text(
            bar.get_x() + bar.get_width() / 2, val + 0.05, str(val), ha="center", fontweight="bold"
        )
    ax.set_ylim(0, max(values) + 1.5)
    ax.set_ylabel("Количество IOC")
    ax.set_xlabel("Уровень риска")
    ax.set_title("Распределение IOC по уровням риска")
    info = (
        f"complete: {states['complete']} | preliminary: {states['preliminary']} | "
        f"insufficient: {states['insufficient']}"
    )
    ax.text(
        0.5,
        0.92,
        info,
        transform=ax.transAxes,
        ha="center",
        fontsize=9,
        bbox={"facecolor": "white", "alpha": 0.8},
    )
    fig.text(
        0.01, 0.01, _subtitle(mode, window_label, "уникальные IOC"), fontsize=8, color="#555555"
    )
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    _save_figure(fig, path)


def plot_sources(findings: list[Finding], path: Path, *, mode: str, window_label: str) -> None:
    status_counts: dict[str, Counter[str]] = {p: Counter() for p in ALL_PROVIDERS}
    for f in findings:
        by_p = {r.provider: r for r in f.provider_results}
        for p in ALL_PROVIDERS:
            status_counts[p][by_p[p].status.value if p in by_p else "not_attempted"] += 1
    statuses = sorted({s for c in status_counts.values() for s in c})
    palette = {
        "ok": "#2e9e5b",
        "not_found": "#5dade2",
        "missing_key": "#f39c12",
        "disabled": "#95a5a6",
        "policy_skipped": "#9b59b6",
        "not_attempted": "#bdc3c7",
        "unsupported": "#7f8c8d",
    }
    fig, ax = plt.subplots(figsize=(11, 5))
    matrix = np.array([[status_counts[p][s] for s in statuses] for p in ALL_PROVIDERS])
    bottom = np.zeros(len(ALL_PROVIDERS))
    for idx, status in enumerate(statuses):
        vals = matrix[:, idx]
        color = palette.get(status, "#d64545")
        ax.barh(ALL_PROVIDERS, vals, left=bottom, label=status, color=color)
        bottom += vals
    ax.set_xlabel("Количество проверок IOC")
    ax.set_title("Статусы обращения к источникам Threat Intelligence")
    if statuses:
        ax.legend(
            loc="upper center",
            bbox_to_anchor=(0.5, -0.12),
            ncol=min(4, len(statuses)),
            frameon=False,
        )
    fig.text(0.01, 0.01, _subtitle(mode, window_label, "проверки IOC"), fontsize=8, color="#555555")
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    _save_figure(fig, path)


def plot_correlation(findings: list[Finding], path: Path, *, mode: str, window_label: str) -> None:
    categories = ["direct", "indirect", "unknown", "error"]
    matrix = np.zeros((len(ALL_PROVIDERS), len(categories)), dtype=int)
    for f in findings:
        for res in f.provider_results:
            if res.provider not in ALL_PROVIDERS:
                continue
            row = ALL_PROVIDERS.index(res.provider)
            if res.status.value in {"ok", "not_found"}:
                if res.directness.value == "direct":
                    col = 0
                elif res.directness.value == "indirect":
                    col = 1
                else:
                    col = 2
            elif res.status.value in {"disabled", "missing_key", "policy_skipped", "unsupported"}:
                col = 2
            else:
                col = 3
            matrix[row, col] += 1
    fig, ax = plt.subplots(figsize=(8, 5))
    im = ax.imshow(matrix, cmap="YlOrRd", aspect="auto")
    ax.set_xticks(range(len(categories)), categories)
    ax.set_yticks(range(len(ALL_PROVIDERS)), ALL_PROVIDERS)
    for i in range(matrix.shape[0]):
        for j in range(matrix.shape[1]):
            ax.text(
                j,
                i,
                str(matrix[i, j]),
                ha="center",
                va="center",
                color="black" if matrix[i, j] < matrix.max() * 0.7 else "white",
            )
    ax.set_title("Матрица корреляции: прямота и качество связей по провайдерам")
    fig.colorbar(im, ax=ax, label="Количество результатов")
    fig.text(
        0.01,
        0.01,
        _subtitle(mode, window_label, "результаты провайдеров"),
        fontsize=8,
        color="#555555",
    )
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    _save_figure(fig, path)


def plot_activity_heatmap(events: list[Any], path: Path, *, mode: str, window_label: str) -> None:
    pairs = [(e.src_ip, e.timestamp) for e in events if e.src_ip]
    fig, ax = plt.subplots(figsize=(11, 5))
    if not pairs:
        ax.text(
            0.5,
            0.5,
            "Нет данных для тепловой карты активности",
            ha="center",
            va="center",
            fontsize=13,
        )
        ax.set_axis_off()
    else:
        hosts = sorted({h for h, _ in pairs})[:20]
        min_ts = min(ts for _, ts in pairs).timestamp()
        max_ts = max(ts for _, ts in pairs).timestamp()
        buckets = max(1, min(12, int((max_ts - min_ts) // 300) + 1))
        matrix = np.zeros((len(hosts), buckets))
        for host, ts in pairs:
            if host not in hosts:
                continue
            col = min(
                buckets - 1,
                int((ts.timestamp() - min_ts) // max(1, (max_ts - min_ts + 1) / buckets)),
            )
            matrix[hosts.index(host), col] += 1
        im = ax.imshow(matrix, cmap="Blues", aspect="auto")
        ax.set_yticks(range(len(hosts)), hosts)
        ax.set_xticks(range(buckets), [f"Интервал {i + 1}" for i in range(buckets)])
        ax.set_xlabel(f"Временные интервалы (~{max(1, int((max_ts - min_ts + 1) / buckets))} с)")
        ax.set_ylabel("Узел-источник (топ-20)")
        ax.set_title("Тепловая карта активности узлов")
        fig.colorbar(im, ax=ax, label="Количество событий")
    fig.text(0.01, 0.01, _subtitle(mode, window_label, "события"), fontsize=8, color="#555555")
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    _save_figure(fig, path)


def plot_activity_timeline(timeline: Timeline, path: Path, *, mode: str, window_label: str) -> None:
    fig, ax = plt.subplots(figsize=(11, 4.5))
    local = _dated_items(timeline.items, external=False)
    external = _dated_items(timeline.items, external=True)
    if not local and not external:
        ax.text(0.5, 0.5, "Нет событий для временной шкалы", ha="center", va="center", fontsize=13)
        ax.set_axis_off()
    else:
        if local:
            xs = [ts for ts, _ in local]
            ys = [1] * len(xs)
            ax.scatter(
                cast(Any, xs), ys, c="#d64545", label="Локальные наблюдения/алерты", s=40, zorder=3
            )
        if external:
            xs = [ts for ts, _ in external]
            ys = [0] * len(xs)
            ax.scatter(
                cast(Any, xs),
                ys,
                c="#2980b9",
                marker="s",
                label="TI обогащение (время анализа)",
                s=40,
                zorder=3,
            )
        ax.set_yticks([0, 1], ["TI enrichment", "Локальная телеметрия"])
        ax.set_ylim(-0.5, 1.5)
        ax.set_xlabel(f"Время ({timeline.timezone})")
        ax.set_title("Хронология локальных событий и внешнего обогащения")
        ax.legend(loc="upper right")
        fig.autofmt_xdate()
    fig.text(0.01, 0.01, _subtitle(mode, window_label, "события"), fontsize=8, color="#555555")
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    _save_figure(fig, path)


def plot_network(graph: NetworkGraph, path: Path, *, mode: str, window_label: str) -> None:
    nx_graph = nx.DiGraph()
    for host in graph.hosts.values():
        nx_graph.add_node(
            host.id,
            status=host.status.value,
            label=host.addresses[0] if host.addresses else host.id,
        )
    for conn in graph.connections:
        nx_graph.add_edge(
            conn.src_host_id,
            conn.dst_host_id,
            label=f"{conn.protocol}:{','.join(map(str, conn.ports[:3]))}",
        )
    fig, ax = plt.subplots(figsize=(12, 8))
    if not nx_graph.nodes:
        ax.text(0.5, 0.5, "Нет узлов сети для отображения", ha="center", va="center", fontsize=13)
        ax.set_axis_off()
    else:
        pos = nx.spring_layout(nx_graph, seed=42, k=1.2)
        colors = [HOST_COLORS.get(nx_graph.nodes[n]["status"], "#7f8c8d") for n in nx_graph.nodes]
        labels = {n: nx_graph.nodes[n]["label"] for n in nx_graph.nodes}
        nx.draw_networkx_nodes(
            nx_graph, pos, node_color=colors, node_size=900, edgecolors="#222222", ax=ax
        )
        nx.draw_networkx_edges(
            nx_graph,
            pos,
            arrows=True,
            arrowsize=15,
            edge_color="#555555",
            connectionstyle="arc3,rad=0.08",
            ax=ax,
        )
        nx.draw_networkx_labels(nx_graph, pos, labels=labels, font_size=8, ax=ax)
        edge_labels = {(u, v): d["label"] for u, v, d in nx_graph.edges(data=True)}
        nx.draw_networkx_edge_labels(
            nx_graph, pos, edge_labels=edge_labels, font_size=7, label_pos=0.3, ax=ax
        )
        handles = [
            Line2D(
                [0], [0], marker="o", color="w", markerfacecolor=color, markersize=10, label=status
            )
            for status, color in HOST_COLORS.items()
        ]
        ax.legend(handles=handles, loc="upper left", bbox_to_anchor=(1.01, 1), title="Статус узла")
        ax.set_title("Карта угроз: наблюдавшиеся сетевые взаимодействия")
    ax.set_axis_off()
    fig.text(0.01, 0.01, _subtitle(mode, window_label, "узлы/связи"), fontsize=8, color="#555555")
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    _save_figure(fig, path)


def plot_ioc_graph(graph_data: dict[str, Any], path: Path, *, mode: str, window_label: str) -> None:
    nx_graph = nx.DiGraph()
    for node in graph_data["nodes"]:
        nx_graph.add_node(node["id"], **node)
    for edge in graph_data["edges"]:
        nx_graph.add_edge(edge["source"], edge["target"], **edge)
    fig, ax = plt.subplots(figsize=(11, 7))
    if not nx_graph.nodes:
        ax.text(0.5, 0.5, "Нет связей IOC для отображения", ha="center", va="center", fontsize=13)
        ax.set_axis_off()
    else:
        pos = nx.spring_layout(nx_graph, seed=42, k=1.3)
        colors = []
        for n in nx_graph.nodes:
            data = nx_graph.nodes[n]
            if data.get("origin") == "related":
                colors.append("#9b59b6")
            else:
                colors.append(RISK_COLORS.get(data.get("risk_level", "low"), "#7f8c8d"))
        labels = {n: defang(nx_graph.nodes[n].get("label", n)) for n in nx_graph.nodes}
        direct_edges = [
            (u, v) for u, v, d in nx_graph.edges(data=True) if d.get("directness") == "direct"
        ]
        indirect_edges = [
            (u, v) for u, v, d in nx_graph.edges(data=True) if d.get("directness") != "direct"
        ]
        nx.draw_networkx_nodes(
            nx_graph, pos, node_color=colors, node_size=1100, edgecolors="#222222", ax=ax
        )
        nx.draw_networkx_edges(
            nx_graph,
            pos,
            edgelist=direct_edges,
            arrows=True,
            arrowsize=15,
            edge_color="#333333",
            ax=ax,
        )
        nx.draw_networkx_edges(
            nx_graph,
            pos,
            edgelist=indirect_edges,
            arrows=True,
            arrowsize=15,
            edge_color="#9b59b6",
            style="dashed",
            ax=ax,
        )
        nx.draw_networkx_labels(nx_graph, pos, labels=labels, font_size=8, ax=ax)
        handles = [
            Line2D([0], [0], color="#333333", label="Прямая связь (direct)"),
            Line2D(
                [0], [0], color="#9b59b6", linestyle="dashed", label="Косвенная / внешняя связь"
            ),
            Line2D(
                [0],
                [0],
                marker="o",
                color="w",
                markerfacecolor="#9b59b6",
                markersize=10,
                label="Related IOC",
            ),
        ]
        ax.legend(handles=handles, loc="upper left", bbox_to_anchor=(1.01, 1))
        ax.set_title("Граф связей IOC и внутренних узлов")
    ax.set_axis_off()
    fig.text(0.01, 0.01, _subtitle(mode, window_label, "IOC/связи"), fontsize=8, color="#555555")
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    _save_figure(fig, path)


def plot_global_map(
    geo_markers: list[dict[str, Any]],
    arcs: list[dict[str, Any]],
    world_path: Path,
    path: Path,
    *,
    mode: str,
    window_label: str,
) -> None:
    fig, ax = plt.subplots(figsize=(13, 7))
    if world_path.is_file():
        world = json.loads(world_path.read_text(encoding="utf-8"))
        for feat in world.get("features", []):
            geom = feat.get("geometry", {})
            coords = geom.get("coordinates", [])
            polygons = coords if geom.get("type") == "MultiPolygon" else [coords]
            for poly in polygons:
                if not poly:
                    continue
                ring = poly[0]
                if len(ring) >= 3:
                    ax.add_patch(
                        Polygon(
                            ring,
                            closed=True,
                            facecolor="#e8ecef",
                            edgecolor="#b0bec5",
                            linewidth=0.4,
                        )
                    )
    ax.set_xlim(-180, 180)
    ax.set_ylim(-90, 90)
    ax.set_aspect("equal", adjustable="box")
    if not geo_markers:
        ax.text(
            0,
            0,
            "Нет IOC с известной геолокацией\n(случайные координаты не назначаются)",
            ha="center",
            va="center",
            fontsize=12,
            bbox={"facecolor": "white", "alpha": 0.85},
        )
    for arc in arcs:
        start = (arc["src_lon"], arc["src_lat"])
        end = (arc["dst_lon"], arc["dst_lat"])
        ax.add_patch(
            FancyArrowPatch(
                start,
                end,
                connectionstyle="arc3,rad=0.2",
                arrowstyle="->",
                mutation_scale=12,
                color="#d64545",
                alpha=0.6,
                linewidth=1.2,
            )
        )
    for marker in geo_markers:
        size = 60 + min(400, marker.get("observations", 1) * 15)
        color = RISK_COLORS.get(marker.get("risk_level", "low"), "#7f8c8d")
        marker_style = "^" if marker.get("origin") == "related" else "o"
        ax.scatter(
            marker["longitude"],
            marker["latitude"],
            s=size,
            c=color,
            marker=marker_style,
            edgecolors="#222222",
            zorder=5,
            alpha=0.85,
        )
        label = (
            f"{defang(marker['ip'])}\n{marker.get('city') or marker.get('country') or 'unknown'}"
        )
        right_edge = marker["longitude"] > 115
        ax.annotate(
            label,
            (marker["longitude"], marker["latitude"]),
            textcoords="offset points",
            xytext=(-6 if right_edge else 6, 6),
            ha="right" if right_edge else "left",
            fontsize=8,
        )
    ax.set_xlabel("Долгота")
    ax.set_ylabel("Широта")
    ax.set_title("Географическая карта IOC (GeoIP не определяет личность нарушителя)")
    ax.grid(True, linestyle=":", alpha=0.4)
    fig.text(
        0.01,
        0.01,
        _subtitle(mode, window_label, "уникальные IOC с координатами"),
        fontsize=8,
        color="#555555",
    )
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    _save_figure(fig, path)


def _fig_to_pil(fig: Figure, dpi: int = 100) -> Image.Image:
    buffer = io.BytesIO()
    fig.savefig(buffer, format="png", dpi=dpi, facecolor=fig.get_facecolor())
    plt.close(fig)
    buffer.seek(0)
    img = Image.open(buffer).convert("RGB")
    img.load()
    return img


def render_timelapse_gif(
    timeline: Timeline,
    path: Path,
    *,
    mode: str,
    max_frames: int = 30,
) -> int:
    from PIL import ImageDraw

    local_items = [
        i for i in timeline.items if not i.is_external_analysis and i.timestamp is not None
    ]
    if not local_items:
        return 0
    dated = _dated_items(local_items, external=False)
    dpi = 100
    fig, ax = plt.subplots(figsize=(9, 4.5), dpi=dpi)
    fig.subplots_adjust(left=0.09, right=0.97, top=0.82, bottom=0.2)
    ts_list = [ts for ts, _ in dated]
    ys = list(range(len(ts_list)))
    ax.plot(cast(Any, ts_list), ys, color="#dfe6e9", linewidth=1)
    ax.scatter(cast(Any, ts_list), ys, color="#cfd8dc", s=18)
    ax.set_xlabel("Время (UTC)")
    ax.set_ylabel("Событие №")
    ax.set_ylim(-1, len(ts_list))
    ax.set_title(f"Реконструкция наблюдений ({mode.upper()})")
    fig.text(
        0.5,
        0.03,
        "Реконструкция наблюдений, не доказанное распространение ВПО",
        ha="center",
        fontsize=9,
        color="#555555",
    )
    fig.canvas.draw()
    pixel_points = [
        ax.transData.transform((float(mdates.date2num(ts)), y))  # type: ignore[no-untyped-call]
        for ts, y in zip(ts_list, ys, strict=True)
    ]
    height = int(fig.bbox.height)
    base = _fig_to_pil(fig, dpi=dpi)

    step = max(1, len(local_items) // max(1, max_frames))
    indices = list(range(0, len(local_items), step))
    if len(local_items) - 1 not in indices:
        indices.append(len(local_items) - 1)
    frames: list[Image.Image] = []
    for end_idx in indices:
        frame = base.copy()
        draw = ImageDraw.Draw(frame)
        for px, py in pixel_points[: end_idx + 1]:
            draw.ellipse((px - 4, height - py - 4, px + 4, height - py + 4), fill="#d64545")
        current_ts = ts_list[end_idx]
        draw.rectangle((60, 10, 560, 30), fill="white")
        draw.text(
            (64, 14),
            f"{mode.upper()} | {current_ts.isoformat()} | {end_idx + 1}/{len(local_items)}",
            fill="#222222",
        )
        frames.append(frame.convert("P", palette=Image.Palette.ADAPTIVE))
    frames[0].save(
        path, save_all=True, append_images=frames[1:], duration=350, loop=0, optimize=True
    )
    return len(frames)


def render_global_timelapse_gif(
    timeline: Timeline,
    geo_markers: list[dict[str, Any]],
    world_path: Path,
    path: Path,
    *,
    mode: str,
    max_frames: int = 25,
) -> int:
    from PIL import ImageDraw

    local_items = [
        i for i in timeline.items if not i.is_external_analysis and i.timestamp is not None
    ]
    if not local_items or not geo_markers:
        return 0
    world = (
        json.loads(world_path.read_text(encoding="utf-8"))
        if world_path.is_file()
        else {"features": []}
    )
    dpi = 100
    fig, ax = plt.subplots(figsize=(10, 5.5), dpi=dpi)
    fig.subplots_adjust(left=0.04, right=0.98, top=0.86, bottom=0.14)
    for feat in world.get("features", []):
        geom = feat.get("geometry", {})
        coords = geom.get("coordinates", [])
        polys = coords if geom.get("type") == "MultiPolygon" else [coords]
        for poly in polys:
            if poly and len(poly[0]) >= 3:
                ax.add_patch(
                    Polygon(
                        poly[0],
                        closed=True,
                        facecolor="#e8ecef",
                        edgecolor="#b0bec5",
                        linewidth=0.4,
                    )
                )
    ax.set_xlim(-180, 180)
    ax.set_ylim(-90, 90)
    ax.set_title(f"Global IOC Replay ({mode.upper()})")
    fig.text(
        0.5,
        0.02,
        "Реконструкция наблюдений, не доказанное распространение ВПО; снимок оценки на момент анализа",
        ha="center",
        fontsize=8,
        color="#555555",
    )
    fig.canvas.draw()
    marker_pixels = [
        (ax.transData.transform((m["longitude"], m["latitude"])), m) for m in geo_markers
    ]
    height = int(fig.bbox.height)
    base = _fig_to_pil(fig, dpi=dpi)

    step = max(1, len(local_items) // max(1, max_frames))
    indices = list(range(0, len(local_items), step))
    if len(local_items) - 1 not in indices:
        indices.append(len(local_items) - 1)
    frames: list[Image.Image] = []
    for end_idx in indices:
        frame = base.copy()
        draw = ImageDraw.Draw(frame)
        visible_count = min(
            len(geo_markers),
            max(1, int((end_idx + 1) / len(local_items) * len(geo_markers) + 0.999)),
        )
        for (px, py), m in marker_pixels[:visible_count]:
            r = 5 + min(8, m.get("observations", 1) * 0.5)
            color = RISK_COLORS.get(m.get("risk_level", "low"), "#7f8c8d")
            draw.ellipse(
                (px - r, height - py - r, px + r, height - py + r), fill=color, outline="#222222"
            )
        current_ts, _ = _dated_items(local_items, external=False)[end_idx]
        draw.rectangle((30, 10, 560, 30), fill="white")
        draw.text(
            (34, 14),
            f"{mode.upper()} | {current_ts.isoformat()} | маркеров: {visible_count}",
            fill="#222222",
        )
        frames.append(frame.convert("P", palette=Image.Palette.ADAPTIVE))
    frames[0].save(
        path, save_all=True, append_images=frames[1:], duration=450, loop=0, optimize=True
    )
    return len(frames)
