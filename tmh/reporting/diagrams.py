from __future__ import annotations

from xml.sax.saxutils import escape, quoteattr

from tmh.network.topology import NetworkGraph
from tmh.reporting.charts import HOST_COLORS


def render_network_svg(graph: NetworkGraph) -> str:
    width, height = 1200, 800
    hosts = sorted(graph.hosts.values(), key=lambda h: h.id)
    positions: dict[str, tuple[int, int]] = {}
    cols = max(1, int(len(hosts) ** 0.5) + 1)
    for idx, host in enumerate(hosts):
        col, row = idx % cols, idx // cols
        positions[host.id] = (140 + col * 220, 110 + row * 160)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#f8f9fa"/>',
        '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 9 5 L 0 9 z" fill="#555"/></marker></defs>',
        '<text x="20" y="30" font-family="sans-serif" font-size="18" font-weight="bold">TMH — Сетевая топология (пассивные наблюдения)</text>',
    ]
    for conn in graph.connections:
        if conn.src_host_id not in positions or conn.dst_host_id not in positions:
            continue
        x1, y1 = positions[conn.src_host_id]
        x2, y2 = positions[conn.dst_host_id]
        label = escape(f"{conn.protocol} {','.join(map(str, conn.ports[:3]))}")
        parts.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#666" stroke-width="1.5" marker-end="url(#arrow)"/>'
            f'<text x="{(x1 + x2) // 2}" y="{(y1 + y2) // 2 - 6}" font-family="sans-serif" font-size="11" fill="#333">{label}</text>'
        )
    for host in hosts:
        x, y = positions[host.id]
        color = HOST_COLORS.get(host.status.value, "#7f8c8d")
        ip = escape(host.addresses[0] if host.addresses else host.id)
        status = escape(host.status.value)
        parts.append(
            f'<g><rect x="{x - 80}" y="{y - 35}" width="160" height="70" rx="8" fill="#ffffff" stroke="{color}" stroke-width="3"/>'
            f'<text x="{x}" y="{y - 8}" text-anchor="middle" font-family="sans-serif" font-size="13" font-weight="bold">{ip}</text>'
            f'<text x="{x}" y="{y + 14}" text-anchor="middle" font-family="sans-serif" font-size="11" fill="#555">{status}</text></g>'
        )
    parts.append("</svg>")
    return "\n".join(parts)


def render_drawio(graph: NetworkGraph) -> str:
    cells = [
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>',
    ]
    subnet_ids: dict[str, str] = {}
    for idx, (zone, subnet) in enumerate(sorted(graph.subnets.items())):
        cell_id = f"zone_{idx}"
        subnet_ids[zone] = cell_id
        label = subnet["label"]
        y = 80 + idx * 260
        cells.append(
            f'<mxCell id={quoteattr(cell_id)} value={quoteattr(label)} style="rounded=1;whiteSpace=wrap;html=1;fillColor=#eef3f8;strokeColor=#90a4ae;dashed=1;verticalAlign=top;" vertex="1" parent="1">'
            f'<mxGeometry x="40" y="{y}" width="1120" height="220" as="geometry"/></mxCell>'
        )
    zone_counts: dict[str, int] = {}
    for host in sorted(graph.hosts.values(), key=lambda h: h.id):
        zone_idx = list(subnet_ids).index(host.zone) if host.zone in subnet_ids else 0
        col = zone_counts.get(host.zone, 0)
        zone_counts[host.zone] = col + 1
        x = 80 + (col % 5) * 210
        y = 120 + zone_idx * 260 + (col // 5) * 90
        parent = subnet_ids.get(host.zone, "1")
        label = f"{host.addresses[0] if host.addresses else host.id}\n{host.status.value}"
        color = HOST_COLORS.get(host.status.value, "#7f8c8d")
        cells.append(
            f'<mxCell id={quoteattr(host.id)} value={quoteattr(label)} style="rounded=1;whiteSpace=wrap;html=1;fillColor=#ffffff;strokeColor={color};strokeWidth=2;" vertex="1" parent={quoteattr(parent)}>'
            f'<mxGeometry x="{x - 40}" y="{y - 80}" width="170" height="60" as="geometry"/></mxCell>'
        )
    for idx, conn in enumerate(graph.connections):
        if conn.src_host_id not in graph.hosts or conn.dst_host_id not in graph.hosts:
            continue
        label = f"{conn.protocol}:{','.join(map(str, conn.ports[:3]))}"
        cells.append(
            f'<mxCell id="edge_{idx}" value={quoteattr(label)} style="endArrow=classic;html=1;" edge="1" parent="1" source={quoteattr(conn.src_host_id)} target={quoteattr(conn.dst_host_id)}>'
            '<mxGeometry relative="1" as="geometry"/></mxCell>'
        )
    legend_y = 80 + max(1, len(subnet_ids)) * 260 + 20
    cells.append(
        f'<mxCell id="legend" value="Легенда: красный — IOC observed; оранжевый — потенциально затронут; жёлтый — связанный; фиолетовый — подтверждён; зелёный — совпадений нет; серый — неизвестно" style="text;html=1;align=left;verticalAlign=middle;" vertex="1" parent="1">'
        f'<mxGeometry x="40" y="{legend_y}" width="1100" height="40" as="geometry"/></mxCell>'
    )
    return (
        '<mxfile host="tmh" modified="2026-12-12T00:00:00.000Z" agent="TMH" version="24.0.0">'
        '<diagram id="tmh-topology" name="Network Topology">'
        '<mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="1200" pageHeight="900" math="0" shadow="0">'
        f"<root>{''.join(cells)}</root></mxGraphModel></diagram></mxfile>"
    )
