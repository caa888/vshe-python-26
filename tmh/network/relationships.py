from __future__ import annotations

from typing import Any

import networkx as nx

from tmh.domain.models import Directness, Finding


def build_ioc_graph(findings: list[Finding]) -> dict[str, Any]:
    graph = nx.MultiDiGraph()
    for finding in findings:
        ioc = finding.ioc
        graph.add_node(
            ioc.id,
            kind=ioc.type.value,
            label=ioc.value,
            origin=ioc.origin.value,
            risk_level=finding.risk.level.value if finding.risk else "unknown",
            risk_score=finding.risk.score if finding.risk else 0,
        )
        for host_id in finding.host_ids:
            if not graph.has_node(host_id):
                graph.add_node(host_id, kind="host", label=host_id, origin="internal")
            graph.add_edge(
                ioc.id,
                host_id,
                relation_type="observed_on",
                source="local",
                directness=Directness.DIRECT.value,
                reference=None,
            )
        for rel in finding.relationships:
            if rel.to_id.startswith("host:"):
                continue
            if not graph.has_node(rel.to_id):
                graph.add_node(
                    rel.to_id,
                    kind=rel.to_id.split(":", 1)[0],
                    label=rel.to_id.split(":", 1)[-1],
                    origin="related",
                    risk_level="related",
                    risk_score=0,
                )
            graph.add_edge(
                rel.from_id,
                rel.to_id,
                relation_type=rel.relation_type,
                source=rel.source,
                directness=rel.directness.value,
                reference=rel.evidence_ids[0] if rel.evidence_ids else None,
            )
    nodes = [{"id": n, **data} for n, data in graph.nodes(data=True)]
    edges = [{"source": u, "target": v, **data} for u, v, data in graph.edges(data=True)]
    return {
        "nodes": nodes,
        "edges": edges,
        "truncated": False,
    }
