"""Small NetworkX knowledge graph for agent authorization context."""

from __future__ import annotations

import networkx as nx

from agents.registry import AGENTS


class SentinelGraph:
    def __init__(self) -> None:
        self.graph = nx.DiGraph()
        self._build_base_graph()

    def _build_base_graph(self) -> None:
        for agent_id, agent in AGENTS.items():
            self.graph.add_node(agent_id, kind="agent", label=agent["name"])
            role_id = f"role:{agent['role']}"
            self.graph.add_node(role_id, kind="permission", label=agent["role"])
            self.graph.add_edge(agent_id, role_id, relation="has role")
            for tool in agent["tools"]:
                tool_id = f"tool:{tool}"
                self.graph.add_node(tool_id, kind="tool", label=tool)
                self.graph.add_edge(agent_id, tool_id, relation="may use")
            for resource in agent["resources"]:
                resource_id = f"resource:{resource}"
                self.graph.add_node(resource_id, kind="resource", label=resource)
                self.graph.add_edge(agent_id, resource_id, relation="may access")
            for recipient in agent["recipients"]:
                recipient_id = f"recipient:{recipient}"
                self.graph.add_node(recipient_id, kind="user", label=recipient)
                self.graph.add_edge(agent_id, recipient_id, relation="may email")

    def record_action(self, agent_id: str, tool: str, resource: str, decision: str) -> None:
        action_id = f"action:{agent_id}:{self.graph.number_of_nodes()}:{decision}"
        self.graph.add_node(action_id, kind="action", label=f"{tool}: {decision}")
        if agent_id not in self.graph:
            self.graph.add_node(agent_id, kind="agent", label=agent_id)
        self.graph.add_edge(agent_id, action_id, relation="requested")
        self.graph.add_edge(action_id, f"tool:{tool}", relation="uses")
        resource_id = f"resource:{resource}"
        if resource_id not in self.graph:
            self.graph.add_node(resource_id, kind="resource", label=resource)
        self.graph.add_edge(action_id, resource_id, relation="targets")

    def risk_signal(self, features: dict | None = None) -> tuple[float, str]:
        values = features or {}
        if values.get("cross_agent"):
            return 65.0, "Cross-agent activity pattern is unusual."
        return 0.0, "No suspicious relationship chain detected."

    def snapshot(self) -> dict:
        nodes = []
        positions = nx.spring_layout(self.graph, seed=7) if self.graph.nodes else {}
        for node, attrs in self.graph.nodes(data=True):
            x, y = positions.get(node, (0.0, 0.0))
            nodes.append({
                "id": node, "kind": attrs.get("kind", "other"),
                "label": attrs.get("label", node), "x": float(x), "y": float(y),
            })
        edges = [
            {"source": source, "target": target, "relation": attrs.get("relation", "")}
            for source, target, attrs in self.graph.edges(data=True)
        ]
        return {"nodes": nodes, "edges": edges}
