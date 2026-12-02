"""Service map for alert correlation and evidence, per environment, with no service names in code.

Nodes are the environment's services and the dependencies they call: databases, caches, queues and outside services
(APM (Application Performance Monitoring) shows these as inferred nodes such as `postgresql:orders` or `redis`). Edges
run caller → callee. Alert correlation (`related`) follows service edges only: a dependency has no outbound calls, so
a path ends there. Shared dependencies are reported separately (`shared_dependencies`): two failing services that use
the same database point at the database, but sharing alone never merges alerts.

Built from the APM service map through the Observability Cloud MCP (Model Context Protocol) gateway and cached per
environment. When the gateway gives nothing, the active pack's map is used (the demo and offline replays), else an
empty map: correlation then rests on the alert's own scope.
"""

from __future__ import annotations

import os
import time
from collections import deque

from . import pack

ENV = os.getenv("DEPLOYMENT_ENVIRONMENT", "").strip()   # used only when an alert names no environment
MAX_HOPS = int(os.getenv("SRE_AGENT_TOPOLOGY_HOPS", "2"))
CACHE_S = int(os.getenv("SRE_AGENT_TOPOLOGY_CACHE_S", "600"))
MAX_SERVICES = int(os.getenv("SRE_AGENT_TOPOLOGY_MAX_SERVICES", "40"))   # one gateway call per service
# Technology names (not customer names) that mark an inferred node as a dependency of a given kind
DEPENDENCY_KINDS = {
    "database": ("postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver", "oracle", "mongodb", "mongo", "cassandra",
                 "cockroachdb", "dynamodb", "db2", "sqlite", "clickhouse", "elasticsearch", "opensearch", "couchbase", "neo4j"),
    "cache": ("redis", "memcached", "valkey", "hazelcast"),
    "queue": ("kafka", "rabbitmq", "sqs", "sns", "nats", "pulsar", "kinesis", "activemq", "pubsub", "eventhubs", "servicebus"),
}


def ignored_services() -> set[str]:
    """Services kept out of the map: load generators call everything, so everything would connect."""
    env = {x.strip() for x in os.getenv("SRE_AGENT_IGNORE_SERVICES", "").split(",") if x.strip()}
    return env | set(pack.get("ignore_services", []))


def is_dependency_name(name: str) -> bool:
    """The APM summary lists inferred databases, caches and queues among the services (`redis`, `postgresql:orders`)."""
    return dependency_kind(name) != "external"


def dependency_kind(name: str) -> str:
    base = str(name or "").split(":", 1)[0].lower()
    for kind, words in DEPENDENCY_KINDS.items():
        if base in words:   # exact: a service called "redis-proxy" or "kafka-consumer" is a service
            return kind
    return "external"


class Graph:
    def __init__(self, edges: dict[str, set[str]], source: str, types: dict[str, str] | None = None, environment: str = ""):
        self.edges, self.source, self.environment = edges, source, environment
        nodes = set(edges) | {b for bs in edges.values() for b in bs}
        self.types = {n: (types or {}).get(n, "service") for n in nodes}

    @property
    def services(self) -> set[str]:
        return {n for n, t in self.types.items() if t == "service"}

    def dependencies_of(self, svc: str) -> list[dict]:
        return [{"name": b, "kind": self.types.get(b, "service")} for b in sorted(self.edges.get(svc, ())) if self.types.get(b) != "service"]

    def callers_of(self, svc: str) -> list[str]:
        return sorted(a for a, bs in self.edges.items() if svc in bs)

    def shared_dependencies(self, svcs) -> list[dict]:
        """Dependencies used by two or more of svcs: a common database or queue is a candidate cause for all of them."""
        users: dict[str, list[str]] = {}
        for s in dict.fromkeys(svcs):
            for d in self.dependencies_of(s):
                users.setdefault(d["name"], []).append(s)
        return [{"name": d, "kind": self.types.get(d), "used_by": u} for d, u in sorted(users.items()) if len(u) > 1]

    def path(self, a: str, b: str, max_hops: int | None = None) -> list[str] | None:
        """Shortest caller → callee path from a to b with at most max_hops edges."""
        max_hops = MAX_HOPS if max_hops is None else max_hops
        if a == b:
            return None
        q, seen = deque([[a]]), {a}   # breadth first with a visited set: the first path found is a shortest one, and a
        while q:                      # large map with cycles costs nodes + edges, not every simple path (review, 2 Dec 2026)
            p = q.popleft()
            if len(p) - 1 >= max_hops:
                continue
            for n in sorted(self.edges.get(p[-1], ())):
                if n == b:
                    return p + [n]
                if n not in seen:
                    seen.add(n)
                    q.append(p + [n])
        return None

    def related(self, xs, ys, max_hops: int | None = None) -> list[str] | None:
        """Shortest call path between any service of xs and any of ys, in either direction; [s] for a shared service."""
        best = None
        for x in xs:
            for y in ys:
                if x == y:
                    return [x]
                for p in (self.path(x, y, max_hops), self.path(y, x, max_hops)):
                    if p and (best is None or len(p) < len(best)):
                        best = p
        return best

    def downstream_most(self, svcs) -> list[str]:
        """Services of svcs with no other service of svcs downstream of them: the first root-cause candidates."""
        s = list(dict.fromkeys(svcs))
        hops = max(len(self.types), 1)   # any distance; path() visits each node once
        return [a for a in s if not any(b != a and self.path(a, b, hops) for b in s)]

    def check_next(self, svcs, max_hops: int | None = None) -> list[dict]:
        """Silent services and dependencies downstream of the root-cause candidates, nearest first. A caller often
        records its callee's failures (the callee then reports no errors), so the real cause may never alert."""
        alerting, out = set(svcs), []
        for cand in self.downstream_most(svcs):
            for target in sorted(set(self.types) - alerting):
                p = self.path(cand, target, max_hops)
                if p and target not in [x["service"] for x in out]:
                    item = {"service": target, "path": p}
                    if self.types.get(target) != "service":
                        item["kind"] = self.types[target]
                    out.append(item)
        return sorted(out, key=lambda x: (len(x["path"]), x["service"]))

    def summary(self, svcs) -> dict:
        svcs = list(dict.fromkeys(svcs))
        out = {"root_candidates": self.downstream_most(svcs), "check_next": self.check_next(svcs), "graph": self.source}
        deps = {s: self.dependencies_of(s) for s in svcs if self.dependencies_of(s)}
        if deps:
            out["dependencies"] = deps
        shared = self.shared_dependencies(svcs)
        if shared:
            out["shared_dependencies"] = shared
        return out


def pack_graph(environment: str = "") -> Graph:
    """The active pack's map (offline fallback); empty without a pack."""
    edges = {k: set(v) for k, v in (pack.get("static_edges", {}) or {}).items()}
    for s in pack.get("services", []):
        edges.setdefault(s, set())
    return Graph(edges, "static" if edges else "none", environment=environment)


def static_graph() -> Graph:   # name kept for callers and tests: the fallback map
    return pack_graph()


_cache: dict = {"at": 0.0, "graph": None, "env": None}


def _norm(name, services: set[str]) -> str | None:
    """`ledger:8084` (an inferred node for a known service) → `ledger`; a known service as is; anything else is a
    dependency and keeps its full name (`postgresql:orders`). Ignored services → None."""
    raw = str(name or "").strip()
    if not raw:
        return None
    base = raw.split(":", 1)[0]
    if raw in ignored_services() or base in ignored_services():
        return None
    if raw in services:
        return raw
    if base in services:
        return base
    return raw


def edges_from_dependencies(service: str, payload: dict, services: set[str] | None = None) -> set[tuple[str, str]]:
    services = (set(services) if services else set(pack.get("services", []))) | {service}
    out = set()
    for d in (payload or {}).get("inboundDependencies") or []:
        a = _norm((d.get("service") or {}).get("name"), services)
        if a and a != service and a in services:   # a caller is always a service
            out.add((a, service))
    for d in (payload or {}).get("outboundDependencies") or []:
        b = _norm((d.get("service") or {}).get("name"), services)
        if b and b != service:
            out.add((service, b))
    return out


def _environment(environment: str | None) -> str:
    return (environment or ENV or pack.get("environment", "") or "").strip()


def _services_in(mcp, env: str) -> list[str]:
    try:
        # not the gateway's exclude_inferred_services flag: on 2 Dec 2026 it returned ONLY the inferred services
        rows = mcp.services_summary(env, "-30m")
        names = [r["service"] for r in rows if isinstance(r, dict) and r.get("service")]
    except Exception:  # noqa: BLE001 — the pack's list covers a gateway failure
        names = []
    names = names or list(pack.get("services", []))
    names = [n for n in dict.fromkeys(names) if n not in ignored_services() and not is_dependency_name(n)]
    if len(names) > MAX_SERVICES:   # say so: a map cut short misses call paths
        from .audit import emit
        emit("sre.topology.truncated", environment=env, services=len(names), kept=MAX_SERVICES,
             note="raise SRE_AGENT_TOPOLOGY_MAX_SERVICES to map every service")
    return names[:MAX_SERVICES]


def fetch_graph(mcp, now: float | None = None, environment: str | None = None) -> Graph:
    """Graph from the live service map (one gateway call per service), cached CACHE_S per environment. Some calls
    failed → live edges plus the pack's map; none succeeded → the pack's map (or an empty one), cached too, so a
    gateway outage does not stall every poll."""
    now = time.time() if now is None else now
    env = _environment(environment)
    if not env:   # nothing to learn a map for: never overwrite a learnt map with an empty one
        return pack_graph("")
    hit = _cache.setdefault("envs", {}).get(env)
    if hit and now - hit[0] < CACHE_S:
        return hit[1]
    edges: dict[str, set[str]] = {}
    ok = fails = 0
    services = _services_in(mcp, env) if env else []
    known = set(services)
    for svc in services:
        try:
            r = mcp.call("o11y_get_apm_service_dependencies",
                         {"environment_name": env, "service_name": svc, "time_range": {"start": "-30m", "stop": "now"}})
            payload = None if r.is_error else r.json()
        except Exception:  # noqa: BLE001 — the pack's map covers any gateway failure
            payload = None
        if not isinstance(payload, dict) or not ({"inboundDependencies", "outboundDependencies"} & set(payload)):
            fails += 1   # an error or an answer in a shape we do not know: counts as a failed call, never as "no edges"
            if fails >= 2 and ok == 0:
                break
            continue
        ok += 1
        edges.setdefault(svc, set())
        for a, b in edges_from_dependencies(svc, payload, known):
            edges.setdefault(a, set()).add(b)
    types = {n: ("service" if n in known else dependency_kind(n)) for n in set(edges) | {b for bs in edges.values() for b in bs}}
    if not ok or not edges:
        g = pack_graph(env)
    elif fails:
        fb = pack_graph(env)
        for a, bs in fb.edges.items():
            edges.setdefault(a, set()).update(bs)
            types.setdefault(a, "service")
            for b in bs:
                types.setdefault(b, fb.types.get(b, "service"))
        g = Graph(edges, "service_map+static", types, env)
    else:
        g = Graph(edges, "service_map", types, env)
    _cache.update(at=now, graph=g, env=env)
    _cache.setdefault("envs", {})[env] = (now, g)
    return g


def current_graph(now: float | None = None, environment: str | None = None) -> Graph:
    """The graph last fetched by `watch` or the console's refresher if under 3 × CACHE_S old and for the same
    environment, else the pack's map (or an empty one). Never calls the gateway, so investigations, eval replays and
    tests stay offline."""
    now = time.time() if now is None else now
    env = (environment or "").strip()
    hit = _cache.get("envs", {}).get(env) if env else None
    if hit and now - hit[0] < 3 * CACHE_S:
        return hit[1]
    g = _cache["graph"]
    fresh = g is not None and now - _cache["at"] < 3 * CACHE_S
    if fresh and (not env or not _cache.get("env") or _cache.get("env") == env):
        return g
    return pack_graph(env)


def known_services(graph: Graph | None = None) -> set[str]:
    g = graph or current_graph()
    return g.services | set(pack.get("services", []))


def services_from_dimensions(dims: dict, graph: Graph | None = None) -> list[str]:
    """Services an incident's dimensions name: the APM service directly, else the Kubernetes workload or pod mapped to
    a known service (pod `ledger-7c9f8-abcde` → `ledger`)."""
    from .scope import from_dimensions, services_for_k8s
    s = from_dimensions(dims)
    out = list(s.services)
    out += [x for x in services_for_k8s(s.k8s, known_services(graph) or None) if x not in out]
    return out


def refresh(mcp, environments, now: float | None = None) -> None:
    """Keep the map of every environment that has alerts (and the default one) fresh; called by the console and
    `watch`. One failed environment never stops the others."""
    for env in dict.fromkeys([e for e in environments if e] + ([_environment(None)] if _environment(None) else [])):
        try:
            fetch_graph(mcp, now, environment=env)
        except Exception:  # noqa: BLE001 — correlation falls back to the pack's map or the alert's own scope
            continue
