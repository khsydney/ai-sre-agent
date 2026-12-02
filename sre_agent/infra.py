"""Service ↔ infrastructure correlation: where a service runs (pods, nodes, hosts) and how healthy that is.

No names in code. A service's pods are found from, in order: the alert's own Kubernetes names (scope.k8s), the trace's
processes (`processes[].tags` carry `k8s.pod.name`, `k8s.node.name`, `host.name`, `service.version`), then the usual
convention that a pod is named `<service>-<hash>` or runs a container named like the service. Health comes from the
standard OpenTelemetry Kubernetes metrics; collectors name a few of them differently, so each signal has a short list
of names and the first that answers is used (and remembered per cluster).

The code reports facts per pod and per node, plus a few derived flags the investigator's rules use:
  * `affected_pods` / `pods`: how many of the service's pods show trouble (restarts, memory near the limit, CPU at
    the limit, not ready)
  * `affected_share_one_node`: all troubled pods sit on one node
  * `neighbours_affected`: other workloads on the same nodes that also restarted
It never decides the cause: that is the investigator's job, checked by the ledger's proof rule.
"""

from __future__ import annotations

import time

from .scope import Scope, workload_of_pod

# signal -> metric names to try, most specific first (OpenTelemetry kubeletstats and k8s_cluster receivers). These
# defaults live in conventions.json (a pack adds its own names ahead of them); pod_signals() / node_signals() read them.
def pod_signals() -> dict[str, list[str]]:
    from .pack import conventions
    return conventions()["pod_signals"]


def node_signals() -> dict[str, list[str]]:
    from .pack import conventions
    return conventions()["node_signals"]


MEMORY_NEAR_LIMIT = 0.9
CPU_NEAR_LIMIT = 0.9
_FOUND: dict[tuple[str, str], tuple[float, str | None]] = {}   # (cluster, signal) -> (when, metric name or None)
FOUND_TTL_S = 3600


def _q(v: str) -> str:
    return "'" + str(v).replace("\\", "").replace("'", "") + "'"


def _filter_in(key: str, values) -> str:
    vals = [v for v in dict.fromkeys(values) if v]
    return f"filter({_q(key)}, {', '.join(_q(v) for v in vals)})" if vals else ""


def _and(*parts) -> str:
    return " and ".join(p for p in parts if p)


def place_filter(k8s: dict[str, list[str]]) -> str:
    return _and(_filter_in("k8s.cluster.name", k8s.get("k8s.cluster.name", [])),
                _filter_in("k8s.namespace.name", k8s.get("k8s.namespace.name", [])))


def pods_filter(service: str, pods: list[str], k8s: dict[str, list[str]]) -> str:
    """The service's pods. Inside a known cluster or namespace: the pods already named (by the alert or a trace) plus
    every `<service>-*` pod and every container named like the service, so sibling pods are seen too (a trace shows
    one pod; the question "some pods or all pods" needs them all). With no cluster or namespace: only the named pods,
    or the name convention across the organisation (service_infra flags it when several places answer)."""
    by_name = f"filter('k8s.pod.name', {_q(service + '-*')}) or filter('k8s.container.name', {_q(service)})"
    place = place_filter(k8s)
    if place:
        named = _filter_in("k8s.pod.name", pods)
        return _and(f"({named} or {by_name})" if named else f"({by_name})", place)
    return _filter_in("k8s.pod.name", pods) if pods else f"({by_name})"


def _run(mcp, metric: str, flt: str, agg: str, by: list[str], window: str) -> dict:
    by_s = ", ".join(_q(b) for b in by)
    prog = f"data({_q(metric)}, filter={flt}).{agg}(by=[{by_s}]).publish()" if flt else f"data({_q(metric)}).{agg}(by=[{by_s}]).publish()"
    return mcp.signalflow(prog, window)


def first_metric(mcp, signal: str, names, flt: str, agg: str, by: list[str], window: str, cluster: str = "", now: float | None = None,
                 errors: list | None = None) -> tuple[str | None, dict]:
    """The first metric name of `names` with data for this filter, and its result. The name that answered is tried
    first next time for the same cluster. An empty answer is never remembered: it may only mean that this service has
    no such data, and remembering it blanked the signal for every other service (review, 2 Dec 2026)."""
    now = time.time() if now is None else now
    hit = _FOUND.get((cluster, signal))
    order = list(names)
    if hit and hit[1] and now - hit[0] < FOUND_TTL_S:
        order = [hit[1]] + [n for n in order if n != hit[1]]
    for name in order:
        try:
            r = _run(mcp, name, flt, agg, by, window)
        except Exception as e:  # noqa: BLE001 — a gateway error: try the next name, and say so (an empty answer is not an error)
            if errors is not None:
                errors.append(f"{name}: {type(e).__name__}: {str(e)[:100]}")
            continue
        if r.get("format") == "unrecognised":
            if errors is not None:
                errors.append(f"{name}: the gateway answered in a shape the agent does not know")
            continue
        if r.get("series"):
            _FOUND[(cluster, signal)] = (now, name)
            return name, r
    return None, {"series": []}


def _latest(s: dict):
    st = s.get("stats") or {}
    if st.get("latest_value") is not None:
        return st["latest_value"]
    pts = [v for _, v in s.get("points") or [] if v is not None]
    return pts[-1] if pts else None


def _max(s: dict):
    st = s.get("stats") or {}
    if st.get("max") is not None:
        return st["max"]
    pts = [v for _, v in s.get("points") or [] if v is not None]
    return max(pts) if pts else None


def _min(s: dict):
    st = s.get("stats") or {}
    if st.get("min") is not None:
        return st["min"]
    pts = [v for _, v in s.get("points") or [] if v is not None]
    return min(pts) if pts else None


def placement_from_traces(traces: list[dict]) -> dict[str, dict]:
    """service -> {pods, nodes, hosts, versions, cluster, namespace} from the processes of raw traces."""
    out: dict[str, dict] = {}
    for t in traces or []:
        procs = t.get("processes") or []
        if isinstance(procs, dict):
            procs = [dict(v, id=k) for k, v in procs.items()]
        for p in procs:
            svc = p.get("serviceName")
            if not svc:
                continue
            tags = {x.get("key"): x.get("value") for x in p.get("tags") or [] if isinstance(x, dict)}
            row = out.setdefault(svc, {"pods": [], "nodes": [], "hosts": [], "versions": [], "cluster": [], "namespace": []})
            for key, field in (("k8s.pod.name", "pods"), ("k8s.node.name", "nodes"), ("host.name", "hosts"),
                               ("service.version", "versions"), ("k8s.cluster.name", "cluster"), ("k8s.namespace.name", "namespace")):
                v = tags.get(key)
                if v and v not in row[field]:
                    row[field].append(str(v))
    return out


def _not_detailed(r: dict) -> int:
    """Series the gateway's digest counted but did not detail (it details a subset when there are many)."""
    return int(((r or {}).get("remaining_series") or {}).get("count") or 0)


def service_infra(mcp, service: str, sc: Scope, placed: dict | None, window: str, k8s_hint: dict | None = None,
                  known: set[str] | None = None) -> dict:
    """Pods of one service with their node, restarts, memory and CPU against limits, readiness; plus the flags.
    `k8s_hint` is the cluster and namespace of the case's environment (evidence.k8s_scope_from_logs) for alerts that
    name none. Without any cluster or namespace the pods are found by name in the whole organisation, so every row
    carries its cluster and namespace and `scope_ambiguous` lists them when more than one place answers."""
    placed = placed or {}
    k8s = {k: list(v) for k, v in (sc.k8s or {}).items()}
    for key, field in (("k8s.cluster.name", "cluster"), ("k8s.namespace.name", "namespace")):
        if not k8s.get(key) and placed.get(field):
            k8s[key] = placed[field]
        if not k8s.get(key) and (k8s_hint or {}).get(key):
            k8s[key] = list(k8s_hint[key])
    alert_pods = [p for p in k8s.get("k8s.pod.name", []) if workload_of_pod(p) == service or p.startswith(service + "-")]
    pods = alert_pods or placed.get("pods", [])
    flt = pods_filter(service, pods, k8s)
    cluster = (k8s.get("k8s.cluster.name") or [""])[0]
    by = ["k8s.pod.name", "k8s.node.name", "k8s.container.name", "k8s.cluster.name", "k8s.namespace.name"]
    rows: dict[tuple, dict] = {}
    used: dict[str, str] = {}
    not_detailed = 0
    errors: list[str] = []
    others = set(known or ()) - {service}   # other services of the map: `cart-*` must not take in the pods of `cart-worker`

    def belongs(pod: str, container: str | None) -> bool:
        wl = workload_of_pod(pod)
        if pod in pods or wl == service or container == service:
            return True
        return wl.startswith(service + "-") and wl not in others and not any(wl.startswith(o + "-") and len(o) > len(service) for o in others)
    for signal, names in pod_signals().items():
        agg = "max" if signal in ("restarts", "memory_limit", "cpu_limit", "cpu_throttled") else "mean" if signal != "ready" else "min"
        name, r = first_metric(mcp, signal, names, flt, agg, by, window, cluster, errors=errors)
        if not name:
            continue
        used[signal] = name
        not_detailed = max(not_detailed, _not_detailed(r))
        for s in r.get("series") or []:
            d = s.get("dims") or {}
            pod = d.get("k8s.pod.name") or "?"
            if not belongs(pod, d.get("k8s.container.name")):
                continue
            key = (d.get("k8s.cluster.name"), d.get("k8s.namespace.name"), pod, d.get("k8s.container.name"))
            row = rows.setdefault(key, {"pod": pod, "container": d.get("k8s.container.name"), "node": d.get("k8s.node.name"),
                                        "cluster": d.get("k8s.cluster.name"), "namespace": d.get("k8s.namespace.name")})
            if signal in ("restarts", "cpu_throttled"):   # counters that only grow: what matters is the rise in the window
                lo, hi = _min(s), _max(s)
                rise = (hi - lo) if hi is not None and lo is not None else None
                if signal == "restarts":
                    row["restarts_in_window"] = int(rise) if rise is not None else None
                    row["restarts_total"] = int(hi) if hi is not None else None
                else:
                    row["cpu_throttled_in_window"] = rise
            elif signal == "ready":
                row["ready_min"] = _min(s)
            else:
                row[f"{signal}_latest"] = _latest(s)
                row[f"{signal}_max"] = _max(s)
                st = s.get("stats") or {}
                if st.get("trend_direction") and signal in ("memory", "cpu"):
                    row[f"{signal}_trend"] = st["trend_direction"]
    for row in rows.values():
        if row.get("memory_max") is not None and row.get("memory_limit_latest"):
            row["memory_pct_of_limit"] = round(100 * row["memory_max"] / row["memory_limit_latest"], 1)
        if row.get("cpu_max") is not None and row.get("cpu_limit_latest"):
            row["cpu_pct_of_limit"] = round(100 * row["cpu_max"] / row["cpu_limit_latest"], 1)
        row["trouble"] = [t for t, bad in (
            ("restarted", (row.get("restarts_in_window") or 0) > 0),
            ("memory near limit", (row.get("memory_pct_of_limit") or 0) >= 100 * MEMORY_NEAR_LIMIT),
            ("cpu at limit", (row.get("cpu_pct_of_limit") or 0) >= 100 * CPU_NEAR_LIMIT),
            ("throttled", (row.get("cpu_throttled_in_window") or 0) > 0),
            ("not ready", row.get("ready_min") == 0)) if bad]
    pod_rows = sorted(rows.values(), key=lambda r: (not r["trouble"], str(r["pod"]), str(r.get("container"))))
    pod_names = {(r.get("cluster"), r.get("namespace"), r["pod"]) for r in pod_rows}
    affected = {(r.get("cluster"), r.get("namespace"), r["pod"]): r.get("node") for r in pod_rows if r["trouble"]}
    nodes_of_affected = sorted({n for n in affected.values() if n})
    places = sorted({(str(r.get("cluster")), str(r.get("namespace"))) for r in pod_rows})
    out = {"service": service, "pods": len(pod_names), "affected_pods": len(affected),
           "affected_share_one_node": bool(affected) and len(nodes_of_affected) == 1 and len({r.get("node") for r in pod_rows}) > 1,
           "nodes": sorted({r.get("node") for r in pod_rows if r.get("node")}),
           "versions_in_traces": placed.get("versions", []), "pod_rows": pod_rows[:12], "metrics_used": used,
           "found_pods_by": "alert" if alert_pods else "traces" if placed.get("pods") else "name convention"}
    if len(places) > 1 and not (k8s.get("k8s.cluster.name") or k8s.get("k8s.namespace.name")):
        out["scope_ambiguous"] = [{"cluster": c, "namespace": n} for c, n in places]
        out["note"] = ("pods with this name run in more than one cluster or namespace and the case names none: these rows may "
                       "include another team's pods; do not base a conclusion on them without confirming the cluster")
    if errors:
        out["metric_errors"] = errors[:6]
    if not_detailed:
        out["series_not_detailed"] = not_detailed
        out["note_series"] = "the gateway summarised some series without detail: the pod list may be incomplete"
    return out


def node_health(mcp, nodes: list[str], k8s: dict[str, list[str]], services: list[str], window: str) -> dict:
    """Health of the nodes the services run on, and other workloads on those nodes that restarted (neighbours)."""
    if not nodes:
        return {}
    cluster = (k8s.get("k8s.cluster.name") or [""])[0]
    flt = _and(_filter_in("k8s.node.name", nodes), _filter_in("k8s.cluster.name", k8s.get("k8s.cluster.name", [])))
    out: dict = {"nodes": {n: {} for n in nodes}, "metrics_used": {}}
    for signal, names in node_signals().items():
        agg = "min" if signal == "node_ready" else "max" if signal == "node_memory_pressure" else "mean"
        name, r = first_metric(mcp, signal, names, flt, agg, ["k8s.node.name"], window, cluster)
        if not name:
            continue
        out["metrics_used"][signal] = name
        for s in r.get("series") or []:
            n = (s.get("dims") or {}).get("k8s.node.name")
            if n in out["nodes"]:
                out["nodes"][n][signal] = _latest(s) if signal not in ("node_ready",) else _min(s)
                if signal in ("node_memory", "node_cpu"):
                    out["nodes"][n][f"{signal}_max"] = _max(s)
    # node load from container sums when the node metrics are missing (seen on EKS in Dec 2026)
    for signal in ("memory", "cpu"):
        if f"node_{signal}" in out["metrics_used"]:
            continue
        name, r = first_metric(mcp, f"sum_{signal}", pod_signals()[signal], flt, "sum", ["k8s.node.name"], window, cluster)
        if name:
            out["metrics_used"][f"node_{signal}_from_containers"] = name
            for s in r.get("series") or []:
                n = (s.get("dims") or {}).get("k8s.node.name")
                if n in out["nodes"]:
                    out["nodes"][n][f"containers_{signal}_sum"] = _latest(s)
                    out["nodes"][n][f"containers_{signal}_sum_max"] = _max(s)
    name, r = first_metric(mcp, "neighbour_restarts", pod_signals()["restarts"], flt, "max", ["k8s.pod.name", "k8s.node.name"], window, cluster)
    neighbours = []
    for s in (r.get("series") or []) if name else []:
        d = s.get("dims") or {}
        lo, hi = _min(s), _max(s)
        wl = workload_of_pod(d.get("k8s.pod.name", ""))
        if hi is not None and lo is not None and hi > lo and wl not in services:
            neighbours.append({"workload": wl, "pod": d.get("k8s.pod.name"), "node": d.get("k8s.node.name"), "restarts_in_window": int(hi - lo)})
    out["neighbours_affected"] = neighbours[:10]
    if name and _not_detailed(r):
        out["neighbours_not_detailed"] = _not_detailed(r)   # pods the digest counted without detail: the list may be incomplete
    return out
