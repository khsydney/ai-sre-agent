"""Deterministic evidence collector (section 3.2 step 2). Code builds the first bundle before the model sees anything;
every section is redacted, scanned and clipped by tools.clip.

General agent (Dec 2026): no customer, service, environment or index names in code. The bundle is the same for any
alert, built from the alert's scope (scope.py: environment, services, Kubernetes names from the alert's dimensions or
its detector's program) and the environment's service map (topology.py):
  1. services_change          every service's traffic, errors and latency now against the hour before, most changed first
  2. dependencies_<svc>        callers and callees from the service map, with databases, caches and queues, and the
                               dependencies two services in scope share
  3. exemplar_traces_<svc>, trace_<svc>_error   error traces; each span carries its process's pod, node, host and version
  4. infra_<svc>               the service's pods: node, restarts, memory and CPU against limits, readiness (infra.py)
  5. infra_nodes               those nodes' health, and other workloads on them that restarted
  6. spl_log_sources, spl_log_errors, spl_log_first_seen, spl_log_error_fields
                               logs found through the indexed environment and service fields (no index name needed),
                               grouped into error signatures with their onset, and the field values errors concentrate on
  7. pack sections             only with SRE_AGENT_PACK: the estate's own queries (pack.py)

Config-change markers (change events that name the changed setting) are hidden unless SRE_AGENT_MARKERS=show, so the
model diagnoses from telemetry; `--no-marker` hides them in every case.
"""

from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass, field

from . import infra, pack
from .cancel import check_current as _stop_point
from .scope import Scope, merge, services_for_k8s
from .tools import RAW_FIELD_NAME, clip, summarise_signalflow, window_minutes

ENV = os.getenv("DEPLOYMENT_ENVIRONMENT", "").strip()   # only when neither the alert nor the pack names one
MARKERS = os.getenv("SRE_AGENT_MARKERS", "hide").lower()   # show | hide (default)
MAX_DEEP_SERVICES = int(os.getenv("SRE_AGENT_EVIDENCE_SERVICES", "2"))
INDEX = str(pack.get("index", "") or "")   # the pack's index, a fallback when log discovery finds nothing


def markers_shown(marker_mode: bool = True) -> bool:
    return bool(marker_mode) and MARKERS == "show"


def detector_hints() -> list[tuple[str, str | None]]:
    """Detector-name fragment -> service, from the active pack only (a hint for detectors whose program names no
    service). The general path reads the alert's scope instead (scope.py)."""
    return [(str(a), b) for a, b in pack.get("detector_hints", [])]


# --- log queries: generic first, the pack's added -------------------------------------------------------------------

def _field(name: str) -> str:
    return f"'{name}'" if "." in name else name   # eval needs quotes around field names with dots


def log_terms() -> dict[str, str]:
    """Search pieces built from conventions.json (and the pack's additions): an event is a problem when one of the
    level fields says so or it carries an error or exception type; its signature is the first naming field present."""
    from .pack import conventions
    c = conventions()["log"]
    levels = ", ".join(c["error_levels"])
    errors = " OR ".join([f"{f} IN ({levels})" for f in c["level_fields"]] + [f"{f}=*" for f in c["error_type_fields"]])
    sig = ", ".join(_field(f) for f in c["signature_fields"])
    svc = ", ".join(_field(f) for f in c["service_fields"])
    return {"errors": f"({errors})", "signature": f"eval sig=substr(coalesce({sig}, punct), 1, 120), svc=coalesce({svc})"}


GENERIC_SPL = {
    "log_errors": "search {where} {match} earliest={earliest} {errors} | {signature} | stats count by svc sig | sort -count | head 40",
    "log_first_seen": "search {where} {match} earliest={earliest} {errors} | {signature}"
                      " | stats min(_time) as first max(_time) as last count by svc sig | eval minutes_since_last=round((now()-last)/60, 1), "
                      "first=strftime(first, \"%Y-%m-%dT%H:%M:%S%z\"), last=strftime(last, \"%Y-%m-%dT%H:%M:%S%z\") | sort first | head 25",
    "log_error_fields": "search {where} {match} earliest={earliest} {errors}" +
                        " | fieldsummary maxvals=3 | where distinct_count<=30 AND count>=3 AND NOT match(field, "
                        "\"^(_|date_|punct$|linecount$|timestamp$|time$|trace|span|splunk_server$|host$|index$|source$|sourcetype$|eventtype$|tag|message$|body$|sig$"
                        # identity of the place, the same on every event of a service: it crowded out the fields that matter (live run, 2 Dec 2026)
                        "|cloud\\.|os\\.|process\\.|telemetry\\.|otel\\.|container\\.i|k8s\\..*uid$|k8s\\.cluster|k8s\\.namespace|deployment\\.environment|service\\.name$|com\\.splunk)\") "
                        "| sort -count | head 20 | table field count distinct_count values",
    "log_events_by_service": "search {where} {match} earliest={earliest} | {signature} | stats count by svc sig | sort -count | head 60",
}
NO_MARKER_TEMPLATES_HIDDEN = set(pack.get("marker_templates", []) or ["config_changes"])   # hidden unless markers are shown
ONSET_WINDOW = "-1h"   # first-seen looks further back than the incident window so the onset is inside it
_SAFE_VALUE = re.compile(r"^[A-Za-z0-9._:/@+-]{1,120}$")


def _templates() -> dict[str, str]:
    return {**GENERIC_SPL, **{k: str(v) for k, v in (pack.get("spl_templates", {}) or {}).items()}}


SPL_TEMPLATES = _templates()   # names offered to the model by toolset.py; refreshed by refresh_templates()


def refresh_templates() -> None:
    SPL_TEMPLATES.clear()
    SPL_TEMPLATES.update(_templates())


def hide_markers(rows: list[dict]) -> list[dict]:
    """Rows without the estate's change markers (pack field marker_events, e.g. the demo's flag-change events) and
    without feature-flag fields: with markers hidden the model must diagnose from telemetry, also in general sections."""
    marks = {str(m) for m in pack.get("marker_events", [])}
    if not marks:
        return rows
    return [r for r in rows if str(r.get("sig") or r.get("event") or "") not in marks and not str(r.get("field") or "").startswith("feature_flag")]


def clean_rows(rows: list[dict], max_len: int = 200) -> list[dict]:
    """Rows of the code's own log searches, as safe as the model's: no free-text field (a field summary would list
    the values of `msg` or a stack trace), long values cut."""
    out = []
    for r in rows:
        if not isinstance(r, dict) or RAW_FIELD_NAME.search(str(r.get("field") or "")):
            continue
        out.append({k: (v[:max_len] + "…" if isinstance(v, str) and len(v) > max_len else v) for k, v in r.items() if not RAW_FIELD_NAME.search(str(k))})
    return out


def _quote(v: str) -> str | None:
    return f'"{v}"' if _SAFE_VALUE.match(str(v or "")) else None


def log_match(environment: str, services: list[str]) -> str:
    """Search terms for the case's logs: the services on the conventional service fields if known, else the
    environment on the conventional environment fields."""
    from .pack import conventions
    c = conventions()["log"]
    svcs = [q for q in (_quote(s) for s in services) if q]
    if svcs:
        return "(" + " OR ".join(f"{f}={q}" for q in svcs for f in c["service_fields"]) + ")"
    env = _quote(environment)
    return "(" + " OR ".join(f"{f}={env}" for f in c["environment_fields"]) + ")" if env else ""


DISCOVERY_WINDOW = os.getenv("SRE_AGENT_LOG_DISCOVERY_WINDOW", "-24h")   # sources are stable; a healthy service can be quiet


def discovery_terms(environment: str, services: list[str]) -> list[str]:
    """tstats terms to find where the case's logs are, most specific first (indexed fields only)."""
    from .pack import conventions
    c = conventions()["log"]
    out = []
    env = _quote(environment)
    if env:
        out += [f"{f}={env}" for f in c["environment_fields"]]
    svcs = [q for q in (_quote(s) for s in services) if q]
    if svcs:
        out.append("(" + " OR ".join(f"{f}={q}" for q in svcs for f in c["service_fields"] if f != "k8s.container.name") + ")")
    return out


def render_template(name: str, earliest: str = "-15m", where: str | None = None, match: str = "") -> str:
    """A template with its log sources filled in. Pack templates use {index}; generic ones {where} and {match}."""
    where = where or (f"index={INDEX}" if INDEX else "index=*")
    return SPL_TEMPLATES[name].format(index=INDEX or "*", earliest=earliest, where=where, match=match, **log_terms())


# --- traces ----------------------------------------------------------------------------------------------------------

TRACE_TAGS = ("error", "otel.status_code", "http.response.status_code", "http.status_code", "http.route", "peer.service",
              "exception.type", "error.type", "db.system", "db.system.name", "db.operation.name", "db.namespace",
              "messaging.system", "server.address", "rpc.service") + tuple(pack.get("trace_tags", []))
PROCESS_TAGS = ("k8s.pod.name", "k8s.node.name", "host.name", "service.version", "k8s.namespace.name", "k8s.cluster.name")
METRIC_SECTIONS = ("services_summary", "services_change", "dependencies_", "exemplar_", "trace_", "metric_", "apm_",
                   "infra_", "placement_", "pack_metric_")


def metric_sections() -> tuple[str, ...]:
    """Section-name prefixes that count as metric or trace proof: the general ones plus the active pack's own
    metric sections (their names come from the pack, not from code)."""
    return METRIC_SECTIONS + tuple(str(x.get("name")) for x in pack.get("signalflow_sections", []) if x.get("name"))


def _process_tags(d: dict) -> dict[str, dict]:
    procs = (d or {}).get("processes") or []
    if isinstance(procs, dict):
        procs = [dict(v, id=k) for k, v in procs.items()]
    return {str(p.get("id")): {t.get("key"): t.get("value") for t in p.get("tags") or [] if isinstance(t, dict) and t.get("key") in PROCESS_TAGS}
            for p in procs if isinstance(p, dict)}


def compact_trace(d: dict, top: int = 15) -> dict:
    """A full trace is ~100 KB; keep the slowest spans and every error span with a few tags the investigator needs,
    and where each ran (pod, node, host, version from the span's process)."""
    spans = (d or {}).get("spans") or []
    procs = _process_tags(d)
    rows = []
    for s in spans:
        tags = {t.get("key"): t.get("value") for t in (s.get("tags") or []) if isinstance(t, dict) and t.get("key") in TRACE_TAGS}
        err = str(tags.pop("error", "")).lower() == "true" or tags.get("otel.status_code") == "ERROR"   # the raw tag is a string
        rows.append({"service": s.get("serviceName"), "operation": s.get("operationName"), "duration_ms": round((s.get("duration") or 0) / 1000, 1),
                     "error": err, **tags, **{k.split(".")[-2] if k.startswith("k8s.") else k: v for k, v in procs.get(str(s.get("processID")), {}).items()}})
    rows.sort(key=lambda r: (not r["error"], -r["duration_ms"]))
    return {"trace_id": spans[0].get("traceID") if spans else None, "span_count": len(spans), "spans": rows[:top]}


def signal_of(evidence_id: str, tool_log: list[dict] | None = None) -> str:
    """'log', 'metric_trace' or '' (unknown) for a bundle section name or an investigator tool_use id."""
    eid = str(evidence_id or "")
    for entry in tool_log or []:
        if entry.get("id") == eid:
            return "log" if entry.get("tool") in ("spl", "spl_template") else "metric_trace"
    if eid.startswith("spl"):
        return "log"
    if eid.startswith(metric_sections()):
        return "metric_trace"
    return ""


SCOPE_RE = re.compile(r"\[services in scope: ([A-Za-z0-9_.:, -]+)\]")


def affected_services(detector_names: list[str]) -> list[str]:
    """Services named in operator questions ("[services in scope: a, b]", console pseudo-incidents), then the active
    pack's detector-name hints. Alerts carry their own scope (scope.py), which callers merge in first."""
    out = []
    for d in detector_names:
        m = SCOPE_RE.search(d)
        for svc in (x.strip() for x in (m.group(1).split(",") if m else [])):
            if re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", svc) and svc not in out:
                out.append(svc)
    for d in detector_names:
        for frag, svc in detector_hints():
            if frag.lower() in d.lower() and svc and svc not in out:
                out.append(svc)
                break
    return out


@dataclass
class Bundle:
    sections: dict = field(default_factory=dict)
    tainted: list[str] = field(default_factory=list)
    tool_calls: int = 0
    errors: list[str] = field(default_factory=list)
    services: list[dict] = field(default_factory=list)   # every service's numbers, for the console's service map
    environment: str = ""
    focus: list[str] = field(default_factory=list)        # the services the deep dive covered
    log_where: str = ""                                    # discovered log sources, for the investigator's log tools
    log_match: str = ""
    log_pin: str = ""                                      # the environment term every log search of the case must keep
    log_indexes: list[str] = field(default_factory=list)
    k8s: dict = field(default_factory=dict)                # cluster and namespace the case's pods run in

    def add(self, name: str, tool: str, data, note: str = ""):
        env = clip(tool, data, note=note)
        self.sections[name] = env.to_text()
        self.tainted.extend(env.injection_flags)
        self.tool_calls += 1

    def as_text(self) -> str:
        return "\n\n".join(f"### {k}\n{v}" for k, v in self.sections.items())


def service_rows(rows) -> list[dict]:
    """The services summary as short rows of numbers (no links, no health text): the console's service map shows them
    in each box. The audit preview of the same section is cut at 700 characters, about two services."""
    out = []
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict) or not r.get("service"):
            continue
        try:
            out.append({"service": str(r["service"])[:80], "requests": int(r.get("requests") or 0), "errors": int(r.get("errors") or 0),
                        "error_rate": round(float(r.get("error_rate") or 0), 5),
                        **{k: round(float(r.get(k) or 0), 1) for k in ("p50_ms", "p90_ms", "p99_ms")}})
        except (TypeError, ValueError, OverflowError):
            continue   # a row with a value that is not a number is left out, never guessed
    return out[:40]


def services_change(now_rows: list[dict], before_rows: list[dict]) -> list[dict]:
    """Each service now against the hour before, most changed first (error rate, then latency, then traffic)."""
    before = {r["service"]: r for r in before_rows}
    out = []
    for r in now_rows:
        b = before.get(r["service"], {})
        er_now, er_before = float(r.get("error_rate") or 0), float(b.get("error_rate") or 0)
        p90_now, p90_before = float(r.get("p90_ms") or 0), float(b.get("p90_ms") or 0)
        req_now, req_before = float(r.get("requests") or 0), float(b.get("requests") or 0)
        row = {"service": r["service"], "requests": int(req_now), "errors": int(r.get("errors") or 0),
               "error_rate": round(er_now, 4), "error_rate_before": round(er_before, 4) if b else None,
               "p90_ms": round(p90_now, 1), "p90_ms_before": round(p90_before, 1) if b else None,
               "requests_before": int(req_before) if b else None}
        row["p90_ratio"] = round(p90_now / p90_before, 2) if p90_before else None
        row["score"] = round(max(er_now - er_before, 0) * 100 + max((row["p90_ratio"] or 1) - 1, 0) * 10, 2)
        out.append(row)
    return sorted(out, key=lambda x: (-x["score"], -x["error_rate"], -x["p90_ms"]))


def focus_from_overview(ranked: list[dict]) -> list[str]:
    """Services to examine when the alert names none: the worst now, not only the most changed. A fault that began
    more than an hour ago has no change left to show, and ranking by change alone sent the deep dive to the wrong
    services (live run on another estate, 2 Dec 2026). Inferred endpoints (`name:port`) and databases, caches and
    queues are callees to check, not services to dive into."""
    from . import topology
    cands = [r for r in ranked if ":" not in r["service"] and not topology.is_dependency_name(r["service"])
             and (r["score"] > 0 or r["error_rate"] > 0)]
    cands.sort(key=lambda r: -(r["error_rate"] * 100 + r["score"]))
    return [r["service"] for r in cands]


# --- environment for alerts that name none (Kubernetes alerts) ---------------------------------------------------------

_ENV_CACHE: dict[str, tuple[float, str]] = {}


def _tstats(splunk, where: str, by: str, head: int = 5) -> list[dict]:
    q = f"| tstats count where index=* {where} by {by} | sort -count | head {head}"
    return (splunk.splunk_run_query(q, earliest_time=DISCOVERY_WINDOW, max_results=head) or {}).get("results") or []


def environment_from_logs(splunk, k8s: dict) -> str:
    """The environment of the logs that come from this cluster and namespace (indexed OpenTelemetry fields). This is
    the reliable way for a Kubernetes alert: a service name alone can exist in several environments of a shared org."""
    from .pack import conventions
    terms = [f"{k}={q}" for k in ("k8s.cluster.name", "k8s.namespace.name") for q in [_quote((k8s.get(k) or [""])[0])] if q]
    if not terms:
        return ""
    for f in conventions()["log"]["environment_fields"]:
        rows = _tstats(splunk, " ".join(terms), f, 3)
        if rows and rows[0].get(f):
            return str(rows[0][f])
    return ""


def k8s_scope_from_logs(splunk, environment: str) -> dict:
    """Cluster and namespace of an environment, from its logs: an APM alert names an environment but no cluster, and
    pods found by name alone can belong to another team's cluster (seen 2 Dec 2026 in a shared org)."""
    from .pack import conventions
    env = _quote(environment)
    if not env:
        return {}
    for f in conventions()["log"]["environment_fields"]:
        rows = _tstats(splunk, f"{f}={env}", "k8s.cluster.name k8s.namespace.name")
        out = {k: list(dict.fromkeys(str(r[k]) for r in rows if r.get(k))) for k in ("k8s.cluster.name", "k8s.namespace.name")}
        out = {k: v for k, v in out.items() if v}
        if out:
            return out
    return {}


def find_environment(mcp, services: list[str], now: float | None = None, place: str = "") -> str:
    """Fallback: the first APM environment that has these services. By name only, so in a shared org it can pick
    another team's environment; callers say so in the bundle. Cached for an hour per place and service."""
    now = time.time() if now is None else now
    for s in services:
        hit = _ENV_CACHE.get(f"{place}|{s}")
        if hit and now - hit[0] < 3600:
            return hit[1]
    if not services:
        return ""
    try:
        r = mcp.call("o11y_get_apm_environments", {})
        data = r.json() or {}
        envs = [e.get("name") if isinstance(e, dict) else str(e) for e in (data.get("environments") or data.get("items") or [])]
    except Exception:  # noqa: BLE001 — no environment: the APM sections are skipped and say why
        return ""
    for env in [e for e in envs if e][:25]:
        try:
            names = {r["service"] for r in mcp.services_summary(env, "-30m")}
        except Exception:  # noqa: BLE001
            continue
        hit = next((s for s in services if s in names), None)
        if hit:
            for s in services:
                if s in names:   # only the services really found there (review, 2 Dec 2026)
                    _ENV_CACHE[f"{place}|{s}"] = (now, env)
            return env
    return ""


# --- the bundle ------------------------------------------------------------------------------------------------------

def _try(b: Bundle, label: str, fn):
    try:
        return fn()
    except Exception as e:  # noqa: BLE001 — one failed section never stops the bundle
        b.errors.append(f"{label}: {type(e).__name__}: {e}"[:300])
        return None


def collect(mcp, splunk, detector_names: list[str], window: str = "-15m", marker_mode: bool = True,
            case_scope: Scope | None = None, graph=None) -> Bundle:
    b = Bundle()
    marker_mode = markers_shown(marker_mode)
    sc = case_scope or Scope()
    from . import topology
    graph = graph or topology.current_graph(environment=sc.environment)
    named = list(dict.fromkeys(sc.services + services_for_k8s(sc.k8s, graph.services or None) + affected_services(detector_names)))
    env = sc.environment or ENV or str(pack.get("environment", "") or "")
    if not env and (sc.k8s.get("k8s.cluster.name") or sc.k8s.get("k8s.namespace.name")):
        _stop_point("evidence collection (environment of the alert, from its cluster and namespace)")
        env = _try(b, "environment from logs", lambda: environment_from_logs(splunk, sc.k8s)) or ""
    if not env and named:
        _stop_point("evidence collection (environment of the alert, by service name)")
        place = "/".join((sc.k8s.get(k) or [""])[0] for k in ("k8s.cluster.name", "k8s.namespace.name"))
        env = _try(b, "environment", lambda: find_environment(mcp, named, place=place)) or ""
        if env:
            b.errors.append(f"environment: '{env}' was picked because it has a service named {named[0]}; the alert names no "
                            "environment and its logs did not say; another environment may use the same service name")
    b.environment = env
    # an alert that names an environment but no cluster: learn the cluster and namespace before looking for pods
    k8s_hint: dict = {}
    if env and not (sc.k8s.get("k8s.cluster.name") or sc.k8s.get("k8s.namespace.name")):
        _stop_point("evidence collection (cluster and namespace of the environment)")
        k8s_hint = _try(b, "cluster of the environment", lambda: k8s_scope_from_logs(splunk, env)) or {}

    # the service map for this environment, when nothing refreshed it yet (a one-off investigation; the console and
    # `watch` keep it fresh): callee chains and shared dependencies need it
    if env and graph.source == "none":
        _stop_point("evidence collection (service map)")
        graph = _try(b, "service map", lambda: topology.fetch_graph(mcp, environment=env)) or graph

    # 1. every service now against the hour before
    now_rows: list[dict] = []
    ranked: list[dict] = []
    if env:
        _stop_point("evidence collection (services summary)")
        now_rows = _try(b, "services_summary", lambda: mcp.services_summary(env, window)) or []
        if now_rows:
            b.add("services_summary", "o11y_get_apm_services_summary", now_rows)
            b.services = service_rows(now_rows)
            # the hour before the incident window, whatever the window is (a fixed -75m gave 15 minutes for -1h)
            before_start = f"-{int(window_minutes(window) + 60)}m"
            before_rows = _try(b, "services_before", lambda: mcp.services_summary(env, before_start, window)) or []
            ranked = services_change(now_rows, before_rows)
            if before_rows:
                b.add("services_change", "o11y_get_apm_services_summary", ranked,
                      note="each service in the incident window against the hour before it; most changed first")
    else:
        b.errors.append("environment: the alert names no environment and none could be found; APM sections skipped")
    # the deep dive covers the services the alert names; an alert that names none (a business metric) gets the
    # services that changed most, so the evidence still starts somewhere specific
    focus = (named or focus_from_overview(ranked))[:MAX_DEEP_SERVICES]
    b.focus = focus

    # 2. callers, callees and dependencies
    for svc in focus:
        if not env:
            break
        _stop_point(f"evidence collection (dependencies of {svc})")
        r = _try(b, f"dependencies {svc}", lambda svc=svc: mcp.call("o11y_get_apm_service_dependencies",
                 {"environment_name": env, "service_name": svc, "time_range": {"start": window, "stop": "now"}}))
        if r is not None:
            b.add(f"dependencies_{svc}", "o11y_get_apm_service_dependencies", r.json() or r.text[:4000])
    topo = graph.summary(focus) if focus else {}
    if topo.get("dependencies") or topo.get("shared_dependencies") or topo.get("check_next"):
        b.add("dependencies_map", "service_map", {k: topo[k] for k in ("root_candidates", "check_next", "dependencies", "shared_dependencies", "graph") if k in topo},
              note="from the cached service map: callee chains, databases, caches and queues; shared ones are common candidates")

    # 3. error traces, with where each span ran
    raw_traces: list[dict] = []
    for svc in focus:
        if not env:
            break
        _stop_point(f"evidence collection (traces of {svc})")
        r = _try(b, f"traces {svc}", lambda svc=svc: mcp.call("o11y_get_apm_exemplar_traces",
                 {"environment_name": env, "service_name": svc, "exemplar_type": "err", "time_range": {"start": window, "stop": "now"}}))
        if r is not None and getattr(r, "is_error", False):   # a failed search is said, not shown as "no failing traces"
            b.errors.append(f"traces {svc}: the gateway's trace search failed: {str(r.text)[:160]}")
            r = None
        body_ = (r.json() if r is not None else None)
        ex = [e for e in (body_.get("items") or []) if isinstance(e, dict) and isinstance(e.get("item"), dict)] if isinstance(body_, dict) else []
        if r is not None and not isinstance(body_, dict):
            b.errors.append(f"traces {svc}: the gateway's trace search answered in a shape the agent does not know")
        elif r is not None:
            b.add(f"exemplar_traces_{svc}", "o11y_get_apm_exemplar_traces",
                  [{k: e.get("item", {}).get(k) for k in ("traceId", "initiatingService", "durationMicros", "serviceSpanCounts")} for e in ex[:3]])
        if ex:
            t = _try(b, f"trace {svc}", lambda ex=ex: mcp.call("o11y_get_apm_trace_tool", {"trace_id": ex[0]["item"]["traceId"]}))
            if t is not None:
                raw = t.json()
                ct = _try(b, f"trace {svc}", lambda raw=raw: compact_trace(raw)) if isinstance(raw, dict) and not getattr(t, "is_error", False) else None
                if ct is not None:
                    raw_traces.append(raw)
                    b.add(f"trace_{svc}_error", "o11y_get_apm_trace_tool", ct,
                          note="slowest and error spans of the first erroring trace, with each span's pod, node and version")
                else:
                    b.errors.append(f"trace {svc}: the trace could not be read")

    # 4-5. where the services run and how healthy that is
    placed = _try(b, "placement", lambda: infra.placement_from_traces(raw_traces)) or {}
    nodes: list[str] = []
    k8s = {**k8s_hint, **dict(sc.k8s)}
    for svc in focus:
        _stop_point(f"evidence collection (infrastructure of {svc})")
        rep = _try(b, f"infra {svc}", lambda svc=svc: infra.service_infra(mcp, svc, sc, placed.get(svc), window, k8s_hint, known=graph.services))
        if rep and rep.get("pods"):
            b.add(f"infra_{svc}", "o11y_execute_signalflow_program", rep,
                  note="pods of the service: node, restarts in the window, memory and CPU against limits, readiness")
            nodes += [n for n in rep.get("nodes", []) if n not in nodes]
            for key, field_ in (("k8s.cluster.name", "cluster"), ("k8s.namespace.name", "namespace")):
                if not k8s.get(key) and (placed.get(svc) or {}).get(field_):
                    k8s[key] = placed[svc][field_]
        elif rep is not None:
            failed = rep.get("metric_errors") or []
            b.errors.append(f"infra {svc}: the metric queries failed ({'; '.join(failed[:3])})" if failed
                            else f"infra {svc}: no Kubernetes metrics found for this service's pods")
    if nodes:
        _stop_point("evidence collection (node health)")
        nh = _try(b, "node health", lambda: infra.node_health(mcp, nodes[:6], k8s, focus, window))
        if nh:
            b.add("infra_nodes", "o11y_execute_signalflow_program", nh,
                  note="the nodes the services run on, and other workloads on them that restarted in the window")

    # 6. logs: find them, then error signatures, onset and the fields errors concentrate on
    _stop_point("evidence collection (log sources)")
    match = log_match(env, focus)
    where = ""
    rows: list[dict] = []
    for term in discovery_terms(env, focus):
        q = f"| tstats count where index=* {term} by index sourcetype | sort -count | head 5"
        r = _try(b, "log sources", lambda q=q: splunk.splunk_run_query(q, earliest_time=DISCOVERY_WINDOW, max_results=10))
        rows = (r or {}).get("results") or []
        if rows:
            b.add("spl_log_sources", "splunk_run_query", {"query": r.get("query", q), "results": rows, "window": DISCOVERY_WINDOW})
            if not term.startswith("("):   # found by the environment field: every search of the case keeps that term,
                b.log_pin = term           # so a service of the same name in another environment is not counted
                match = f"{term} {match}" if focus else match
            break
    if rows:
        terms = [f"(index={x['index']} sourcetype={_quote(x['sourcetype']) or '*'})" for x in rows[:3] if x.get("index") and _SAFE_VALUE.match(str(x["index"]))]
        where = "(" + " OR ".join(terms) + ")" if terms else ""
        b.log_indexes = [x["index"] for x in rows[:3] if x.get("index") and _SAFE_VALUE.match(str(x["index"]))]
    if not where and INDEX:
        where = f"index={INDEX}"
        b.log_indexes = [INDEX]
    b.log_where, b.log_match = where, match
    b.k8s = {k: v for k, v in k8s.items() if k in ("k8s.cluster.name", "k8s.namespace.name") and v}
    if where:
        for name in ("log_errors", "log_first_seen", "log_error_fields"):
            w = ONSET_WINDOW if name == "log_first_seen" else window
            _stop_point(f"evidence collection (log query {name})")
            spl = render_template(name, w, where=where, match=match)
            r = _try(b, f"spl {name}", lambda spl=spl, w=w: splunk.splunk_run_query(spl, earliest_time=w, max_results=60))
            if r is not None:
                rows_ = clean_rows(r["results"] if marker_mode else hide_markers(r["results"]))
                b.add(f"spl_{name}", "splunk_run_query", {"query": r["query"], "results": rows_, "result_count": r.get("result_count")})
                if name == "log_errors" and not r["results"]:
                    spl2 = render_template("log_events_by_service", window, where=where, match=match)
                    r2 = _try(b, "spl log_events_by_service", lambda spl2=spl2: splunk.splunk_run_query(spl2, earliest_time=window, max_results=60))
                    if r2 is not None:
                        b.add("spl_log_events_by_service", "splunk_run_query", {"query": r2["query"], "results": clean_rows(r2["results"] if marker_mode else hide_markers(r2["results"])), "result_count": r2.get("result_count"),
                              "note": "no event matched the error conventions: everything these services logged, by signature"})
    else:
        b.errors.append("logs: no log source found for this environment or these services (indexed fields deployment.environment / service.name)")

    # 7. the pack's own queries (demo estate): extra metric programs and log templates
    if pack.active():
        for sec in pack.get("signalflow_sections", []):
            if not env:
                break
            _stop_point(f"evidence collection (pack {sec.get('name')})")
            if not _SAFE_VALUE.match(env):   # the environment comes from an alert: only a plain name goes into a program
                b.errors.append(f"pack {sec.get('name')}: environment name not usable in a metric program")
                continue
            prog = str(sec.get("program", "")).replace("{environment}", env)
            sf = _try(b, f"pack {sec.get('name')}", lambda prog=prog: mcp.signalflow(prog, window))
            if sf is not None:
                b.add(str(sec.get("name")), "o11y_execute_signalflow_program", summarise_signalflow(sf))
        names = list(pack.get("bundle_templates", [])) + (list(pack.get("marker_templates", [])) if marker_mode else [])
        for name in names:
            if name not in SPL_TEMPLATES:
                continue
            w = ONSET_WINDOW if name == "first_seen" else window
            _stop_point(f"evidence collection (log query {name})")
            r = _try(b, f"spl {name}", lambda name=name, w=w: splunk.splunk_run_query(render_template(name, w), earliest_time=w, max_results=60))
            if r is not None:
                rows = r["results"] if marker_mode else [x for x in r["results"] if x.get("event") != "config.changed"]
                b.add(f"spl_{name}", "splunk_run_query", {"query": r["query"], "results": rows, "result_count": r.get("result_count")})
    if b.errors:
        from .redact import redact   # error text can quote gateway or Splunk answers: same masking as every section
        b.sections["collector_errors"] = redact("\n".join(b.errors))[:4000]
    return b


def case_scope(c: dict) -> Scope:
    """One scope for a case: the scopes the trigger stored on its incidents, plus the case's environment."""
    s = merge([Scope.from_dict(i.get("scope")) for i in c.get("incidents", []) if i.get("scope")])
    s.environment = s.environment or str(c.get("environment") or "")
    return s
