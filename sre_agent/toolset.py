"""Typed tool wrappers offered to the investigator (section 4). The model never writes a URL, a token, an index term, or
a free SignalFlow filter: code adds the case's scope to every call. General agent (Dec 2026): the scope is the case's
(the environment its alerts name, the Kubernetes cluster and namespace its pods run in, the log indexes discovery
found), not names in code; the active pack only adds hints and fallbacks. Every result passes through tools.clip;
result rows are scrubbed of raw fields; budgets (tool calls, SPL searches) are enforced here and the token /
wall-clock budgets in investigator.py."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

from . import pack
from .evidence import ENV, INDEX, NO_MARKER_TEMPLATES_HIDDEN, SPL_TEMPLATES, compact_trace, hide_markers, markers_shown, render_template
from .ledger import LEDGER_TOOL_NAMES, LEDGER_TOOLS
from .tools import SPLRejected, clip, guard_spl, guard_window, scrub_rows, summarise_signalflow

MAX_TOOL_CALLS = int(os.getenv("SRE_AGENT_MAX_TOOL_CALLS", "15"))
MAX_SPL = int(os.getenv("SRE_AGENT_MAX_SPL", "6"))
WINDOWS = ["-5m", "-15m", "-30m", "-1h", "-3h", "-6h", "-24h"]
RESOLUTIONS = [10000, 60000, 300000]
METRIC_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]{0,120}$")
DIMENSION_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]{0,80}$")
MAX_BY = 4
ROLLUPS = ["rate", "delta", "sum", "average", "max", "latest"]
AGGREGATES = ["sum", "max", "mean", "min"]
WINDOW = {"type": "string", "enum": WINDOWS, "description": "relative start of the window (stop is now)"}
APM_PREFIXES = ("service.request.", "spans.", "traces.", "workflows.")
K8S_PREFIXES = ("k8s.", "container.")


WHY = {"type": "string", "description": "One sentence: which hypothesis this call tests, and what result would confirm or rule it out. Shown to the on-call engineer in the RCA flow."}


def _schema(props: dict, required: list[str]) -> dict:
    # every tool call states its purpose, so the RCA (root cause analysis) flow shows the reasoning behind each step even
    # when the model does not emit a thinking block (adaptive thinking at medium effort often skips it)
    return {"type": "object", "properties": {"why": WHY, **props}, "required": ["why"] + required, "additionalProperties": False}


METRIC_DESCRIPTION = (
    "Time series of one metric in this case's scope, summed by the chosen dimensions. Code adds the scope: APM metrics "
    "(service.request.*) get the case's environment, Kubernetes metrics (k8s.*, container.*) the cluster and namespace "
    "its pods run in, any other metric the deployment.environment of the case. Standard names: APM "
    "service.request.count, service.request.duration.ns.p90 / .median; Kubernetes k8s.container.restarts, "
    "container.memory.working_set, container.memory.usage, k8s.container.memory_limit, container.cpu.usage, "
    "k8s.container.cpu_limit, k8s.container.ready, k8s.node.condition_ready, k8s.deployment.desired / .available "
    "(kubelet stats arrive every 20 s: use resolution_ms 60000 or more). Useful dimensions: sf_service, sf_operation, "
    "k8s.pod.name, k8s.node.name, k8s.container.name, k8s.deployment.name, or any dimension the evidence shows. Output "
    "is downsampled with per-series first/last/min/max/change, and trend, change points and anomalies when the "
    "gateway gives them.")


def tool_schemas() -> list[dict]:
    hint = str(pack.get("metric_hint", "") or "")
    return [
        {"name": "services_summary", "description": "Per-service requests, errors, root-cause errors, p50/p90/p99 and health for every APM service in the case's environment.", "input_schema": _schema({"window": WINDOW}, ["window"])},
        {"name": "service_dependencies", "description": "Inbound and outbound dependencies of one service (services, databases, caches, queues, outside services) with requests and latency.", "input_schema": _schema({"service": {"type": "string"}, "window": WINDOW}, ["service", "window"])},
        {"name": "apm_errors_by_tag", "description": "Error and request breakdown of one service by span tag (e.g. http.status_code, peer.service, a business tag the trace shows).", "input_schema": _schema({"service": {"type": "string"}, "window": WINDOW}, ["service", "window"])},
        {"name": "apm_latency_by_tag", "description": "Latency breakdown of one service by span tag.", "input_schema": _schema({"service": {"type": "string"}, "window": WINDOW}, ["service", "window"])},
        {"name": "exemplar_traces", "description": "Sample traces for one service with trace ids: kind err = erroring traces, rc_err = root-cause errors, req = ordinary requests.", "input_schema": _schema({"service": {"type": "string"}, "kind": {"type": "string", "enum": ["err", "rc_err", "req"]}, "window": WINDOW}, ["service", "kind", "window"])},
        {"name": "trace", "description": "Error spans first, then the slowest spans (at most 15), of one trace by id, with the key tags (status, error and exception type, peer service, database) and where each span ran (pod, node, host, version).", "input_schema": _schema({"trace_id": {"type": "string"}}, ["trace_id"])},
        {"name": "metric_series", "description": METRIC_DESCRIPTION + (" " + hint if hint else ""),
         "input_schema": _schema({"metric": {"type": "string", "description": "metric name, e.g. service.request.duration.ns.p90, k8s.container.restarts"},
                                  "by": {"type": "array", "items": {"type": "string"}, "description": f"up to {MAX_BY} dimensions to sum by (may be empty)"},
                                  "rollup": {"type": "string", "enum": ROLLUPS}, "window": WINDOW, "resolution_ms": {"type": "integer", "enum": RESOLUTIONS},
                                  "aggregate": {"type": "string", "enum": AGGREGATES, "description": "how series are combined within each group: sum (default) for rates and counts; max for a counter each container instance reports on its own, such as k8s.container.restarts (a restarted container starts a new series, and sum would add the old and the new); mean or min for gauges"}},
                                 ["metric", "by", "rollup", "window", "resolution_ms"])},
        {"name": "spl_template", "description": "Run a pre-aggregated log query template on the case's log sources (found by discovery). Templates: " + ", ".join(sorted(SPL_TEMPLATES)), "input_schema": _schema({"name": {"type": "string", "enum": sorted(SPL_TEMPLATES)}, "window": WINDOW}, ["name", "window"])},
        {"name": "spl", "description": "Run your own aggregated SPL on the case's log indexes (found by discovery; pinned by code). Allow-listed commands: stats, timechart, top, rare, tstats, chart, table <fields>, eval, where, rex field=<f>, dedup, sort, head, bin. Must aggregate; no OR/NOT/IN in the first stage. Do NOT write earliest= or latest= (the queries shown in the evidence carry them, yours must not: use the window argument), and do not use _raw or any field whose name contains 'message' (use event.name, error.type, exception.type). A rejected query does not use up the search budget. OpenTelemetry logs carry service.name and deployment.environment as indexed fields.", "input_schema": _schema({"query": {"type": "string"}, "window": WINDOW}, ["query", "window"])},
    ]


TOOL_SCHEMAS = tool_schemas()


def _q(v: str) -> str:
    return "'" + str(v).replace("\\", "").replace("'", "") + "'"


@dataclass
class ToolSet:
    mcp: object
    splunk: object
    marker_mode: bool = True
    calls: int = 0
    spl_calls: int = 0
    tainted: list[str] = field(default_factory=list)
    log: list[dict] = field(default_factory=list)   # transcript of tool calls for evidence-id resolution
    outputs: dict = field(default_factory=dict)      # tool_use id -> result text (memory only; read by the eval scorer)
    ledger: object = None                            # ledger.Ledger for the single-loop investigator; None = no ledger tools
    environment: str = ""                            # the case's scope (use_case); empty = the setting or the pack's
    k8s: dict = field(default_factory=dict)
    log_indexes: list = field(default_factory=list)
    log_where: str = ""
    log_match: str = ""
    log_pin: str = ""                                # e.g. deployment.environment="prod": added by code to every search of the model

    def __post_init__(self):
        self.marker_mode = markers_shown(self.marker_mode)

    def use_case(self, scope) -> "ToolSet":
        """Take the scope the evidence collector found: environment, Kubernetes cluster and namespace, log sources.
        `scope` is the evidence bundle, another tool set, or the dict a case keeps (`data_scope`)."""
        get = (lambda k: scope.get(k)) if isinstance(scope, dict) else (lambda k: getattr(scope, k, None))
        self.environment = get("environment") or self.environment
        self.k8s = dict(get("k8s") or {}) or self.k8s
        self.log_indexes = list(get("log_indexes") or []) or self.log_indexes
        self.log_where = get("log_where") or self.log_where
        self.log_match = get("log_match") or self.log_match
        self.log_pin = get("log_pin") or self.log_pin
        return self

    def data_scope(self) -> dict:
        return {"environment": self.environment, "k8s": self.k8s, "log_indexes": self.log_indexes,
                "log_where": self.log_where, "log_match": self.log_match, "log_pin": self.log_pin}

    @property
    def env(self) -> str:
        return self.environment or ENV or str(pack.get("environment", "") or "")

    def _k8s(self) -> dict:
        return self.k8s or {k: list(v) for k, v in (pack.get("kubernetes", {}) or {}).items()}

    def _indexes(self) -> list[str]:
        return self.log_indexes or ([INDEX] if INDEX else [])

    def schemas(self) -> list[dict]:
        extra = LEDGER_TOOLS if self.ledger is not None else []
        return sorted(tool_schemas() + extra, key=lambda t: t["name"])  # deterministic order (prompt caching)

    def dispatch(self, call_id: str, name: str, args: dict) -> str:
        if self.ledger is not None and name in LEDGER_TOOL_NAMES:   # bookkeeping, not a query: no budget, not in the evidence log
            return self.ledger.handle(name, args)
        self.calls += 1
        if self.calls > MAX_TOOL_CALLS:
            return self._err(call_id, name, args, f"tool budget exhausted ({MAX_TOOL_CALLS} calls): conclude now")
        try:
            data, note = self._run(name, args)
            env = clip(name, data, note=note)
        except SPLRejected as e:
            return self._err(call_id, name, args, f"rejected: {e}")
        except Exception as e:  # noqa: BLE001
            return self._err(call_id, name, args, f"{type(e).__name__}: {e}"[:300])
        self.tainted.extend(env.injection_flags)
        text = env.to_text()
        self.log.append({"id": call_id, "tool": name, "args": args, "ok": True, "truncated": env.truncated, "chars": len(text)})
        self.outputs[call_id] = text
        return text

    def _err(self, call_id, name, args, msg) -> str:
        self.log.append({"id": call_id, "tool": name, "args": args, "ok": False, "error": msg})
        self.outputs[call_id] = json.dumps({"tool": name, "error": msg})
        return self.outputs[call_id]

    def _need_env(self) -> str:
        if not self.env:
            raise ValueError("this case has no environment (its alerts name none and none was found): APM tools are unavailable")
        return self.env

    def metric_filter(self, metric: str) -> str:
        """The scope code adds to a metric query; the model never writes a filter."""
        if metric.startswith(APM_PREFIXES):
            return f"filter('sf_environment', {_q(self._need_env())}) and not filter('sf_dimensionalized', '*')"
        if metric.startswith(K8S_PREFIXES):
            k = self._k8s()
            parts = [f"filter({_q(key)}, {', '.join(_q(v) for v in k[key])})" for key in ("k8s.cluster.name", "k8s.namespace.name") if k.get(key)]
            if not parts:
                raise ValueError("no Kubernetes cluster or namespace is known for this case: Kubernetes metrics are unavailable")
            return " and ".join(parts)
        return f"filter('deployment.environment', {_q(self._need_env())})"

    def _run(self, name: str, a: dict):
        w = guard_window(a.get("window", "-15m")) if name != "trace" else "-15m"
        tr = {"start": w, "stop": "now"}
        if name == "services_summary":
            return self.mcp.services_summary(self._need_env(), w), ""
        if name == "service_dependencies":
            r = self.mcp.call("o11y_get_apm_service_dependencies", {"environment_name": self._need_env(), "service_name": str(a["service"])[:64], "time_range": tr})
            return r.json() or r.text, ""
        if name in ("apm_errors_by_tag", "apm_latency_by_tag"):
            tool = "o11y_get_apm_service_errors_and_requests" if name == "apm_errors_by_tag" else "o11y_get_apm_service_latency"
            r = self.mcp.call(tool, {"environment_name": self._need_env(), "service_name": str(a["service"])[:64], "time_range": tr})
            data = r.json() or {"text": r.text}
            if isinstance(data, dict) and isinstance(data.get("summary"), dict):   # drop 10-second valueByTime arrays
                data["summary"] = {k: (v.get("value") if isinstance(v, dict) and "value" in v else v) for k, v in data["summary"].items()}
            return data, "valueByTime series removed; use metric_series for time series"
        if name == "exemplar_traces":
            kind = a.get("kind") if a.get("kind") in ("err", "rc_err", "req") else "err"
            r = self.mcp.call("o11y_get_apm_exemplar_traces", {"environment_name": self._need_env(), "service_name": str(a["service"])[:64], "exemplar_type": kind, "time_range": tr})
            if r.is_error:
                raise ValueError(r.text[:200])
            return r.json() or {"text": r.text}, ""
        if name == "trace":
            tid = str(a["trace_id"])
            if not re.fullmatch(r"[0-9a-fA-F]{16,32}", tid):
                raise ValueError("trace_id must be 16–32 hex characters")
            r = self.mcp.call("o11y_get_apm_trace_tool", {"trace_id": tid})
            if r.is_error:
                raise ValueError(r.text[:200])
            # a full trace is ~100 KB and was head-truncated into an invalid JSON string; keep error and slowest spans
            return compact_trace(r.json() or {}), "error spans first, then the slowest spans (at most 15), with each span's pod, node and version"
        if name == "metric_series":
            metric = str(a["metric"])
            if not METRIC_RE.match(metric):
                raise ValueError("metric must be a metric name: letters, digits, '.', '_', ':' or '-'")
            by, rollup = a.get("by"), a.get("rollup")   # not a strict tool since 27 Nov 2026: say what is wrong instead of running another query
            if not isinstance(by, list) or len(by) > MAX_BY or any(not isinstance(d, str) or not DIMENSION_RE.match(d) for d in by):
                raise ValueError(f"by must be a list of at most {MAX_BY} dimension names (it may be empty)")
            if rollup not in ROLLUPS:
                raise ValueError(f"rollup must be one of: {', '.join(ROLLUPS)}")
            res = int(a.get("resolution_ms", 60000))
            if res not in RESOLUTIONS:
                raise ValueError(f"resolution_ms must be one of {RESOLUTIONS}")
            agg = a.get("aggregate") or "sum"
            if agg not in AGGREGATES:
                raise ValueError(f"aggregate must be one of: {', '.join(AGGREGATES)}")
            prog = f"data({_q(metric)}, filter={self.metric_filter(metric)}, rollup={_q(rollup)}).{agg}(by={json.dumps(by)}).publish()"
            return summarise_signalflow(self.mcp.signalflow(prog, w, "now", res)), f"program built by code: {prog}"
        if name in ("spl_template", "spl"):
            if self.spl_calls >= MAX_SPL:
                raise ValueError(f"SPL budget exhausted ({MAX_SPL} searches)")
            if name == "spl_template":
                if a.get("name") not in SPL_TEMPLATES:
                    raise ValueError(f"unknown template; use one of: {', '.join(sorted(SPL_TEMPLATES))}")
                if not self.marker_mode and a["name"] in NO_MARKER_TEMPLATES_HIDDEN:
                    raise ValueError(f"{a['name']} is hidden (SRE_AGENT_MARKERS=show to allow)")
                # template text is ours; the window was validated, the sources come from discovery
                generic = "{where}" in SPL_TEMPLATES[a["name"]]
                if generic and not (self.log_where or INDEX):
                    raise ValueError("no log source is known for this case (log discovery found none): log templates are unavailable")
                spl = render_template(a["name"], w, where=self.log_where or None, match=self.log_match)
            else:
                spl = guard_spl(str(a["query"]), self._indexes(), pin=self.log_pin)
                if not self.marker_mode and ("config.changed" in spl or "feature_flag" in spl):
                    raise ValueError("config.changed / feature_flag fields are hidden (SRE_AGENT_MARKERS=show to allow)")
            self.spl_calls += 1   # counted when a search really runs: a rejected query costs no search (review, 2 Dec 2026)
            r = self.splunk.splunk_run_query(spl, earliest_time=w, max_results=100)
            if not self.marker_mode:
                r["results"] = hide_markers(r["results"])
            return {"query": r["query"], "results": scrub_rows(r["results"]), "result_count": r.get("result_count"), "truncated": r.get("truncated"),
                    "messages": [m.get("text", "")[:200] for m in (r.get("messages") or []) if m.get("type") in ("ERROR", "WARN")]}, ""
        raise ValueError(f"unknown tool {name}")
