"""Client for the hosted Splunk Observability Cloud MCP (Model Context Protocol) gateway.

Streamable-HTTP JSON-RPC, no SDK needed. Verified against "Unified MCP Gateway 3.4.2" (realm us1,
20 Oct 2026): every tool takes ONE nested object `arguments: {"params": {...}}`; `time_range` is
`{"start": "-30m", "stop": "now"}`; APM tools want `environment_name`. 19 tools by default, 41 with
`X-SPLUNK-O11Y-TOOL-SETS: apm,metrics,detectors,dashboards` (unknown set names -> 0 tools).

Environment: SPLUNK_O11Y_TOKEN (API token, never printed), SPLUNK_REALM (default us1),
SPLUNK_MCP_GATEWAY_URL (default region-pdx10 for us1), SPLUNK_O11Y_TOOL_SETS.
"""

from __future__ import annotations

import json
import os
import time
import re
from dataclasses import dataclass, field

import httpx

DEFAULT_URL = "https://region-pdx10.api.scs.splunk.com/system/mcp-gateway/v1/"
DEFAULT_TOOL_SETS = "apm,metrics,detectors,dashboards"


class MCPError(RuntimeError):
    pass


@dataclass
class ToolResult:
    name: str
    text: str
    is_error: bool = False
    raw: dict = field(default_factory=dict)

    def json(self):
        """Parsed JSON body when the tool returned JSON text, else None."""
        try:
            return json.loads(self.text)
        except (json.JSONDecodeError, TypeError):
            return None


def _iso_ms(ts) -> int | None:
    try:
        from datetime import datetime
        return int(datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp() * 1000)
    except (TypeError, ValueError):
        return None


DIGEST_STATS = ("min", "max", "mean", "p95", "latest_value", "trend_direction", "behavior_summary", "change_points", "anomalies",
                "null_ratio", "similar_count")


def _from_digest(data: dict) -> dict:
    """The gateway's SignalFlow tool answers with a statistical digest per series (seen 2 Dec 2026; recordings from
    October hold raw `timeseries`): min, max, mean, 95th percentile, trend, change points, anomalies, latest value and a
    few representative points. Keep the points (sample, min, max and latest, in time order) so every reader of
    `points` still works, and the digest's figures under `stats`."""
    dg = data.get("digest") or {}
    series = []
    for s in dg.get("detailed_summaries") or []:
        pts: dict[int, float] = {}
        for p in s.get("representative_samples") or []:
            t = _iso_ms(p.get("timestamp"))
            if t is not None and p.get("value") is not None:
                pts[t] = p["value"]
        first_sample = pts[min(pts)] if pts else None   # before the minimum and maximum points are added
        for tk, vk in (("min_timestamp", "min"), ("max_timestamp", "max"), ("latest_timestamp", "latest_value")):
            t = _iso_ms(s.get(tk))
            if t is not None and s.get(vk) is not None:
                pts[t] = s[vk]
        stats = {k: s[k] for k in DIGEST_STATS if s.get(k) not in (None, [], "")}
        if first_sample is not None:
            stats["first_value"] = first_sample
        if dg.get("total_timestamps") and s.get("mean") is not None:   # how many points the mean covers, for totals
            stats["points_count"] = round(dg["total_timestamps"] * (1 - float(s.get("null_ratio") or 0)))
        series.append({"dims": {k: v for k, v in (s.get("metadata") or {}).items() if not k.startswith("sf_")},
                       "points": sorted(pts.items()), "stats": stats})
    out = {"series": series, "job_id": data.get("job_id"), "format": "digest",
           "series_total": dg.get("total_tsids", len(series))}
    rem = dg.get("remaining_tsids_summary") or {}
    if rem.get("count"):
        out["remaining_series"] = rem
    if dg.get("global_observations"):
        out["observations"] = dg["global_observations"]
    return out


def _unrecognised(tool: str, text: str, data) -> dict:
    """A gateway answer in a shape this code does not know: keep it (clipped) for the investigator and say so, so a
    change on the gateway's side shows up as a visible note instead of silently empty data."""
    try:
        from .audit import emit
        emit("sre.mcp.unrecognised_format", tool=tool, keys=list(data)[:12] if isinstance(data, dict) else type(data).__name__, chars=len(text or ""))
    except Exception:  # noqa: BLE001 — the note must never break the call
        pass
    return {"series": [], "format": "unrecognised", "raw": (text or "")[:4000],
            "note": f"{tool} answered in a shape the agent does not parse; the raw answer is attached"}


def series_total(s: dict) -> float:
    """Sum of a series over its window. A digest holds only sample points, so its total is mean × number of points;
    summing the samples would undercount (review, 2 Dec 2026)."""
    st = s.get("stats") or {}
    if st.get("mean") is not None and st.get("points_count") is not None:
        return float(st["mean"]) * float(st["points_count"])
    return float(sum(v for _, v in s.get("points") or [] if v))


class O11yMCP:
    """Minimal MCP client: initialize(), list_tools(), call(name, params)."""

    def __init__(self, url: str | None = None, realm: str | None = None, token: str | None = None,
                 tool_sets: str | None = None, timeout: float = 90.0):
        self.url = url or os.getenv("SPLUNK_MCP_GATEWAY_URL", DEFAULT_URL)
        self.realm = (realm or os.getenv("SPLUNK_REALM", "us1")).strip()
        if not re.fullmatch(r"[a-z]{2}\d", self.realm):
            raise MCPError("SPLUNK_REALM must look like us1 / au0")
        self.token = token or os.getenv("SPLUNK_O11Y_TOKEN") or ""
        if not self.token:
            raise MCPError("SPLUNK_O11Y_TOKEN is not set")
        self.tool_sets = tool_sets if tool_sets is not None else os.getenv("SPLUNK_O11Y_TOOL_SETS", DEFAULT_TOOL_SETS)
        self.http = httpx.Client(timeout=timeout)
        self.session_id: str | None = None
        self._next_id = 0
        self._tools: list[dict] | None = None

    # ------------------------------------------------------------------ transport
    def _headers(self) -> dict:
        h = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "X-SF-REALM": self.realm,
            "X-SF-TOKEN": self.token,
        }
        if self.tool_sets:
            h["X-SPLUNK-O11Y-TOOL-SETS"] = self.tool_sets
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        return h

    def _rpc(self, method: str, params: dict) -> dict:
        self._next_id += 1
        body = {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params}
        res = self.http.post(self.url, headers=self._headers(), content=json.dumps(body))
        if res.status_code >= 400:
            raise MCPError(f"gateway HTTP {res.status_code}: {res.text[:300]}")
        sid = res.headers.get("Mcp-Session-Id")
        if sid:
            self.session_id = sid
        text = res.text
        messages = [json.loads(line[5:]) for line in text.splitlines() if line.startswith("data:")]
        if not messages:
            messages = [json.loads(text)]
        msg = messages[-1]
        if "error" in msg:
            raise MCPError(f"{method}: {msg['error']}")
        return msg.get("result", {})

    # ------------------------------------------------------------------ MCP methods
    def initialize(self) -> dict:
        info = self._rpc("initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "sre-agent", "version": "0.1"},
        })
        return info.get("serverInfo", info)

    def list_tools(self) -> list[dict]:
        if self._tools is None:
            if self.session_id is None:
                self.initialize()
            self._tools = self._rpc("tools/list", {}).get("tools", [])
        return self._tools

    def call(self, name: str, params: dict) -> ToolResult:
        from .audit import mcp_call
        if self.session_id is None:
            self.initialize()
        t0 = time.time()
        try:
            result = self._rpc("tools/call", {"name": name, "arguments": {"params": params}})
        except Exception as e:  # noqa: BLE001
            mcp_call("o11y-mcp-gateway", name, {"params": params}, t0, False, error=f"{type(e).__name__}: {e}")
            raise
        text = "".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
        mcp_call("o11y-mcp-gateway", name, {"params": params}, t0, not result.get("isError"), len(text))
        return ToolResult(name=name, text=text, is_error=bool(result.get("isError")), raw=result)

    # ------------------------------------------------------------------ conveniences used by the agent
    def signalflow(self, program: str, start: str = "-15m", stop: str = "now", resolution_ms: int = 60000) -> dict:
        """Run a SignalFlow program; returns {"series": [{"dims": {...}, "points": [(ts_ms, value), ...]}]}."""
        r = self.call("o11y_execute_signalflow_program",
                      {"program": program, "time_range": {"start": start, "stop": stop}, "resolution_ms": resolution_ms})
        if r.is_error:
            raise MCPError(f"o11y_execute_signalflow_program failed: {r.text[:300]}")
        data = r.json()
        if isinstance(data, dict) and isinstance(data.get("digest"), dict):
            return _from_digest(data)
        if not isinstance(data, dict) or not ("timeseries" in data or "metadata" in data):
            return _unrecognised("o11y_execute_signalflow_program", r.text, data)
        meta = data.get("metadata", {})
        series: dict[str, list] = {tsid: [] for tsid in meta}
        # A time key that is not a number (the "[PAN]" keys in fixtures recorded before 2 Dec 2026) is skipped and
        # counted, so one bad point no longer fails the whole result.
        points = [(int(ts), values) for ts, values in data.get("timeseries", {}).items() if str(ts).isdigit()]
        skipped = len(data.get("timeseries", {})) - len(points)
        for ts, values in sorted(points, key=lambda kv: kv[0]):
            for tsid, v in values.items():
                series.setdefault(tsid, []).append((ts, v))
        out = {"series": [{"dims": {k: v for k, v in meta.get(tsid, {}).items() if not k.startswith("sf_")},
                           "points": pts} for tsid, pts in series.items()],
               "job_id": data.get("job_id")}
        if skipped:
            out["skipped_points"] = skipped
        return out

    def services_summary(self, environment: str, start: str = "-15m", stop: str = "now", exclude_inferred: bool = False) -> list[dict]:
        args = {"environment_name": environment, "time_range": {"start": start, "stop": stop}}
        if exclude_inferred:   # the gateway's flag; caution: on 2 Dec 2026 `true` returned ONLY the inferred services
            args["exclude_inferred_services"] = True
        r = self.call("o11y_get_apm_services_summary", args)
        if r.is_error:
            raise MCPError(f"o11y_get_apm_services_summary failed: {r.text[:300]}")
        data = r.json()
        if not isinstance(data, dict) or not isinstance(data.get("services"), list):
            keys = list(data)[:12] if isinstance(data, dict) else type(data).__name__
            raise MCPError(f"o11y_get_apm_services_summary answered in a shape the agent does not know (keys: {keys}); first 300 characters: {r.text[:300]}")
        out = []
        for s in data.get("services", []):
            req = (s.get("requestCount") or {}).get("value") or 0
            err = (s.get("errorCount") or {}).get("value") or 0
            out.append({
                "service": s["service"]["name"], "health": s.get("health"),
                "requests": req, "errors": err, "error_rate": (err / req) if req else 0.0,
                "p50_ms": ((s.get("requestDurationMicrosP50") or {}).get("value") or 0) / 1000,
                "p90_ms": ((s.get("requestDurationMicrosP90") or {}).get("value") or 0) / 1000,
                "p99_ms": ((s.get("requestDurationMicrosP99") or {}).get("value") or 0) / 1000,
                "link": (s["service"].get("link") or {}).get("url"),
            })
        return out

    def open_alerts(self, detector_names: list[str], start: str = "-24h", stop: str = "now") -> list[dict]:
        """Open alerts for OUR detectors only (the org is shared; a bare query returns other teams' alerts)."""
        alerts = []
        for name in detector_names:
            r = self.call("o11y_search_alerts_or_incidents", {"time_range": {"start": start, "stop": stop}, "detector_name": name})
            data = r.json() or {}
            for a in data.get("alerts", []):
                if a.get("active", True):
                    alerts.append({
                        "detector": a.get("detector"), "detector_id": a.get("detectorId"), "incident_id": a.get("incidentId"),
                        "severity": a.get("severity"), "since": a.get("anomaly_state_update_iso_8601_date_time"),
                        "properties": a.get("customProperties", {}), "link": (a.get("link") or {}).get("url"),
                    })
        return alerts
