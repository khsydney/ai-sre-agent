"""Trigger (section 5.1): one read-only REST poll of open incidents, filtered to OUR detectors, de-duplicated on
(detectorId, dimensions hash), confirmed on two consecutive polls, cooled down per key, correlated into cases."""

from __future__ import annotations

import calendar
import hashlib
import json
import os
import pathlib
import re
import time

import httpx

from .audit import emit
from .case import list_cases, new_case, save
from . import scope, topology
from .ties import case_services, incident_services

REALM = os.getenv("SPLUNK_REALM", "us1").strip()
if not __import__("re").fullmatch(r"[a-z]{2}\d", REALM):
    raise SystemExit("SPLUNK_REALM must look like us1 / au0 (check for an inline comment or a stray value in .env)")
API = os.getenv("SPLUNK_O11Y_API_URL", f"https://api.{REALM}.signalfx.com")
# Which alerts the agent handles. A shared org has thousands of open incidents, so this is the one thing to set:
#   SRE_AGENT_ALERT_SCOPE=prefix:<detector name prefix> | tag:<detector tag> | detector:<id>[,<id>...]
# SRE_AGENT_DETECTOR_PREFIX=<prefix> still works (same as prefix:). Unset: the agent handles no alerts (and says so).
PREFIX = os.getenv("SRE_AGENT_DETECTOR_PREFIX", "").strip()
ALERT_SCOPE = os.getenv("SRE_AGENT_ALERT_SCOPE", "").strip()
ENV = os.getenv("DEPLOYMENT_ENVIRONMENT", "").strip()   # only for alerts whose scope names no environment
PROGRAM_CACHE_S = int(os.getenv("SRE_AGENT_DETECTOR_CACHE_S", "3600"))
ALERT_SOURCE = os.getenv("SRE_AGENT_ALERT_SOURCE", "mcp").strip().lower()   # mcp (default: no REST call) | rest
ALERT_LOOKBACK = os.getenv("SRE_AGENT_ALERT_LOOKBACK", "-P30D")   # the gateway lists alerts whose state changed inside this window
DETECTOR_LIST_CACHE_S = int(os.getenv("SRE_AGENT_DETECTOR_LIST_CACHE_S", "600"))
DETECTOR_PAGES = int(os.getenv("SRE_AGENT_DETECTOR_PAGES", "60"))
COOLDOWN_S = int(os.getenv("SRE_AGENT_COOLDOWN_S", "900"))
CORRELATION_S = int(os.getenv("SRE_AGENT_CORRELATION_S", "180"))
MAX_OPEN_CASES = int(os.getenv("SRE_AGENT_MAX_OPEN_CASES", "2"))
IGNORED_STATES = {"STOPPED", "MANUALLY_RESOLVED", "CLEARED"}
STATE_FILE = pathlib.Path(os.getenv("SRE_AGENT_STATE_DIR", os.path.expanduser("~/.local/share/sre-agent"))) / "trigger.json"


def selector() -> tuple[str, str]:
    """('prefix' | 'tag' | 'detector', value), or ('', '') when no alert scope is set."""
    kind, _, val = ALERT_SCOPE.partition(":")
    if kind in ("prefix", "tag", "detector") and val.strip():
        return kind, val.strip()
    if ALERT_SCOPE:
        raise RuntimeError("SRE_AGENT_ALERT_SCOPE must be prefix:<name prefix>, tag:<tag> or detector:<id>[,<id>]")
    return ("prefix", PREFIX) if PREFIX else ("", "")


_SELECTED: dict = {"ids": set()}   # detector ids picked by tag or id on the last fetch


def _paged_incidents(c: httpx.Client, token: str, query: str | None) -> list[dict]:
    out, offset, limit = [], 0, 1000
    while True:
        params = {"includeResolved": "false", "limit": limit, "offset": offset}
        if query:
            params["query"] = query
        r = c.get(f"{API}/v2/incident", params=params, headers={"X-SF-TOKEN": token})
        if r.status_code >= 500:   # tolerate a bad page: keep what we have (the next poll retries)
            break
        r.raise_for_status()
        page = r.json()
        out.extend(page)
        if len(page) < limit or offset >= 5000:
            break
        offset += limit
    return out


def _fetch_open_incidents_rest(token: str | None = None) -> list[dict]:
    """The REST (Representational State Transfer) path, used only with SRE_AGENT_ALERT_SOURCE=rest (and for `tag:`
    selection, which the gateway cannot do). By prefix: one server-side `query` on the first word of the detector
    name, then `ours()` keeps the exact prefix. By tag or id: the detectors first, then each one's open incidents."""
    kind, val = selector()
    if not kind:
        emit("sre.trigger.unscoped", reason="SRE_AGENT_ALERT_SCOPE is not set: no alerts are polled")
        return []
    token = token or os.environ["SPLUNK_O11Y_TOKEN"]
    with httpx.Client(timeout=60) as c:
        if kind == "prefix":
            return _paged_incidents(c, token, f"detectorName:{val.split(' ')[0]}*")
        if kind == "tag":
            r = c.get(f"{API}/v2/detector", params={"tags": val, "limit": 500}, headers={"X-SF-TOKEN": token})
            r.raise_for_status()
            ids = [d["id"] for d in (r.json().get("results") or []) if d.get("id")]
        else:
            ids = [x.strip() for x in val.split(",") if re.fullmatch(r"[A-Za-z0-9_-]{6,40}", x.strip())]
        _SELECTED["ids"] = set(ids)
        out = []
        for did in ids:
            r = c.get(f"{API}/v2/detector/{did}/incidents", headers={"X-SF-TOKEN": token})
            if r.status_code < 400:
                out += [i for i in (r.json() or []) if i.get("active", True)]
            else:
                emit("sre.trigger.detector_unreadable", detector_id=did, http_status=r.status_code)
        return out


_PROGRAMS: dict[str, tuple[float, str]] = {}
_DETECTORS: dict = {"at": 0.0, "key": None, "names": {}}   # the selected detectors (id -> name), kept DETECTOR_LIST_CACHE_S


def _mcp_selected_detectors(mcp, kind: str, val: str, now: float) -> dict[str, str]:
    """Detectors the setting selects, through the gateway. `detector:` names them; `prefix:` searches detectors by the
    first word of the prefix (`o11y_search_detectors`, paged) and keeps names that start with the whole prefix. The
    search also returns each detector's program, which is kept so no second call is needed for the alert's scope."""
    if kind == "detector":
        return {x.strip(): "" for x in val.split(",") if re.fullmatch(r"[A-Za-z0-9_-]{6,40}", x.strip())}
    if _DETECTORS["key"] == (kind, val) and now - _DETECTORS["at"] < DETECTOR_LIST_CACHE_S:
        return _DETECTORS["names"]
    seen: dict[str, dict] = {}
    offset = 0
    for page in range(DETECTOR_PAGES):   # pages of about 5
        if page == DETECTOR_PAGES - 1:   # say so: detectors beyond the cap would be left out without a word
            emit("sre.trigger.detector_search_capped", pages=DETECTOR_PAGES, found=len(seen),
                 note="more detectors match the first word of the prefix than were read; make the prefix's first word more specific or raise SRE_AGENT_DETECTOR_PAGES")
        r = mcp.call("o11y_search_detectors", {"search_terms": [val.split(" ")[0]], "offset": offset})
        d = r.json()
        if r.is_error or not isinstance(d, (dict, list)):
            raise RuntimeError(f"o11y_search_detectors failed or answered in an unknown shape: {r.text[:200]}")
        items = d.get("detectors") if isinstance(d, dict) else d
        fresh = [x for x in items or [] if isinstance(x, dict) and x.get("id") and x["id"] not in seen]
        if not fresh:
            break
        seen.update({x["id"]: x for x in fresh})
        offset += len(items)
    names = {}
    for did, x in seen.items():
        if str(x.get("name", "")).startswith(val):
            names[did] = str(x["name"])
            if x.get("signalflow_program"):
                _PROGRAMS[did] = (now, str(x["signalflow_program"]))
    if names:   # an empty answer is never kept: it may be a gateway hiccup, and keeping it would hide every alert for 10 minutes
        _DETECTORS.update(at=now, key=(kind, val), names=names)
    return names


def _incident_from_alert(a: dict) -> dict:
    """A gateway alert in the shape the rest of the trigger reads (the REST incident shape). `customProperties` holds
    the dimensions of the series that fired (pod, container, namespace, service ...). Two differences from the REST
    path: `since` is the last change of state, not the first event; and the de-duplication key is built from other
    names, so switching SRE_AGENT_ALERT_SOURCE while an alert is active counts it as new once."""
    return {"detectorName": a.get("detector"), "detectorId": a.get("detectorId"), "incidentId": a.get("incidentId") or a.get("id"),
            "anomalyState": str(a.get("anomalyState") or "").upper(), "severity": a.get("severity"), "active": a.get("active", True),
            "events": [{"timestamp": a.get("anomalyStateUpdateTimestampMs"), "inputs": {"alert": {"key": a.get("customProperties") or {}}}}]}


def _mcp_alerts(mcp, **filters) -> tuple[list[dict], bool]:
    """Alerts that are active now and changed state inside the look-back (the gateway lists only those)."""
    r = mcp.call("o11y_search_alerts_or_incidents", {"limit": 500, "time_range": {"start": ALERT_LOOKBACK, "stop": "now"}, **filters})
    d = r.json()
    if r.is_error or not isinstance(d, dict) or not isinstance(d.get("alerts"), list):
        raise RuntimeError(f"o11y_search_alerts_or_incidents failed or answered in an unknown shape: {r.text[:200]}")
    return d["alerts"], bool(d.get("is_partial"))


def _fetch_open_incidents_mcp(mcp=None, now: float | None = None) -> list[dict]:
    """The alert list through the MCP (Model Context Protocol) gateway: no REST call. One keyword search on the first
    word of the prefix, filtered here to the selected detectors; when that word is not a plain word, or the answer is
    cut short, one search per selected detector (the gateway's unfiltered list is capped at 500 for the whole org)."""
    kind, val = selector()
    if kind == "tag":
        raise RuntimeError("tag: selection needs SRE_AGENT_ALERT_SOURCE=rest (the gateway cannot find detectors by tag); "
                           "use prefix:<name prefix> or detector:<id>,<id> to stay on MCP")
    now = time.time() if now is None else now
    mcp = mcp or _mcp()
    dets = _mcp_selected_detectors(mcp, kind, val, now)
    _SELECTED["ids"] = set(dets)
    if not dets:
        return []
    word = val.split(" ")[0] if kind == "prefix" else ""
    alerts, partial = _mcp_alerts(mcp, keywords=[word]) if re.fullmatch(r"[A-Za-z0-9]{3,}", word) else ([], True)
    if partial:
        alerts = []
        for did in dets:
            got, cut = _mcp_alerts(mcp, detector_id=did)
            if cut:
                emit("sre.trigger.alerts_cut_short", detector_id=did, returned=len(got), note="one detector has more active alerts than the gateway returns")
            alerts += got
    return [_incident_from_alert(a) for a in alerts if a.get("detectorId") in dets and a.get("active", True)]


def fetch_open_incidents(token: str | None = None, mcp=None) -> list[dict]:
    """The selected detectors' alerts that are active now. Read-only. Through the MCP gateway by default
    (SRE_AGENT_ALERT_SOURCE=mcp); `rest` keeps the old REST call as a fallback."""
    kind, _ = selector()
    if not kind:
        emit("sre.trigger.unscoped", reason="SRE_AGENT_ALERT_SCOPE is not set: no alerts are polled")
        return []
    if ALERT_SOURCE == "rest":
        return _fetch_open_incidents_rest(token)
    return _fetch_open_incidents_mcp(mcp)



_MCP: dict = {"client": None}
_PROGRAM_FAILED: dict[str, float] = {}
PROGRAM_RETRY_S = 120


def _mcp():
    if _MCP["client"] is None:
        from .o11y_mcp import O11yMCP
        _MCP["client"] = O11yMCP(timeout=30)   # polling must not hang on one slow call
    return _MCP["client"]


def detector_program(detector_id: str | None, token: str | None = None, now: float | None = None, mcp=None) -> str | None:
    """The detector's SignalFlow program text (cached), through the MCP gateway (`o11y_get_detector`, field
    `signalflow_program`): it names the service and environment the detector watches."""
    if not detector_id:
        return None
    now = time.time() if now is None else now
    hit = _PROGRAMS.get(detector_id)
    if hit and now - hit[0] < PROGRAM_CACHE_S:
        return hit[1]
    if now - _PROGRAM_FAILED.get(detector_id, -PROGRAM_RETRY_S) < PROGRAM_RETRY_S:
        return None   # it failed a moment ago: do not make every poll wait for the gateway again
    try:
        r = (mcp or _mcp()).call("o11y_get_detector", {"detector_id": detector_id})
        if r.is_error:
            raise RuntimeError(r.text[:200])
        d = r.json()
        if not isinstance(d, dict):
            raise RuntimeError(f"o11y_get_detector answered in a shape the agent does not know: {r.text[:200]}")
        text = str(d.get("signalflow_program") or d.get("programText") or d.get("program") or "")
    except Exception as e:  # noqa: BLE001 — without the program the scope rests on the dimensions
        emit("sre.trigger.program_unavailable", detector_id=detector_id, error=f"{type(e).__name__}: {e}"[:200])
        _PROGRAM_FAILED[detector_id] = now
        return None
    _PROGRAMS[detector_id] = (now, text)
    return text


def _selected(i: dict) -> bool:
    kind, val = selector()
    if kind == "prefix":
        return str(i.get("detectorName", "")).startswith(val)
    if kind == "detector":
        return i.get("detectorId") in {x.strip() for x in val.split(",")}
    if kind == "tag":   # the tag's detectors are known after a fetch (fetch_open_incidents)
        return i.get("detectorId") in _SELECTED["ids"]
    return False


def ours(incidents: list[dict], fetch_programs: bool = False) -> list[dict]:
    """The selected open incidents, each with its scope: what it is about (environment, services, Kubernetes names),
    from its dimensions and, with fetch_programs, from its detector's program."""
    res = []
    for i in incidents:
        if not _selected(i) or i.get("anomalyState") in IGNORED_STATES:
            continue
        ev = (i.get("events") or [{}])[0]
        dims = {k: (v.get("key") if isinstance(v, dict) else v) for k, v in (ev.get("inputs") or {}).items()}
        key = hashlib.sha256(json.dumps([i.get("detectorId"), dims], sort_keys=True, default=str).encode()).hexdigest()[:16]
        sc = scope.resolve(dims, detector_program(i.get("detectorId")) if fetch_programs else None)
        res.append({"key": key, "detector": i["detectorName"], "detector_id": i.get("detectorId"), "incident_id": i["incidentId"],
                    "severity": i.get("severity"), "anomaly_state": i.get("anomalyState"),
                    "since": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime((ev.get("timestamp") or 0) / 1000)) if ev.get("timestamp") else None,
                    "dimensions": dims, "scope": sc.to_dict()})
    return res


def incident_environment(inc: dict) -> str:
    """The alert's environment (its scope), else the setting, else the active pack's."""
    from . import pack
    return str((inc.get("scope") or {}).get("environment") or ENV or pack.get("environment", "") or "")


def _same_environment(a: str, b: str) -> bool:
    return not a or not b or a == b


def _load_state() -> dict:
    return json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else {"seen": {}, "woken": {}}


def _save_state(s: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(s, indent=1))


def poll_once(now: float | None = None, incidents: list[dict] | None = None, graph: topology.Graph | None = None, mcp=None) -> list[dict]:
    """Returns the cases opened or extended by this poll. `incidents` and `graph` may be injected for tests; without a
    graph the cached service map (or the static one) is used. An alert joins an open case of the last CORRELATION_S
    when its services and the case's are on one caller → callee path of at most topology.MAX_HOPS hops."""
    now = now or time.time()
    st = _load_state()
    current = ours(incidents, fetch_programs=False) if incidents is not None else ours(fetch_open_incidents(), fetch_programs=True)
    if graph is None and mcp is not None:   # `watch`: learn the map of each environment that has alerts
        topology.refresh(mcp, [incident_environment(i) for i in current], now)
    given, graphs = graph, {}   # a graph handed in (tests) is used for every alert; else each environment has its own

    def graph_for(inc: dict) -> topology.Graph:
        env = incident_environment(inc)
        if env not in graphs:
            graphs[env] = given or topology.current_graph(now, environment=env or None)
        return graphs[env]
    keys_now = {i["key"] for i in current}
    st["seen"] = {k: v for k, v in st["seen"].items() if k in keys_now}   # forget keys that disappeared
    st["woken"] = {k: v for k, v in st["woken"].items() if now - v < COOLDOWN_S}   # cool-down map does not grow forever
    touched = []
    open_cases = [c for c in list_cases(open_only=True)]
    for inc in current:
        k = inc["key"]
        st["seen"][k] = st["seen"].get(k, 0) + 1
        if st["seen"][k] < 2:
            emit("sre.trigger.suppressed", reason="first_sight", detector=inc["detector"], incident_id=inc["incident_id"])
            continue
        last = st["woken"].get(k, 0)
        if now - last < COOLDOWN_S:
            emit("sre.trigger.suppressed", reason="cooldown", detector=inc["detector"], incident_id=inc["incident_id"])
            continue
        attached = False
        graph = graph_for(inc)
        inc_svcs = incident_services(inc)
        inc["services"] = inc_svcs
        for c in open_cases:
            opened = c.get("opened_epoch") or calendar.timegm(time.strptime(c["opened_at"], "%Y-%m-%dT%H:%M:%SZ"))
            case_svcs = case_services(c)
            if not inc_svcs or not case_svcs:
                link = {"rule": "unscoped", "path": [], "hops": None}   # no service named anywhere: joins as before
            else:
                p = graph.related(inc_svcs, case_svcs)
                link = {"rule": "same_service" if len(p) == 1 else "call_path", "path": p, "hops": len(p) - 1} if p else None
            if (c["state"] in ("open", "investigating") and _same_environment(c.get("environment", ""), incident_environment(inc))
                    and now - opened <= CORRELATION_S and link
                    and inc["incident_id"] not in [x.get("incident_id") for x in c["incidents"]]):
                inc["joined"] = dict(link, gap_s=round(now - opened), graph=graph.source)
                c["incidents"].append(inc)
                c["topology"] = graph.summary(case_svcs + inc_svcs)
                save(c)
                emit("sre.case.incident_attached", case_id=c["id"], detector=inc["detector"], incident_id=inc["incident_id"],
                     rule=link["rule"], path=link["path"], gap_s=inc["joined"]["gap_s"])
                attached, st["woken"][k] = True, now
                touched.append(c)
                break
        if attached:
            continue
        if len(open_cases) >= MAX_OPEN_CASES:
            emit("sre.trigger.suppressed", reason="max_open_cases", detector=inc["detector"], incident_id=inc["incident_id"])
            continue
        c = new_case(incident_environment(inc), [inc], source="poll")
        c["topology"] = graph.summary(inc_svcs)
        save(c)
        open_cases.append(c)
        touched.append(c)
        st["woken"][k] = now
    _save_state(st)
    return touched
