"""Agent console: a chat-style web UI (user interface) served by the agent itself on the operator's laptop.

Open alerts → "Triage" → every step streams live (evidence, the model's reasoning summaries, each tool call with its
purpose and result, the conclusion) → follow-up questions → Approve / Reject the proposed action. The same events
still go to the audit index, so the control tower's AI SRE agent page keeps the history.

Security: binds 127.0.0.1 only, no token (fixed URL, deliberate choice), so any local process can use it. Every page
and API (application programming interface) call must carry this console's own Host, and no Origin or Sec-Fetch-Site from
another site, so another web page in the browser cannot drive the agent, including through DNS (Domain Name System) rebinding;
the approver recorded is the OS (operating system) user via the console. Standard library only.
"""

from __future__ import annotations

import getpass
import json
import os
import re
import queue
import secrets
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from . import cancel
from . import case as cs
from .audit import emit, subscribe

EVENTS: dict[str, list[dict]] = {}          # case_id → every event seen (replayed to late subscribers)
LISTENERS: dict[str, list[queue.Queue]] = {}
BUNDLES: dict[str, str] = {}                # case_id → evidence bundle text (memory only)
HISTORY: dict[str, list[dict]] = {}         # case_id → follow-up Q&A
LOCK = threading.Lock()
def _default_environment() -> str:
    from . import pack
    return os.getenv("DEPLOYMENT_ENVIRONMENT", "").strip() or str(pack.get("environment", "") or "")


SETTINGS = {"provider": None, "policy": "ask", "environment": _default_environment()}
HIDDEN = {"sre.llm.call"}
CHATTING: set[str] = set()                  # case ids with a follow-up question running
RERUN_WORDS = {"rerun", "re-run", "re run", "rerun rca", "re-run rca", "rerun the rca", "re-run the rca", "run again", "investigate again"}
INCIDENTS = {"at": 0.0, "data": None, "error": None}   # refreshed in the background so the page never waits on the API
GROUPER: dict = {"g": None}                 # set when automatic start is on


STATUS = {"at": 0.0, "data": None, "error": None}


def _view_state() -> dict:
    """What the operator cleared from the sidebar (persists across console restarts; nothing is deleted)."""
    p = cs.STATE_DIR.parent / "console-view.json"
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return {"cases_cleared_at": 0, "alerts_hidden": []}


def _save_view_state(v: dict) -> None:
    p = cs.STATE_DIR.parent / "console-view.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(v))


def _state(value: float, bad: float, warn: float, low_is_bad: bool = False) -> str:
    if low_is_bad:
        return "bad" if value < bad else "warn" if value < warn else "good"
    return "bad" if value > bad else "warn" if value > warn else "good"


def status_tiles(out: dict, svc: dict, env: str) -> list[dict]:
    """The status strip as ready-made tiles (label, value, small text, state), so the page holds no estate names. With
    a pack that names a status strip: its business rate and its two services; always: what is worst right now."""
    from . import pack
    tiles = []
    st = pack.get("status_strip") if pack.active() else None
    if st and "approval_pct" in out:
        pct = out.get("approval_pct")
        tiles.append({"label": f"{st.get('rate_label', 'Approval rate')} · 5 min", "value": "–" if pct is None else f"{pct}%",
                      "sub": f"{out.get('payments_5m', 0):,} {pack.get('impact_unit', 'requests')}", "state": "" if pct is None else _state(pct, 85, 90, low_is_bad=True)})
        ms = out.get("checkout_p90_ms") or 0
        tiles.append({"label": f"{st['latency_service']} p90", "value": f"{ms / 1000:.1f} s", "sub": "APM · 5 min", "state": _state(ms, 1500, 1000)})
        er = out.get("router_error_pct") or 0
        tiles.append({"label": f"{st['error_service']} errors", "value": f"{er}%", "sub": "APM · 5 min", "state": _state(er, 5, 1)})
        return tiles
    rows = [x for x in svc.values() if x.get("requests")]
    tiles.append({"label": "Services · 5 min", "value": str(len(rows)), "sub": env or "no environment set (DEPLOYMENT_ENVIRONMENT)", "state": ""})
    if rows:
        e = max(rows, key=lambda x: x.get("error_rate") or 0)
        pct = round(100 * (e.get("error_rate") or 0), 1)
        tiles.append({"label": "Highest error rate", "value": f"{pct}%", "sub": str(e["service"])[:40], "state": _state(pct, 5, 1)})
        slow = max(rows, key=lambda x: x.get("p90_ms") or 0)
        tiles.append({"label": "Slowest p90", "value": f"{(slow.get('p90_ms') or 0) / 1000:.1f} s", "sub": str(slow["service"])[:40], "state": ""})
    return tiles


def _status_once() -> dict:
    """Numbers for the status strip: unhealthy services and the highest error rates in the environment; with the demo pack
    also its business numbers and the fault flags that are on."""
    import httpx
    from . import catalogue
    from .o11y_mcp import O11yMCP, series_total
    mcp = O11yMCP()
    out = {}
    from . import pack
    from .trigger import ENV
    env = ENV or str(pack.get("environment", "") or "")
    svc = {x["service"]: x for x in mcp.services_summary(env, "-5m")} if env else {}
    if pack.active() and pack.get("status_strip"):   # the demo's business numbers (its pack names them)
        st = pack.get("status_strip")
        sf = mcp.signalflow(str(st["outcome_program"]).replace("{environment}", env), "-5m", "now", 60000)
        tot = {x["dims"].get(st["outcome_dimension"], "?"): series_total(x) for x in sf["series"]}
        n = sum(tot.values())
        out["approval_pct"] = round(100 * tot.get(st["good_outcome"], 0) / n, 1) if n else None
        out["payments_5m"] = int(n)
        out["checkout_p90_ms"] = round(svc.get(st["latency_service"], {}).get("p90_ms") or 0)
        out["router_error_pct"] = round(100 * (svc.get(st["error_service"], {}).get("error_rate") or 0), 1)
    worst = sorted(svc.values(), key=lambda x: -(x.get("error_rate") or 0))[:3]
    out["top_error_services"] = [{"service": x["service"], "error_pct": round(100 * (x.get("error_rate") or 0), 1)} for x in worst if x.get("error_rate")]
    out["tiles"] = status_tiles(out, svc, env)
    out["unhealthy"] = sorted(k for k, v in svc.items() if v.get("health") not in ("Ok", None))
    chaos = os.getenv("CHAOS_URL", "").rstrip("/")
    if chaos:
        try:
            flags = httpx.get(f"{chaos}/flags", timeout=8).json()
            out["faults_on"] = sorted(k for k, v in flags.items() if isinstance(v, dict) and v.get("enabled") and k in catalogue.FAULT_FLAGS)
            out["load_on"] = sorted(k for k, v in flags.items() if isinstance(v, dict) and v.get("enabled") and k in catalogue.FORBIDDEN_FLAGS)
        except Exception:  # noqa: BLE001
            out["faults_on"] = out["load_on"] = None
    return out


def _refresh_status_forever(every_s: int = 30) -> None:
    from . import topology
    from .o11y_mcp import O11yMCP
    while True:
        try:
            STATUS.update(data=_status_once(), error=None, at=time.time())
        except Exception as e:  # noqa: BLE001
            STATUS.update(error=f"{type(e).__name__}: {e}"[:300], at=time.time())
        try:   # service map for alert ties, for every environment that has alerts; cached CACHE_S, so about every 10 min
            from .trigger import incident_environment
            topology.refresh(O11yMCP(), [incident_environment(i) for i in (INCIDENTS.get("data") or [])])
        except Exception:  # noqa: BLE001 — investigations fall back to the pack's map or the alert's own scope
            pass
        time.sleep(every_s)


def _refresh_incidents_forever(every_s: int = 20) -> None:
    from .trigger import fetch_open_incidents, ours
    while True:
        try:
            INCIDENTS.update(data=ours(fetch_open_incidents(), fetch_programs=True), error=None, at=time.time())
        except Exception as e:  # noqa: BLE001
            INCIDENTS.update(error=f"{type(e).__name__}: {e}"[:300], at=time.time())
        time.sleep(every_s)


def _auto_group_forever(every_s: int = 20, findings_every_s: int = 60) -> None:
    """Automatic start (SRE_AGENT_AUTOSTART=1): model findings and detector alerts go through grouping.Grouper. Splunk
    down or unreachable: one warning, and detector alerts still work."""
    from . import grouping, topology
    GROUPER["g"] = g = grouping.Grouper(_start_investigation)
    splunk, findings, last, warned = None, [], 0.0, False
    while True:
        try:
            if time.time() - last >= findings_every_s:
                last = time.time()
                if splunk is None:
                    from .splunk_platform import SplunkPlatform
                    splunk = SplunkPlatform()
                findings = grouping.fetch_findings(splunk)
                warned = False
        except Exception as e:  # noqa: BLE001
            findings = []
            if not warned:
                print(f"automatic start: cannot read model findings from Splunk ({type(e).__name__}: {e}); check the Splunk connection. Detector alerts still work.", flush=True)
                warned = True
        try:
            if INCIDENTS["data"] is not None:   # never seed "already open" from an empty first read
                g.tick(INCIDENTS["data"], findings, topology.current_graph())
        except Exception as e:  # noqa: BLE001
            emit("sre.group.error", error=f"{type(e).__name__}: {e}"[:300])
        time.sleep(every_s)


def _on_event(rec: dict) -> None:
    cid = rec.get("case_id")
    if not cid or rec.get("event") in HIDDEN:
        return
    with LOCK:
        EVENTS.setdefault(cid, []).append(rec)
        for q in LISTENERS.get(cid, []):
            q.put(rec)


subscribe(_on_event)


def _clients():
    from .o11y_mcp import O11yMCP
    from .splunk_platform import SplunkPlatform
    return O11yMCP(), SplunkPlatform()


# symptom words → services, so an operator question gets the same per-service evidence (dependencies, exemplar and
# error traces) as an alert; service names typed literally are always picked up too
def symptom_services() -> list[tuple[tuple[str, ...], tuple[str, ...]]]:
    """Symptom words -> services, from the active pack only (an estate's own vocabulary)."""
    from . import pack
    return [(tuple(w), tuple(v)) for w, v in pack.get("symptom_services", [])]


def _services_for(question: str) -> list[str]:
    from . import topology
    from .catalogue import DEPLOYMENTS
    q = question.lower()
    known = sorted(set(DEPLOYMENTS) | topology.known_services(), key=len, reverse=True)
    # service names typed in the question (whole names only: "web" must not match "webhook"), from the service map
    out = [d for d in known if d and re.search(rf"(?<![a-z0-9-]){re.escape(d)}(?![a-z0-9-])", q)]
    for words, svcs in symptom_services():
        if any(w in q for w in words):
            out += [x for x in svcs if x not in out]
    return out[:3]


def _latest_case_for(incident_id: str, within_s: int = 86400) -> dict | None:
    """Newest case (any state, last 24 h) that covers this incident — Triage opens it instead of re-running the RCA."""
    best = None
    for c in cs.list_cases():
        if any(i.get("incident_id") == incident_id for i in c.get("incidents", [])) and time.time() - float(c.get("opened_epoch") or 0) < within_s:
            if best is None or float(c.get("opened_epoch") or 0) > float(best.get("opened_epoch") or 0):
                best = c
    return best


def _active_case_for(incident_id: str) -> str | None:
    for c in cs.list_cases(open_only=True):
        if c.get("source") == "console" and c["state"] in ("open", "investigating") and any(i.get("incident_id") == incident_id for i in c.get("incidents", [])):
            return c["id"]
    return None


def _start_investigation(incidents: list[dict], force: bool = False) -> str:
    existing = _active_case_for(incidents[0]["incident_id"])
    if existing:   # never two concurrent investigations of one alert, even on Re-run
        return existing
    from .trigger import incident_environment
    c = cs.new_case(next((e for e in map(incident_environment, incidents) if e), ""), incidents, source="console")

    def run():
        from .engine import run_investigation
        emit("sre.console.starting", case_id=c["id"], note="connecting to Observability Cloud and Splunk")
        try:
            mcp, splunk = _clients()
        except Exception as e:  # noqa: BLE001 — never leave the case silently in `open`
            emit("sre.console.error", case_id=c["id"], error=f"could not start: {type(e).__name__}: {e}"[:300])
            cs.transition(cs.load(c["id"]), "escalated", reason=f"could not connect: {type(e).__name__}"[:200])
            emit("sre.console.done", case_id=c["id"], state="escalated")
            return
        try:
            keep: dict = {}
            run_investigation(c, mcp, splunk, SETTINGS["provider"], SETTINGS["policy"], keep=keep)
            BUNDLES[c["id"]] = keep.get("bundle", "")
        except Exception as e:  # noqa: BLE001 — engine already escalated the case; tell the stream
            emit("sre.console.error", case_id=c["id"], error=f"{type(e).__name__}: {e}"[:300])
        emit("sre.console.done", case_id=c["id"], state=cs.load(c["id"])["state"])
    threading.Thread(target=run, daemon=True).start()
    return c["id"]


def _context(c: dict) -> str:
    # without the node list: tree_text says the same in a few lines, and the full tree pushed the evidence bundle out
    # of the 24,000 characters a follow-up question may carry
    inv = {k: v for k, v in (c.get("investigation") or {}).items() if k != "tree"}
    return json.dumps({"incidents": c.get("incidents"), "investigation": inv, "decision": {k: (c.get("decision") or {}).get(k) for k in ("action", "requirement", "reasons", "real_world")},
                       "state": c.get("state"), "tool_calls_made": [{k: t.get(k) for k in ("tool", "args", "ok")} for t in (c.get("transcript") or [])][:20]},
                      default=str) + "\n\nEvidence bundle:\n" + BUNDLES.get(c["id"], "(not in memory: the case was investigated outside this console session)")


def _ask(cid: str, question: str) -> None:
    def run():
        from .audit import CURRENT_CASE
        from .investigator import followup
        from .toolset import ToolSet
        CURRENT_CASE.set(cid)
        try:
            c = cs.load(cid)
            mcp, splunk = _clients()
            out = followup(c, _context(c), question, ToolSet(mcp, splunk).use_case(c.get("data_scope") or {"environment": c.get("environment")}), HISTORY.get(cid), SETTINGS["provider"])
            if not out.get("stopped"):
                HISTORY.setdefault(cid, []).append({"q": question, "a": out["answer"]})
        except Exception as e:  # noqa: BLE001
            emit("sre.console.error", case_id=cid, error=f"{type(e).__name__}: {e}"[:300])
        finally:
            CHATTING.discard(cid)
            cancel.clear(cid)
            emit("sre.chat.done", case_id=cid)
    cancel.clear(cid)
    CHATTING.add(cid)
    emit("sre.chat.question", case_id=cid, question=question[:1000], by=getpass.getuser())
    threading.Thread(target=run, daemon=True).start()


def _rerun(prev: dict) -> tuple[int, dict]:
    if prev["state"] in ("open", "investigating"):
        return 409, {"error": "this case is still being investigated"}
    emit("sre.case.rerun_requested", case_id=prev["id"], by=getpass.getuser())
    new_id = _start_investigation([dict(i) for i in prev.get("incidents", [])], force=True)
    return 200, {"case_id": new_id, "previous": prev["id"]}


def _stop(cid: str) -> tuple[int, dict]:
    """Ask a running investigation or follow-up of this case to stop at its next checkpoint."""
    try:
        state = cs.load(cid)["state"]
    except (OSError, ValueError):
        return 404, {"error": "no such case"}
    by = f"{getpass.getuser()}@console"
    if state in ("remediating", "verifying"):
        return 409, {"error": "an approved action is executing or being verified; it is not stopped halfway (a half-applied change is worse)"}
    if state in ("open", "investigating") or cid in CHATTING:
        cancel.request(cid, by)
        emit("sre.case.stop_requested", case_id=cid, by=by, what="investigation" if state in ("open", "investigating") else "follow-up")
        return 200, {"ok": True}
    return 409, {"error": f"nothing is running for this case (state {state})"}


def _close(cid: str, reason: str) -> tuple[int, dict]:
    """Close a case from the console with a reason. A proposal awaiting approval is rejected first (so the audit trail
    records approval.decided=reject); running work must be stopped first; an executing action cannot be closed."""
    try:
        c = cs.load(cid)
    except (OSError, ValueError):
        return 404, {"error": "no such case"}
    by = f"{getpass.getuser()}@console"
    reason = (reason or "closed in the console")[:300]
    st = c["state"]
    if st == "closed":
        return 200, {"ok": True, "state": "closed"}
    if st in ("open", "investigating") or cid in CHATTING:
        return 409, {"error": "the agent is still working on this case; press Stop first, then close it"}
    if st in ("remediating", "verifying"):
        return 409, {"error": "an approved action is executing or being verified; the case closes when verification ends"}
    if st == "awaiting_approval":
        from .engine import reject
        reject(c, by, reason)
    else:
        if st == "proposed":
            cs.transition(c, "escalated", reason="closed before an approval was requested")
            c = cs.load(cid)
        cs.transition(c, "closed", reason=f"closed by {by}: {reason}")
    emit("sre.case.closed_by_operator", case_id=cid, by=by, from_state=st, reason=reason)
    return 200, {"ok": True, "state": cs.load(cid)["state"]}


def _approve(cid: str, plan_hash: str) -> None:
    def run():
        from .engine import approve_and_execute
        try:
            mcp, splunk = _clients()
            approve_and_execute(cs.load(cid), plan_hash, f"{getpass.getuser()}@console", mcp, splunk)
        except Exception as e:  # noqa: BLE001
            emit("sre.console.error", case_id=cid, error=f"{type(e).__name__}: {e}"[:300])
        emit("sre.console.done", case_id=cid, state=cs.load(cid)["state"])
    threading.Thread(target=run, daemon=True).start()


BRAND_FILES = {"Inter-Regular.woff2": "font/woff2", "Inter-SemiBold.woff2": "font/woff2", "splunk-logo-white.svg": "image/svg+xml", "favicon.svg": "image/svg+xml"}


class Handler(BaseHTTPRequestHandler):
    server_version = "sre-agent-console"

    def log_message(self, fmt, *a):  # request log only when SRE_CONSOLE_DEBUG=1 (never logs the query string token)
        if os.getenv("SRE_CONSOLE_DEBUG") == "1":
            print("console:", self.command, self.path.split("?")[0], fmt % a if a else fmt, flush=True)

    # ---- helpers
    def _same_site(self) -> bool:
        port = self.server.server_address[1]
        hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin")
        return (host in hosts and (origin is None or origin == f"http://{host}")
                and self.headers.get("Sec-Fetch-Site", "none") in ("none", "same-origin"))

    def _send(self, code: int, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else (json.dumps(body, default=str).encode() if ctype == "application/json" else str(body).encode())
        self.send_response(code)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if "json" in ctype or "html" in ctype else ""))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 20000:
            return {}
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except json.JSONDecodeError:
            return {}

    # ---- routes
    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if u.path.startswith("/brand/"):  # fonts and logo only (allow-list), no token: they hold no case data
            name = u.path[len("/brand/"):]
            f = Path(__file__).parent / "brand" / name
            if name not in BRAND_FILES or not f.is_file():
                return self._send(404, {"error": f"no brand file {name}"})
            return self._send(200, f.read_bytes(), BRAND_FILES[name])
        if u.path in ("/", "/index.html"):
            if not self._same_site():
                return self._send(403, "Open the console at http://127.0.0.1:<port>/ directly.", "text/plain")
            from .console_page import page
            return self._send(200, page().encode(), "text/html")
        if not self._same_site():
            return self._send(403, {"error": "request from another site or host refused"})
        if u.path == "/api/incidents":
            for _ in range(150):   # first call after start: wait up to 15 s for the background refresh
                if INCIDENTS["data"] is not None or INCIDENTS["error"]:
                    break
                time.sleep(0.1)
            if INCIDENTS["data"] is None:
                return self._send(502 if INCIDENTS["error"] else 503, {"error": INCIDENTS["error"] or "still loading open incidents"})
            rows, hidden = [], set(_view_state().get("alerts_hidden") or [])
            for i in INCIDENTS["data"]:
                if i["incident_id"] in hidden:
                    continue
                c = _latest_case_for(i["incident_id"])
                rows.append(dict(i, case_id=c["id"] if c else None, case_state=c["state"] if c else None))
            return self._send(200, {"incidents": rows, "hidden": len(INCIDENTS["data"]) - len(rows), "age_s": round(time.time() - INCIDENTS["at"], 1), "error": INCIDENTS["error"],
                                    "auto": {"on": GROUPER["g"] is not None, "waiting": GROUPER["g"].waiting() if GROUPER["g"] else []}})
        if u.path == "/api/status":
            return self._send(200, {"status": STATUS["data"], "age_s": round(time.time() - STATUS["at"], 1) if STATUS["at"] else None, "error": STATUS["error"],
                                    "open_alerts": len(INCIDENTS["data"] or [])})
        if u.path == "/api/cases":
            cut = float(_view_state().get("cases_cleared_at") or 0)
            every = cs.list_cases()
            shown = [c for c in every if c["state"] in cs.ACTIVE_STATES or float(c.get("opened_epoch") or 0) >= cut]   # pending work never hides
            rows = [{k: c.get(k) for k in ("id", "state", "opened_at", "source")} | {"detectors": [i.get("detector") for i in c.get("incidents", [])],
                     "action": ((c.get("decision") or {}).get("action")), "merged_into": c.get("merged_into"), "merged_from": c.get("merged_from") or []} for c in shown][-30:][::-1]
            return self._send(200, {"cases": rows, "hidden": len(every) - len(shown), "settings": SETTINGS})
        if u.path == "/api/topology":
            from . import topology
            g = topology.current_graph()   # the cached map: never calls the gateway
            return self._send(200, {"edges": {k: sorted(v) for k, v in g.edges.items()}, "source": g.source})
        if u.path.startswith("/api/ties/"):
            from . import ties, topology
            try:
                c = cs.load(u.path.rsplit("/", 1)[1])
            except (OSError, ValueError):
                return self._send(404, {"error": "no such case"})
            return self._send(200, ties.view(c, INCIDENTS["data"], topology.current_graph(), _latest_case_for))
        if u.path.startswith("/api/case/"):
            try:
                c = cs.load(u.path.rsplit("/", 1)[1])
                from .engine import _page_team
                return self._send(200, dict(c, page_team=_page_team((c.get("investigation") or {}).get("root_cause_service"), [i.get("detector", "") for i in c.get("incidents", [])])))
            except (OSError, ValueError):
                return self._send(404, {"error": "no such case"})
        if u.path.startswith("/api/stream/"):
            return self._stream(u.path.rsplit("/", 1)[1])
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        if not self._same_site():
            return self._send(403, {"error": "request from another site or host refused"})
        b = self._body()
        if u.path == "/api/investigate" and str(b.get("question", "")).strip():
            q = str(b["question"]).strip()[:500]
            svcs = _services_for(q)
            qid = "manual-q-" + secrets.token_hex(4)   # "manual-" → no live incident to corroborate, so never auto-remediated
            hint = f" [services in scope: {', '.join(svcs)}]" if svcs else ""
            return self._send(200, {"case_id": _start_investigation([{"detector": f"Reported symptom (operator question): {q}{hint}", "incident_id": qid,
                                                                       "severity": "Question", "anomaly_state": "REPORTED", "since": None}])})
        if u.path == "/api/investigate":
            from .trigger import fetch_open_incidents, ours
            live = INCIDENTS["data"] if INCIDENTS["data"] is not None else ours(fetch_open_incidents(), fetch_programs=True)
            pick = [i for i in live if i["incident_id"] == b.get("incident_id")]
            if not pick:
                return self._send(404, {"error": "that incident is no longer open"})
            prior = _latest_case_for(pick[0]["incident_id"])
            if prior and not b.get("rerun"):   # Triage on an investigated alert opens its case; re-running is explicit
                return self._send(200, {"case_id": prior["id"], "existing": True})
            return self._send(200, {"case_id": _start_investigation(pick)})
        if u.path == "/api/rerun":
            try:
                prev = cs.load(b.get("case_id", ""))
            except (OSError, ValueError):
                return self._send(404, {"error": "no such case"})
            return self._send(*_rerun(prev))
        if u.path == "/api/stop":
            return self._send(*_stop(str(b.get("case_id", ""))))
        if u.path == "/api/page":
            try:
                c = cs.load(b.get("case_id", ""))
            except (OSError, ValueError):
                return self._send(404, {"error": "no such case"})
            from .engine import _page_team
            inv = c.get("investigation") or {}
            team = _page_team(inv.get("root_cause_service"), [i.get("detector", "") for i in c.get("incidents", [])])
            emit("sre.case.paged", case_id=c["id"], team=team, by=getpass.getuser(), summary=str(inv.get("summary") or inv.get("narrative") or "")[:400],
                 note="simulated page: no paging integration (PagerDuty / Slack / ServiceNow) is connected in the kit; recorded in the audit trail")
            return self._send(200, {"ok": True, "team": team})
        if u.path == "/api/feedback":
            try:
                c = cs.load(b.get("case_id", ""))
            except (OSError, ValueError):
                return self._send(404, {"error": "no such case"})
            if b.get("verdict") not in ("right", "wrong"):
                return self._send(400, {"error": "verdict must be right or wrong"})
            emit("sre.case.feedback", case_id=c["id"], verdict=b["verdict"], by=getpass.getuser(), root_cause_service=(c.get("investigation") or {}).get("root_cause_service"))
            return self._send(200, {"ok": True})
        if u.path == "/api/close":
            return self._send(*_close(str(b.get("case_id", "")), str(b.get("reason") or "").strip()))
        if u.path == "/api/ack":
            try:
                c = cs.load(b.get("case_id", ""))
            except (OSError, ValueError):
                return self._send(404, {"error": "no such case"})
            note = str(b.get("note") or "acknowledged in the console")[:300]
            emit("sre.case.acknowledged", case_id=c["id"], by=getpass.getuser(), note=note)
            if c["state"] not in ("closed", "open", "investigating", "remediating", "verifying"):
                cs.transition(c, "closed", reason=f"acknowledged by {getpass.getuser()}@console: {note}")
            return self._send(200, {"ok": True, "state": cs.load(c["id"])["state"]})
        if u.path == "/api/ask":
            if not b.get("case_id") or not str(b.get("question", "")).strip():
                return self._send(400, {"error": "case_id and question are required"})
            try:
                st = cs.load(b["case_id"]).get("state")
            except (OSError, ValueError):
                return self._send(404, {"error": "no such case"})
            if st in ("open", "investigating"):
                emit("sre.console.error", case_id=b["case_id"], error="The investigation is still running; ask again when the conclusion appears.")
                return self._send(409, {"error": "investigation still running"})
            if b["case_id"] in CHATTING:
                return self._send(409, {"error": "a follow-up question is still running; wait for it or press Stop"})
            q = str(b["question"]).strip()
            if q.lower().strip(" .!?") in RERUN_WORDS:   # typed "rerun" means the Re-run button, not a question to the model
                code, out = _rerun(cs.load(b["case_id"]))
                return self._send(code, out)
            _ask(b["case_id"], q)
            return self._send(200, {"ok": True})
        if u.path in ("/api/clear", "/api/unclear"):
            what, v = str(b.get("what", "")), _view_state()
            if what not in ("cases", "alerts"):
                return self._send(400, {"error": "what must be cases or alerts"})
            if what == "cases":
                v["cases_cleared_at"] = time.time() if u.path == "/api/clear" else 0
            else:
                v["alerts_hidden"] = [i["incident_id"] for i in (INCIDENTS["data"] or [])] if u.path == "/api/clear" else []
            _save_view_state(v)
            emit("sre.console.view_cleared" if u.path == "/api/clear" else "sre.console.view_restored", what=what, by=getpass.getuser())
            return self._send(200, {"ok": True})
        if u.path == "/api/tie/attach":
            from . import ties, topology
            pick = [i for i in (INCIDENTS["data"] or []) if i["incident_id"] == b.get("incident_id")]
            if not pick:
                return self._send(404, {"error": "that alert is no longer open"})
            owner = _latest_case_for(pick[0]["incident_id"])
            if owner and owner["id"] != b.get("case_id") and owner["state"] in cs.ACTIVE_STATES:
                return self._send(409, {"error": f"that alert already belongs to active case {owner['id']}"})
            return self._send(*ties.attach(str(b.get("case_id", "")), pick[0], topology.current_graph(), f"{getpass.getuser()}@console"))
        if u.path in ("/api/tie/merge", "/api/tie/dismiss"):
            from . import ties
            cid, other = str(b.get("case_id", "")), str(b.get("other_case_id", ""))
            for x in (cid, other):
                if x and (x in CHATTING):
                    return self._send(409, {"error": f"a follow-up question is still running on case {x}; wait for it or press Stop"})
            by = f"{getpass.getuser()}@console"
            return self._send(*(ties.merge(cid, other, by) if u.path.endswith("merge") else ties.dismiss(cid, other, by)))
        if u.path == "/api/approve":
            _approve(b.get("case_id", ""), b.get("plan_hash", ""))
            return self._send(200, {"ok": True})
        if u.path == "/api/reject":
            from .engine import reject
            try:
                reject(cs.load(b.get("case_id", "")), f"{getpass.getuser()}@console", str(b.get("reason") or "rejected in the console")[:300])
                return self._send(200, {"ok": True})
            except Exception as e:  # noqa: BLE001
                return self._send(409, {"error": str(e)[:300]})
        return self._send(404, {"error": "not found"})

    def _stream(self, cid: str):
        q: queue.Queue = queue.Queue()
        with LOCK:
            backlog = list(EVENTS.get(cid, []))
            LISTENERS.setdefault(cid, []).append(q)
        # a case that started before this console session (no `opened` event seen here): load its stored result first,
        # then whatever happened to it in this session (e.g. a rejection), so the brief is never stuck on "Investigating…"
        if not any(r.get("event") == "sre.case.opened" for r in backlog):
            try:
                c = cs.load(cid)
                from .engine import _page_team
                backlog = [{"event": "sre.console.history", "case_id": cid, "case": c,
                            "page_team": _page_team((c.get("investigation") or {}).get("root_cause_service"), [i.get("detector", "") for i in c.get("incidents", [])])}] + backlog
            except (OSError, ValueError):
                pass
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            for rec in backlog:
                self.wfile.write(f"data: {json.dumps(rec, default=str)}\n\n".encode())
            self.wfile.flush()
            while True:
                try:
                    rec = q.get(timeout=15)
                    self.wfile.write(f"data: {json.dumps(rec, default=str)}\n\n".encode())
                except queue.Empty:
                    self.wfile.write(b": keep-alive\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            with LOCK:
                if q in LISTENERS.get(cid, []):
                    LISTENERS[cid].remove(q)


def _sweep_abandoned(max_age_s: int = 300) -> list[str]:
    """Console cases left in `open` (the run never started: the console stopped or a connection hung) are closed
    with a reason, so they do not count toward the poller's open-case cap."""
    closed = []
    for c in cs.list_cases(open_only=True):
        if c.get("source") != "console" or time.time() - float(c.get("opened_epoch") or 0) <= max_age_s:
            continue
        if c["state"] == "open":
            cs.transition(c, "closed", reason="abandoned: the console stopped before the investigation started")
            closed.append(c["id"])
        elif c["state"] == "investigating":   # the console stopped mid-run: no result, a human decides
            cs.transition(c, "escalated", reason="abandoned: the console stopped during the investigation (no result)")
            closed.append(c["id"])
    return closed


def serve(port: int, provider: str | None, policy: str) -> None:
    SETTINGS.update(provider=provider or os.getenv("SRE_AGENT_PROVIDER", "mock"), policy=policy)
    swept = _sweep_abandoned()
    if swept:
        print("closed abandoned console cases:", ", ".join(swept), flush=True)
    threading.Thread(target=_refresh_incidents_forever, daemon=True).start()
    threading.Thread(target=_refresh_status_forever, daemon=True).start()
    from .grouping import AUTOSTART
    if AUTOSTART:
        threading.Thread(target=_auto_group_forever, daemon=True).start()
    print(f"Automatic start: {'on' if AUTOSTART else 'off'} (SRE_AGENT_AUTOSTART)", flush=True)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"Agent console (provider={SETTINGS['provider']}, policy={policy}) — open:\n  http://127.0.0.1:{port}/\nCtrl-C to stop.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
