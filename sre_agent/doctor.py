"""`sre-agent doctor`: a read-only first-run check. It tells a new user, in plain words, whether the agent can reach
what it needs and what it will handle: settings, the Observability Cloud MCP (Model Context Protocol) gateway and its
tools, which detectors the alert setting selects, the environments and services it can see, the Splunk log search, and
what is optional. It makes no change anywhere and calls no model. Secrets are never printed."""

from __future__ import annotations

import os

NEEDED_TOOLS = ("o11y_search_detectors", "o11y_get_detector", "o11y_search_alerts_or_incidents", "o11y_get_apm_environments",
                "o11y_get_apm_services_summary", "o11y_get_apm_service_dependencies", "o11y_get_apm_service_errors_and_requests",
                "o11y_get_apm_service_latency", "o11y_get_apm_exemplar_traces", "o11y_get_apm_trace_tool", "o11y_execute_signalflow_program")


class Report:
    def __init__(self):
        self.rows: list[tuple[str, str, str]] = []

    def add(self, state: str, what: str, detail: str = "") -> None:
        self.rows.append((state, what, detail))

    def ok(self, what, detail=""): self.add("OK", what, detail)          # noqa: E704
    def warn(self, what, detail=""): self.add("WARN", what, detail)      # noqa: E704
    def fail(self, what, detail=""): self.add("FAIL", what, detail)      # noqa: E704

    @property
    def failed(self) -> bool:
        return any(s == "FAIL" for s, _, _ in self.rows)

    def text(self) -> str:
        lines = [f"{s:<5} {w}" + (f"\n      {d}" if d else "") for s, w, d in self.rows]
        tail = "Not ready: fix the FAIL lines above." if self.failed else "Ready. WARN lines are optional parts that are off."
        return "\n".join(lines + ["", tail])


def _short(e: Exception) -> str:
    return f"{type(e).__name__}: {e}"[:220]


def run(mcp=None, splunk=None) -> Report:
    """Every check; `mcp` and `splunk` can be handed in (tests), else they are built from the settings."""
    from . import pack, trigger
    r = Report()

    # 1. settings
    provider = os.getenv("SRE_AGENT_PROVIDER", "mock")
    if provider == "mock":
        r.warn("Model provider is `mock`", "the scripted stand-in answers only with a pack's rules; set SRE_AGENT_PROVIDER=anthropic (with ANTHROPIC_API_KEY) or bedrock")
    elif provider == "anthropic":
        (r.ok if os.getenv("ANTHROPIC_API_KEY") else r.fail)("Model provider anthropic", "" if os.getenv("ANTHROPIC_API_KEY") else "ANTHROPIC_API_KEY is not set")
    else:
        r.ok(f"Model provider {provider}", "credentials come from the provider's own settings (for bedrock: the AWS credentials in use)")
    r.ok(f"Pack: {pack.name()}" if pack.active() else "Pack: none (the agent works from the alert and discovery only)")
    try:
        kind, val = trigger.selector()
    except Exception as e:  # noqa: BLE001
        kind, val = "", ""
        r.fail("Alert selection setting", _short(e))
    if kind:
        r.ok(f"Alert selection: {kind}:{val}", f"alert list through {'the MCP gateway' if trigger.ALERT_SOURCE != 'rest' else 'the REST API'}")
    elif not r.failed:
        r.fail("Alert selection is not set", "set SRE_AGENT_ALERT_SCOPE=prefix:<detector name prefix> or detector:<id>,<id> (tag:<tag> needs SRE_AGENT_ALERT_SOURCE=rest)")

    # 2. Observability Cloud gateway
    if not os.getenv("SPLUNK_O11Y_TOKEN") and mcp is None:
        r.fail("Observability Cloud token", "SPLUNK_O11Y_TOKEN is not set (an API token with read access), with SPLUNK_REALM")
    else:
        try:
            if mcp is None:
                from .o11y_mcp import O11yMCP
                mcp = O11yMCP(timeout=30)
            names = {t["name"] for t in mcp.list_tools()}
            missing = [t for t in NEEDED_TOOLS if t not in names]
            (r.fail if missing else r.ok)(f"Observability Cloud MCP gateway: {len(names)} tools", f"missing tools the agent needs: {', '.join(missing)}" if missing else "")
        except Exception as e:  # noqa: BLE001
            mcp = None
            r.fail("Observability Cloud MCP gateway", _short(e))

    # 3. what the alert setting selects, and what is active
    if mcp is not None and kind:
        try:
            if trigger.ALERT_SOURCE == "rest" or kind == "tag":
                active = trigger.ours(trigger.fetch_open_incidents(mcp=mcp))
                r.ok(f"Active alerts now: {len(active)}")
            else:
                import time
                dets = trigger._mcp_selected_detectors(mcp, kind, val, time.time())
                if dets:
                    some = ", ".join(sorted(n or i for i, n in dets.items())[:4])
                    r.ok(f"Detectors selected: {len(dets)}", f"for example: {some}")
                    active = trigger.ours(trigger.fetch_open_incidents(mcp=mcp))
                    r.ok(f"Active alerts now: {len(active)}", "; ".join(f"{a['detector']} → {a['scope'].get('services') or a['scope'].get('k8s') or a['scope'].get('environment') or 'no scope'}" for a in active[:3]))
                else:
                    r.fail("Detectors selected: 0", "no detector name starts with that prefix (or the ids are wrong): the agent would handle no alert")
        except Exception as e:  # noqa: BLE001
            r.fail("Reading detectors and alerts", _short(e))

    # 4. environments and services
    if mcp is not None:
        try:
            data = mcp.call("o11y_get_apm_environments", {}).json() or {}
            envs = [x for x in (e.get("name") if isinstance(e, dict) else str(e) for e in (data.get("environments") or data.get("items") or [])) if x]
            r.ok(f"APM (Application Performance Monitoring) environments visible: {len(envs)}", ", ".join(str(e) for e in envs[:6]))
            env = os.getenv("DEPLOYMENT_ENVIRONMENT", "").strip() or str(pack.get("environment", "") or "")
            if env:
                rows = mcp.services_summary(env, "-30m")
                (r.ok if rows else r.warn)(f"Default environment {env}: {len(rows)} services in the last 30 minutes", "" if rows else "no APM data there: check the name")
            else:
                r.ok("No default environment set", "fine: each alert's own environment is used")
        except Exception as e:  # noqa: BLE001
            r.fail("Reading environments and services", _short(e))

    # 5. Splunk logs
    try:
        if splunk is None:
            from .splunk_platform import SplunkPlatform
            splunk = SplunkPlatform()
        idx = splunk.splunk_get_indexes()
        r.ok(f"Splunk log search through {getattr(splunk, 'backend_name', 'given client')}: {len(idx)} indexes readable", ", ".join(str(i) for i in idx[:6]))
        out = splunk.splunk_run_query("| tstats count where index=* by index | sort -count | head 5", earliest_time="-60m", max_results=5)
        (r.ok if out.get("results") else r.warn)("Log data in the last hour", ", ".join(f"{x.get('index')}: {x.get('count')}" for x in out.get("results") or []) or "none found: the agent will have no log evidence")
    except Exception as e:  # noqa: BLE001
        r.warn("Splunk log search is not available", f"{_short(e)} — the agent then has metrics and traces only, and cannot validate a cause (the proof rule needs a log signal)")

    # 6. optional parts
    r.ok("Audit trail to Splunk") if (os.getenv("SRE_AUDIT_HEC_URL") or os.getenv("SRE_AUDIT_CREDS_FILE")) else r.warn("Audit trail goes to standard error only", "set SRE_AUDIT_HEC_URL and SRE_AUDIT_HEC_TOKEN to keep it in Splunk")
    from . import catalogue
    fixes = [a for a in catalogue.action_enum_for_model() if a not in ("no_action", "inconclusive")]
    r.ok(f"Fixes the agent may propose: {len(fixes)}") if fixes else r.warn("No fixes on offer", "the agent investigates and explains; it proposes no change (general fixes are not built yet; a pack can define an estate's own)")
    return r
