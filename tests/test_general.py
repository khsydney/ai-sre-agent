"""General-purpose agent: no customer or environment names in code (branch general-sre-agent, Dec 2026)."""

from __future__ import annotations

import json
import re

from sre_agent.o11y_mcp import O11yMCP
from sre_agent.redact import luhn_ok, looks_like_epoch, redact


# --- step 1: timestamps are not card numbers -------------------------------------------------------------------------

def _luhn_valid_epoch_ms() -> str:
    t = 1792687500000
    while not luhn_ok(str(t)):
        t += 60000
    return str(t)


def test_epoch_ms_that_passes_luhn_is_kept():
    ts = _luhn_valid_epoch_ms()
    assert looks_like_epoch(ts)
    assert redact(f'{{"{ts}": {{"a": 1}}}}') == f'{{"{ts}": {{"a": 1}}}}'
    assert redact(f"startTimeUTC={ts}") == f"startTimeUTC={ts}"


def test_card_numbers_are_still_masked():
    for pan in ("4111111111111111", "4222222222222", "2221000000000009", "5555 5555 5555 4444", "6250941006528599"):
        assert luhn_ok(pan.replace(" ", "")), pan
        assert redact(f"card {pan} used") == "card [PAN] used", pan


def test_signalflow_skips_a_masked_time_key_instead_of_failing():
    class Resp:
        is_error = False
        text = ""

        def json(self):
            return {"metadata": {"A": {"sf_metric": "m", "service": "x"}},
                    "timeseries": {"[PAN]": {"A": 9.0}, "1792687560000": {"A": 1.0}, "1792687620000": {"A": 2.0}}}

    m = object.__new__(O11yMCP)
    m.call = lambda *a, **k: Resp()
    out = m.signalflow("data('m').publish()")
    assert out["series"][0]["points"] == [(1792687560000, 1.0), (1792687620000, 2.0)]
    assert out["series"][0]["dims"] == {"service": "x"}
    assert out["skipped_points"] == 1
    json.dumps(out)


# --- step 2: what an alert is about, with no pack --------------------------------------------------------------------

import pytest

from sre_agent import pack, scope, topology, trigger


@pytest.fixture
def no_pack(monkeypatch):
    """No pack and no environment setting: the agent knows only what the alert and the estate tell it."""
    from sre_agent import evidence as _ev
    before = pack.name()
    pack.use("")
    for mod in (_ev, topology, trigger):
        monkeypatch.setattr(mod, "ENV", "")
    monkeypatch.setattr(_ev, "INDEX", "")
    from sre_agent import toolset as _ts
    monkeypatch.setattr(_ts, "INDEX", "")     # toolset copies the pack's index at import
    _ev.refresh_templates()                    # the log templates on offer follow the pack too
    yield
    pack.use(before)
    _ev.refresh_templates()


APM_ERRORS = ("A = data('service.request.count', filter=filter('sf_environment', 'shop-prod') and filter('sf_service', 'cart') "
              "and filter('sf_error', 'true') and not filter('sf_dimensionalized', '*'), rollup='sum').sum().publish(label='A', enable=False)\n"
              "B = data('service.request.count', filter=filter('sf_environment', 'shop-prod') and filter('sf_service', 'cart'), rollup='sum').sum()\n"
              "detect(when((A/B) > 0.05, lasting='2m')).publish('errors')")
K8S_RESTARTS = ("data('k8s.container.restarts', filter=filter('k8s.cluster.name','eu-1') and filter('k8s.namespace.name','shop'), "
                "rollup='delta').max(by=['k8s.pod.name','k8s.container.name']).sum(by=['k8s.deployment.name']).publish()")
BUSINESS = "data('orders.count', filter=filter('deployment.environment','shop-prod') and filter('order.outcome','failed')).sum().publish()"


def test_program_names_service_and_environment():
    s = scope.from_program(APM_ERRORS)
    assert (s.environment, s.services, s.source) == ("shop-prod", ["cart"], "program")
    assert s.metrics == ["service.request.count"] and "sf_error" not in s.filters and "sf_dimensionalized" not in s.filters


def test_kubernetes_program_keeps_cluster_namespace_and_split():
    s = scope.from_program(K8S_RESTARTS)
    assert s.k8s == {"k8s.cluster.name": ["eu-1"], "k8s.namespace.name": ["shop"]}
    assert s.split_by == ["k8s.pod.name", "k8s.container.name", "k8s.deployment.name"] and s.services == []


def test_business_detector_keeps_its_other_filters_as_context():
    s = scope.from_program(BUSINESS)
    assert s.environment == "shop-prod" and s.services == [] and s.filters == {"order.outcome": ["failed"]}


def test_dimensions_win_and_the_program_fills_the_rest():
    s = scope.resolve({"_S1": {"k8s.pod.name": "cart-7c9f8d6b4-x2kqp", "k8s.deployment.name": "cart"}}, K8S_RESTARTS)
    assert s.source == "dimensions+program" and s.k8s["k8s.pod.name"] == ["cart-7c9f8d6b4-x2kqp"]
    assert s.k8s["k8s.cluster.name"] == ["eu-1"]
    assert scope.services_for_k8s(s.k8s) == ["cart"]
    assert scope.services_for_k8s({"k8s.pod.name": ["cart-7c9f8d6b4-x2kqp", "db-0"]}, {"cart", "db"}) == ["cart", "db"]


def test_incident_without_dimensions_gets_its_scope_from_the_program(no_pack, monkeypatch):
    monkeypatch.setattr(trigger, "ALERT_SCOPE", "prefix:Shop ")
    monkeypatch.setattr(trigger, "detector_program", lambda did, *a, **k: APM_ERRORS if did == "D1" else None)
    inc = {"detectorName": "Shop cart errors", "detectorId": "D1", "incidentId": "I1", "anomalyState": "ANOMALOUS",
           "events": [{"timestamp": 1792687560000, "inputs": {"_S6": {"value": "3"}}}]}
    other = dict(inc, detectorName="Someone else's detector", detectorId="D2", incidentId="I2")
    got = trigger.ours([inc, other], fetch_programs=True)
    assert [g["incident_id"] for g in got] == ["I1"]
    assert got[0]["scope"]["environment"] == "shop-prod" and got[0]["scope"]["services"] == ["cart"]
    assert trigger.incident_environment(got[0]) == "shop-prod"
    from sre_agent.ties import incident_services
    assert incident_services(got[0]) == ["cart"]


def test_no_alert_scope_means_no_alerts(monkeypatch):
    monkeypatch.setattr(trigger, "ALERT_SCOPE", "")
    monkeypatch.setattr(trigger, "PREFIX", "")
    assert trigger.selector() == ("", "") and trigger.fetch_open_incidents(token="x") == []
    monkeypatch.setattr(trigger, "ALERT_SCOPE", "tag:sre-agent")
    assert trigger.selector() == ("tag", "sre-agent")


def test_service_map_keeps_dependencies_and_finds_shared_ones(no_pack):
    payloads = {
        "cart": {"inboundDependencies": [{"service": {"name": "web"}}],
                 "outboundDependencies": [{"service": {"name": "postgresql:orders"}}, {"service": {"name": "pricing:8080"}}]},
        "pricing": {"outboundDependencies": [{"service": {"name": "postgresql:orders"}}, {"service": {"name": "redis"}}]},
        "web": {"outboundDependencies": [{"service": {"name": "cart"}}]},
    }
    known = set(payloads)
    edges: dict = {}
    for svc, p in payloads.items():
        for a, b in topology.edges_from_dependencies(svc, p, known):
            edges.setdefault(a, set()).add(b)
    types = {n: ("service" if n in known else topology.dependency_kind(n)) for n in set(edges) | {b for v in edges.values() for b in v}}
    g = topology.Graph(edges, "service_map", types, "shop-prod")
    assert g.services == {"cart", "pricing", "web"}
    assert g.dependencies_of("pricing") == [{"name": "postgresql:orders", "kind": "database"}, {"name": "redis", "kind": "cache"}]
    assert g.shared_dependencies(["cart", "pricing"]) == [{"name": "postgresql:orders", "kind": "database", "used_by": ["cart", "pricing"]}]
    assert g.related(["web"], ["pricing"]) == ["web", "cart", "pricing"]
    nxt = g.check_next(["web"])
    assert {"service": "cart", "path": ["web", "cart"]} in nxt
    assert any(x["service"] == "postgresql:orders" and x["kind"] == "database" for x in nxt)
    assert g.summary(["cart", "pricing"])["shared_dependencies"][0]["name"] == "postgresql:orders"


def test_no_pack_and_no_service_map_gives_an_empty_graph(no_pack):
    g = topology.current_graph(now=0)
    assert g.services == set() and g.source == "none"
    assert topology.services_from_dimensions({"_S1": {"sf_service": "cart"}}) == ["cart"]


def test_signalflow_reads_the_gateway_digest():
    """Since about Dec 2026 the gateway answers SignalFlow with a digest per series instead of raw points."""
    from sre_agent.tools import summarise_series

    class Resp:
        is_error = False
        text = ""

        def json(self):
            return {"job_id": "J", "digest": {"total_tsids": 3, "detailed_summaries": [{
                "tsid": "A", "metadata": {"k8s.pod.name": "cart-1", "sf_originatingMetric": "m"},
                "min": 1.0, "min_timestamp": "2026-12-02T10:44:00.000Z", "max": 9.0, "max_timestamp": "2026-12-02T10:46:00.000Z",
                "mean": 4.0, "p95": 8.5, "trend_direction": "rising", "change_points": [{"timestamp": "2026-12-02T10:45:00.000Z"}],
                "anomalies": [], "latest_value": 7.0, "latest_timestamp": "2026-12-02T10:48:00.000Z",
                "representative_samples": [{"timestamp": "2026-12-02T10:44:00.000Z", "value": 1.0}, {"timestamp": "2026-12-02T10:48:00.000Z", "value": 7.0}]}],
                "remaining_tsids_summary": {"count": 2}, "global_observations": ["1 TSIDs are outliers"]}}

    m = object.__new__(O11yMCP)
    m.call = lambda *a, **k: Resp()
    out = m.signalflow("data('m').publish()")
    s = out["series"][0]
    assert s["dims"] == {"k8s.pod.name": "cart-1"} and [v for _, v in s["points"]] == [1.0, 9.0, 7.0]
    assert out["series_total"] == 3 and out["remaining_series"]["count"] == 2
    row = summarise_series(out["series"])["series"][0]
    assert (row["min"], row["max"], row["mean"], row["last"], row["trend_direction"], row["p95"]) == (1.0, 9.0, 4.0, 7.0, "rising", 8.5)


# --- step 3: the evidence bundle for any alert, with no pack ----------------------------------------------------------

import re as _re

from sre_agent import evidence, infra
from sre_agent.o11y_mcp import ToolResult
from sre_agent.scope import Scope


class FakeMCP:
    """A small estate: web -> cart -> pricing; cart and pricing use postgresql:orders; cart runs 2 pods on 2 nodes,
    one of which restarted with memory at its limit."""
    def __init__(self):
        self.programs: list[str] = []
        self.calls: list[tuple[str, dict]] = []

    def services_summary(self, env, start="-15m", stop="now"):
        assert env == "shop-prod"
        if start == "-75m":
            return [{"service": "cart", "requests": 1000, "errors": 2, "error_rate": 0.002, "p90_ms": 80},
                    {"service": "pricing", "requests": 900, "errors": 0, "error_rate": 0.0, "p90_ms": 40},
                    {"service": "web", "requests": 1000, "errors": 1, "error_rate": 0.001, "p90_ms": 120}]
        return [{"service": "cart", "requests": 1000, "errors": 120, "error_rate": 0.12, "p90_ms": 900},
                {"service": "pricing", "requests": 900, "errors": 0, "error_rate": 0.0, "p90_ms": 42},
                {"service": "web", "requests": 1000, "errors": 110, "error_rate": 0.11, "p90_ms": 950}]

    def call(self, tool, args):
        self.calls.append((tool, args))
        if tool == "o11y_get_apm_service_dependencies":
            return ToolResult(tool, json.dumps({"outboundDependencies": [{"service": {"name": "postgresql:orders"}}]}))
        if tool == "o11y_get_apm_exemplar_traces":
            return ToolResult(tool, json.dumps({"items": [{"item": {"traceId": "t1", "initiatingService": "web"}}]}))
        if tool == "o11y_get_apm_trace_tool":
            return ToolResult(tool, json.dumps({
                "spans": [{"traceID": "t1", "serviceName": "cart", "operationName": "GET /cart", "duration": 900000, "processID": "p1",
                           "tags": [{"key": "otel.status_code", "value": "ERROR"}, {"key": "error.type", "value": "OutOfMemoryError"}]}],
                "processes": [{"id": "p1", "serviceName": "cart", "tags": [
                    {"key": "k8s.pod.name", "value": "cart-7c9f8d6b4-aaaaa"}, {"key": "k8s.node.name", "value": "node-a"},
                    {"key": "k8s.namespace.name", "value": "shop"}, {"key": "k8s.cluster.name", "value": "eu-1"},
                    {"key": "service.version", "value": "2.4.0"}]}]}))
        return ToolResult(tool, "{}", is_error=True)

    def signalflow(self, program, start="-15m", stop="now", resolution_ms=60000):
        self.programs.append(program)
        m = _re.search(r"data\('([^']+)'", program).group(1)
        pod = lambda name, node: {"k8s.pod.name": name, "k8s.node.name": node, "k8s.container.name": "cart"}   # noqa: E731
        if "sum(by=['k8s.node.name'])" in program:
            return {"series": [{"dims": {"k8s.node.name": "node-a"}, "points": [(1, 3.0e9)]}]}
        if m == "k8s.container.restarts" and "k8s.pod.name', 'k8s.node.name'])" in program:
            return {"series": [{"dims": {"k8s.pod.name": "batch-5f6d7c8b9-zzzzz", "k8s.node.name": "node-a"}, "points": [(1, 0.0), (2, 2.0)]}]}
        if m == "k8s.container.restarts":
            return {"series": [{"dims": pod("cart-7c9f8d6b4-aaaaa", "node-a"), "points": [(1, 1.0), (2, 3.0)]},
                               {"dims": pod("cart-7c9f8d6b4-bbbbb", "node-b"), "points": [(1, 0.0), (2, 0.0)]}]}
        if m == "container.memory.working_set":
            return {"series": [{"dims": pod("cart-7c9f8d6b4-aaaaa", "node-a"), "points": [(1, 4.0e8), (2, 5.0e8)], "stats": {"trend_direction": "rising"}},
                               {"dims": pod("cart-7c9f8d6b4-bbbbb", "node-b"), "points": [(1, 2.0e8), (2, 2.1e8)]}]}
        if m == "k8s.container.memory_limit":
            return {"series": [{"dims": pod("cart-7c9f8d6b4-aaaaa", "node-a"), "points": [(2, 5.12e8)]},
                               {"dims": pod("cart-7c9f8d6b4-bbbbb", "node-b"), "points": [(2, 5.12e8)]}]}
        return {"series": []}


class FakeSplunk:
    def __init__(self):
        self.queries: list[str] = []

    def splunk_run_query(self, spl, earliest_time="-15m", max_results=60):
        self.queries.append(spl)
        if spl.startswith("| tstats"):
            return {"query": spl, "results": [{"index": "app_logs", "sourcetype": "otel", "count": "5000"}]}
        return {"query": spl, "results": [{"svc": "cart", "sig": "OutOfMemoryError", "count": "118"}], "result_count": 1}


@pytest.fixture
def fresh_infra(monkeypatch):
    monkeypatch.setattr(infra, "_FOUND", {})
    monkeypatch.setattr(evidence, "_ENV_CACHE", {})


def _graph():
    edges = {"web": {"cart"}, "cart": {"pricing", "postgresql:orders"}, "pricing": {"postgresql:orders"}}
    types = {"web": "service", "cart": "service", "pricing": "service", "postgresql:orders": "database"}
    return topology.Graph(edges, "service_map", types, "shop-prod")


def test_bundle_for_an_apm_alert_with_no_pack(no_pack, fresh_infra):
    mcp, spl = FakeMCP(), FakeSplunk()
    b = evidence.collect(mcp, spl, ["Shop cart errors"], case_scope=Scope(environment="shop-prod", services=["cart"]), graph=_graph())
    assert b.environment == "shop-prod" and b.focus == ["cart"]
    for name in ("services_summary", "services_change", "dependencies_cart", "dependencies_map", "exemplar_traces_cart",
                 "trace_cart_error", "infra_cart", "infra_nodes", "spl_log_sources", "spl_log_errors", "spl_log_first_seen", "spl_log_error_fields"):
        assert name in b.sections, (name, sorted(b.sections))
    assert "postgresql:orders" in b.sections["dependencies_map"]
    assert "cart-7c9f8d6b4-aaaaa" in b.sections["trace_cart_error"] and "node-a" in b.sections["trace_cart_error"]
    rep = b.sections["infra_cart"]
    assert '"restarts_in_window": 2' in rep and '"memory near limit"' in rep and '"affected_pods": 1' in rep and '"pods": 2' in rep
    assert "batch" in b.sections["infra_nodes"]                    # a neighbour on the same node restarted too
    assert b.log_where == '((index=app_logs sourcetype="otel"))'
    assert b.log_pin == 'deployment.environment="shop-prod"'      # found by the environment field: kept in every search
    assert b.log_match == 'deployment.environment="shop-prod" (service.name="cart" OR source="cart" OR k8s.container.name="cart")'
    assert spl.queries[0].startswith('| tstats count where index=* deployment.environment="shop-prod"')   # discovery by environment first
    assert all('service.name="cart"' in q for q in spl.queries if not q.startswith('| tstats'))
    text = b.as_text() + " ".join(mcp.programs) + " ".join(spl.queries)
    assert "tuktukpay" not in text.lower()
    assert "collector_errors" not in b.sections, b.sections.get("collector_errors")


def test_kubernetes_alert_finds_its_environment_and_service(no_pack, fresh_infra, monkeypatch):
    mcp = FakeMCP()
    real_call = mcp.call
    mcp.call = lambda tool, args: (ToolResult(tool, json.dumps({"environments": [{"name": "other"}, {"name": "shop-prod"}]}))
                                   if tool == "o11y_get_apm_environments" else real_call(tool, args))
    real_summary = mcp.services_summary
    mcp.services_summary = lambda env, start="-15m", stop="now": [] if env == "other" else real_summary(env, start, stop)
    sc = Scope(k8s={"k8s.pod.name": ["cart-7c9f8d6b4-aaaaa"], "k8s.namespace.name": ["shop"]}, source="dimensions")
    b = evidence.collect(mcp, FakeSplunk(), ["Kubernetes container restarted"], case_scope=sc, graph=_graph())
    assert b.environment == "shop-prod" and b.focus == ["cart"]
    assert "infra_cart" in b.sections and "filter('k8s.pod.name', 'cart-7c9f8d6b4-aaaaa')" in " ".join(mcp.programs)


def test_business_alert_starts_from_the_services_that_changed_most(no_pack, fresh_infra):
    b = evidence.collect(FakeMCP(), FakeSplunk(), ["orders failing"], case_scope=Scope(environment="shop-prod", filters={"order.outcome": ["failed"]}), graph=_graph())
    assert b.focus == ["cart", "web"]                              # biggest error-rate rise first; pricing unchanged
    assert '"service": "cart"' in b.sections["services_change"]


def test_compact_trace_and_recorder_keep_where_spans_ran():
    from sre_agent.recorder import _shrink_trace
    raw = json.loads(FakeMCP().call("o11y_get_apm_trace_tool", {}).text)
    raw["processes"][0]["tags"].append({"key": "process.command_args", "value": "secret --flag"})
    shrunk = json.loads(_shrink_trace(json.dumps(raw)))
    assert [t["key"] for t in shrunk["processes"][0]["tags"]] == ["k8s.pod.name", "k8s.node.name", "k8s.namespace.name", "k8s.cluster.name", "service.version"]
    row = evidence.compact_trace(shrunk)["spans"][0]
    assert (row["pod"], row["node"], row["service.version"], row["error"]) == ("cart-7c9f8d6b4-aaaaa", "node-a", "2.4.0", True)


# --- step 4: with no pack, nothing the model sees names the demo estate ---------------------------------------------

import subprocess
import sys

DEMO_WORDS = ("tuktukpay", "payment", "acquirer", "merchant", "card", "ledger", "wallet", "mandate", "copilot", "risk-engine",
              "checkout", "festival", "kbank", "bin ", "kya", "webhook", "thai")

_PROBE = r'''
import json, os, sys
sys.path.insert(0, os.getcwd())
from sre_agent import investigator, toolset, catalogue, evidence, pack
assert not pack.active()
from sre_agent import branching
text = "\n".join([investigator.system_prompt(True), investigator.system_prompt(False), investigator.FOLLOWUP_PROMPT,
                  branching.PLANNER_PROMPT, branching.WORKER_PROMPT,
                  investigator.action_guide(), json.dumps(investigator.INVESTIGATION_SCHEMA), json.dumps(toolset.tool_schemas()),
                  json.dumps(sorted(evidence.SPL_TEMPLATES)), json.dumps(list(evidence.SPL_TEMPLATES.values())),
                  json.dumps(catalogue.action_enum_for_model()), catalogue.ENV_FILTER, catalogue.K8S_FILTER, catalogue.INDEX])
print(json.dumps({"text": text, "actions": catalogue.action_enum_for_model()}))
'''


def test_no_pack_means_no_demo_words_in_anything_the_model_sees():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SRE_AGENT_", "DEPLOYMENT_ENVIRONMENT", "K8S_"))}
    out = subprocess.run([sys.executable, "-c", _PROBE], capture_output=True, text=True, env=env, timeout=60,
                         cwd=os.path.dirname(os.path.dirname(__file__)))
    assert out.returncode == 0, out.stderr[-1500:]
    got = json.loads(out.stdout.strip().splitlines()[-1])
    low = re.sub(r"(hypothesis tree and keep it in|restates|in) the ledger", "", got["text"].lower())   # the agent's own hypothesis ledger
    found = [w for w in DEMO_WORDS if w in low]
    assert not found, f"demo words without a pack: {found}"
    assert sorted(got["actions"]) == ["inconclusive", "no_action"]   # no demo fixes; general fixes come with the action step


import os  # noqa: E402  (used by the test above)



# --- nothing fixed about reading or finding data -----------------------------------------------------------------------

def test_an_unknown_answer_shape_is_passed_on_not_read_as_no_data():
    from sre_agent.tools import summarise_signalflow

    class Resp:
        is_error = False
        text = '{"frames": [{"t": 1, "v": 2}]}'

        def json(self):
            return json.loads(self.text)

    m = object.__new__(O11yMCP)
    m.call = lambda *a, **k: Resp()
    out = m.signalflow("data('m').publish()")
    assert out["format"] == "unrecognised" and "frames" in out["raw"]
    s = summarise_signalflow(out)
    assert s["series"] == [] and "frames" in s["raw"] and "does not parse" in s["note"]


def test_a_gateway_error_is_an_error_not_empty_data():
    class Resp:
        is_error = True
        text = "Invalid arguments for tool"

        def json(self):
            return None

    m = object.__new__(O11yMCP)
    m.call = lambda *a, **k: Resp()
    with pytest.raises(Exception, match="Invalid arguments"):
        m.signalflow("data('m').publish()")
    with pytest.raises(Exception, match="Invalid arguments"):
        m.services_summary("shop-prod")


def test_detector_program_comes_through_the_mcp_gateway(monkeypatch):
    calls = []

    class MCP:
        def call(self, tool, args):
            calls.append((tool, args))
            return ToolResult(tool, json.dumps({"id": "D9", "name": "x", "signalflow_program": APM_ERRORS}))

    monkeypatch.setattr(trigger, "_PROGRAMS", {})
    assert trigger.detector_program("D9", mcp=MCP(), now=1.0) == APM_ERRORS
    assert calls == [("o11y_get_detector", {"detector_id": "D9"})]
    assert trigger.detector_program("D9", mcp=MCP(), now=2.0) == APM_ERRORS and len(calls) == 1   # cached


def test_a_pack_adds_its_own_names_ahead_of_the_conventions(no_pack, monkeypatch):
    from sre_agent import infra
    monkeypatch.setitem(pack._PACK, "conventions", {"pod_signals": {"memory": ["app.heap.used"]}, "log": {"service_fields": ["app"]}})
    assert infra.pod_signals()["memory"][:2] == ["app.heap.used", "container.memory.working_set"]
    assert evidence.log_match("", ["cart"]).startswith('(app="cart" OR service.name="cart"')
    assert "app.heap.used" not in json.dumps(json.load(open(os.path.join(os.path.dirname(evidence.__file__), "conventions.json"))))


def test_no_error_events_falls_back_to_everything_the_service_logs(no_pack, fresh_infra):
    class QuietSplunk(FakeSplunk):
        def splunk_run_query(self, spl, earliest_time="-15m", max_results=60):
            self.queries.append(spl)
            if spl.startswith("| tstats"):
                return {"query": spl, "results": [{"index": "app_logs", "sourcetype": "otel", "count": "50"}]}
            if "stats count by svc sig" in spl and " IN (" not in spl:
                return {"query": spl, "results": [{"svc": "cart", "sig": "cart.checkout_started", "count": "40"}]}
            return {"query": spl, "results": []}

    b = evidence.collect(FakeMCP(), QuietSplunk(), ["x"], case_scope=Scope(environment="shop-prod", services=["cart"]), graph=_graph())
    assert "cart.checkout_started" in b.sections["spl_log_events_by_service"]



# --- review of 2 Dec 2026: defects found by re-reading the code, each with its test -----------------------------------

class OrgWideMCP(FakeMCP):
    """Pods named cart-* exist in our cluster and in another team's."""
    def signalflow(self, program, start="-15m", stop="now", resolution_ms=60000):
        self.programs.append(program)
        if "k8s.container.restarts" in program and "sum(by" not in program:
            rows = [("eu-1", "shop", "cart-7c9f8d6b4-x2kqp", "node-a")]
            if "k8s.cluster.name', 'eu-1'" not in program:
                rows.append(("someone-elses", "demo", "cart-5d5f6c7b8-p9v7m", "node-z"))
            return {"series": [{"dims": {"k8s.cluster.name": c, "k8s.namespace.name": n, "k8s.pod.name": p, "k8s.node.name": nd, "k8s.container.name": "cart"},
                                "points": [(1, 0.0), (2, 0.0)]} for c, n, p, nd in rows]}
        return {"series": []}


def test_pods_of_another_cluster_are_flagged_when_the_case_names_no_cluster(no_pack, fresh_infra):
    rep = infra.service_infra(OrgWideMCP(), "cart", Scope(environment="shop-prod", services=["cart"]), None, "-15m")
    assert rep["pods"] == 2 and {x["cluster"] for x in rep["scope_ambiguous"]} == {"eu-1", "someone-elses"} and "another team" in rep["note"]


def test_the_environments_cluster_from_its_logs_keeps_other_clusters_out(no_pack, fresh_infra):
    class Logs(FakeSplunk):
        def splunk_run_query(self, spl, earliest_time="-15m", max_results=60):
            self.queries.append(spl)
            if "by k8s.cluster.name k8s.namespace.name" in spl:
                return {"query": spl, "results": [{"k8s.cluster.name": "eu-1", "k8s.namespace.name": "shop", "count": "9"}]}
            return super().splunk_run_query(spl, earliest_time, max_results)

    mcp = OrgWideMCP()
    b = evidence.collect(mcp, Logs(), ["x"], case_scope=Scope(environment="shop-prod", services=["cart"]), graph=_graph())
    assert '"pods": 1' in b.sections["infra_cart"] and "someone-elses" not in b.sections["infra_cart"]
    assert b.k8s == {"k8s.cluster.name": ["eu-1"], "k8s.namespace.name": ["shop"]}      # the model's Kubernetes queries get it too


def test_kubernetes_alert_takes_its_environment_from_its_namespace_logs(no_pack, fresh_infra):
    class Logs(FakeSplunk):
        def splunk_run_query(self, spl, earliest_time="-15m", max_results=60):
            self.queries.append(spl)
            if spl.startswith('| tstats count where index=* k8s.namespace.name="shop" by deployment.environment'):
                return {"query": spl, "results": [{"deployment.environment": "shop-prod", "count": "9"}]}
            return super().splunk_run_query(spl, earliest_time, max_results)

    mcp = FakeMCP()
    b = evidence.collect(mcp, Logs(), ["k8s"], case_scope=Scope(k8s={"k8s.pod.name": ["cart-7c9f8d6b4-x2kqp"], "k8s.namespace.name": ["shop"]}), graph=_graph())
    assert b.environment == "shop-prod" and not any(t == "o11y_get_apm_environments" for t, _ in mcp.calls)
    assert "was picked because" not in b.sections.get("collector_errors", "")


def test_an_environment_guessed_by_service_name_says_so(no_pack, fresh_infra):
    mcp = FakeMCP()
    real = mcp.call
    mcp.call = lambda tool, args: (ToolResult(tool, json.dumps({"environments": [{"name": "shop-prod"}]})) if tool == "o11y_get_apm_environments" else real(tool, args))
    b = evidence.collect(mcp, FakeSplunk(), ["k8s"], case_scope=Scope(k8s={"k8s.container.name": ["cart"]}), graph=_graph())
    assert b.environment == "shop-prod" and "was picked because it has a service named cart" in b.sections["collector_errors"]


def test_one_service_without_data_does_not_blank_a_signal_for_the_next(no_pack, fresh_infra):
    class MCP(FakeMCP):
        def signalflow(self, program, start="-15m", stop="now", resolution_ms=60000):
            return {"series": []} if "'ghost-*'" in program else super().signalflow(program, start, stop, resolution_ms)

    m = MCP()
    assert infra.service_infra(m, "ghost", Scope(), None, "-15m")["pods"] == 0
    assert infra.service_infra(m, "cart", Scope(), None, "-15m")["pods"] == 2


def test_a_throttle_counter_counts_only_when_it_rises(no_pack, fresh_infra):
    class MCP(FakeMCP):
        level = (500.0, 500.0)

        def signalflow(self, program, start="-15m", stop="now", resolution_ms=60000):
            if "throttl" in program:
                return {"series": [{"dims": {"k8s.pod.name": "cart-7c9f8d6b4-x2kqp", "k8s.node.name": "node-a", "k8s.container.name": "cart"},
                                    "points": [(1, self.level[0]), (2, self.level[1])]}]}
            return {"series": []}

    m = MCP()
    assert infra.service_infra(m, "cart", Scope(), None, "-15m")["affected_pods"] == 0     # throttled long ago, flat now
    m.level = (500.0, 650.0)
    assert infra.service_infra(m, "cart", Scope(), None, "-15m")["pod_rows"][0]["trouble"] == ["throttled"]


def test_names_are_not_cut_or_misread():
    assert scope.workload_of_pod("checkout-proxy") == "checkout-proxy"            # "proxy" is not a generated suffix
    assert scope.workload_of_pod("cart-7c9f8d6b4-x2kqp") == "cart" and scope.workload_of_pod("db-0") == "db"
    assert topology.dependency_kind("redis-proxy") == "external" and not topology.is_dependency_name("kafka-consumer")
    assert topology.dependency_kind("redis:orders.events") == "cache" and topology.is_dependency_name("postgresql:orders")


def test_a_detector_list_selects_without_an_earlier_fetch(monkeypatch):
    monkeypatch.setattr(trigger, "ALERT_SCOPE", "detector:D1,D2")
    monkeypatch.setattr(trigger, "_SELECTED", {"ids": set()})
    inc = {"detectorName": "any", "detectorId": "D2", "incidentId": "I", "anomalyState": "ANOMALOUS", "events": [{}]}
    assert [i["incident_id"] for i in trigger.ours([inc, dict(inc, detectorId="D9", incidentId="J")])] == ["I"]


def test_tools_keep_the_case_scope_and_refuse_a_template_without_a_log_source(no_pack):
    from sre_agent.toolset import ToolSet
    parent = ToolSet(mcp=None, splunk=FakeSplunk())
    parent.use_case({"environment": "shop-prod", "k8s": {"k8s.cluster.name": ["eu-1"]}, "log_indexes": ["app_logs"], "log_where": "(index=app_logs)", "log_match": ""})
    child = ToolSet(mcp=None, splunk=FakeSplunk()).use_case(parent)                # sub-agents and follow-up questions
    assert child.data_scope() == parent.data_scope() and child.metric_filter("k8s.container.restarts") == "filter('k8s.cluster.name', 'eu-1')"
    bare = ToolSet(mcp=None, splunk=FakeSplunk())
    out = json.loads(bare.dispatch("c1", "spl_template", {"why": "w", "name": "log_errors", "window": "-15m"}))
    assert "no log source is known" in out["error"] and bare.splunk.queries == []     # never a search over every index


def test_markers_stay_hidden_in_the_general_log_sections(monkeypatch):
    monkeypatch.setitem(pack._PACK, "marker_events", ["config.changed"])
    rows = [{"svc": "a", "sig": "config.changed"}, {"svc": "a", "sig": "db.timeout"}, {"field": "feature_flag.name"}, {"field": "http.route"}]
    assert evidence.hide_markers(rows) == [{"svc": "a", "sig": "db.timeout"}, {"field": "http.route"}]



def test_live_run_lessons_rejected_search_is_free_and_restarts_can_use_max(no_pack):
    from sre_agent.toolset import MAX_SPL, ToolSet
    ts = ToolSet(mcp=FakeMCP(), splunk=FakeSplunk()).use_case({"environment": "shop-prod", "k8s": {"k8s.namespace.name": ["shop"]}, "log_indexes": ["app_logs"]})
    for i in range(MAX_SPL + 3):      # the model copied earliest= from the evidence six times in the live run of 2 Dec 2026
        assert "rejected" in json.loads(ts.dispatch(f"r{i}", "spl", {"why": "w", "query": "search service.name=cart earliest=-15m | stats count", "window": "-15m"}))["error"]
    assert ts.spl_calls == 0 and "error" not in ts.dispatch("ok", "spl", {"why": "w", "query": "search service.name=cart | stats count", "window": "-15m"})[:40]
    assert ts.spl_calls == 1
    ts.dispatch("m", "metric_series", {"why": "w", "metric": "k8s.container.restarts", "by": ["k8s.pod.name"], "rollup": "max", "window": "-1h", "resolution_ms": 60000, "aggregate": "max"})
    assert ".max(by=[\"k8s.pod.name\"])" in ts.mcp.programs[-1]
    assert "aggregate must be" in json.loads(ts.dispatch("b", "metric_series", {"why": "w", "metric": "m", "by": [], "rollup": "max", "window": "-1h", "resolution_ms": 60000, "aggregate": "p99"}))["error"]


def test_inconclusive_escalates_only_when_a_fix_was_on_offer(monkeypatch):
    from sre_agent import catalogue, investigator
    inv = {"proposed_action": {"type": "inconclusive"}, "failure_mode": "application_bug", "confidence": 0.9, "hypotheses": []}
    assert investigator.should_escalate(inv) == "first model was inconclusive"          # the demo pack offers fixes
    monkeypatch.setattr(catalogue, "action_enum_for_model", lambda: ["no_action", "inconclusive"])
    assert investigator.should_escalate(inv) == ""



def test_a_one_off_investigation_loads_the_service_map_itself(no_pack, fresh_infra, monkeypatch):
    monkeypatch.setattr(topology, "_cache", {"at": 0.0, "graph": None, "env": None})
    mcp = FakeMCP()
    b = evidence.collect(mcp, FakeSplunk(), ["x"], case_scope=Scope(environment="shop-prod", services=["cart"]))     # no graph handed in
    assert "postgresql:orders" in b.sections["dependencies_map"]
    assert "|cloud" in evidence.GENERIC_SPL["log_error_fields"]          # place-identity fields are left out of the field summary



def test_focus_goes_to_the_worst_services_even_when_the_fault_is_old():
    """Another estate, 2 Dec 2026: two services at 45% errors for hours, while small services had just changed."""
    now = [{"service": "checkout", "requests": 345, "errors": 157, "error_rate": 0.455, "p90_ms": 9020},
           {"service": "payment", "requests": 345, "errors": 157, "error_rate": 0.455, "p90_ms": 8660},
           {"service": "llm:8000", "requests": 10, "errors": 1, "error_rate": 0.1, "p90_ms": 900},
           {"service": "ad", "requests": 395, "errors": 0, "error_rate": 0.0, "p90_ms": 2203},
           {"service": "redis", "requests": 900, "errors": 9, "error_rate": 0.01, "p90_ms": 5}]
    before = [{"service": "checkout", "requests": 340, "errors": 176, "error_rate": 0.517, "p90_ms": 9000},
              {"service": "payment", "requests": 340, "errors": 176, "error_rate": 0.517, "p90_ms": 8600},
              {"service": "llm:8000", "requests": 10, "errors": 0, "error_rate": 0.0, "p90_ms": 100},
              {"service": "ad", "requests": 390, "errors": 0, "error_rate": 0.0, "p90_ms": 400}]
    assert set(evidence.focus_from_overview(evidence.services_change(now, before))[:2]) == {"checkout", "payment"}


def test_sibling_pods_are_included_once_the_namespace_is_known():
    f = infra.pods_filter("payment", ["payment-vb-69fc6bfb57-kqj27"], {"k8s.namespace.name": ["shop"]})
    assert "filter('k8s.pod.name', 'payment-vb-69fc6bfb57-kqj27') or filter('k8s.pod.name', 'payment-*')" in f and "filter('k8s.namespace.name', 'shop')" in f
    assert infra.pods_filter("payment", ["payment-vb-69fc6bfb57-kqj27"], {}) == "filter('k8s.pod.name', 'payment-vb-69fc6bfb57-kqj27')"



def test_log_signatures_never_carry_message_text(no_pack):
    """Raw log text stays out of what the model sees, also in the code's own searches (page review, 2 Dec 2026)."""
    sig = evidence.log_terms()["signature"]
    assert "message" not in sig and "body" not in sig and "'event.name'" in sig and "punct" in sig


# --- the alert list through the MCP gateway (no REST call) -------------------------------------------------------------

class AlertMCP:
    """The gateway's detector search (pages of 2) and alert search, as seen live on 2 Dec 2026."""
    def __init__(self, partial=False):
        self.calls, self.partial = [], partial
        self.detectors = [{"id": "D1", "name": "Shop cart errors", "signalflow_program": APM_ERRORS},
                          {"id": "D2", "name": "Shop pod restarts", "signalflow_program": K8S_RESTARTS},
                          {"id": "D9", "name": "Another team's Shop detector", "signalflow_program": "data('x').publish()"}]
        self.alerts = [{"detector": "Shop pod restarts", "detectorId": "D2", "incidentId": "I2", "anomalyState": "anomalous", "active": True, "severity": "Critical",
                        "anomalyStateUpdateTimestampMs": 1792687560000, "customProperties": {"k8s.pod.name": "cart-7c9f8d6b4-x2kqp", "k8s.namespace.name": "shop"}},
                       {"detector": "Another team's Shop detector", "detectorId": "D9", "incidentId": "I9", "anomalyState": "anomalous", "active": True}]

    def call(self, tool, args):
        self.calls.append((tool, args))
        if tool == "o11y_search_detectors":
            return ToolResult(tool, json.dumps({"detectors": self.detectors[args["offset"]:args["offset"] + 2], "total_matching": 3}))
        if tool == "o11y_search_alerts_or_incidents":
            if "detector_id" in args:
                return ToolResult(tool, json.dumps({"alerts": [a for a in self.alerts if a["detectorId"] == args["detector_id"]], "is_partial": False}))
            return ToolResult(tool, json.dumps({"alerts": self.alerts, "is_partial": self.partial}))
        return ToolResult(tool, "{}", is_error=True)


@pytest.fixture
def mcp_alerts(monkeypatch):
    monkeypatch.setattr(trigger, "ALERT_SOURCE", "mcp")
    monkeypatch.setattr(trigger, "ALERT_SCOPE", "prefix:Shop ")
    monkeypatch.setattr(trigger, "_DETECTORS", {"at": 0.0, "key": None, "names": {}})
    monkeypatch.setattr(trigger, "_PROGRAMS", {})
    monkeypatch.setattr(trigger, "_SELECTED", {"ids": set()})


def test_alert_list_comes_through_the_gateway_with_scope(no_pack, mcp_alerts, monkeypatch):
    monkeypatch.setattr(trigger, "_fetch_open_incidents_rest", lambda *a, **k: (_ for _ in ()).throw(AssertionError("REST must not be called")))
    m = AlertMCP()
    raw = trigger.fetch_open_incidents(mcp=m)
    assert [i["incidentId"] for i in raw] == ["I2"]                     # the other team's detector shares the first word, not the prefix
    got = trigger.ours(raw, fetch_programs=True)
    assert got[0]["anomaly_state"] == "ANOMALOUS" and got[0]["scope"]["k8s"]["k8s.pod.name"] == ["cart-7c9f8d6b4-x2kqp"]
    assert got[0]["scope"]["k8s"]["k8s.cluster.name"] == ["eu-1"]       # from the program the detector search already returned
    assert [t for t, _ in m.calls].count("o11y_search_detectors") == 3 and not any(t == "o11y_get_detector" for t, _ in m.calls)
    assert next(a for t, a in m.calls if t == "o11y_search_alerts_or_incidents")["keywords"] == ["Shop"]
    trigger.fetch_open_incidents(mcp=m)                                 # the detector list is kept for 10 minutes
    assert [t for t, _ in m.calls].count("o11y_search_detectors") == 3


def test_a_cut_short_alert_list_is_asked_again_per_detector(no_pack, mcp_alerts):
    m = AlertMCP(partial=True)
    assert [i["incidentId"] for i in trigger.fetch_open_incidents(mcp=m)] == ["I2"]
    assert sorted(a["detector_id"] for t, a in m.calls if t == "o11y_search_alerts_or_incidents" and "detector_id" in a) == ["D1", "D2"]


def test_tag_selection_says_it_needs_rest(mcp_alerts, monkeypatch):
    monkeypatch.setattr(trigger, "ALERT_SCOPE", "tag:router")
    with pytest.raises(RuntimeError, match="SRE_AGENT_ALERT_SOURCE=rest"):
        trigger.fetch_open_incidents(mcp=AlertMCP())



# --- second review (three independent reviewers, 2 Dec 2026): one test per confirmed defect -------------------------

def test_negated_filters_and_comments_are_not_read_as_the_scope():
    prog = ("# filter('sf_service','old')\n"
            "A = data('service.request.count', filter=filter('sf_environment','shop-prod') and filter('sf_service','cart', match_missing=True) "
            "and not (filter('sf_service','loadgen') or filter('sf_service','canary')) and filter('k8s.namespace.name','!kube-system') "
            "and not filter('sf_dimensionalized','*')).sum().publish()")
    s = scope.from_program(prog)
    assert (s.environment, s.services, s.k8s) == ("shop-prod", ["cart"], {})


def test_a_pod_alert_is_about_its_own_pod_not_the_programs_whole_list():
    prog = "data('k8s.container.restarts', filter=filter('k8s.cluster.name','eu-1') and filter('k8s.deployment.name','cart','ledger','wallet')).publish()"
    s = scope.resolve({"_S1": {"k8s.pod.name": "ledger-7f76c5b54-2zb97"}}, prog)
    assert scope.services_for_k8s(s.k8s) == ["ledger"] and s.k8s["k8s.cluster.name"] == ["eu-1"]


def test_a_sidecar_container_name_is_not_a_service():
    assert scope.services_for_k8s({"k8s.pod.name": ["cart-7c9f8d6b4-x2kqp"], "k8s.container.name": ["istio-proxy"]}) == ["cart"]
    assert scope.services_for_k8s({"k8s.container.name": ["cart"]}) == ["cart"]                    # only a container named: used
    assert scope.services_for_k8s({"k8s.deployment.name": ["payment-vb"]}, {"payment", "pay"}) == ["payment"]


def test_paths_on_a_large_map_with_cycles_are_fast():
    import time as _t
    n = 60
    edges = {f"s{i}": {f"s{(i + 1) % n}", f"s{(i + 7) % n}", f"s{(i * 3 + 1) % n}"} for i in range(n)}
    g = topology.Graph(edges, "service_map")
    t0 = _t.time()
    g.summary(["s0", "s30"])
    assert _t.time() - t0 < 2.0
    assert topology.Graph({"a": {"b"}, "b": {"c"}}, "x").path("a", "c") == ["a", "b", "c"]


def test_a_refresh_without_an_environment_keeps_the_learnt_map(no_pack, monkeypatch):
    monkeypatch.setattr(topology, "_cache", {"at": 0.0, "graph": None, "env": None})
    g = topology.fetch_graph(FakeMCP(), now=100.0, environment="shop-prod")
    assert g.source == "service_map"
    assert topology.fetch_graph(FakeMCP(), now=101.0).source == "none"                         # no environment named: nothing learnt ...
    assert topology.current_graph(now=102.0, environment="shop-prod").source == "service_map"   # ... and nothing overwritten


def test_an_alert_hidden_by_one_empty_listing_comes_back(tmp_path, monkeypatch):
    from sre_agent import case as _cs, grouping as _g
    monkeypatch.setattr(_cs, "STATE_DIR", tmp_path / "cases")
    started = []
    x = _g.Grouper(lambda sigs: started.append(sigs) or _cs.new_case("shop-prod", sigs, source="console")["id"])
    x.tick([], [], _graph(), 1000)
    a = {"detector": "Shop cart errors", "incident_id": "X1", "key": "k1", "severity": "Major", "anomaly_state": "ANOMALOUS",
         "since": "2026-12-02T01:00:00Z", "dimensions": {}, "scope": {"environment": "shop-prod", "services": ["cart"]}}
    x.tick([a], [], _graph(), 1001)
    x.tick([], [], _graph(), 1001 + _g.WAIT_S + _g.FLAP_S + 1)      # one empty listing exactly when the wait ends: dropped
    x.tick([a], [], _graph(), 2000)                                # still active: waits again
    x.tick([a], [], _graph(), 2000 + _g.WAIT_S + 1)
    assert len(started) == 1


def test_an_empty_detector_search_is_not_remembered(no_pack, mcp_alerts):
    m = AlertMCP()
    full, m.detectors = m.detectors, []
    assert trigger.fetch_open_incidents(mcp=m) == []
    m.detectors = full
    assert [i["incidentId"] for i in trigger.fetch_open_incidents(mcp=m)] == ["I2"]


def test_a_wrong_alert_scope_setting_is_an_error_not_a_dead_thread(monkeypatch):
    monkeypatch.setattr(trigger, "ALERT_SCOPE", "everything")
    with pytest.raises(RuntimeError, match="SRE_AGENT_ALERT_SCOPE"):
        trigger.selector()



def test_search_guard_cannot_be_widened_past_the_case(no_pack):
    from sre_agent.tools import SPLRejected, guard_spl
    for bad in ('x | tstats prestats=t append=t count where index=_audit by user | stats count by user',
                'service.name=cart | where [| tstats count where index=_internal by host] | stats count',
                'service.name=cart | stats count by body', 'service.name=cart | stats count by msg'):
        with pytest.raises(SPLRejected):
            guard_spl(bad, ["app_logs"])
    out = guard_spl("service.name=cart | stats count by error.type", ["app_logs"], pin='deployment.environment="shop-prod"')
    assert out.startswith('search index=app_logs deployment.environment="shop-prod" (service.name=cart)')
    with pytest.raises(SPLRejected):
        guard_spl("x | stats count", ["app_logs"], pin='a=1 OR index=*')
    with pytest.raises(SPLRejected):
        from sre_agent.tools import guard_window
        guard_window("-9999d")


def test_only_millisecond_timestamps_are_exempt_from_masking():
    assert redact("id 1946123456789010 end") == "id [PAN] end"          # 16 digits starting with 1: a card scheme, masked
    from sre_agent.tools import clip
    env = clip("spl", {"results": [{"4111111111111111": 3, "ok": "a@b.co"}]})
    assert "4111111111111111" not in env.to_text() and "a@b.co" not in env.to_text()   # keys are masked too


def test_code_searches_drop_free_text_fields_and_long_values():
    rows = [{"field": "msg", "values": "raw text"}, {"field": "exception.stacktrace", "values": "x"}, {"field": "http.route", "values": "v" * 500}]
    out = evidence.clean_rows(rows)
    assert [r["field"] for r in out] == ["http.route"] and len(out[0]["values"]) <= 201


def test_failed_metric_and_trace_calls_are_reported_not_shown_as_empty(no_pack, fresh_infra):
    class Broken(FakeMCP):
        def signalflow(self, program, start="-15m", stop="now", resolution_ms=60000):
            raise RuntimeError("gateway 503")

        def call(self, tool, args):
            if tool == "o11y_get_apm_exemplar_traces":
                return ToolResult(tool, "search timed out", is_error=True)
            return super().call(tool, args)

    b = evidence.collect(Broken(), FakeSplunk(), ["x"], case_scope=Scope(environment="shop-prod", services=["cart"]), graph=_graph())
    err = b.sections["collector_errors"]
    assert "metric queries failed" in err and "trace search failed" in err and "no Kubernetes metrics found" not in err


def test_another_workload_with_the_same_prefix_is_not_the_services_pod(no_pack, fresh_infra):
    class MCP(FakeMCP):
        def signalflow(self, program, start="-15m", stop="now", resolution_ms=60000):
            if "k8s.container.restarts" in program:
                return {"series": [{"dims": {"k8s.pod.name": p, "k8s.node.name": "n", "k8s.container.name": c}, "points": [(1, 0.0), (2, r)]}
                                   for p, c, r in (("cart-7c9f8d6b4-x2kqp", "cart", 0.0), ("cart-worker-5d5f6c7b8-p9v7m", "worker", 4.0))]}
            return {"series": []}

    rep = infra.service_infra(MCP(), "cart", Scope(), None, "-15m", known={"cart", "cart-worker"})
    assert rep["pods"] == 1 and rep["affected_pods"] == 0


def test_baseline_is_the_hour_before_any_window_and_first_value_is_the_first_sample():
    from sre_agent.o11y_mcp import _from_digest
    from sre_agent.tools import summarise_series, window_minutes
    assert window_minutes("-1h") == 60 and window_minutes("-3h") == 180
    s = _from_digest({"digest": {"total_timestamps": 10, "detailed_summaries": [{"metadata": {}, "min": 10.0, "min_timestamp": "2026-12-02T11:20:00.000Z",
        "max": 100.0, "max_timestamp": "2026-12-02T11:25:00.000Z", "mean": 91.0, "latest_value": 100.0, "latest_timestamp": "2026-12-02T11:30:00.000Z",
        "representative_samples": [{"timestamp": "2026-12-02T11:21:00.000Z", "value": 100.0}, {"timestamp": "2026-12-02T11:30:00.000Z", "value": 100.0}]}]}})["series"]
    row = summarise_series(s)["series"][0]
    assert (row["first"], row["last"], row["change_pct"], row["min"]) == (100.0, 100.0, 0.0, 10.0)   # a dip, not a 900% rise



def _decide(inv):
    from sre_agent import policy
    return policy.decide("C-1", inv, flags_state=None, incident_active=True, tainted=[], mode="ask", chaos_url="", jev_summary="")


def test_no_action_on_a_named_fault_goes_to_a_person_instead_of_closing():
    d = _decide({"proposed_action": {"type": "no_action"}, "root_cause_service": "acquirer-sim", "failure_mode": "dependency_degraded"})
    assert d.action == "inconclusive" and "posted for a human" in d.reasons[0]
    assert _decide({"proposed_action": {"type": "no_action"}, "root_cause_service": "none", "failure_mode": "unknown"}).action == "no_action"
    assert _decide({"proposed_action": {"type": "no_action"}, "root_cause_service": "checkout-api", "failure_mode": "abuse_or_governance"}).action == "no_action"


def test_the_scripted_mock_knows_only_the_demo(no_pack):
    from sre_agent.mock_sre import investigate_mock
    from sre_agent.toolset import ToolSet
    res = investigate_mock({"id": "C-1", "incidents": []}, "### spl_log_errors\nOOMKilled memory.pressure service.crashed acquirer.timeout", ToolSet(mcp=None, splunk=None))
    assert res.investigation["proposed_action"]["type"] == "inconclusive" and res.investigation["root_cause_service"] in ("none", "unknown", "")


def test_executor_target_and_audit_index_come_from_the_pack_or_settings():
    from sre_agent import audit, catalogue, executor
    assert executor.NAMESPACE == catalogue.K8S_NAMESPACE == "tuktukpay" and executor.EXECUTOR_SA == "system:serviceaccount:tuktukpay:sre-executor"
    assert audit._HEC_INDEX == "tuktukpay_agent_audit"            # the demo pack names its own index
    src = open(executor.__file__).read() + open(audit.__file__).read()
    assert '"tuktukpay' not in src and "'tuktukpay" not in src    # no estate name left in the code of either


def test_general_names_and_sections_are_accepted():
    assert evidence.affected_services(["Why is it slow? [services in scope: cart_service, Checkout.API]"]) == ["cart_service", "Checkout.API"]
    assert evidence.signal_of("infra_cart") == "metric_trace" and evidence.signal_of("spl_log_first_seen") == "log"
    assert evidence.signal_of("payments_by_outcome_acquirer") == "metric_trace"     # a metric section the active pack defines



# --- the standalone package: nothing of the demo estate inside it ------------------------------------------------------

def test_the_package_holds_no_demo_estate_content():
    import pathlib
    root = pathlib.Path(evidence.__file__).parent
    words = ("tuktukpay", "acq-", "kbank", "wallet-sim", "payment-router", "checkout-api", "merchant-copilot", "risk-engine",
             "festival_spike", "acquirer_", "ledger_memory", "shopping-agent")
    found = {}
    for f in list(root.glob("*.py")) + list(root.glob("*.json")) + list(root.glob("packs/*.json")):
        low = f.read_text().lower()
        hits = [w for w in words if w in low]
        if hits:
            found[f.name] = hits
    assert not found, f"demo names inside the package: {found}"
    assert not list(root.glob("packs/*.json"))        # the package ships no pack


def test_console_page_and_status_tiles_are_general_without_a_pack(no_pack):
    from sre_agent import console, console_page
    html = console_page.page()
    assert "<title>AI SRE agent</title>" in html and "__" not in html.split("<script>")[0][:400]
    for w in ("TukTukPay", "payment", "Checkout", "merchant", "acquirer"):
        assert w not in html, w
    tiles = console.status_tiles({}, {"cart": {"service": "cart", "requests": 10, "error_rate": 0.12, "p90_ms": 900},
                                      "web": {"service": "web", "requests": 10, "error_rate": 0.0, "p90_ms": 1200}}, "shop-prod")
    assert [(t["label"], t["value"], t["sub"]) for t in tiles] == [("Services · 5 min", "2", "shop-prod"), ("Highest error rate", "12.0%", "cart"), ("Slowest p90", "1.2 s", "web")]


def test_a_pack_gives_the_console_its_own_words():
    from sre_agent import console_page
    html = console_page.page()
    assert "TukTukPay AI SRE agent" in html and "Card payments failing" in html and "'checkout-api': ['credit-card', 'Takes payment requests']" in html



def test_doctor_reports_what_is_ready_and_what_is_missing(no_pack, mcp_alerts, monkeypatch):
    from sre_agent import doctor

    class Gateway(AlertMCP):
        def list_tools(self):
            return [{"name": n} for n in doctor.NEEDED_TOOLS if n != "o11y_get_apm_trace_tool"]

        def services_summary(self, env, start="-15m", stop="now"):
            return []

        def call(self, tool, args):
            if tool == "o11y_get_apm_environments":
                return ToolResult(tool, json.dumps({"environments": [{"name": "shop-prod"}]}))
            return super().call(tool, args)

    class Logs(FakeSplunk):
        backend_name = "mcp"

        def splunk_get_indexes(self):
            return ["app_logs"]

    monkeypatch.setenv("SRE_AGENT_PROVIDER", "anthropic")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    text = doctor.run(Gateway(), Logs()).text()
    assert "FAIL  Model provider anthropic" in text and "ANTHROPIC_API_KEY is not set" in text
    assert "missing tools the agent needs: o11y_get_apm_trace_tool" in text
    assert "OK    Detectors selected: 2" in text and "OK    Active alerts now: 1" in text
    assert "Fixes the agent may propose" in text        # the catalogue is built at start-up (here with the example pack)
    assert text.strip().endswith("Not ready: fix the FAIL lines above.")



def test_settings_file_empty_value_with_a_comment_is_empty():
    from sre_agent.envfile import parse_line
    assert parse_line("SPLUNK_O11Y_TOKEN=            # API token with read access") is None
    assert parse_line("SPLUNK_REALM=us1   # realm") == ("SPLUNK_REALM", "us1")
    assert parse_line('SRE_AGENT_ALERT_SCOPE="prefix:My team # one"') == ("SRE_AGENT_ALERT_SCOPE", "prefix:My team # one")
