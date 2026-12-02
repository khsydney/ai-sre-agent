"""The gateway's SignalFlow tool answers with a digest per series (seen 2 Dec 2026), not raw `timeseries`."""

from sre_agent.o11y_mcp import O11yMCP
from sre_agent.tools import summarise_series


def test_signalflow_reads_the_gateway_digest():
    class Resp:
        is_error = False
        text = ""

        def json(self):
            return {"job_id": "J", "digest": {"total_tsids": 1, "detailed_summaries": [{
                "tsid": "A", "metadata": {"k8s.pod.name": "ledger-1", "sf_originatingMetric": "k8s.container.restarts"},
                "min": 71.0, "min_timestamp": "2026-12-02T11:22:00.000Z", "max": 73.0, "max_timestamp": "2026-12-02T11:26:00.000Z",
                "mean": 72.0, "trend_direction": "rising", "latest_value": 73.0, "latest_timestamp": "2026-12-02T11:27:00.000Z",
                "representative_samples": [{"timestamp": "2026-12-02T11:22:00.000Z", "value": 71.0}]}]}}

    m = object.__new__(O11yMCP)
    m.call = lambda *a, **k: Resp()
    s = m.signalflow("data('k8s.container.restarts').publish()")["series"][0]
    assert s["dims"] == {"k8s.pod.name": "ledger-1"} and [v for _, v in s["points"]] == [71.0, 73.0, 73.0]
    row = summarise_series([s])["series"][0]
    assert (row["min"], row["max"], row["last"], row["trend_direction"]) == (71.0, 73.0, 73.0, "rising")


def test_old_timeseries_answer_still_reads():
    class Resp:
        is_error = False
        text = ""

        def json(self):
            return {"metadata": {"A": {"service": "x"}}, "timeseries": {"1792687560000": {"A": 1.0}, "1792687620000": {"A": 2.0}}}

    m = object.__new__(O11yMCP)
    m.call = lambda *a, **k: Resp()
    assert m.signalflow("p")["series"][0]["points"] == [(1792687560000, 1.0), (1792687620000, 2.0)]


def test_totals_from_a_digest_use_mean_times_points_not_the_samples():
    from sre_agent.o11y_mcp import _from_digest, series_total
    out = _from_digest({"digest": {"total_timestamps": 10, "detailed_summaries": [{
        "metadata": {"payment.outcome": "approved"}, "mean": 248.0, "null_ratio": 0.0, "min": 200.0, "max": 300.0,
        "min_timestamp": "2026-12-02T11:22:00.000Z", "max_timestamp": "2026-12-02T11:26:00.000Z",
        "latest_value": 250.0, "latest_timestamp": "2026-12-02T11:31:00.000Z", "representative_samples": []}]}})
    s = out["series"][0]
    assert s["stats"]["points_count"] == 10 and series_total(s) == 2480.0          # the three sample points alone sum to 750
    assert series_total({"points": [(1, 2.0), (2, 3.0)]}) == 5.0                    # an old raw answer: plain sum
