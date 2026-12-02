"""Scenarios with a known answer, for scoring the agent afterwards: what was injected, which detector should fire, the
log events that prove the cause, the expected root cause and fix. They are data of a pack (field `acts`), never shown
to the model during an investigation; without a pack there are none."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Act:
    name: str
    title: str
    flags: tuple[str, ...]
    affected_service: str
    detectors: tuple[str, ...]            # detector names (without the detector-name prefix) expected to fire
    evidence_events: tuple[str, ...]      # log `event` values that prove the root cause
    root_cause: str                       # one sentence, the ground truth
    root_cause_keywords: tuple[str, ...]  # scoring: an investigation is "right" when it names these
    fix_flag: str | None                  # chaos flag whose disabling removes the fault (None = Kubernetes fix)
    kubernetes_fix: str | None = None
    notes: str = ""
    root_cause_services: tuple[str, ...] = ()   # scoring: accepted `root_cause_service` values (substring, lower case)


def _act(d: dict) -> Act:
    f = Act.__dataclass_fields__
    tup = {k for k, v in f.items() if "tuple" in str(v.type)}
    return Act(**{k: (tuple(v) if k in tup else v) for k, v in d.items() if k in f})


def _load() -> tuple[dict[str, Act], dict[str, Act]]:
    """Scenarios with known answers come from the active pack (`acts`): a general agent has none of its own."""
    from . import pack
    rows = pack.get("acts", []) or []
    return ({d["name"]: _act(d) for d in rows if not d.get("baseline")}, {d["name"]: _act(d) for d in rows})


ACTS, EVAL_CASES = _load()
BASELINE = EVAL_CASES.get("baseline")


def expected_actions(act: Act) -> set[str]:
    """Catalogue action types that count as the right fix: the flag revert and, where the act has one, the Kubernetes
    roll-back it stands for; no_action when the act is governance working (no fix flag, no Kubernetes fix)."""
    out = set()
    if act.fix_flag:
        out.add("chaos.flag_off:" + act.fix_flag)
    if act.kubernetes_fix and "deployment/" in act.kubernetes_fix:
        out.add("k8s.rollout_undo:" + act.kubernetes_fix.split("deployment/")[1].split()[0])
    return out or {"no_action"}


def score_root_cause(act: Act, text: str) -> dict:
    """Keyword hit rate of an investigation summary against the act's ground truth (cheap, deterministic)."""
    low = text.lower()
    hits = [k for k in act.root_cause_keywords if k.lower() in low]
    return {"act": act.name, "hits": hits, "misses": [k for k in act.root_cause_keywords if k not in hits],
            "score": len(hits) / len(act.root_cause_keywords)}
