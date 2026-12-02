"""The static remediation catalogue (section 6 of the agent design). This file IS the policy:
changing a tier is a reviewed git change, never a runtime learning rule. The LLM chooses an action by enum name;
the executor builds every request from this table — the model never supplies a URL, method, body or command.

Tiers: auto_eligible (may run automatically only when the policy mode is auto-demo and state corroborates),
ask (always needs a human), human_only (dry-run first, never automatic), forbidden (no approval overrides).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from . import pack

# General agent (Dec 2026): no estate names in code. The environment, Kubernetes scope and index come from settings or
# the active pack; investigations use the case's own scope (toolset.ToolSet.use_case). These module filters remain for
# the executor's verification programs and the console status strip.
INDEX = str(pack.get("index", "") or "")
_ENV = os.getenv("DEPLOYMENT_ENVIRONMENT", "").strip() or str(pack.get("environment", "") or "")
ENV_FILTER = f"filter('deployment.environment','{_ENV}')" if _ENV else ""
APM_FILTER = (f"filter('sf_environment','{_ENV}') and " if _ENV else "") + "not filter('sf_dimensionalized','*')"
_K8S = pack.get("kubernetes", {}) or {}
K8S_CLUSTER = os.getenv("K8S_CLUSTER", "").strip() or (_K8S.get("k8s.cluster.name") or [""])[0]
K8S_NAMESPACE = os.getenv("K8S_NAMESPACE", "").strip() or (_K8S.get("k8s.namespace.name") or [""])[0]
# Kubernetes metrics carry no deployment.environment; a shared org has other clusters with the same deployment names
# (seen live: another team's cluster ran a deployment of the same name), so every k8s/container query pins cluster + namespace.
K8S_FILTER = " and ".join(f"filter('{k}','{v}')" for k, v in (("k8s.cluster.name", K8S_CLUSTER), ("k8s.namespace.name", K8S_NAMESPACE)) if v)

_AND_K8S = f" and {K8S_FILTER}" if K8S_FILTER else ""   # no cluster or namespace known: no dangling "and"

# The demo pack's chaos flags: faults (revertible) versus scenario load / adversarial-input flags (never "remediated").
FAULT_FLAGS = tuple(pack.get("fault_flags", []))
FORBIDDEN_FLAGS = tuple(pack.get("forbidden_flags", []))
KNOWN_FLAGS = FAULT_FLAGS + FORBIDDEN_FLAGS
DEPLOYMENTS = tuple(pack.get("deployments", []))


@dataclass(frozen=True)
class Verification:
    immediate: str                     # human-readable layer-1 check (state, within ~10 s)
    outcome_kind: str                  # "spl" | "signalflow" | "none"
    outcome_query: str                 # SPL or SignalFlow program; {earliest} is substituted for SPL
    outcome_condition: str             # "zero" | "below:<n>" | "available_equals_desired"
    timeout_s: int = 120
    description: str = ""


@dataclass(frozen=True)
class Action:
    name: str                          # enum, e.g. k8s.rollout_undo:<deployment>, or a pack's own such as <kind>:<target>
    kind: str                          # chaos.flag_off | k8s.rollout_undo | k8s.patch_limits | copilot.cap_iterations | router.reroute | webhook.dlq_replay | no_action
    target: str
    tier: str                          # auto_eligible | ask | human_only | forbidden | automatic
    blast_radius: str
    real_world: str
    verification: Verification
    implemented: bool = True
    notes: str = ""


def _spl_zero(event_filter: str, extra: str = "") -> str:
    return f"search index={INDEX} earliest={{earliest}} {event_filter} {extra} | stats count"


ACTIONS: dict[str, Action] = {}


def _add(a: Action):
    ACTIONS[a.name] = a


def _from_pack(a: dict) -> Action:
    """One fix defined by a pack as data: name, kind, target, tier, blast radius, operational wording, verification."""
    v = dict(a.get("verification") or {})
    ver = Verification(**{k: v[k] for k in Verification.__dataclass_fields__ if k in v}) if v.get("immediate") else Verification("none", "none", "", "none", 0)
    return Action(name=str(a["name"]), kind=str(a["kind"]), target=str(a["target"]), tier=str(a["tier"]),
                  blast_radius=str(a.get("blast_radius", "")), real_world=str(a.get("real_world", "")), verification=ver,
                  implemented=bool(a.get("implemented", True)), notes=str(a.get("notes", "")))


# An estate's own fixes come from its pack as data (see the example pack under examples/); there are none without a pack.
for _a in pack.get("actions", []):
    _add(_from_pack(_a))
# General Kubernetes fixes for the deployments a pack (or, later, discovery) names
for dep in DEPLOYMENTS:
    _add(Action(f"k8s.rollout_undo:{dep}", "k8s.rollout_undo", dep, "ask", f"deployment {dep}", "roll the release back",
                Verification("rollout status complete", "signalflow",
                             f"A=data('k8s.deployment.available', filter=filter('k8s.deployment.name','{dep}'){_AND_K8S}).sum(); B=data('k8s.deployment.desired', filter=filter('k8s.deployment.name','{dep}'){_AND_K8S}).sum(); (B-A).publish()",
                             "zero", 300, "available equals desired"),
                notes="precondition: the previous ReplicaSet template differs from the current one (on EKS today they are identical: undo would change nothing)"))
    _add(Action(f"k8s.patch_limits:{dep}", "k8s.patch_limits", dep, "ask", f"deployment {dep}", "raise the memory limit (buys minutes, not a fix)",
                Verification("deployment patched", "none", "", "none", 0), implemented=False))
_add(Action("no_action", "no_action", "-", "automatic", "none", "explain and notify; the platform is behaving as designed",
            Verification("none", "none", "", "none", 0)))


# Verification deadlines per pack action target, in seconds after the fix (already applied in the pack's action data;
# kept as a table so tests can pin them)
DEADLINES = {str(k): int(v) for k, v in (pack.get("deadlines", {}) or {}).items()}


def action_enum_for_model() -> list[str]:
    """The choices offered to the LLM: implemented, non-forbidden actions plus no_action and inconclusive."""
    return sorted(a.name for a in ACTIONS.values() if a.tier != "forbidden" and a.implemented) + ["inconclusive"]


# Who gets paged for a root-cause service (the war-room brief's "Page team"). Kit teams; a real estate reads this
# from its service catalogue / CMDB (configuration management database).
OWNERS = {str(k): str(v) for k, v in (pack.get("owners", {}) or {}).items()}   # a real estate reads its service catalogue


def owner_of(service: str | None) -> str:
    return OWNERS.get(str(service or ""), "SRE on-call (no owner mapped)")
