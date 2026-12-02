"""What an alert is about, read from the alert itself: environment, services and Kubernetes objects.

No customer, service or environment names live in code. The order is:
  1. the incident's own dimensions (a detector that splits by service, pod or node names them);
  2. the filters in the detector's SignalFlow program (gateway tools `o11y_search_detectors` / `o11y_get_detector`, field `signalflow_program`), e.g.
     `filter('sf_service','checkout')` and `filter('sf_environment','prod')`; checked live on 2 Dec 2026: incidents of
     detectors that aggregate without `by=` carry no dimensions, but their programs name service and environment;
  3. nothing: the evidence then starts from the environment overview.
Every other filter (for example `filter('http.route','/pay')`) is kept as context for the model.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

# OpenTelemetry and Splunk Observability Cloud names, newest first
ENV_KEYS = ("sf_environment", "deployment.environment.name", "deployment.environment", "environment")
SERVICE_KEYS = ("sf_service", "service.name", "service")
K8S_KEYS = ("k8s.cluster.name", "k8s.namespace.name", "k8s.deployment.name", "k8s.statefulset.name", "k8s.daemonset.name",
            "k8s.job.name", "k8s.pod.name", "k8s.container.name", "k8s.node.name", "host.name", "container.id")
IGNORED_KEYS = ("sf_dimensionalized", "sf_metric", "sf_error", "sf_kind", "sf_operation", "sf_httpMethod", "sf_originatingMetric")

_FILTER = re.compile(r"(\bnot\s+)?filter\(\s*(['\"])([^'\"]+)\2\s*,\s*((?:(['\"])[^'\"]*\5\s*,?\s*)+)\)")
_VALUE = re.compile(r"(['\"])([^'\"]*)\1")
_DATA = re.compile(r"data\(\s*(['\"])([^'\"]+)\1")
_BY = re.compile(r"by\s*=\s*\[([^\]]*)\]")


@dataclass
class Scope:
    environment: str = ""
    services: list[str] = field(default_factory=list)
    k8s: dict[str, list[str]] = field(default_factory=dict)
    metrics: list[str] = field(default_factory=list)
    split_by: list[str] = field(default_factory=list)
    filters: dict[str, list[str]] = field(default_factory=dict)
    source: str = "none"   # dimensions | program | none

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict | None) -> "Scope":
        d = d or {}
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


def flatten(dims) -> dict[str, str]:
    """trigger.ours() keeps dimensions per detector input, nested one level ({"_S6": {"sf_service": "x"}})."""
    flat: dict[str, str] = {}

    def walk(d):
        for k, v in (d or {}).items():
            if isinstance(v, dict):
                walk(v)
            elif v is not None and str(v) != "":
                flat.setdefault(str(k), str(v))
    walk(dims if isinstance(dims, dict) else {})
    return flat


def _program_filters(text: str) -> list[tuple[str, list[str], bool]]:
    """Every `filter(key, value, ...)` of a SignalFlow program with whether it is negated: `not filter(...)`, a filter
    inside `not ( ... )`, or a value written `!value`. Comments and quoted text are skipped (review, 2 Dec 2026: the
    first version read `not (filter('sf_service','loadgen') or ...)` as the services the detector watches)."""
    out, i, n = [], 0, len(text)
    groups: list[bool] = []      # for each open parenthesis: is it a negated group?
    pending_not = False
    while i < n:
        ch = text[i]
        if ch == "#":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if ch in "'\"":
            j = i + 1
            while j < n and text[j] != ch:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        word = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:]) if (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_.")) else None
        if word:
            w = word.group(0)
            rest = text[i + len(w):]
            if w == "not":
                pending_not = True
                i += 3
                continue
            if w == "filter" and re.match(r"\s*\(", rest):
                j = text.index("(", i)
                depth, k, quote = 1, j + 1, ""
                while k < n and depth:
                    c = text[k]
                    if quote:
                        quote = "" if c == quote else quote
                    elif c in "'\"":
                        quote = c
                    elif c == "(":
                        depth += 1
                    elif c == ")":
                        depth -= 1
                    k += 1
                strings = [m.group(2) for m in _VALUE.finditer(text[j + 1:k - 1])]
                if strings:
                    out.append((strings[0], strings[1:], pending_not or any(groups)))
                pending_not = False
                i = k
                continue
            pending_not = False
            i += len(w)
            continue
        if ch == "(":
            groups.append(pending_not)
            pending_not = False
        elif ch == ")":
            if groups:
                groups.pop()
        elif not ch.isspace():
            pending_not = False
        i += 1
    return out


def parse_program(text: str) -> dict:
    """Filters, metrics and split keys of a SignalFlow program. Negated filters, `!value` exclusions and wildcards are
    dropped: they say what the detector leaves out, not what it watches."""
    text = text or ""
    filters: dict[str, list[str]] = {}
    for key, values, negated in _program_filters(text):
        if negated:
            continue
        for v in values:
            if v and "*" not in v and not v.startswith("!") and v not in filters.setdefault(key, []):
                filters[key].append(v)
    filters = {k: v for k, v in filters.items() if v}
    metrics = list(dict.fromkeys(m.group(2) for m in _DATA.finditer(text)))
    split = list(dict.fromkeys(x for m in _BY.finditer(text) for x in _VALUE_list(m.group(1))))
    return {"filters": filters, "metrics": metrics, "by": split}


def _VALUE_list(s: str) -> list[str]:   # noqa: N802 — helper for parse_program
    return [x.group(2) for x in _VALUE.finditer(s)]


def _build(values: dict[str, list[str]], metrics=(), split=(), source="none") -> Scope:
    def first(keys):
        for k in keys:
            if values.get(k):
                return values[k]
        return []
    env = first(ENV_KEYS)
    services = list(dict.fromkeys(first(SERVICE_KEYS)))
    k8s = {k: values[k] for k in K8S_KEYS if values.get(k)}
    taken = set(ENV_KEYS) | set(SERVICE_KEYS) | set(K8S_KEYS) | set(IGNORED_KEYS)
    other = {k: v for k, v in values.items() if k not in taken}
    return Scope(environment=env[0] if env else "", services=services, k8s=k8s, metrics=list(metrics),
                 split_by=list(split), filters=other, source=source if (env or services or k8s or other) else "none")


def from_dimensions(dims) -> Scope:
    return _build({k: [v] for k, v in flatten(dims).items()}, source="dimensions")


def from_program(text: str) -> Scope:
    p = parse_program(text)
    return _build(p["filters"], p["metrics"], p["by"], source="program")


def resolve(dims=None, program_text: str | None = None) -> Scope:
    """Dimensions first (they name the exact series that fired), then the program fills what they leave open."""
    d = from_dimensions(dims)
    if not program_text:
        return d
    p = from_program(program_text)
    if d.source == "none":
        return p
    # An alert that names its own pod, container or workload is about that one: the program's workload and service
    # lists (it may watch many) must not be added to it. Cluster and namespace from the program always apply.
    place = ("k8s.cluster.name", "k8s.namespace.name")
    program_k8s = {k: v for k, v in p.k8s.items() if k in place} if d.k8s else p.k8s
    merged = Scope(environment=d.environment or p.environment, services=d.services or ([] if d.k8s else p.services),
                   k8s={**program_k8s, **d.k8s}, metrics=p.metrics, split_by=p.split_by, filters={**p.filters, **d.filters},
                   source="dimensions+program")
    return merged


def merge(scopes: list[Scope]) -> Scope:
    """One scope for a case with several alerts: the first environment, every service and Kubernetes name."""
    out = Scope()
    for s in scopes:
        out.environment = out.environment or s.environment
        out.services += [x for x in s.services if x not in out.services]
        for k, vs in s.k8s.items():
            out.k8s.setdefault(k, [])
            out.k8s[k] += [v for v in vs if v not in out.k8s[k]]
        out.metrics += [m for m in s.metrics if m not in out.metrics]
        for k, vs in s.filters.items():
            out.filters.setdefault(k, [])
            out.filters[k] += [v for v in vs if v not in out.filters[k]]
        if s.source != "none":
            out.source = s.source if out.source == "none" else out.source
    return out


_RAND = "bcdfghjklmnpqrstvwxz2456789"   # the alphabet Kubernetes uses for generated name suffixes (no vowels, no 0, 1, 3)
_POD_SUFFIX = re.compile(rf"-[{_RAND}]{{6,10}}-[{_RAND}]{{5}}$|-[{_RAND}]{{5}}$|-\d+$")


def workload_of_pod(pod: str) -> str:
    """`checkout-7c9f8d6b4-x2kqp` → `checkout` (Deployment), `db-0` → `db` (StatefulSet), `node-agent-x2kqp` → `node-agent`."""
    return _POD_SUFFIX.sub("", pod or "")


def services_for_k8s(k8s: dict[str, list[str]], known: set[str] | None = None) -> list[str]:
    """Services behind Kubernetes names: the workload (deployment, stateful set, daemon set, or the pod name without
    its generated suffix). A container name is used only when no workload or pod is named, because sidecars repeat in
    unrelated pods. With a known service list (the environment's service map) a workload maps to the service of the
    same name, else to the longest service name it starts with (`payment-vb` → `payment`); without one the workload
    name is used as is, which is the usual convention."""
    cands = []
    for key in ("k8s.deployment.name", "k8s.statefulset.name", "k8s.daemonset.name"):
        cands += k8s.get(key, [])
    cands += [workload_of_pod(p) for p in k8s.get("k8s.pod.name", [])]
    if not cands:
        cands = list(k8s.get("k8s.container.name", []))
    out = []
    for c in dict.fromkeys(x for x in cands if x):
        if known:
            hit = c if c in known else next((s for s in sorted(known, key=len, reverse=True) if c.startswith(s + "-")), None)
            if hit and hit not in out:
                out.append(hit)
        elif c not in out:
            out.append(c)
    return out
