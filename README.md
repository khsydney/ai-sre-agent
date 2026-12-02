# AI SRE Agent

An AI agent for site reliability engineering (SRE) on Splunk. When an alert fires in Splunk Observability Cloud, it
collects evidence, works out the most likely root cause, shows its proof, and proposes a next step for a person to
approve. It knows nothing about your system in advance: it reads what each alert is about and discovers the rest.

It is a prototype. Today it **investigates and explains**; it does not change anything in your environment unless you
give it a pack that defines fixes (see [Limits](#limits)).

## What it does

1. **Picks up the alerts you choose** (one setting: a detector name prefix or a list of detector ids).
2. **Reads what each alert is about** from the alert itself or from its detector's program: environment, service,
   Kubernetes pod or workload.
3. **Collects evidence with code, before any model call:**
   - every service now against the hour before;
   - the service map: callers, callees, databases, caches and queues, and dependencies two services share;
   - failing traces, with the pod, node and version each span ran on;
   - the service's pods (restarts, memory and CPU against limits, readiness) and their nodes;
   - logs, found without an index name, grouped into error signatures with when each began, and the field values the
     errors concentrate on.
4. **Asks the model to find the cause** with a fixed method: open competing hypotheses from six common causes (a
   recent change, a failing dependency, too much load, a resource running out, the infrastructure, bad input), test
   each with targeted queries, record a verdict, then ask why one level down.
5. **Checks the answer in code.** A cause counts as proven only with a metric or trace signal and a log signal that is
   still active. The model does not grade itself.
6. **Proposes a next step** from a fixed catalogue; any change waits for a person to approve.

All Splunk data is read through MCP (Model Context Protocol): the Splunk Observability Cloud MCP gateway, and the
Splunk MCP Server app for logs.

## What you need

| | |
|---|---|
| Python | 3.11 or newer |
| Splunk Observability Cloud | an API token with read access, and your realm |
| Logs | the Splunk MCP Server app on your Splunk with a token for a read-only search user (or a Splunk Web login for such a user). Without logs the agent still runs on metrics and traces, but cannot mark a cause as proven |
| A model | an Anthropic API key, or Amazon Bedrock |

Logs are found through the indexed fields the OpenTelemetry Collector sets (`deployment.environment`,
`service.name`); the search user decides which indexes the agent can see.

## Quick start

```bash
pip install git+https://github.com/khsydney/ai-sre-agent.git

mkdir my-agent && cd my-agent
curl -fsSLO https://raw.githubusercontent.com/khsydney/ai-sre-agent/main/.env.example
cp .env.example .env          # fill in the token, the alert selection, the log access and the model key

sre-agent doctor              # read-only check: what works, what is missing, which detectors are selected
sre-agent console             # web console on http://127.0.0.1:8790/ (this machine only)
```

Other commands:

```bash
sre-agent investigate --detector "error rate"   # investigate one active alert now
sre-agent watch --interval 30                   # poll, group related alerts into cases, investigate
sre-agent cases                                 # list cases
sre-agent tools                                 # what the model may call and choose
```

`sre-agent doctor` prints lines like these and exits with an error if something required is missing:

```
OK    Alert selection: prefix:My team
OK    Observability Cloud MCP gateway: 45 tools
OK    Detectors selected: 21
OK    Splunk log search through mcp: 1 indexes readable
WARN  No fixes on offer
Ready. WARN lines are optional parts that are off.
```

## Settings

Settings come from the environment, or from `.env` in the folder you start the agent in (`SRE_AGENT_ENV_FILE` names
another file). [`.env.example`](.env.example) lists them with comments.

| Setting | Default | Meaning |
|---|---|---|
| `SPLUNK_REALM`, `SPLUNK_O11Y_TOKEN` | `us1`, none | Observability Cloud realm and read token |
| `SRE_AGENT_ALERT_SCOPE` | none | which alerts to handle: `prefix:<detector name prefix>` or `detector:<id>,<id>`; `tag:<tag>` works only with `SRE_AGENT_ALERT_SOURCE=rest`. Unset: no alert is handled |
| `SPLUNK_MCP_URL`, `SPLUNK_MCP_TOKEN` | none | the Splunk MCP Server app, for logs |
| `SRE_AGENT_PROVIDER` | `mock` | `anthropic`, `bedrock`, or `mock` (a scripted stand-in that only knows a pack's rules) |
| `ANTHROPIC_API_KEY` | none | for `anthropic` |
| `DEPLOYMENT_ENVIRONMENT` | none | environment for alerts that name none |
| `SRE_AGENT_PACK`, `SRE_AGENT_PACK_DIR` | none | optional knowledge pack: a name or a file path, and where to look for names |
| `SRE_AGENT_IGNORE_SERVICES` | none | services kept out of the service map (load generators) |
| `SRE_AUDIT_HEC_URL`, `SRE_AUDIT_HEC_TOKEN`, `SRE_AUDIT_HEC_INDEX` | none, none, `sre_agent_audit` | send the audit trail to Splunk |
| `SRE_AGENT_STATE_DIR` | `~/.local/share/sre-agent` | case files |
| `SRE_AGENT_METHOD` | `loop` | `loop` (one model, supported) or `tree` (lead model with sub-agents, experimental) |

## What leaves your environment

The agent sends excerpts of your telemetry (metric summaries, trace spans, aggregated log rows) to the model provider
you choose. Before that, code masks card numbers, e-mail addresses and tokens, drops raw log text and free-text log
fields, and flags text that looks like an instruction. The model can only call the agent's own tools, and code adds
the case's environment and indexes to every query: the model never writes an address, a token or an index name.

Every step is written to an audit trail (standard error, and Splunk if you set it).

## Packs: what a team knows about its own system

The agent needs no knowledge of your system. A **pack** is an optional JSON file that adds what your team knows:
notes and rules for the prompt, services to ignore, your own evidence queries, fixes the agent may propose and how
each is verified, owners to page. [`examples/tuktukpay-pack/`](examples/tuktukpay-pack/) is a worked example for a
made-up payment system, with nine scenarios that have known answers.

The honest measure of the agent is with no pack.

## Limits

- **No general fixes yet.** With no pack the agent can answer only "no action needed" or "inconclusive, for a
  person", with its diagnosis and suggested next steps in words. Roll back, restart and scale are not built.
- **A proven cause needs logs.** Without a log source no cause is marked proven.
- **Not measured.** It found the right cause in a handful of live tests, including one on a system it had no pack
  for. There is no accuracy figure yet; the recorded scenarios in the example pack predate the current evidence and
  must be recorded again.
- **The console has no login** and listens on this machine only. Do not expose it.
- **One alert that names no service** (some business-metric alerts) can join any waiting group of alerts.
- Evidence collection takes one to three minutes per case.

## How it is built

| File | Part |
|---|---|
| `trigger.py`, `scope.py` | which alerts, and what each is about |
| `topology.py`, `grouping.py`, `ties.py` | the service map; grouping related alerts into one case |
| `evidence.py`, `infra.py`, `conventions.json` | the evidence, including Kubernetes pods and nodes; the standard metric and field names it tries |
| `investigator.py`, `ledger.py`, `toolset.py`, `tools.py` | the prompt, the hypothesis ledger, the model's tools and their guards |
| `policy.py`, `catalogue.py`, `executor.py` | what may be proposed, and how an approved change is made and verified |
| `o11y_mcp.py`, `splunk_platform.py` | the two MCP clients |
| `console.py`, `console_page.py` | the web console |
| `doctor.py` | the first-run check |
| `pack.py` | loading a pack |

## Development

```bash
git clone https://github.com/khsydney/ai-sre-agent.git && cd ai-sre-agent
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest -q
```

The tests make no network calls. Those that describe the example estate run with the example pack; the tests in
`tests/test_general.py` run with no pack and check, among other things, that nothing the model sees and nothing in
the package names the example estate.
