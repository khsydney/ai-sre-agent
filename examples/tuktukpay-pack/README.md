# Example pack: TukTukPay

TukTukPay is a made-up payment gateway used as a demo estate. This folder is a worked example of a pack: everything a
team knows about its own estate, kept as data outside the agent.

| File | What it holds |
|---|---|
| `tuktukpay.json` | Notes and rules for the prompt, the service list and call graph (offline fallback), hints that map detector names to services, extra evidence queries, the estate's own fixes (`actions`) with how each is verified, owners, console words and icons, and nine scenarios with known answers (`acts`) |
| `cases/` | Recorded tool results of those scenarios, for the offline replay (`sre-agent eval`). They were recorded before the general evidence existed and must be recorded again before their scores mean anything |
| `record_all.sh` | Records the cases again on the live demo (it switches the demo's fault flags) |

Use it:

```bash
export SRE_AGENT_PACK=/path/to/examples/tuktukpay-pack/tuktukpay.json
sre-agent tools      # now lists the pack's fixes
```

To write your own pack, copy `tuktukpay.json`, keep only the fields you need (every field is optional) and replace
the content. Start with `intro`, `rules` and `ignore_services`; add `actions` only for changes you want the agent to
be allowed to propose.
