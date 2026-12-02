"""Test settings. The scenario tests describe the TukTukPay demo estate, so they run with its pack (the worked example
in examples/tuktukpay-pack) and its settings, set here before any agent module is imported. Tests of the general
agent (test_general.py) switch the pack off themselves."""

import os
import pathlib

EXAMPLES = pathlib.Path(__file__).resolve().parent.parent / "examples"
os.environ.setdefault("SRE_AGENT_PACK_DIR", str(EXAMPLES))
os.environ.setdefault("SRE_AGENT_PACK", "tuktukpay")
os.environ.setdefault("DEPLOYMENT_ENVIRONMENT", "tuktukpay-demo")
os.environ.setdefault("SRE_AGENT_DETECTOR_PREFIX", "TukTukPay [tuktukpay-demo]")
os.environ.pop("SRE_AGENT_ALERT_SCOPE", None)
