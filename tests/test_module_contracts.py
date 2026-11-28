"""Static contract checks for the agent module registry.

These tests deliberately do not execute modules that can touch hardware,
credentials, networks, persistence, or other external state.
"""
import importlib
from pathlib import Path


def test_all_agent_modules_import_and_expose_run():
    failures = []
    for path in sorted((Path(__file__).parents[1] / "agent" / "modules").glob("*.py")):
        if path.stem.startswith("_") or path.stem in ("module_signer", "base", "exfil_engine", "lateral_engine", "persist_engine", "inject_engine", "pivot_engine", "creddump_engine", "marketplace_engine"):
            continue
        try:
            module = importlib.import_module(f"agent.modules.{path.stem}")
            if not callable(getattr(module, "run", None)):
                failures.append(f"{path.stem}: missing callable run")
        except Exception as exc:  # pragma: no cover - failure is reported below
            failures.append(f"{path.stem}: {type(exc).__name__}: {exc}")
    assert not failures, "\n".join(failures)
