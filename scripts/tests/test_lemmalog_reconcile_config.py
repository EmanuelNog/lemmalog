"""Reconcile's Hermes-cron config gate (default-off, silent no-op)."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent.parent
RECONCILE_PY = SCRIPTS / "lemmalog-reconcile.py"


def load_reconcile():
    spec = importlib.util.spec_from_file_location("lemmalog_reconcile_cron", RECONCILE_PY)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["lemmalog_reconcile_cron"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_config_gate_defaults_off_and_reads_memory(tmp_path):
    rec = load_reconcile()
    home = tmp_path / "home"
    home.mkdir()
    assert rec.config_gate_enabled(home) is False, "missing key must be off"

    (home / "config.yaml").write_text(
        "memory:\n  lemmalog_reconcile_enabled: true\n", encoding="utf-8")
    assert rec.config_gate_enabled(home) is True

    (home / "config.yaml").write_text(
        "memory:\n  lemmalog_reconcile_enabled: false\n", encoding="utf-8")
    assert rec.config_gate_enabled(home) is False

    (home / "config.yaml").write_text(
        "memory:\n  lemmalog_enabled: false\n  lemmalog_reconcile_enabled: true\n",
        encoding="utf-8")
    assert rec.config_gate_enabled(home) is False, "master switch wins"


def test_config_gate_ignores_the_key_outside_memory(tmp_path):
    rec = load_reconcile()
    home = tmp_path / "home"
    home.mkdir()
    (home / "config.yaml").write_text(
        "model:\n  lemmalog_reconcile_enabled: true\n", encoding="utf-8")
    assert rec.config_gate_enabled(home) is False


def test_config_gate_exits_silently_when_off(tmp_path, monkeypatch, capsys):
    rec = load_reconcile()
    home = tmp_path / "home"
    home.mkdir()
    (home / "config.yaml").write_text("memory: {}\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(home))
    assert rec.main(["--config-gate"]) == 0
    assert capsys.readouterr().out == ""
