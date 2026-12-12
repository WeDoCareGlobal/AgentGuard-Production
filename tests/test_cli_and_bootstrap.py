from __future__ import annotations

import os

import pytest
import yaml
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from agentguard import cli
from agentguard.vault import EnvironmentSecretProvider, VaultTool


def test_cli_init_writes_valid_policy(tmp_path):
    target = tmp_path / "policy.yaml"
    result = CliRunner().invoke(
        cli.app,
        ["init", "--agent", "coverage-agent", "--out", str(target)],
    )

    assert result.exit_code == 0, result.output
    policy = yaml.safe_load(target.read_text(encoding="utf-8"))
    assert policy["agent"] == "coverage-agent"
    assert policy["limits"]["max_calls_per_minute"] == 60


def test_cli_init_supports_unlimited_rate_limit(tmp_path):
    target = tmp_path / "policy.yaml"
    result = CliRunner().invoke(
        cli.app,
        ["init", "--agent", "unlimited-agent", "--out", str(target), "--max-cpm", "0"],
    )

    assert result.exit_code == 0, result.output
    policy = yaml.safe_load(target.read_text(encoding="utf-8"))
    assert policy["limits"]["max_calls_per_minute"] is None


def test_cli_run_rejects_missing_policy(tmp_path, monkeypatch):
    monkeypatch.setattr(cli.uvicorn, "run", lambda *args, **kwargs: pytest.fail("server started"))
    missing = tmp_path / "missing.yaml"
    result = CliRunner().invoke(cli.app, ["run", "--policy", str(missing)])

    assert result.exit_code == 1
    assert "policy file not found" in result.output


def test_cli_run_sets_policy_and_starts_uvicorn(tmp_path, monkeypatch):
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "agent: cli-agent\nallowed_tools: []\ndenied_tools: []\nlimits: {}\n",
        encoding="utf-8",
    )
    calls = []
    monkeypatch.setattr(cli.uvicorn, "run", lambda *args, **kwargs: calls.append((args, kwargs)))

    result = CliRunner().invoke(
        cli.app,
        ["run", "--policy", str(policy), "--host", "0.0.0.0", "--port", "8765"],
    )

    assert result.exit_code == 0, result.output
    assert os.environ["AGENTGUARD_POLICY"] == str(policy)
    assert calls[0][0] == ("agentguard.main:app",)
    assert calls[0][1]["host"] == "0.0.0.0"
    assert calls[0][1]["port"] == 8765


def test_environment_secret_provider_validates_and_returns_secrets(monkeypatch):
    provider = EnvironmentSecretProvider(prefix="TEST_SECRET_")
    monkeypatch.setenv("TEST_SECRET_API_KEY", "secret-value")

    assert provider.get("API_KEY") == "secret-value"
    with pytest.raises(ValueError, match="Invalid secret name"):
        provider.get("api-key")
    with pytest.raises(LookupError, match="Secret unavailable"):
        provider.get("MISSING")


def test_vault_tool_injects_secret_without_returning_it_separately(monkeypatch):
    provider = EnvironmentSecretProvider(prefix="TEST_SECRET_")
    monkeypatch.setenv("TEST_SECRET_TOKEN", "vault-secret")
    tool = VaultTool(
        provider=provider,
        secret_name="TOKEN",
        operation=lambda payload, secret: {"payload": payload, "authorized": secret == "vault-secret"},
    )

    assert tool({"task": "run"}) == {"payload": {"task": "run"}, "authorized": True}


def test_main_build_app_uses_configured_policy_and_separate_keys(tmp_path, monkeypatch):
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "agent: app-agent\nallowed_tools: []\ndenied_tools: []\nlimits: {}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("AGENTGUARD_POLICY", str(policy))
    monkeypatch.setenv("AGENTGUARD_API_KEY", "a" * 32)
    monkeypatch.setenv("AGENTGUARD_ADMIN_KEY", "b" * 32)
    monkeypatch.setenv("AGENTGUARD_DB_PATH", str(tmp_path / "audit.db"))
    monkeypatch.setenv("AGENTGUARD_OMNIGUARD", "false")

    from agentguard import main

    app = main.build_app()
    client = TestClient(app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "omniguard_enabled": False}

    verified = client.get(
        "/v1/admin/audit/verify",
        headers={"x-admin-key": "b" * 32},
    )
    assert verified.status_code == 200
    assert verified.json()["valid"] is True
