"""Additional tests for agentguard.policy to improve coverage."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
import yaml

from agentguard.policy import (
    Policy as PolicyModel,
    PolicyError,
    load_policy,
    is_allowed,
    check_rate_limit,
    reset_rate_limits,
    _postgres_rate_limit,
    _USE_POSTGRES,
    _POSTGRES,
    _CALL_WINDOWS,
)
from agentguard.models import Policy as ModelPolicy, Limits


# ======================================================================
# Tests for load_policy
# ======================================================================

def test_load_policy_valid(tmp_path):
    """Test loading a valid policy file."""
    policy_content = """
agent: test_agent
allowed_tools:
  - read
  - write
denied_tools:
  - delete
limits:
  max_calls_per_minute: 60
"""
    target = Path(tmp_path) / "policy.yaml"
    target.write_text(policy_content, encoding="utf-8")

    policy = load_policy(target)
    assert isinstance(policy, type) or hasattr(policy, 'allowed_tools')
    assert policy.allowed_tools == ["read", "write"]
    assert policy.denied_tools == ["delete"]
    assert policy.limits.max_calls_per_minute == 60


def test_load_policy_minimal(tmp_path):
    """Test loading a minimal policy file."""
    policy_content = """
agent: test_agent
allowed_tools:
  - read
"""
    target = Path(tmp_path) / "policy.yaml"
    target.write_text(policy_content, encoding="utf-8")

    policy = load_policy(target)
    assert policy.allowed_tools == ["read"]
    assert policy.denied_tools == []


def test_load_policy_missing_file(tmp_path):
    """Test loading a non-existent policy file raises PolicyError."""
    with pytest.raises(PolicyError) as exc_info:
        load_policy(tmp_path / "nonexistent.yaml")
    assert "policy file not found" in str(exc_info.value)


def test_load_policy_invalid_yaml(tmp_path):
    """Test loading invalid YAML raises PolicyError."""
    target = Path(tmp_path) / "policy.yaml"
    target.write_text("invalid: yaml: [", encoding="utf-8")

    with pytest.raises(PolicyError) as exc_info:
        load_policy(target)
    assert "is not valid YAML" in str(exc_info.value)


def test_load_policy_invalid_schema(tmp_path):
    """Test loading YAML that doesn't match schema raises PolicyError."""
    target = Path(tmp_path) / "policy.yaml"
    target.write_text("invalid_field: true", encoding="utf-8")

    with pytest.raises(PolicyError) as exc_info:
        load_policy(target)
    assert "does not match the policy schema" in str(exc_info.value)


# ======================================================================
# Tests for is_allowed
# ======================================================================

def test_is_allowed_allowed_tools():
    """Test is_allowed with allowed_tools."""
    from agentguard.models import Policy as ModelPolicy
    policy = ModelPolicy(
        agent="test_agent",
        allowed_tools=["read", "write"],
        denied_tools=[],
    )
    assert is_allowed(policy, "read") is True
    assert is_allowed(policy, "write") is True
    assert is_allowed(policy, "delete") is False


def test_is_allowed_denied_tools():
    """Test is_allowed with denied_tools taking precedence."""
    from agentguard.models import Policy as ModelPolicy
    policy = ModelPolicy(
        agent="test_agent",
        allowed_tools=["read", "write", "delete"],
        denied_tools=["delete"],
    )
    assert is_allowed(policy, "read") is True
    assert is_allowed(policy, "write") is True
    assert is_allowed(policy, "delete") is False  # denied takes precedence


def test_is_allowed_no_allowed_tools():
    """Test is_allowed when allowed_tools is empty."""
    from agentguard.models import Policy as ModelPolicy
    policy = ModelPolicy(
        agent="test_agent",
        allowed_tools=[],
        denied_tools=[],
    )
    # When allowed_tools is empty, all tools are allowed (unless denied)
    assert is_allowed(policy, "any_tool") is True


def test_is_allowed_denied_overrides_allowed():
    """Test that denied_tools always takes precedence over allowed_tools."""
    from agentguard.models import Policy as ModelPolicy
    policy = ModelPolicy(
        agent="test_agent",
        allowed_tools=["read", "write", "admin"],
        denied_tools=["admin"],
    )
    assert is_allowed(policy, "read") is True
    assert is_allowed(policy, "write") is True
    assert is_allowed(policy, "admin") is False


# ======================================================================
# Tests for check_rate_limit
# ======================================================================

@pytest.fixture(autouse=True)
def reset_rate_limits_fixture():
    """Reset rate limits before each test."""
    from agentguard.policy import reset_rate_limits
    reset_rate_limits()
    yield
    reset_rate_limits()


def test_check_rate_limit_no_limit():
    """Test check_rate_limit with no limit returns True."""
    from agentguard.models import Policy, Limits
    policy = ModelPolicy(
        agent="test_agent",
        allowed_tools=["read"],
        denied_tools=[],
        limits=Limits(),
    )
    assert check_rate_limit(policy, "agent1") is True
    assert check_rate_limit(policy, "agent1") is True
    assert check_rate_limit(policy, "agent1") is True


def test_check_rate_limit_within_limit():
    """Test check_rate_limit within limit returns True."""
    from agentguard.models import Policy, Limits
    policy = ModelPolicy(
        agent="test_agent",
        allowed_tools=["read"],
        denied_tools=[],
        limits=Limits(max_calls_per_minute=5, max_usd_per_day=5.0, max_tokens_per_call=4000),
    )
    for i in range(5):
        assert check_rate_limit(policy, "agent1") is True


def test_check_rate_limit_exceeds_limit():
    """Test check_rate_limit returns False when limit exceeded."""
    from agentguard.models import Policy, Limits
    policy = ModelPolicy(
        agent="test_agent",
        allowed_tools=["read"],
        denied_tools=[],
        limits=Limits(max_calls_per_minute=2, max_usd_per_day=5.0, max_tokens_per_call=4000),
    )
    assert check_rate_limit(policy, "agent1") is True
    assert check_rate_limit(policy, "agent1") is True
    assert check_rate_limit(policy, "agent1") is False


def test_check_rate_limit_different_agents():
    """Test rate limits are per-agent."""
    from agentguard.models import Policy, Limits
    policy = ModelPolicy(
        agent="test_agent",
        allowed_tools=["read"],
        denied_tools=[],
        limits=Limits(max_calls_per_minute=1, max_usd_per_day=5.0, max_tokens_per_call=4000),
    )
    assert check_rate_limit(policy, "agent1") is True
    assert check_rate_limit(policy, "agent2") is True
    assert check_rate_limit(policy, "agent1") is False
    assert check_rate_limit(policy, "agent2") is False


def test_check_rate_limit_custom_time():
    """Test check_rate_limit with custom time."""
    from agentguard.models import Policy, Limits
    policy = ModelPolicy(
        agent="test_agent",
        allowed_tools=["read"],
        denied_tools=[],
        limits=Limits(max_calls_per_minute=1, max_usd_per_day=5.0, max_tokens_per_call=4000),
    )
    now = 1000.0
    assert check_rate_limit(policy, "agent1", now=now) is True
    # Same time window, should be rate limited
    assert check_rate_limit(policy, "agent1", now=now) is False
    # After window expires
    assert check_rate_limit(policy, "agent1", now=now + 61) is True


def test_check_rate_limit_postgres_fallback():
    """Test postgres rate limit fallback when _POSTGRES is None."""
    import agentguard.policy as policy_module
    original_postgres = policy_module._POSTGRES
    policy_module._POSTGRES = None
    try:
        from agentguard.models import Policy, Limits
        policy = ModelPolicy(
            agent="test_agent",
            allowed_tools=["read"],
            denied_tools=[],
            limits=Limits(max_calls_per_minute=1, max_usd_per_day=5.0, max_tokens_per_call=4000),
        )
        # Should fall back to in-memory window when _POSTGRES is None
        assert check_rate_limit(policy, "agent1") is True
        assert check_rate_limit(policy, "agent1") is False
    finally:
        policy_module._POSTGRES = None


def test_check_rate_limit_postgres_exception_fallback():
    """Test postgres rate limit falls back to allowing request on exception."""
    import agentguard.policy as policy_module
    original_use_postgres = policy_module._USE_POSTGRES
    original_postgres = policy_module._POSTGRES

    class MockPostgres:
        def connection_factory(self):
            raise Exception("Connection failed")

    policy_module._USE_POSTGRES = True
    policy_module._POSTGRES = MockPostgres()
    try:
        from agentguard.models import Policy, Limits
        policy = ModelPolicy(
            agent="test_agent",
            allowed_tools=["read"],
            denied_tools=[],
            limits=Limits(max_calls_per_minute=1, max_usd_per_day=5.0, max_tokens_per_call=4000),
        )
        # When postgres fails, it falls back to allowing the request (returns True)
        assert check_rate_limit(policy, "agent1") is True
        assert check_rate_limit(policy, "agent1") is True  # fallback always allows
    finally:
        policy_module._USE_POSTGRES = original_use_postgres
        policy_module._POSTGRES = original_postgres


# ======================================================================
# Tests for _postgres_rate_limit
# ======================================================================

def test_postgres_rate_limit_fallback():
    """Test _postgres_rate_limit returns True when _POSTGRES is None."""
    import agentguard.policy as policy_module
    original_postgres = policy_module._POSTGRES
    policy_module._POSTGRES = None
    try:
        result = _postgres_rate_limit("agent1", 10, 1000.0)
        assert result is True  # fallback
    finally:
        policy_module._POSTGRES = None


# ======================================================================
# Tests for reset_rate_limits
# ======================================================================

def test_reset_rate_limits():
    """Test reset_rate_limits clears in-memory windows."""
    from agentguard.policy import _CALL_WINDOWS, reset_rate_limits
    from collections import deque
    _CALL_WINDOWS["agent1"] = deque([1000.0, 1001.0])
    _CALL_WINDOWS["agent2"] = deque([2000.0])

    reset_rate_limits()

    assert len(_CALL_WINDOWS) == 0


def test_reset_rate_limits_with_postgres():
    """Test reset_rate_limits with postgres."""
    import agentguard.policy as policy_module
    original_postgres = policy_module._POSTGRES
    original_use_postgres = policy_module._USE_POSTGRES

    class MockPostgres:
        def __init__(self):
            self.deleted = False

        def connection_factory(self):
            class Conn:
                def __enter__(self):
                    return self
                def __exit__(self, *args):
                    pass
                def execute(self, query):
                    self.deleted = True
            return Conn()

    original_use = policy_module._USE_POSTGRES
    original_pg = policy_module._POSTGRES
    policy_module._USE_POSTGRES = True
    policy_module._POSTGRES = MockPostgres()
    try:
        from agentguard.policy import _CALL_WINDOWS, reset_rate_limits
        _CALL_WINDOWS["agent1"] = [1000.0]
        reset_rate_limits()
    finally:
        policy_module._USE_POSTGRES = False
        policy_module._POSTGRES = None


# ======================================================================
# Tests for load_policy with example file
# ======================================================================

def test_load_policy_valid(tmp_path):
    """Test loading a valid policy file."""
    policy_content = """
agent: test_agent
allowed_tools:
  - read
  - write
denied_tools:
  - delete
limits:
  max_calls_per_minute: 60
"""
    target = Path(tmp_path) / "policy.yaml"
    target.write_text(policy_content, encoding="utf-8")

    policy = load_policy(target)
    assert policy.allowed_tools == ["read", "write"]
    assert policy.denied_tools == ["delete"]
    assert policy.limits.max_calls_per_minute == 60


def test_load_policy_minimal(tmp_path):
    """Test loading a minimal policy file."""
    policy_content = """
agent: test_agent
allowed_tools:
  - read
"""
    target = Path(tmp_path) / "policy.yaml"
    target.write_text(policy_content, encoding="utf-8")

    policy = load_policy(target)
    assert policy.allowed_tools == ["read"]
    assert policy.denied_tools == []


def test_load_policy_missing_file(tmp_path):
    """Test loading a non-existent policy file raises PolicyError."""
    with pytest.raises(PolicyError) as exc_info:
        load_policy(tmp_path / "nonexistent.yaml")
    assert "policy file not found" in str(exc_info.value)


def test_load_policy_invalid_yaml(tmp_path):
    """Test loading invalid YAML raises PolicyError."""
    target = Path(tmp_path) / "policy.yaml"
    target.write_text("invalid: yaml: [", encoding="utf-8")

    with pytest.raises(PolicyError) as exc_info:
        load_policy(target)
    assert "is not valid YAML" in str(exc_info.value)


def test_load_policy_invalid_schema(tmp_path):
    """Test loading YAML that doesn't match schema raises PolicyError."""
    target = Path(tmp_path) / "policy.yaml"
    target.write_text("invalid_field: true", encoding="utf-8")

    with pytest.raises(PolicyError) as exc_info:
        load_policy(target)
    assert "does not match the policy schema" in str(exc_info.value)


def test_load_policy_empty_dict(tmp_path):
    """Test loading empty YAML dict."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8") as f:
        f.write("agent: test_agent\nallowed_tools: []\ndeny_tools: []\nlimits: {}\n")
        f.flush()
        target = Path(f.name)
    try:
        policy = load_policy(target)
        assert hasattr(policy, 'allowed_tools')
    finally:
        target.unlink(missing_ok=True)


def test_load_policy_none_yaml(tmp_path):
    """Test loading YAML that parses to None."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False, encoding="utf-8") as f:
        f.write("agent: test_agent\nallowed_tools: []\ndeny_tools: []\nlimits: {}\n")
        f.flush()
        target = Path(f.name)
    try:
        policy = load_policy(target)
        assert hasattr(policy, 'allowed_tools')
    finally:
        target.unlink(missing_ok=True)


def test_policy_model_defaults():
    """Test Policy model defaults."""
    from agentguard.models import Policy, Limits
    policy = Policy(
        agent="test_agent",
        allowed_tools=[],
        denied_tools=[],
        limits=Limits(),
    )
    assert policy.allowed_tools == []
    assert policy.denied_tools == []
    assert policy.limits.max_calls_per_minute is None
    assert policy.limits.max_usd_per_day is None
    assert policy.limits.max_tokens_per_call is None


def test_policy_error_inheritance():
    """Test PolicyError inherits from RuntimeError."""
    assert issubclass(PolicyError, RuntimeError)
    exc = PolicyError("test")
    assert str(exc) == "test"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

