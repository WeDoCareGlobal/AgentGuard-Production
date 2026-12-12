from __future__ import annotations

from contextlib import nullcontext

import pytest

from agentguard import telemetry


class FakeSpan:
    def __init__(self):
        self.attributes = {}
        self.events = []
        self.status = None
        self.ended = False
        self.recording = True

    def set_attribute(self, key, value):
        self.attributes[key] = value

    def set_status(self, status):
        self.status = status

    def add_event(self, name, attributes=None):
        self.events.append((name, attributes or {}))

    def end(self):
        self.ended = True

    def is_recording(self):
        return self.recording


class FakeTracer:
    def __init__(self):
        self.spans = []

    def start_span(self, name, attributes=None):
        span = FakeSpan()
        span.name = name
        span.attributes.update(attributes or {})
        self.spans.append(span)
        return span


@pytest.mark.parametrize(
    ("factory", "kwargs", "expected_name"),
    [
        (telemetry.trace_llm_call, {"model": "test-model", "prompt": "hello"}, "llm.call"),
        (telemetry.trace_tool_call, {"tool": "read_file", "agent": "agent-a"}, "tool.call"),
        (telemetry.trace_retrieval, {"query": "hello", "retriever": "vector"}, "retrieval.call"),
        (telemetry.trace_evaluation, {"evaluator": "safety"}, "evaluation.call"),
        (telemetry.trace_agent_workflow, {"workflow": "research", "agent": "agent-a"}, "agent.workflow"),
    ],
)
def test_trace_contexts_record_and_end_spans(factory, kwargs, expected_name):
    tracer = FakeTracer()
    with factory(tracer, **kwargs) as span:
        span.set_attribute("test.value", 1)

    assert tracer.spans[0].name == expected_name
    assert tracer.spans[0].attributes["test.value"] == 1
    assert tracer.spans[0].ended
    assert any(key.endswith("latency_ms") for key in tracer.spans[0].attributes)


@pytest.mark.parametrize(
    ("factory", "kwargs"),
    [
        (telemetry.trace_llm_call, {"model": "m", "prompt": "p"}),
        (telemetry.trace_tool_call, {"tool": "t", "agent": "a"}),
        (telemetry.trace_retrieval, {"query": "q", "retriever": "r"}),
        (telemetry.trace_evaluation, {"evaluator": "e"}),
        (telemetry.trace_agent_workflow, {"workflow": "w", "agent": "a"}),
    ],
)
def test_trace_contexts_record_errors(factory, kwargs, monkeypatch):
    class StatusCode:
        ERROR = "ERROR"

    monkeypatch.setattr(telemetry, "Status", lambda code, message: (code, message))
    monkeypatch.setattr(telemetry, "StatusCode", StatusCode)
    tracer = FakeTracer()

    with pytest.raises(RuntimeError, match="operation failed"):
        with factory(tracer, **kwargs):
            raise RuntimeError("operation failed")

    span = tracer.spans[0]
    assert span.status == ("ERROR", "operation failed")
    assert span.ended


def test_noop_telemetry_fallback_and_get_tracer(monkeypatch):
    monkeypatch.setattr(telemetry, "_tracer", None)
    monkeypatch.setattr(telemetry, "_OTEL_AVAILABLE", False)

    tracer = telemetry.setup_telemetry()
    assert telemetry.get_tracer() is tracer
    span = tracer.start_span("noop")
    assert not span.is_recording()


def test_span_helpers_only_write_to_recording_spans():
    span = FakeSpan()
    telemetry.set_span_attribute(span, "key", "value")
    telemetry.add_span_event(span, "event", {"source": "test"})
    assert span.attributes["key"] == "value"
    assert span.events == [("event", {"source": "test"})]

    span.recording = False
    telemetry.set_span_attribute(span, "ignored", True)
    telemetry.add_span_event(span, "ignored")
    telemetry.set_span_attribute(None, "ignored", True)
    telemetry.add_span_event(None, "ignored")
    assert "ignored" not in span.attributes
    assert len(span.events) == 1
