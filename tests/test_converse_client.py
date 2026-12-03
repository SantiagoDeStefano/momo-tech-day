import asyncio

import pytest
from botocore.exceptions import ClientError

from api.clients import llm
from api.clients.llm import ConverseClient

SCHEMA = {"type": "object", "properties": {"claimed_org": {"type": "string"}}, "required": ["claimed_org"]}


class FakeBedrock:
    def __init__(self, replies):
        self.replies, self.calls = list(replies), []

    def converse(self, **kw):
        self.calls.append(kw)
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def reply(text, reasoning=True):
    blocks = ([{"reasoningContent": {"reasoningText": {"text": "thinking..."}}}] if reasoning else []) + [{"text": text}]
    return {"output": {"message": {"content": blocks}}, "stopReason": "end_turn"}


def client(monkeypatch, replies, model="openai.gpt-oss-120b-1:0"):
    fake = FakeBedrock(replies)
    monkeypatch.setattr(llm.boto3, "client", lambda *a, **k: fake)
    monkeypatch.setattr(llm.settings, "llm_model", model)
    monkeypatch.setattr(llm.cache, "get", lambda k: None)
    monkeypatch.setattr(llm.cache, "put", lambda *a, **k: None)
    return ConverseClient(), fake


def run(c, content=None):
    return asyncio.run(c.json("sys", content or [{"type": "text", "text": "hi"}], SCHEMA))


def test_parses_text_and_skips_reasoning(monkeypatch):
    c, fake = client(monkeypatch, [reply('```json\n{"claimed_org": "GHN"}\n```')])
    assert run(c) == {"claimed_org": "GHN"}
    kw = fake.calls[0]
    assert kw["modelId"] == "openai.gpt-oss-120b-1:0" and kw["inferenceConfig"]["maxTokens"] >= 3000
    assert kw["additionalModelRequestFields"] == {"reasoning_effort": "low"}
    assert "JSON Schema" in kw["system"][0]["text"]
    assert c.last_error is None


def test_retries_without_reasoning_effort_on_validation_error(monkeypatch):
    err = ClientError({"Error": {"Code": "ValidationException", "Message": "bad field"}, "ResponseMetadata": {"HTTPStatusCode": 400}}, "Converse")
    c, fake = client(monkeypatch, [err, reply('{"claimed_org": "X"}', reasoning=False)])
    assert run(c) == {"claimed_org": "X"}
    assert "additionalModelRequestFields" in fake.calls[0] and "additionalModelRequestFields" not in fake.calls[1]


def test_access_error_is_recorded_not_raised(monkeypatch):
    err = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "nope"}, "ResponseMetadata": {"HTTPStatusCode": 403}}, "Converse")
    c, _ = client(monkeypatch, [err])
    assert run(c) is None
    assert "403" in c.last_error and "AccessDenied" in c.last_error


def test_unparseable_output_is_recorded(monkeypatch):
    c, fake = client(monkeypatch, [reply("sorry, no json"), reply("still no json")])
    assert run(c) is None and "parseable" in c.last_error
    assert len(fake.calls) == 2  # one retry, then give up


def test_images_skipped_without_local_ocr(monkeypatch):
    c, fake = client(monkeypatch, [])
    assert run(c, [{"type": "image", "source": {}}]) is None and not fake.calls
    assert c.supports_vision is False
    from api.modules import ocr
    monkeypatch.setattr(ocr.shutil, "which", lambda _: None)
    monkeypatch.setattr(ocr, "get_llm", lambda: c)
    assert ocr.get_ocr_backend() is None


def test_non_anthropic_model_routes_to_converse(monkeypatch):
    monkeypatch.setattr(llm.settings, "llm_provider", "auto")
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "x")
    monkeypatch.setattr(llm.settings, "llm_model", "openai.gpt-oss-120b-1:0")
    assert llm._resolve_provider() == "bedrock-converse"
    monkeypatch.setattr(llm.settings, "llm_model", "global.anthropic.claude-haiku-4-5-20251001-v1:0")
    assert llm._resolve_provider() == "bedrock-runtime"


def test_retries_once_when_only_reasoning_block_returned(monkeypatch):
    """A reasoning model sometimes answers with no text block at all; one retry recovers it."""
    no_text = {"output": {"message": {"content": [{"reasoningContent": {"reasoningText": {"text": "thinking"}}}]}},
               "stopReason": "end_turn"}
    c, fake = client(monkeypatch, [no_text, reply('{"claimed_org": "GHN"}')])
    assert run(c) == {"claimed_org": "GHN"}
    assert len(fake.calls) == 2
    assert c.last_error is None


def test_gives_up_after_two_empty_answers(monkeypatch):
    no_text = {"output": {"message": {"content": [{"reasoningContent": {"reasoningText": {"text": "x"}}}]}},
               "stopReason": "end_turn"}
    c, fake = client(monkeypatch, [no_text, dict(no_text)])
    assert run(c) is None
    assert len(fake.calls) == 2
    assert "2 attempts" in c.last_error
