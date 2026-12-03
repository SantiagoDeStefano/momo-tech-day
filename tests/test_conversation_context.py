import asyncio
import base64
import io

from fastapi.testclient import TestClient
from PIL import Image

from api import orchestrator
from api.main import app
from api.modules import claim_extract, ingest


def screenshot_inputs(monkeypatch, *texts):
    remaining = iter(texts)

    class TestOCR:
        async def read(self, _image):
            return next(remaining)

    monkeypatch.setattr(ingest, "get_ocr_backend", lambda **_: TestOCR())
    inputs = []
    for index, _ in enumerate(texts):
        image = io.BytesIO()
        Image.new("RGB", (160, 90), (255, 255 - index, 255)).save(image, format="PNG")
        inputs.append({"type": "image", "value": base64.b64encode(image.getvalue()).decode()})
    return inputs


def test_two_screenshots_show_where_the_promise_and_payment_came_from(monkeypatch):
    promise = "Bạn được hoàn lại 500.000 đồng."
    payment = "Bạn nộp phí 50.000 đồng để mở khóa khoản hoàn nhé."
    inputs = screenshot_inputs(monkeypatch, promise, payment)
    response = TestClient(app).post("/v1/check", json={"inputs": inputs})
    assert response.status_code == 200
    result = response.json()
    assert result["risk_level"] in ("caution", "danger")
    assert "FEE_TO_RECEIVE" in {f["rule"] for f in result["findings"]}
    assert result["conversation_evidence"] == {
        "promise": {"image_index": 1, "quote": promise},
        "payment": {"image_index": 2, "quote": payment},
    }


def test_unrelated_payment_request_does_not_get_paired_with_a_refund(monkeypatch):
    inputs = screenshot_inputs(
        monkeypatch, "Bạn nhận được thông báo hoàn tiền.", "Bạn nộp phí giao hàng cho đơn mới nhé.",
    )
    result = asyncio.run(orchestrator.run(inputs, live=False, use_llm=False))
    assert result.conversation_evidence is None
    assert "FEE_TO_RECEIVE" not in {f.rule for f in result.findings}


def test_converse_receives_numbered_images_and_drops_invented_quotes(monkeypatch):
    promise = "Đơn của bạn được duyệt hoàn 680.000 đồng."
    payment = ("Bạn chuyển 49.000 đồng phí mở hồ sơ trước nhé. "
               "Xong bước này, bên mình mới giải ngân khoản đã duyệt ở trên.")
    response = {
        "claimed_org": None, "requested_action": "transfer_money", "requested_channel": "none",
        "urgency": "low", "reward_language": True,
        "conversation_evidence": {
            "promise": {"image_index": 1, "quote": promise},
            "payment": {"image_index": 2, "quote": payment},
        },
    }

    class TestLLM:
        async def json(self, _system, content, _schema, **_):
            assert '"image_index": 1' in content[0]["text"]
            assert '"image_index": 2' in content[0]["text"]
            return response

    monkeypatch.setattr(claim_extract, "get_llm", lambda: TestLLM())
    validated = asyncio.run(orchestrator.run(screenshot_inputs(monkeypatch, promise, payment), live=False))
    assert validated.claims.source == "llm"
    assert validated.conversation_evidence.payment.quote == payment

    response["conversation_evidence"]["payment"]["quote"] = "Nộp phí 5 triệu đồng để nhận khoản hoàn."
    invalid = asyncio.run(orchestrator.run(screenshot_inputs(monkeypatch, promise, payment), live=False))
    assert invalid.claims.conversation_evidence is None
    assert invalid.conversation_evidence.payment.quote == payment

    unrelated_fee = "Phí giao hàng của đơn mới là 35.000 đồng."
    response["conversation_evidence"]["payment"]["quote"] = unrelated_fee
    unrelated = asyncio.run(orchestrator.run(screenshot_inputs(monkeypatch, promise, unrelated_fee), live=False))
    assert unrelated.claims.source == "llm"
    assert unrelated.conversation_evidence is None
    assert "FEE_TO_RECEIVE" not in {f.rule for f in unrelated.findings}

    response["conversation_evidence"]["payment"]["quote"] = payment.split(". ")[0] + "."
    short_quote = asyncio.run(orchestrator.run(screenshot_inputs(monkeypatch, promise, payment), live=False))
    assert short_quote.conversation_evidence.payment.quote == payment
