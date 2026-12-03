"""OCRBackend interface. MVP backend = vision LLM (one call does OCR + layout)."""
from __future__ import annotations

import base64
from typing import Protocol

import cv2
import numpy as np

from ..clients.llm import get_llm

_SYSTEM = (
    "You transcribe text from screenshots of chat messages, SMS, emails and web pages. "
    "Output the visible message text exactly as written (keep Vietnamese diacritics, links, phone numbers). "
    "Skip UI chrome such as clocks, battery icons and keyboard. Do not explain or judge the content."
)
_SCHEMA = {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"], "additionalProperties": False}


class OCRBackend(Protocol):
    async def read(self, img: np.ndarray) -> str: ...


class VisionLLMOCR:
    def __init__(self, llm):
        self.llm = llm

    async def read(self, img: np.ndarray) -> str:
        h, w = img.shape[:2]
        scale = min(1.0, 1568 / max(h, w))
        if scale < 1.0:
            img = cv2.resize(img, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_AREA)
        ok, buf = cv2.imencode(".png", img)
        if not ok:
            return ""
        b64 = base64.b64encode(buf.tobytes()).decode()
        out = await self.llm.json(
            _SYSTEM,
            [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64}},
             {"type": "text", "text": "Transcribe the message text in this image."}],
            _SCHEMA, effort="low", max_tokens=3000,
        )
        return (out or {}).get("text", "")


def get_ocr_backend() -> OCRBackend | None:
    llm = get_llm()
    return VisionLLMOCR(llm) if llm and llm.supports_vision else None
