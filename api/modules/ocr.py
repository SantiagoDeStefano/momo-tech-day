"""Local Vietnamese OCR and the optional vision LLM backend."""
from __future__ import annotations

import asyncio
import base64
import math
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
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
_DOMAIN_TEXT = re.compile(r"(?:[a-z0-9-]+\.)+[a-z]{2,24}\b", re.I)
_MIN_URL_CONFIDENCE = 80  # A single uncertain character can change the destination.


@dataclass(frozen=True)
class OCRResult:
    text: str = ""
    uncertain_url: bool = False


def _from_tesseract_tsv(tsv: str) -> OCRResult:
    lines: dict[tuple[str, ...], list[str]] = {}
    uncertain_url = False
    for row in tsv.splitlines():
        fields = row.split("\t", 11)
        if len(fields) != 12 or fields[0] != "5" or not fields[11].strip():
            continue
        word = fields[11].strip()
        # A low-confidence URL can point to a different site after a single character error.
        if _DOMAIN_TEXT.search(word) and float(fields[10]) < _MIN_URL_CONFIDENCE:
            uncertain_url = True
            continue
        lines.setdefault(tuple(fields[1:5]), []).append(word)
    text = "\n".join(" ".join(words) for words in lines.values())
    text = re.sub(r"(https?://)[ \t]*\r?\n\s*(?=[\w-]+(?:\.[\w-]+)+)", r"\1", text, flags=re.I)
    return OCRResult(text, uncertain_url)


class OCRBackend(Protocol):
    async def read(self, img: np.ndarray) -> OCRResult: ...


class TesseractOCR:
    def __init__(self, executable: str):
        self.executable = executable

    def _recognize(self, img: np.ndarray) -> OCRResult:
        gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        h, w = gray.shape
        scale = min(4, 2000 / max(h, w), max(1, math.ceil(520 / w)))
        if scale != 1.0:
            gray = cv2.resize(gray, (max(1, int(w * scale)), max(1, int(h * scale))),
                              interpolation=cv2.INTER_CUBIC if scale > 1 else cv2.INTER_AREA)
        if scale > 1:
            gray = cv2.copyMakeBorder(gray, 18, 18, 18, 18, cv2.BORDER_CONSTANT, value=255)
        ok, png = cv2.imencode(".png", gray)
        if not ok:
            return OCRResult()
        result = subprocess.run(
            [self.executable, "stdin", "stdout", "-l", "vie+eng", "--psm", "11", "tsv"],
            input=png.tobytes(), capture_output=True, timeout=8, check=True,
            env={**os.environ, "OMP_THREAD_LIMIT": "1"},
        )
        return _from_tesseract_tsv(result.stdout.decode("utf-8"))

    async def read(self, img: np.ndarray) -> OCRResult:
        return await asyncio.to_thread(self._recognize, img)


class VisionLLMOCR:
    def __init__(self, llm):
        self.llm = llm

    async def read(self, img: np.ndarray) -> OCRResult:
        h, w = img.shape[:2]
        scale = min(1.0, 1568 / max(h, w))
        if scale < 1.0:
            img = cv2.resize(img, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_AREA)
        ok, buf = cv2.imencode(".png", img)
        if not ok:
            return OCRResult()
        b64 = base64.b64encode(buf.tobytes()).decode()
        out = await self.llm.json(
            _SYSTEM,
            [{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": b64}},
             {"type": "text", "text": "Transcribe the message text in this image."}],
            _SCHEMA, effort="low", max_tokens=3000,
        )
        return OCRResult((out or {}).get("text", ""))


def get_ocr_backend(*, use_llm: bool = True) -> OCRBackend | None:
    executable = shutil.which("tesseract")
    if executable:
        return TesseractOCR(executable)
    llm = get_llm() if use_llm else None
    return VisionLLMOCR(llm) if llm and llm.supports_vision else None
