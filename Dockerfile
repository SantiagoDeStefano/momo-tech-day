# Single image: API + built web UI. Deploy to Cloud Run / HF Spaces / any container host.
FROM node:22-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PC_DATA_DIR=/tmp/pc-data PORT=8000
WORKDIR /app
# Build-time only: skip dpkg fsync after every package (very slow on Docker Desktop for Windows).
RUN echo force-unsafe-io > /etc/dpkg/dpkg.cfg.d/02unsafe-io
RUN apt-get update \
    && apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-vie tesseract-ocr-eng \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -m -u 10001 app
COPY api/ api/
COPY eval/__init__.py eval/run.py eval/report_html.py eval/
COPY --from=web /web/dist web/dist
USER app
EXPOSE 8000
CMD ["sh", "-c", "uvicorn api.main:app --host 0.0.0.0 --port ${PORT}"]
