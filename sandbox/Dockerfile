FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    HOME=/tmp \
    SANDBOX_CHROMIUM_NO_SANDBOX=1
WORKDIR /app
COPY requirements.txt .
# Chromium and its system libraries are installed as root, then everything runs as an unprivileged user.
# Build-time only: skip dpkg fsync after every package (very slow on Docker Desktop for Windows).
RUN echo force-unsafe-io > /etc/dpkg/dpkg.cfg.d/02unsafe-io
RUN pip install --no-cache-dir -r requirements.txt \
    && python -m playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 fetcher
COPY app.py scan.py netguard.py ./
USER fetcher
EXPOSE 8081
# One worker: the browser and the guard proxy live in the process. Renders are capped at 2 at a time.
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8081"]
