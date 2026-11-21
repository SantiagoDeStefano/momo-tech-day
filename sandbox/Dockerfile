FROM python:3.12-slim
RUN pip install --no-cache-dir fastapi==0.165.0 "uvicorn[standard]==0.54.0" httpx==0.28.1 pydantic==2.14.4 \
    && useradd -m -u 10001 fetcher
WORKDIR /app
COPY app.py .
USER fetcher
EXPOSE 8081
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8081"]
