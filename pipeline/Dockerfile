FROM docker.io/library/python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    CVE_CACHE_DIR=/data/cve_cache \
    PIPELINE_OUT_DIR=/data/output \
    PIPELINE_INTERVAL_SECONDS=600

WORKDIR /app

COPY pipeline/requirements.txt ./pipeline/requirements.txt
RUN pip install --no-cache-dir -r pipeline/requirements.txt

COPY shared ./shared
COPY pipeline ./pipeline
COPY data/sboms ./data/sboms

RUN mkdir -p /data/cve_cache /data/output

ENTRYPOINT ["python3", "-m", "pipeline.scheduler"]
CMD []
