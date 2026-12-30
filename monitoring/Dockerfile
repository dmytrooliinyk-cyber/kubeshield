FROM python:3.12-alpine

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

RUN apk upgrade --no-cache

COPY requirements-monitoring.txt .

# pip bundles an old setuptools and is not needed at runtime
RUN pip install --no-cache-dir -r requirements-monitoring.txt && \
    pip uninstall -y setuptools wheel pip

COPY scripts/runtime_security.py ./scripts/
COPY scripts/runtime_metrics.py ./scripts/

USER 10001:10001

EXPOSE 9108

CMD ["python", "-m", "scripts.runtime_metrics", "--input=/app/examples/runtime-sample.json", "--listen=0.0.0.0"]