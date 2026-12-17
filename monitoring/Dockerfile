FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

RUN pip install --no-cache-dir prometheus-client==0.27.0

COPY scripts/runtime_security.py ./scripts/
COPY scripts/runtime_metrics.py ./scripts/

USER 10001:10001

EXPOSE 9108

CMD ["python", "-m", "scripts.runtime_metrics", "--input=/app/examples/runtime-sample.json", "--listen=0.0.0.0"]