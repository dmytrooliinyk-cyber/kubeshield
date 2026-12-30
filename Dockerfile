FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN apk upgrade --no-cache

RUN addgroup -g 10001 kubeshield && \
    adduser -u 10001 -G kubeshield -H -D -s /sbin/nologin kubeshield

COPY requirements.txt .

# pip bundles an old setuptools and is not needed at runtime
RUN pip install --no-cache-dir -r requirements.txt && \
    pip uninstall -y setuptools wheel pip

COPY main.py database.py models.py incidents.py ./

COPY scripts/configure_database_roles.py ./scripts/

USER 10001:10001

EXPOSE 8000

CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]