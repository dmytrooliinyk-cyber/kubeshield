FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --gid 10001 kubeshield && \
    useradd --uid 10001 \
    --gid 10001 \
    --no-create-home \
    --shell /usr/sbin/nologin \
    kubeshield

COPY requirements.txt .

RUN python -m pip install --no-cache-dir --upgrade pip "setuptools>=84.1.0"

RUN pip install --no-cache-dir -r requirements.txt

COPY main.py database.py models.py incidents.py ./

COPY scripts/configure_database_roles.py ./scripts/

USER 10001:10001

EXPOSE 8000

CMD ["python", "-m", "uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]