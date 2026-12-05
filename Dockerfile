FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend/ /app/backend/
COPY data/ /app/data/
COPY tests/ /app/tests/
COPY benchmarks/ /app/benchmarks/
COPY scripts/ /app/scripts/
COPY pytest.ini /app/pytest.ini

ENV PYTHONPATH=/app/backend

CMD ["python", "scripts/run_e2e.py"]
