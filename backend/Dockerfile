FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends nmap && \
    rm -rf /var/lib/apt/lists/* && \
    addgroup --system vulnscope && adduser --system --ingroup vulnscope vulnscope

COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /app/requirements.txt

COPY backend/app /app/app
COPY demo/fixtures /app/demo/fixtures
COPY demo/cloud-configs /app/demo/cloud-configs
COPY demo/ad-lab/seed.ldif /app/demo/ad-lab/seed.ldif

RUN mkdir -p /app/data/reports && chown -R vulnscope:vulnscope /app

USER vulnscope

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
