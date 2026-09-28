FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN groupadd --system portpulse \
    && useradd --system --gid portpulse --home-dir /app portpulse

COPY requirements.txt .
RUN pip install --no-cache-dir --requirement requirements.txt

COPY app.py db.py detector.py listener.py ufw_ingester.py ./

USER portpulse

EXPOSE 5000 1433 1443 3306 3389 6379 8080 8443 9001 9002

CMD ["python", "listener.py"]
