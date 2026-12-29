FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -g 10001 sieve && useradd -u 10001 -g sieve -m -s /usr/sbin/nologin sieve

WORKDIR /app
COPY pyproject.toml /app/
COPY app /app/app

RUN pip install --no-cache-dir . && chown -R sieve:sieve /app

USER 10001:10001
EXPOSE 8040

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8040"]
