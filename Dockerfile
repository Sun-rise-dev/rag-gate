FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY pyproject.toml ./
COPY src/ ./src/

RUN pip install --no-cache-dir . \
    && useradd --create-home --uid 10001 --shell /bin/sh raggate \
    && mkdir -p /workspace \
    && chown -R raggate:raggate /workspace

USER raggate
WORKDIR /workspace

ENTRYPOINT ["rag-gate"]
CMD ["--help"]
