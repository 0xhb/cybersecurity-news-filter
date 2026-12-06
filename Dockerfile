FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY pyproject.toml README.md ./
COPY src/ ./src/

RUN pip install --no-cache-dir .

# Persist SQLite database under /app/data
VOLUME ["/app/data"]

ENTRYPOINT ["python", "-m", "src.main"]
CMD ["--daemon", "--config", "/app/config.yaml", "--env", "/app/.env"]
