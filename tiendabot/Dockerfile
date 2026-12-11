# TiendaBot v1 — CMP-5006 capstone target. Stdlib-only, non-root.
#
# Build + run (localhost-only):  docker compose up --build -d
FROM python:3.12-slim

WORKDIR /app
COPY app/tiendabot_app.py /app/tiendabot_app.py

RUN useradd --create-home --uid 10001 appuser
USER appuser

# HOST=0.0.0.0 only inside the container; docker-compose publishes to 127.0.0.1.
ENV PORT=8000 \
    HOST=0.0.0.0 \
    TIENDABOT_BACKEND=ollama \
    OLLAMA_URL=http://host.docker.internal:11434 \
    TIENDABOT_MODEL=qwen2.5:1.5b

EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)" || exit 1

CMD ["python", "/app/tiendabot_app.py"]
