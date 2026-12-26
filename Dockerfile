FROM python:3.12-slim

# uv, en la misma versión que usas en tu computador
COPY --from=ghcr.io/astral-sh/uv:0.13.9 /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1

WORKDIR /app

# 1. Primero solo las dependencias (esta capa se reutiliza si el código cambia)
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev --no-install-project

# 2. Después el código
COPY README.md ./
COPY src ./src
RUN uv sync --locked --no-dev

# 3. Un usuario sin privilegios: el honeypot nunca corre como root
RUN useradd --create-home --uid 10001 honeypot \
    && mkdir -p /app/data \
    && chown honeypot:honeypot /app/data
USER honeypot

ENV PATH="/app/.venv/bin:$PATH"
CMD ["honeypot"]