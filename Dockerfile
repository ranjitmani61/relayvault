FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14 AS builder

WORKDIR /app
COPY requirements.lock requirements-dev.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements-dev.lock
COPY pyproject.toml README.md LICENSE ./
COPY relayvault ./relayvault
RUN pip wheel --no-deps --no-build-isolation --wheel-dir /wheels .

# The wheel is pure Python. Install the platform-specific runtime wheels separately.
FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc
WORKDIR /app
COPY requirements.lock ./
RUN python -c "import sqlite3; assert sqlite3.sqlite_version_info >= (3, 51, 3)" \
    && pip install --no-cache-dir --only-binary=:all: --require-hashes -r requirements.lock \
    && addgroup -g 10001 relayvault \
    && adduser -D -u 10001 -G relayvault relayvault \
    && mkdir -m 0700 /data && chown relayvault:relayvault /data
COPY --from=builder /wheels /wheels
RUN pip install --no-index --no-deps /wheels/*.whl && pip check
USER relayvault
ENV RELAYVAULT_HOME=/data
VOLUME ["/data"]
EXPOSE 8000
CMD ["relayvault", "serve-api", "--host", "0.0.0.0", "--port", "8000"]
