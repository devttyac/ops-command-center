# syntax=docker/dockerfile:1

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build
COPY requirements.lock /build/requirements.lock

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: -r /build/requirements.lock


FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS runtime

ARG OCC_UID=1000
ARG OCC_GID=1000
ARG OCC_PROXY_UID=1001
ARG OCC_PROXY_GID=1001

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp

RUN groupadd -g "${OCC_GID}" occ \
    && (getent group "${OCC_PROXY_GID}" >/dev/null || groupadd -g "${OCC_PROXY_GID}" _occproxy) \
    && useradd -M -N -r -s /usr/sbin/nologin -u "${OCC_UID}" -g "${OCC_GID}" occ \
    && (getent passwd "${OCC_PROXY_UID}" >/dev/null || useradd -M -N -r -s /usr/sbin/nologin -u "${OCC_PROXY_UID}" -g "${OCC_PROXY_GID}" _occproxy)

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY hub /app/hub
COPY proxy /app/proxy

RUN chown -R root:root /app /opt/venv \
    && chmod -R a+rX /app /opt/venv

USER ${OCC_UID}:${OCC_GID}
EXPOSE 8440

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/opt/venv/bin/python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8440/api/v1/health', timeout=3).read()"]

CMD ["/opt/venv/bin/python", "-m", "hub.entrypoint"]
