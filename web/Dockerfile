FROM python:3.13-slim

ARG UPANEL_UID=990
ARG UPANEL_GID=990

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY web/requirements.txt /app/web/requirements.txt
RUN pip install --no-cache-dir -r /app/web/requirements.txt

COPY shared /app/shared
COPY web /app/web

RUN groupadd -g "${UPANEL_GID}" upanel \
    && useradd -u "${UPANEL_UID}" -g upanel -M -s /usr/sbin/nologin upanel \
    && chown -R "${UPANEL_UID}:${UPANEL_GID}" /app

USER ${UPANEL_UID}:${UPANEL_GID}

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"

CMD ["uvicorn", "web.app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1"]
