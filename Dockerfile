# tailorr: преемник Jackett. Chromium под Xvfb (headful), CDP, Python 3 stdlib.
# База — Debian bookworm, Chromium ставится из bookworm-security (обновляется при сборке).
FROM debian:bookworm-slim

ARG BUILD_VERSION=0.6
ARG VCS_REF=unknown
LABEL org.opencontainers.image.title="tailorr" \
      org.opencontainers.image.description="Jackett/Torznab-compatible indexer for RuTracker and RuTor" \
      org.opencontainers.image.version="${BUILD_VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.source="https://github.com/schebotar/server-setup"

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Europe/Moscow \
    LANG=ru_RU.UTF-8 \
    DISPLAY=:99 \
    XVFB=1920x1080x24 \
    PORT=9117 \
    CHROME_BIN=/usr/bin/chromium

# Chromium тянет большинство библиотек сам; явно ставим Xvfb, шрифты, Mesa (llvmpipe —
# реальный программный OpenGL-стек для WebGL), locale ru_RU и Python 3 (stdlib).
RUN apt-get update && apt-get install -y --no-install-recommends \
        chromium \
        xvfb \
        python3 \
        ca-certificates \
        locales \
        fonts-liberation \
        fonts-dejavu-core \
        libgl1-mesa-dri \
        libegl1 \
        libgles2 \
    && sed -i 's/^# *ru_RU.UTF-8/ru_RU.UTF-8/' /etc/locale.gen \
    && locale-gen ru_RU.UTF-8 \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 1000 tailorr \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin tailorr \
    && mkdir -p /app /var/lib/tailorr \
    && chown -R 1000:1000 /app /var/lib/tailorr \
    && chmod 700 /var/lib/tailorr

WORKDIR /app
COPY tailorr /app/tailorr
COPY tests /app/tests

USER 1000:1000
EXPOSE 9117

ENTRYPOINT ["python3", "-u", "-m", "tailorr.main"]
