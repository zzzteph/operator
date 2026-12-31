# operator — the web UI + orchestrator, with the agent's scanners and a headless
# Chromium on PATH. One image: `docker run ... operator` serves the UI on 8080 and
# drives opencode sessions. tini is PID 1 so the agent's child processes get reaped.

# dnsx has no published image for the pinned release, so build it (same approach the
# scanners' upstreams use).
FROM golang:1.27-alpine AS dnsx
RUN CGO_ENABLED=0 go install -trimpath -ldflags "-s -w" github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1

FROM oven/bun:1.4-alpine

RUN apk add --no-cache \
      bash ca-certificates bind-tools nmap wget curl git python3 \
      ffuf \
      chromium nss freetype harfbuzz ttf-freefont \
      libstdc++ libgcc tini \
    && update-ca-certificates \
    && { [ -e /usr/bin/chromium-browser ] || ln -s /usr/bin/chromium /usr/bin/chromium-browser; }

# Scanners, pinned, copied from their upstream images.
COPY --from=projectdiscovery/subfinder:v2.17.0 /usr/local/bin/subfinder /usr/local/bin/subfinder
COPY --from=dnsx                               /go/bin/dnsx             /usr/local/bin/dnsx
COPY --from=projectdiscovery/katana:v1.8.0     /usr/local/bin/katana    /usr/local/bin/katana
COPY --from=projectdiscovery/nuclei:v3.11.1    /usr/local/bin/nuclei    /usr/local/bin/nuclei
COPY --from=projectdiscovery/httpx:v1.12.0     /usr/local/bin/httpx     /usr/local/bin/httpx
COPY --from=trufflesecurity/trufflehog:3.100.1 /usr/bin/trufflehog      /usr/local/bin/trufflehog
RUN nuclei -update-templates || true
RUN git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git /usr/share/sqlmap \
    && printf '#!/bin/sh\nexec python3 /usr/share/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap \
    && chmod +x /usr/local/bin/sqlmap

ENV CHROMIUM_PATH=/usr/bin/chromium-browser \
    HTTPX_NO_COLOR=1 \
    DATA_DIR=/data \
    OPERATOR_DB=/data/operator.db \
    OPERATOR_WORK=/data/work \
    PORT=8080

WORKDIR /app
# deps first for layer caching
COPY package.json bun.lock* ./
RUN bun install --frozen-lockfile || bun install
COPY . .

VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["bun", "run", "src/server.ts"]
