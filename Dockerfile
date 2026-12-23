FROM node:24.24.0-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
LABEL org.opencontainers.image.title="OAAP local gateway preview" org.opencontainers.image.source="https://github.com/uniqueopensource/OAAP" org.opencontainers.image.version="0.1.0-alpha.1" org.opencontainers.image.licenses="Apache-2.0"
ENV NODE_ENV=production
WORKDIR /app/gateway
COPY gateway/package.json gateway/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force && install -d -o node -g node -m 0700 /data
COPY gateway/src ./src
COPY LICENSE /app/LICENSE
COPY container/entrypoint.sh /app/entrypoint.sh
COPY container/smoke.mjs ./smoke.mjs
USER node
HEALTHCHECK --interval=10s --timeout=4s --start-period=10s --retries=3 CMD node -e "fetch('http://127.0.0.1:8787/readyz',{signal:AbortSignal.timeout(2500)}).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["/bin/sh", "/app/entrypoint.sh"]
CMD []
