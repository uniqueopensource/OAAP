# Runs the synthetic demo. The gateway stays on loopback inside the container.
FROM node:24-bookworm-slim AS gateway
WORKDIR /src
COPY gateway gateway
RUN npm --prefix gateway ci --ignore-scripts --no-fund --no-audit

FROM python:3.12-slim-bookworm
COPY --from=gateway /usr/local/bin/node /usr/local/bin/node
COPY --from=gateway /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm
WORKDIR /app
COPY requirements-local.txt ./
RUN pip install --no-cache-dir -r requirements-local.txt
COPY . .
COPY --from=gateway /src/gateway/node_modules gateway/node_modules
CMD ["python", "examples/crm_demo.py", "--auto-approve"]
