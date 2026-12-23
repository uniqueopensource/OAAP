#!/bin/sh
set -eu
umask 077
# Local synthetic demonstration only. Do not embed actual credentials.
OAAP_ADMIN_TOKEN=$(node -e 'process.stdout.write(require("node:crypto").randomBytes(32).toString("hex"))')
export OAAP_ADMIN_TOKEN
export OAAP_DB_PATH=/data/oaap.sqlite OAAP_PORT=8787 OAAP_APPROVER_ID=container-demo
printf '%s' "$OAAP_ADMIN_TOKEN" > /data/admin-token
exec node --experimental-strip-types src/server.ts
