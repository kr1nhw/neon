#!/bin/bash
# neon storage image entrypoint: persist service logs to disk in addition to
# stdout (so `docker logs` still works). Logs go to $LOG_DIR (default /data/logs,
# on the /data volume), rotated by size before the service starts.
#
# This wraps the original CMD (e.g. `pageserver -D /data/.neon`) without changing
# its args: ENTRYPOINT is this script, CMD stays the pageserver invocation, so
# `docker run ... <image> safekeeper -D /data/.neon` still works for other
# services (safekeeper, proxy, storage_broker, ...) and logs to the same file.
#
# Env vars (all optional):
#   LOG_DIR         log directory                (default /data/logs)
#   LOG_FILE        log file path                (default $LOG_DIR/neon.log)
#   SERVICE_NAME    used as the default log name (default pageserver)
#   LOG_MAX_BYTES   rotate when the log exceeds  (default 104857600 = 100MB)
#   LOG_KEEP        number of rotated archives   (default 5)
set -e

LOG_DIR="${LOG_DIR:-/data/logs}"
SERVICE_NAME="${SERVICE_NAME:-pageserver}"
LOG_FILE="${LOG_FILE:-$LOG_DIR/${SERVICE_NAME}.log}"
LOG_MAX_BYTES="${LOG_MAX_BYTES:-104857600}"
LOG_KEEP="${LOG_KEEP:-5}"

mkdir -p "$LOG_DIR"
# The image runs as `neon`; /data is owned by neon, so mkdir succeeds. chown is
# best-effort (no-op when already owned, ignored when not permitted).
chown -R neon:neon "$LOG_DIR" 2>/dev/null || true

# Size-based rotation: if the current log exceeds LOG_MAX_BYTES, shift the
# archives (.1 -> .2, ... ) and rotate the active file to .1 before appending.
if [ -f "$LOG_FILE" ]; then
  size=$(stat -c%s "$LOG_FILE" 2>/dev/null || echo 0)
  if [ "$size" -gt "$LOG_MAX_BYTES" ]; then
    i=$((LOG_KEEP))
    while [ "$i" -ge 1 ]; do
      if [ "$i" -eq "$LOG_KEEP" ]; then
        [ -f "$LOG_FILE.$i" ] && rm -f "$LOG_FILE.$i"
      else
        [ -f "$LOG_FILE.$i" ] && mv "$LOG_FILE.$i" "$LOG_FILE.$((i+1))"
      fi
      i=$((i-1))
    done
    mv "$LOG_FILE" "$LOG_FILE.1"
  fi
fi

# Tee the service's stdout+stderr to the log file (keep stdout for `docker logs`).
# Process substitution requires bash; the HCE base image ships /bin/bash.
exec "$@" > >(tee -a "$LOG_FILE") 2>&1
