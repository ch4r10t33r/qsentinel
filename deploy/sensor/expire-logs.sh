#!/bin/sh
# Delete sensor logs older than RETENTION_DAYS (default 30) under the given directory (default /logs).
# Zeek rotates its logs every hour (see qsentinel.zeek), so only closed, rotated files ever get this old.
# Hidden files and directories (Zeek's own state) are left alone.
set -eu
find "${1:-/logs}" -type f \( -name '*.log' -o -name '*.log.gz' \) ! -path '*/.*' \
	-mmin +$(( ${RETENTION_DAYS:-30} * 1440 )) -print -delete
