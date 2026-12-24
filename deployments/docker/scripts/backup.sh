#!/bin/sh
# Backs the OpenIDX database up to BACKUP_DIR and deletes backups older than
# BACKUP_RETENTION_DAYS. The backup-scheduler service runs it on
# BACKUP_SCHEDULE; to run it now:
#   docker exec openidx-backup-scheduler /scripts/backup.sh
#
# A file gets its final name only when the dump is complete, and old backups are
# deleted only after that, so a failing backup never costs an earlier one.
#
# The dump recreates the database with its owners and grants, which the
# services' database roles need. It holds every secret the database holds,
# encrypted with ENCRYPTION_KEY and VAULT_KEK from .env: keep a copy of .env too,
# somewhere else. How to restore: README.PRODUCTION.md.
set -eu
umask 077

POSTGRES_HOST="${POSTGRES_HOST:-postgres}"
POSTGRES_PORT="${POSTGRES_PORT:-5432}"
POSTGRES_USER="${POSTGRES_USER:-openidx}"
POSTGRES_DB="${POSTGRES_DB:-openidx}"
BACKUP_DIR="${BACKUP_DIR:-/backups}"
RETENTION_DAYS="${BACKUP_RETENTION_DAYS:-7}"
export PGPASSWORD="${POSTGRES_PASSWORD:?POSTGRES_PASSWORD required}"

log() { echo "[$(date +'%Y-%m-%d %H:%M:%S')] $*"; }

mkdir -p "$BACKUP_DIR"
file="$BACKUP_DIR/openidx_backup_$(date +"%Y%m%d_%H%M%S").sql.gz"
part="$file.partial"
trap 'rm -f "$part" "$part.sql"' EXIT

log "Backing up database $POSTGRES_DB"
# Two steps, not a pipe: sh reports only the last command of a pipe, which made
# a failed dump look like a backup.
if ! pg_dump -h "$POSTGRES_HOST" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  --create --clean --if-exists --file "$part.sql" ||
  ! tail -n 20 "$part.sql" | grep -q 'PostgreSQL database dump complete'; then
  log "ERROR: the backup failed; earlier backups are untouched" >&2
  exit 1
fi
gzip -c "$part.sql" >"$part"
mv "$part" "$file"
log "Backup complete: $file ($(du -h "$file" | cut -f1))"

find "$BACKUP_DIR" -name "openidx_backup_*.sql.gz" -type f -mtime +"$RETENTION_DAYS" -print -delete |
  while read -r old; do log "Deleted $old, older than $RETENTION_DAYS days"; done
