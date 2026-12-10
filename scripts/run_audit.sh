#!/usr/bin/env bash
# Rebuilds the DemoDesk database from scratch, audits it, applies the fixes, re-audits.
# Needs PostgreSQL 15+ and Python 3 with psycopg:  pip install "psycopg[binary]"
# Usage: PGHOST=localhost PGPORT=5432 PGUSER=postgres ./scripts/run_audit.sh
set -euo pipefail
cd "$(dirname "$0")/.."
DB=${DB:-demodesk_audit}
PSQL="psql -v ON_ERROR_STOP=1 -q"
DSN="host=${PGHOST:-localhost} port=${PGPORT:-5432} user=${PGUSER:-postgres} dbname=$DB"

$PSQL -d postgres -c "drop database if exists $DB" -c "create database $DB"
$PSQL -d "$DB" -f supabase/local_supabase_shim.sql
$PSQL -d "$DB" -f supabase/migrations/001_demodesk_schema.sql
$PSQL -d "$DB" -f supabase/seed.sql
mkdir -p results
echo "=== BEFORE fixes ==="; python3 tests/audit.py --dsn "$DSN" --phase before --out results/before.json
$PSQL -d "$DB" -f fixes/002_security_fixes.sql
$PSQL -d "$DB" -c "analyze"
echo "=== AFTER fixes ===";  python3 tests/audit.py --dsn "$DSN" --phase after --out results/after.json
