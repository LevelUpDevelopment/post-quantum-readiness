#!/usr/bin/env bash
# Builds pq-azure-scan.zip, the file to hand to whoever will run the scan.
# The zip holds the scan package, a blank Post-Quantum-Readiness-Checklist.xlsx built from
# lib/checklist-template.json and, unless --no-skill is given, a copy of this skill as
# post-quantum-azure-scan.skill so the recipient can let Claude or Codex run and read the scan too.
#
# Usage: bash build-package.sh [OUTPUT_DIR] [--no-skill]     (default output: the current directory)
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
SKILL="$(cd "$HERE/.." && pwd)"
WITH_SKILL=1
OUT_ARG=""
for a in "$@"; do
  case "$a" in
    --no-skill) WITH_SKILL=0 ;;
    *) OUT_ARG="$a" ;;
  esac
done
OUT="$(cd "${OUT_ARG:-$PWD}" && pwd)"

command -v zip >/dev/null 2>&1 || { echo "zip was not found" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 was not found" >&2; exit 1; }

STAGE="$(mktemp -d 2>/dev/null || mktemp -d -t pqbuild)"
trap 'chmod -R u+w "$STAGE" 2>/dev/null; rm -rf "$STAGE"' EXIT

cp -R "$HERE/pq-azure-scan" "$STAGE/pq-azure-scan"
chmod -R u+w "$STAGE/pq-azure-scan"
find "$STAGE/pq-azure-scan" \( -name '__pycache__' -o -name '*.pyc' -o -name '.DS_Store' \) -prune -exec rm -rf {} +
python3 -I "$STAGE/pq-azure-scan/lib/make-workbook.py" --out "$STAGE/pq-azure-scan/Post-Quantum-Readiness-Checklist.xlsx" > /dev/null

if [ "$WITH_SKILL" -eq 1 ]; then
  mkdir "$STAGE/skill"
  cp -R "$SKILL" "$STAGE/skill/post-quantum-azure-scan"
  chmod -R u+w "$STAGE/skill"
  find "$STAGE/skill" \( -name '__pycache__' -o -name '*.pyc' -o -name '.DS_Store' \) -prune -exec rm -rf {} +
  ( cd "$STAGE/skill" && zip -q -r -X "$STAGE/pq-azure-scan/post-quantum-azure-scan.skill" post-quantum-azure-scan )
fi

rm -f "$OUT/pq-azure-scan.zip"
( cd "$STAGE" && zip -q -r -X "$OUT/pq-azure-scan.zip" pq-azure-scan )
echo "$OUT/pq-azure-scan.zip"
