#!/usr/bin/env bash
# Builds pq-aws-scan.zip, the file to hand to whoever will run the scan.
# The zip holds the scan package and, unless --no-skill is given, a copy of this skill as
# post-quantum-aws-scan.skill so the recipient can let Claude run and read the scan too.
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

cp -R "$HERE/pq-aws-scan" "$STAGE/pq-aws-scan"
chmod -R u+w "$STAGE/pq-aws-scan"
find "$STAGE/pq-aws-scan" \( -name '__pycache__' -o -name '*.pyc' -o -name '.DS_Store' \) -prune -exec rm -rf {} +
python3 -I "$STAGE/pq-aws-scan/lib/make-workbook.py" --out "$STAGE/pq-aws-scan/Post-Quantum-Readiness-Checklist.xlsx" > /dev/null

if [ "$WITH_SKILL" -eq 1 ]; then
  mkdir "$STAGE/skill"
  cp -R "$SKILL" "$STAGE/skill/post-quantum-aws-scan"
  chmod -R u+w "$STAGE/skill"
  find "$STAGE/skill" \( -name '__pycache__' -o -name '*.pyc' -o -name '.DS_Store' \) -prune -exec rm -rf {} +
  ( cd "$STAGE/skill" && zip -q -r -X "$STAGE/pq-aws-scan/post-quantum-aws-scan.skill" post-quantum-aws-scan )
fi

rm -f "$OUT/pq-aws-scan.zip"
( cd "$STAGE" && zip -q -r -X "$OUT/pq-aws-scan.zip" pq-aws-scan )
echo "$OUT/pq-aws-scan.zip"
