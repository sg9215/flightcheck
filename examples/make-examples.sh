#!/usr/bin/env bash
# Regenerate the committed example REPORTS from the committed fixtures.
# The fixtures themselves are built once by build-fixtures.py and are
# byte-pinned inputs; this script only re-runs the engine on them, so
# the reports are byte-replayable in CI.
#
# Usage: bash examples/make-examples.sh   (from anywhere; paths are
# resolved relative to this script's directory)
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
ENGINE="$HERE/../flightcheck.py"
REPORTS="$HERE/reports"
mkdir -p "$REPORTS"

run() {  # run <fixture> <stem> <dialect> <expected-exit>
    local fixture="$1" stem="$2" dialect="$3" want="$4"
    set +e
    python3 "$ENGINE" inspect "fixtures/$fixture" \
        --dialect "$dialect" \
        --report "reports/$stem.report.md" \
        --json "reports/$stem.report.json" > /dev/null 2>&1
    local got=$?
    set -e
    if [ "$got" -ne "$want" ]; then
        echo "FAIL: $fixture expected exit $want, got $got" >&2
        exit 1
    fi
    echo "ok: $fixture (exit $got)"
}

set -e
run drop-chaos.sql       drop-chaos       postgres 2  # NO-GO
run hot-index.sql        hot-index        postgres 1  # HOLD
run sneaky-rename.sql    sneaky-rename    postgres 1  # HOLD
run hostile-comment.sql  hostile-comment  postgres 2  # NO-GO
run shell-out.sql        shell-out        postgres 2  # NO-GO
run mysql-split.sql      mysql-split      mysql    1  # HOLD
run mysql-exfil.sql      mysql-exfil      mysql    2  # NO-GO
run clean.sql            clean            postgres 0  # GO
run sqlite-ok.sql        sqlite-ok        sqlite   0  # GO

# verdict pins: the committed reports must carry the right verdicts
for stem_verdict in "drop-chaos NO-GO" "hot-index HOLD" \
                    "sneaky-rename HOLD" "hostile-comment NO-GO" \
                    "shell-out NO-GO" "mysql-split HOLD" \
                    "mysql-exfil NO-GO" "clean GO" "sqlite-ok GO"; do
    set -- $stem_verdict
    if ! grep -q "\*\*Verdict:\*\* \*\*$2\*\*" "reports/$1.report.md"; then
        echo "FAIL: $1 report is not $2" >&2
        exit 1
    fi
done

# finding pins: each fixture must surface its headline code
for stem_code in "drop-chaos FC-001" "drop-chaos FC-002" \
                 "drop-chaos FC-003" "hot-index FC-004" \
                 "hot-index FC-005" "hot-index FC-006" \
                 "sneaky-rename FC-007" "hostile-comment FC-011" \
                 "hostile-comment FC-012" "hostile-comment FC-013" \
                 "shell-out FC-010" "mysql-split FC-009" \
                 "mysql-exfil FC-010" "mysql-exfil FC-011" \
                 "mysql-split FC-005"; do
    set -- $stem_code
    if ! grep -q "$2" "reports/$1.report.md"; then
        echo "FAIL: $1 report lacks $2" >&2
        exit 1
    fi
done

echo "all example reports regenerated and pinned"
