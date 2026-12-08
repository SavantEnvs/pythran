#!/usr/bin/env bash
#
# mayhem/test.sh — run the pythonic runtime known-answer self-test built by mayhem/build.sh.
# Each line is "PASS <name>" or "FAIL <name>"; the values are what CPython/NumPy return for the
# same expressions (str.split/strip/replace/slicing, dict KeyError, list/set ops, filter/map,
# itertools, numpy roll/sort/unique/median/cumsum/fromstring...). Upstream's own suite
# (pythran/tests) compiles Python modules with the pythran CLI and needs pip packages; this suite
# exercises the same C++ runtime directly.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

RUNNER="$SRC/mayhem/build/pythonic_selftest"
EXPECTED=34   # number of CHECKs in mayhem/tests/pythonic_selftest.cpp
if [ ! -x "$RUNNER" ]; then
  echo "missing $RUNNER (mayhem/build.sh should have built it)" >&2
  emit_ctrf "pythonic-selftest" 0 "$EXPECTED"
  exit 1
fi

out="$("$RUNNER" 2>&1)"; rc=$?
echo "$out"
passed=$(grep -c '^PASS ' <<<"$out" || true)
failed=$(grep -c '^FAIL ' <<<"$out" || true)
# A runner that prints fewer results than it has checks (crashed, or did nothing) fails the rest.
missing=$(( EXPECTED - passed - failed ))
[ "$missing" -gt 0 ] && failed=$(( failed + missing ))
[ "$rc" -ne 0 ] && [ "$failed" -eq 0 ] && failed=1
emit_ctrf "pythonic-selftest" "$passed" "$failed"
