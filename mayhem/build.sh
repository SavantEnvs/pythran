#!/usr/bin/env bash
#
# mayhem/build.sh — build the pythonic runtime fuzz harnesses and the runtime self-test.
#
# Pythran's C++ runtime (pythran/pythonic/) is header-only C++17 with Boost and xsimd vendored in
# the tree, so "building the project" means compiling those headers into each harness with the
# sanitizer flags: every pythonic function a harness calls is instantiated (and instrumented) in
# that harness's translation unit. No Python, numpy or network is needed (ENABLE_PYTHON_MODULE is
# left undefined). Only fuzz_numpy_linalg links a library: OpenBLAS for numpy.dot (apt).
#
# Outputs (mayhem/build/ is gitignored by upstream's `build` pattern):
#   mayhem/build/<harness>             libFuzzer binary (Mayhem target)
#   mayhem/build/<harness>-standalone  run-once reproducer (LLVM StandaloneFuzzTargetMain)
#   mayhem/build/pythonic_selftest     known-answer runtime tests, normal flags (run by test.sh)
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/build"
mkdir -p "$OUT"

# Upstream's own C++ flags for compiled modules (pythran/pythran-linux.cfg / toolchain):
# C++17, -fno-math-errno, -fno-wrapv. -O1 keeps the template-heavy harnesses quick to build.
PYTHRAN_CXXFLAGS="-std=c++17 -fno-math-errno -fno-wrapv -Wno-unused-function -I$SRC/pythran"

HARNESSES="fuzz_str fuzz_numpy_manip fuzz_containers fuzz_iter fuzz_text_io fuzz_numpy_search fuzz_numpy_fft fuzz_ndarray_index fuzz_numpy_linalg"

# The libFuzzer `-fsanitize=fuzzer` link flag implies the coverage instrumentation; compile the
# objects with fuzzer-no-link (when fuzzing is on) so one object links into both binaries.
COMPILE_FUZZ_FLAGS=""
case "$LIB_FUZZING_ENGINE" in *-fsanitize=fuzzer*) COMPILE_FUZZ_FLAGS="-fsanitize=fuzzer-no-link" ;; esac

# LeakSanitizer off for every binary (leaks are not the bug class fuzzed here).
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
# Standalone driver compiled as C so its LLVMFuzzerTestOneInput reference keeps C linkage.
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/standalone_main.o"

# numpy.dot/linalg need CBLAS (OpenBLAS from apt, see mayhem/Dockerfile).
BLAS_CFLAGS="$(pkg-config --cflags openblas)"
BLAS_LIBS="$(pkg-config --libs openblas)"

build_one() {
  local h="$1" cflags="" libs=""
  case "$h" in fuzz_numpy_linalg) cflags="$BLAS_CFLAGS"; libs="$BLAS_LIBS" ;; esac
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $COMPILE_FUZZ_FLAGS -O1 $PYTHRAN_CXXFLAGS $cflags \
    -c "$SRC/mayhem/harnesses/$h.cpp" -o "$OUT/$h.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/$h.o" "$OUT/lsan_off.o" $libs -o "$OUT/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/$h.o" "$OUT/standalone_main.o" "$OUT/lsan_off.o" $libs \
    -o "$OUT/$h-standalone"
}

pids=()
running=0
for h in $HARNESSES; do
  build_one "$h" &
  pids+=($!)
  running=$((running + 1))
  if [ "$running" -ge "$MAYHEM_JOBS" ]; then
    wait "${pids[0]}"; pids=("${pids[@]:1}"); running=$((running - 1))
  fi
done
for p in "${pids[@]}"; do wait "$p"; done

# Atheris front-end target (pythran/*.py): an ELF launcher that execs python3 on the harness.
$CC $DEBUG_FLAGS -DHARNESS_PY="\"$SRC/mayhem/harnesses/fuzz_frontend.py\"" \
  "$SRC/mayhem/harnesses/frontend_launcher.c" -o "$OUT/fuzz_frontend"

# Runtime self-test with normal (non-sanitizer) flags — the functional oracle for test.sh.
$CXX -O1 $PYTHRAN_CXXFLAGS $COVERAGE_FLAGS "$SRC/mayhem/tests/pythonic_selftest.cpp" -o "$OUT/pythonic_selftest"

for h in $HARNESSES; do test -x "$OUT/$h" && test -x "$OUT/$h-standalone"; done
test -x "$OUT/fuzz_frontend"
echo "built: $HARNESSES fuzz_frontend pythonic_selftest"
