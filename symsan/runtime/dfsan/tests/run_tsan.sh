#!/usr/bin/env bash
# Run the standalone shadow-memory tests: plain, ThreadSanitizer, and
# AddressSanitizer+UBSan builds.  Exits non-zero on any failure or race.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
make -s all

THREADS="${THREADS:-8}"
ITERS="${ITERS:-2000}"

echo "== plain =="
./shadow_memory_test_plain --threads="$THREADS" --iters="$ITERS"

echo "== tsan =="
# Forking while other threads run is exercised in the plain/asan builds only;
# TSan does not support fork() from a multi-threaded process.
# Recent kernels use more mmap randomization bits than older TSan runtimes
# accept ("unexpected memory mapping"); run the TSan binary without ASLR.
NOASLR=()
if command -v setarch >/dev/null 2>&1; then NOASLR=(setarch "$(uname -m)" -R); fi
TSAN_OPTIONS="halt_on_error=1 second_deadlock_stack=1 ${TSAN_OPTIONS:-}" \
  "${NOASLR[@]}" ./shadow_memory_test_tsan --threads="$THREADS" --iters="$ITERS" \
  --no-fork-threads

echo "== asan+ubsan =="
ASAN_OPTIONS="detect_leaks=0 ${ASAN_OPTIONS:-}" \
UBSAN_OPTIONS="halt_on_error=1 print_stacktrace=1" \
  ./shadow_memory_test_asan --threads="$THREADS" --iters="$ITERS"

echo "All shadow-memory test builds passed."
