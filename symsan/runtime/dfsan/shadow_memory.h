//===-- shadow_memory.h - Concurrent sparse shadow storage ----------------===//
//
// Sparse byte-label shadow storage shared by every SymFit vCPU / guest thread.
// See docs/shadow_memory_concurrency.md for the design and the consistency
// contract.  Summary:
//
//  * Shadow pages (kPageSize labels) are keyed by host application page base,
//    published once, and never freed, so page pointers are stable.
//  * A sharded directory (yielding mutex + hash map per shard) maps page bases
//    to pages.  Map insertion may allocate under the directory mutex only.
//  * Sharded data spinlocks protect label contents.  Nothing allocates, logs,
//    or calls out while a data spinlock is held.
//  * A thread-local cache holds positive page pointers (valid forever) and
//    negative "page absent" claims tagged with the global publication
//    generation (valid only while the generation is unchanged).
//  * Operations of at most kWindowBytes are atomic (a coherent snapshot / an
//    all-or-nothing commit), including across a page boundary.  Larger fills,
//    copies, and moves are applied window by window.  Large coherent reads use
//    per-shard version validation.
//
// The component depends only on libc/libc++ and compiler __atomic builtins so
// the same source builds inside the dfsan runtime and in a standalone
// ThreadSanitizer test (symsan/runtime/dfsan/tests).
//
//===----------------------------------------------------------------------===//

#ifndef DFSAN_SHADOW_MEMORY_H
#define DFSAN_SHADOW_MEMORY_H

#include <stddef.h>
#include <stdint.h>

namespace __dfsan_shadow {

typedef uint32_t label_t;

constexpr size_t kPageSize = 4096;      // application bytes per shadow page
constexpr size_t kWindowBytes = 4096;   // max bytes per atomic operation
constexpr size_t kAtomicBytes = 64;     // documented minimum atomic size
constexpr size_t kShardCount = 256;     // power of two
constexpr size_t kCacheEntries = 16;    // per-thread lookup cache, power of two

static_assert((kShardCount & (kShardCount - 1)) == 0, "shard count");
static_assert((kCacheEntries & (kCacheEntries - 1)) == 0, "cache size");
static_assert(kWindowBytes <= kPageSize, "a window must touch <= 2 pages");

// ---- Lifecycle -------------------------------------------------------------

// Must run once, before any other call, while the process is single threaded
// (the dfsan runtime calls it from dfsan_init in .preinit_array).
void shadow_init();

// Called once, outside every storage lock, by the thread whose publication
// made shadow_any() true.  May be null.
typedef void (*first_page_hook_t)(void);
void shadow_set_first_page_hook(first_page_hook_t hook);

// Mark shadow as existing without publishing a page (native linear mode).
void shadow_mark_any();

// Fork support: prepare takes every directory mutex then every data lock;
// parent releases them; child reinitializes them (single-threaded child).
void shadow_fork_prepare();
void shadow_fork_parent();
void shadow_fork_child();

// ---- Queries ---------------------------------------------------------------

// True once any shadow page has been published.  Monotonic.
bool shadow_any();
bool shadow_page_exists(uintptr_t addr);
// Coherent: true only if every label in [addr, addr+n) was zero at one
// instant.  Allocates nothing.
bool shadow_is_concrete(uintptr_t addr, size_t n);

// ---- Operations ------------------------------------------------------------
// Ranges whose end would wrap the address space are rejected: reads return
// zeros, writes do nothing.  n == 0 is a no-op.

// Coherent snapshot of any size (> kWindowBytes uses version validation).
void shadow_snapshot(uintptr_t addr, size_t n, label_t *out);
// Hot-path variants for scalar guest accesses (any n <= kWindowBytes, tuned
// for n <= kAtomicBytes).  Same semantics as shadow_snapshot /
// shadow_fill(..., 0) but with a short path for the common single-page case
// that resolves from the thread-local cache.
// shadow_load_small returns false when every label is zero, in which case
// `out` may be left unwritten; otherwise it fills `out` and returns true.
bool shadow_load_small(uintptr_t addr, size_t n, label_t *out);
void shadow_clear_small(uintptr_t addr, size_t n);
// Commit prepared labels.  Atomic for n <= kWindowBytes, windowed above.
void shadow_commit(uintptr_t addr, size_t n, const label_t *in);
// Atomic compare-and-replace; n <= kWindowBytes.  Absent pages compare as 0.
bool shadow_compare_commit(uintptr_t addr, size_t n, const label_t *expected,
                           const label_t *replacement);
// Fill one window (n <= kWindowBytes).  If `changed` is non-null it must
// point at n bytes; changed[i] is set to 1 iff label i changed, 0 otherwise.
// Returns the number of labels changed.
size_t shadow_fill_window(uintptr_t addr, size_t n, label_t label,
                          uint8_t *changed);
// Windowed fill / copy / move of any size.  Clearing never allocates.
void shadow_fill(uintptr_t addr, size_t n, label_t label);
void shadow_copy(uintptr_t dst, uintptr_t src, size_t n);
void shadow_move(uintptr_t dst, uintptr_t src, size_t n);

// ---- Statistics and test hooks ---------------------------------------------

struct ShadowStats {
  uint64_t pages_published;    // successful publications
  uint64_t publish_races_lost; // candidate pages freed after losing a race
  uint64_t read_retries;       // generation-validation retries (windows)
  uint64_t large_retries;      // version-validation retries (large reads)
  uint64_t clear_retries;      // mixed-clear recheck retries
};
ShadowStats shadow_stats();
size_t shadow_page_count();
uint64_t shadow_generation();

// Test-only knobs; set them while no other thread uses the storage.
void shadow_test_force_shard(int shard);       // -1 restores hashing
void shadow_test_set_cache_enabled(bool enabled);
unsigned shadow_test_shard_of(uintptr_t addr);
// Data-lock depth of the calling thread (always 0 outside storage calls).
int shadow_test_lock_depth();

}  // namespace __dfsan_shadow

#endif  // DFSAN_SHADOW_MEMORY_H
