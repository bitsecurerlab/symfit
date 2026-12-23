//===-- shadow_memory.cpp - Concurrent sparse shadow storage --------------===//
//
// See shadow_memory.h and docs/shadow_memory_concurrency.md.
//
// Lock hierarchy (Section 5.1 of the design):
//   directory mutexes (ascending shard) -> data spinlocks (ascending shard)
// A data spinlock holder never takes a directory mutex, allocates, logs, or
// calls a public function.  All locks are leaves with respect to QEMU locks.
//
//===----------------------------------------------------------------------===//

#include "shadow_memory.h"

#include <new>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <unordered_map>

#ifdef SHADOW_MEMORY_DEBUG
#include <assert.h>
#define SHADOW_ASSERT(x) assert(x)
#else
#define SHADOW_ASSERT(x) ((void)0)
#endif

namespace __dfsan_shadow {

namespace {

// ---------------------------------------------------------------------------
// Locks
// ---------------------------------------------------------------------------

inline void cpu_relax() {
#if defined(__x86_64__) || defined(__i386__)
  __builtin_ia32_pause();
#elif defined(__aarch64__)
  __asm__ __volatile__("yield");
#endif
}

// Per-thread data-lock depth; used for invariant checks and by tests.
__thread int t_data_lock_depth;

// Test-and-test-and-set lock.  `kSpinsBeforeYield` distinguishes the data
// spinlock (long pure spin; critical sections are a bounded label copy) from
// the directory mutex (yields quickly; it may be held across allocation).
template <unsigned kSpinsBeforeYield>
struct TTASLock {
  int word;  // 0 = free, 1 = held.  Zero-initialized storage is unlocked.

  void lock() {
    for (unsigned spins = 0;; ++spins) {
      if (__atomic_load_n(&word, __ATOMIC_RELAXED) == 0 &&
          __atomic_exchange_n(&word, 1, __ATOMIC_ACQUIRE) == 0)
        return;
      if (spins < kSpinsBeforeYield)
        cpu_relax();
      else
        sched_yield();
    }
  }
  void unlock() { __atomic_store_n(&word, 0, __ATOMIC_RELEASE); }
  void reset_in_child() { __atomic_store_n(&word, 0, __ATOMIC_RELAXED); }
};

typedef TTASLock<64> ShadowMutex;        // directory
typedef TTASLock<1u << 14> ShadowSpin;   // label data

struct ShadowPage {
  label_t labels[kPageSize];
};

typedef std::unordered_map<uintptr_t, ShadowPage *> PageMap;

struct alignas(64) DirectoryShard {
  ShadowMutex mutex;
  PageMap *pages;  // constructed in shadow_init()
};

struct alignas(64) DataShard {
  ShadowSpin lock;
  uint64_t version;  // modified only under `lock`
};

static_assert(alignof(DirectoryShard) == 64, "directory shard alignment");
static_assert(alignof(DataShard) == 64, "data shard alignment");
static_assert(sizeof(DataShard) == 64, "data shard size");

DirectoryShard g_dir[kShardCount];
DataShard g_data[kShardCount];
alignas(PageMap) char g_map_storage[kShardCount][sizeof(PageMap)];
bool g_initialized;

// Publication state.  g_gen: number of publications so far (seq_cst RMW,
// performed while holding the publishing shard's directory mutex).
// g_any: 0 -> 1 once, after the first publication (or native mode).
uint64_t g_gen;
int g_any;
first_page_hook_t g_first_page_hook;

// Statistics (relaxed; only touched on rare events).
uint64_t g_stat_published;
uint64_t g_stat_races_lost;
uint64_t g_stat_read_retries;
uint64_t g_stat_large_retries;
uint64_t g_stat_clear_retries;

inline void stat_inc(uint64_t *c) { __atomic_add_fetch(c, 1, __ATOMIC_RELAXED); }

// Test knobs (plain; only changed while the storage is quiescent).
int g_forced_shard = -1;
bool g_cache_enabled = true;

inline uint64_t gen_load() { return __atomic_load_n(&g_gen, __ATOMIC_SEQ_CST); }

inline uintptr_t page_base(uintptr_t a) { return a & ~(uintptr_t)(kPageSize - 1); }

inline unsigned shard_of_page(uintptr_t page) {
  if (g_forced_shard >= 0) return (unsigned)g_forced_shard;
  constexpr unsigned kBits = __builtin_ctzll(kShardCount);
  uint64_t pn = (uint64_t)page >> 12;
  return (unsigned)((pn * 0x9E3779B97F4A7C15ull) >> (64 - kBits));
}

inline void data_lock(unsigned s) {
  g_data[s].lock.lock();
  ++t_data_lock_depth;
}
inline void data_unlock(unsigned s) {
  --t_data_lock_depth;
  g_data[s].lock.unlock();
}

// ---------------------------------------------------------------------------
// Allocation (never under a data spinlock)
// ---------------------------------------------------------------------------

ShadowPage *alloc_page() {
  SHADOW_ASSERT(t_data_lock_depth == 0);
  void *p = calloc(1, sizeof(ShadowPage));
  if (!p) abort();  // the runtime's allocation policy is fatal
  return static_cast<ShadowPage *>(p);
}

void free_page(ShadowPage *p) {
  SHADOW_ASSERT(t_data_lock_depth == 0);
  free(p);
}

// ---------------------------------------------------------------------------
// Thread-local lookup cache (Section 5.2)
// ---------------------------------------------------------------------------

struct CacheEntry {
  uintptr_t key;     // page base | 1; 0 = empty
  ShadowPage *page;  // non-null: positive (valid forever)
  uint64_t gen;      // negative entries valid only while g_gen == gen
};

__thread CacheEntry t_cache[kCacheEntries];

inline CacheEntry &cache_slot(uintptr_t page) {
  return t_cache[(page >> 12) & (kCacheEntries - 1)];
}

void cache_clear() { memset(t_cache, 0, sizeof(t_cache)); }

inline void cache_put(uintptr_t page, ShadowPage *p, uint64_t g) {
  if (!g_cache_enabled) return;
  CacheEntry &e = cache_slot(page);
  e.key = page | 1;
  e.page = p;
  e.gen = g;
}

// Directory lookup under the shard mutex.
ShadowPage *dir_lookup(uintptr_t page) {
  SHADOW_ASSERT(t_data_lock_depth == 0);
  DirectoryShard &d = g_dir[shard_of_page(page)];
  d.mutex.lock();
  PageMap::iterator it = d.pages->find(page);
  ShadowPage *p = it == d.pages->end() ? nullptr : it->second;
  d.mutex.unlock();
  return p;
}

// Resolve `page`; `g` must have been loaded before this call.  A null result
// means "absent at generation g".
ShadowPage *resolve(uintptr_t page, uint64_t g) {
  if (g_cache_enabled) {
    CacheEntry &e = cache_slot(page);
    if (e.key == (page | 1)) {
      if (e.page) return e.page;
      if (e.gen == g) return nullptr;
    }
  }
  ShadowPage *p = dir_lookup(page);
  cache_put(page, p, g);
  return p;
}

// Publish (or find) the page for `page`.  Allocates outside every lock.
ShadowPage *publish(uintptr_t page) {
  SHADOW_ASSERT(t_data_lock_depth == 0);
  ShadowPage *candidate = alloc_page();
  DirectoryShard &d = g_dir[shard_of_page(page)];
  bool won = false;
  ShadowPage *result;
  d.mutex.lock();
  PageMap::iterator it = d.pages->find(page);
  if (it != d.pages->end()) {
    result = it->second;
  } else {
    d.pages->emplace(page, candidate);  // may allocate: directory mutex only
    result = candidate;
    won = true;
    // Invalidate every negative cache entry before any nonzero commit to the
    // new page can happen (the mutex release below orders other writers).
    __atomic_add_fetch(&g_gen, 1, __ATOMIC_SEQ_CST);
  }
  d.mutex.unlock();
  if (!won) {
    free_page(candidate);
    stat_inc(&g_stat_races_lost);
  } else {
    stat_inc(&g_stat_published);
    int expected = 0;
    if (__atomic_compare_exchange_n(&g_any, &expected, 1, false,
                                    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
      first_page_hook_t hook = g_first_page_hook;
      if (hook) hook();  // no storage locks are held here
    }
  }
  cache_put(page, result, 0);
  return result;
}

// ---------------------------------------------------------------------------
// Windows and pieces
// ---------------------------------------------------------------------------

struct Piece {
  uintptr_t page;     // page base
  size_t off;         // offset within page
  size_t len;         // labels in this piece
  size_t buf_off;     // offset within the caller's buffer
  unsigned shard;
  ShadowPage *ptr;    // null = absent
  bool changed;       // set by the operation; bumps the shard version
  label_t *labels() const { return ptr->labels + off; }
};

// Split a window (1 <= n <= kWindowBytes) into at most two page pieces.
int split(uintptr_t addr, size_t n, Piece p[2]) {
  SHADOW_ASSERT(n >= 1 && n <= kWindowBytes);
  uintptr_t page = page_base(addr);
  size_t off = addr - page;
  size_t first = kPageSize - off;
  if (first > n) first = n;
  p[0].page = page;
  p[0].off = off;
  p[0].len = first;
  p[0].buf_off = 0;
  p[0].shard = shard_of_page(page);
  p[0].ptr = nullptr;
  p[0].changed = false;
  if (first == n) return 1;
  p[1].page = page + kPageSize;
  p[1].off = 0;
  p[1].len = n - first;
  p[1].buf_off = first;
  p[1].shard = shard_of_page(p[1].page);
  p[1].ptr = nullptr;
  p[1].changed = false;
  return 2;
}

// Sorted, deduplicated set of at most two shard indices.
struct ShardSet2 {
  unsigned idx[2];
  int count = 0;
  void add(unsigned s) {
    for (int i = 0; i < count; ++i)
      if (idx[i] == s) return;
    idx[count++] = s;
    if (count == 2 && idx[0] > idx[1]) {
      unsigned t = idx[0];
      idx[0] = idx[1];
      idx[1] = t;
    }
  }
};

void lock_data(const ShardSet2 &s) {
  for (int i = 0; i < s.count; ++i) data_lock(s.idx[i]);
}
void unlock_data(const ShardSet2 &s) {
  for (int i = s.count - 1; i >= 0; --i) data_unlock(s.idx[i]);
}

// Bump versions of shards whose labels changed; data locks must be held.
void bump_versions(Piece *p, int np) {
  for (int i = 0; i < np; ++i) {
    if (!p[i].changed) continue;
    bool dup = (i == 1 && p[0].changed && p[0].shard == p[1].shard);
    if (!dup) {
      uint64_t v = ++g_data[p[i].shard].version;
      SHADOW_ASSERT(v != 0);  // never wraps in practice; must not be silent
      (void)v;
    }
  }
}

inline bool range_ok(uintptr_t addr, size_t n) {
  return n != 0 && n - 1 <= UINTPTR_MAX - addr;
}

inline bool any_nonzero(const label_t *l, size_t n) {
  label_t acc = 0;
  for (size_t i = 0; i < n; ++i) acc |= l[i];
  return acc != 0;
}

// ---------------------------------------------------------------------------
// Window engines
// ---------------------------------------------------------------------------

// Read engine: calls f(p, np) with present pieces' data locks held and absent
// pieces null, at an instant where absent pieces were all-zero.  `f` may run
// more than once (generation-validation retry) and must be idempotent.
template <typename F>
void read_window(uintptr_t addr, size_t n, F &&f) {
  SHADOW_ASSERT(t_data_lock_depth == 0);
  Piece p[2];
  for (;;) {
    const uint64_t g = gen_load();
    const int np = split(addr, n, p);
    int present = 0;
    for (int i = 0; i < np; ++i) {
      p[i].ptr = resolve(p[i].page, g);
      if (p[i].ptr) ++present;
    }
    if (present == 0) {
      // Two absence claims must hold at one instant: no publication since g.
      if (np == 2 && gen_load() != g) {
        stat_inc(&g_stat_read_retries);
        continue;
      }
      f(p, np);
      return;
    }
    ShardSet2 s;
    for (int i = 0; i < np; ++i)
      if (p[i].ptr) s.add(p[i].shard);
    lock_data(s);
    f(p, np);
    unlock_data(s);
    if (present == np || gen_load() == g) return;
    stat_inc(&g_stat_read_retries);
  }
}

// Write engine for operations that may leave absent pieces untouched (their
// effect on an absent piece is "stay zero"): clears and zero compare-commits.
// `f` runs exactly once, with every present piece data-locked and absent
// pieces guaranteed to stay absent for its duration.  Returns f's result.
template <typename F>
bool write_window_nocreate(uintptr_t addr, size_t n, F &&f) {
  SHADOW_ASSERT(t_data_lock_depth == 0);
  Piece p[2];
  for (;;) {
    const uint64_t g = gen_load();
    const int np = split(addr, n, p);
    int present = 0;
    for (int i = 0; i < np; ++i) {
      p[i].ptr = resolve(p[i].page, g);
      if (p[i].ptr) ++present;
    }
    if (present == 0) {
      if (np == 2 && gen_load() != g) {
        stat_inc(&g_stat_clear_retries);
        continue;
      }
      return f(p, np);  // linearizes at the validated absence check
    }
    if (present == np) {
      ShardSet2 s;
      for (int i = 0; i < np; ++i) s.add(p[i].shard);
      lock_data(s);
      bool r = f(p, np);
      bump_versions(p, np);
      unlock_data(s);
      return r;
    }
    // Mixed: hold the absent piece's directory mutex through the operation so
    // it cannot be published meanwhile (np == 2, exactly one absent).
    const int a = p[0].ptr ? 1 : 0;
    const int q = 1 - a;
    DirectoryShard &d = g_dir[p[a].shard];
    d.mutex.lock();
    if (d.pages->find(p[a].page) != d.pages->end()) {
      d.mutex.unlock();
      stat_inc(&g_stat_clear_retries);
      continue;  // appeared meanwhile; re-resolve (cache is refreshed below)
    }
    data_lock(p[q].shard);
    bool r = f(p, np);
    bump_versions(p, np);
    data_unlock(p[q].shard);
    d.mutex.unlock();
    return r;
  }
}

// Write engine for operations that need every page present: publishes absent
// pages first, then runs f once with all pieces data-locked.
template <typename F>
bool write_window_create(uintptr_t addr, size_t n, F &&f) {
  SHADOW_ASSERT(t_data_lock_depth == 0);
  Piece p[2];
  const uint64_t g = gen_load();
  const int np = split(addr, n, p);
  ShardSet2 s;
  for (int i = 0; i < np; ++i) {
    p[i].ptr = resolve(p[i].page, g);
    if (!p[i].ptr) p[i].ptr = publish(p[i].page);
    s.add(p[i].shard);
  }
  lock_data(s);
  bool r = f(p, np);
  bump_versions(p, np);
  unlock_data(s);
  return r;
}

// ---------------------------------------------------------------------------
// Window operations
// ---------------------------------------------------------------------------

void snapshot_window(uintptr_t addr, size_t n, label_t *out) {
  read_window(addr, n, [out](Piece *p, int np) {
    for (int i = 0; i < np; ++i) {
      if (p[i].ptr)
        memcpy(out + p[i].buf_off, p[i].labels(), p[i].len * sizeof(label_t));
      else
        memset(out + p[i].buf_off, 0, p[i].len * sizeof(label_t));
    }
  });
}

bool concrete_window(uintptr_t addr, size_t n) {
  bool concrete = true;
  read_window(addr, n, [&concrete](Piece *p, int np) {
    concrete = true;
    for (int i = 0; i < np && concrete; ++i)
      if (p[i].ptr && any_nonzero(p[i].labels(), p[i].len)) concrete = false;
  });
  return concrete;
}

// Copy `in` into locked pieces, recording changes.
inline void store_pieces(Piece *p, int np, const label_t *in) {
  for (int i = 0; i < np; ++i) {
    if (!p[i].ptr) continue;  // absent pieces are zero and stay zero
    label_t *dst = p[i].labels();
    const label_t *src = in + p[i].buf_off;
    bool changed = false;
    for (size_t k = 0; k < p[i].len; ++k) {
      if (dst[k] != src[k]) {
        dst[k] = src[k];
        changed = true;
      }
    }
    p[i].changed = changed;
  }
}

void commit_window(uintptr_t addr, size_t n, const label_t *in) {
  if (any_nonzero(in, n)) {
    write_window_create(addr, n, [in](Piece *p, int np) {
      store_pieces(p, np, in);
      return true;
    });
  } else {
    shadow_fill_window(addr, n, 0, nullptr);
  }
}

}  // namespace

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

void shadow_init() {
  if (g_initialized) return;
  for (size_t i = 0; i < kShardCount; ++i)
    g_dir[i].pages = new (g_map_storage[i]) PageMap();
  g_initialized = true;
}

void shadow_set_first_page_hook(first_page_hook_t hook) {
  g_first_page_hook = hook;
}

void shadow_mark_any() { __atomic_store_n(&g_any, 1, __ATOMIC_SEQ_CST); }

bool shadow_any() { return __atomic_load_n(&g_any, __ATOMIC_ACQUIRE) != 0; }

bool shadow_page_exists(uintptr_t addr) {
  SHADOW_ASSERT(g_initialized);
  if (!shadow_any()) return false;
  return resolve(page_base(addr), gen_load()) != nullptr;
}

void shadow_snapshot(uintptr_t addr, size_t n, label_t *out) {
  SHADOW_ASSERT(g_initialized);
  if (n == 0) return;
  if (!range_ok(addr, n) || !shadow_any()) {
    memset(out, 0, n * sizeof(label_t));
    return;
  }
  if (n <= kWindowBytes) {
    snapshot_window(addr, n, out);
    return;
  }
  // Large coherent snapshot: per-shard version validation (Section 9).
  uint8_t shard_bits[kShardCount / 8];
  uint64_t versions[kShardCount];
  memset(shard_bits, 0, sizeof(shard_bits));
  for (uintptr_t pg = page_base(addr);; pg += kPageSize) {
    unsigned s = shard_of_page(pg);
    shard_bits[s >> 3] |= (uint8_t)(1u << (s & 7));
    if (pg == page_base(addr + n - 1)) break;
  }
  for (;;) {
    for (unsigned s = 0; s < kShardCount; ++s) {
      if (!(shard_bits[s >> 3] & (1u << (s & 7)))) continue;
      data_lock(s);
      versions[s] = g_data[s].version;
      data_unlock(s);
    }
    for (size_t done = 0; done < n;) {
      size_t w = n - done < kWindowBytes ? n - done : kWindowBytes;
      snapshot_window(addr + done, w, out + done);
      done += w;
    }
    bool ok = true;
    for (unsigned s = 0; s < kShardCount && ok; ++s) {
      if (!(shard_bits[s >> 3] & (1u << (s & 7)))) continue;
      data_lock(s);
      ok = versions[s] == g_data[s].version;
      data_unlock(s);
    }
    if (ok) return;
    stat_inc(&g_stat_large_retries);
    sched_yield();
  }
}

bool shadow_load_small(uintptr_t addr, size_t n, label_t *out) {
  SHADOW_ASSERT(g_initialized);
  SHADOW_ASSERT(t_data_lock_depth == 0);
  if (n == 0 || n > kWindowBytes || !range_ok(addr, n) || !shadow_any())
    return false;
  const uintptr_t page = page_base(addr);
  if (g_cache_enabled && page == page_base(addr + n - 1)) {
    CacheEntry &e = cache_slot(page);
    if (e.key == (page | 1)) {
      if (e.page == nullptr) {
        // Validated absence: the whole access reads as zero.
        if (e.gen == gen_load()) return false;
      } else {
        const unsigned s = shard_of_page(page);
        const label_t *src = e.page->labels + (addr - page);
        label_t acc = 0;
        data_lock(s);
        for (size_t i = 0; i < n; ++i) acc |= (out[i] = src[i]);
        data_unlock(s);
        return acc != 0;
      }
    }
  }
  snapshot_window(addr, n, out);
  return any_nonzero(out, n);
}

void shadow_clear_small(uintptr_t addr, size_t n) {
  SHADOW_ASSERT(g_initialized);
  SHADOW_ASSERT(t_data_lock_depth == 0);
  if (n == 0 || !range_ok(addr, n) || !shadow_any()) return;
  if (n > kWindowBytes) {
    shadow_fill(addr, n, 0);
    return;
  }
  const uintptr_t page = page_base(addr);
  if (g_cache_enabled && page == page_base(addr + n - 1)) {
    CacheEntry &e = cache_slot(page);
    if (e.key == (page | 1)) {
      if (e.page == nullptr) {
        if (e.gen == gen_load()) return;  // absent: already zero
      } else {
        const unsigned s = shard_of_page(page);
        label_t *dst = e.page->labels + (addr - page);
        data_lock(s);
        label_t acc = 0;
        for (size_t i = 0; i < n; ++i) acc |= dst[i];
        if (acc != 0) {
          memset(dst, 0, n * sizeof(label_t));
          ++g_data[s].version;
        }
        data_unlock(s);
        return;
      }
    }
  }
  shadow_fill_window(addr, n, 0, nullptr);
}

bool shadow_is_concrete(uintptr_t addr, size_t n) {
  SHADOW_ASSERT(g_initialized);
  if (n == 0 || !range_ok(addr, n) || !shadow_any()) return true;
  if (n <= kWindowBytes) return concrete_window(addr, n);
  uint8_t shard_bits[kShardCount / 8];
  uint64_t versions[kShardCount];
  memset(shard_bits, 0, sizeof(shard_bits));
  for (uintptr_t pg = page_base(addr);; pg += kPageSize) {
    unsigned s = shard_of_page(pg);
    shard_bits[s >> 3] |= (uint8_t)(1u << (s & 7));
    if (pg == page_base(addr + n - 1)) break;
  }
  for (;;) {
    for (unsigned s = 0; s < kShardCount; ++s) {
      if (!(shard_bits[s >> 3] & (1u << (s & 7)))) continue;
      data_lock(s);
      versions[s] = g_data[s].version;
      data_unlock(s);
    }
    for (size_t done = 0; done < n;) {
      size_t w = n - done < kWindowBytes ? n - done : kWindowBytes;
      if (!concrete_window(addr + done, w)) return false;  // existed then
      done += w;
    }
    bool ok = true;
    for (unsigned s = 0; s < kShardCount && ok; ++s) {
      if (!(shard_bits[s >> 3] & (1u << (s & 7)))) continue;
      data_lock(s);
      ok = versions[s] == g_data[s].version;
      data_unlock(s);
    }
    if (ok) return true;
    stat_inc(&g_stat_large_retries);
    sched_yield();
  }
}

void shadow_commit(uintptr_t addr, size_t n, const label_t *in) {
  SHADOW_ASSERT(g_initialized);
  if (!range_ok(addr, n)) return;
  // A published page is stable for the process lifetime.  Scalar stores to a
  // warm page need only its data lock; the generic window engine is still
  // needed for publication and page-straddling atomic commits.
  if (g_cache_enabled && n <= kAtomicBytes &&
      page_base(addr) == page_base(addr + n - 1)) {
    const uintptr_t page = page_base(addr);
    CacheEntry &e = cache_slot(page);
    if (e.key == (page | 1) && e.page) {
      const unsigned s = shard_of_page(page);
      label_t *dst = e.page->labels + (addr - page);
      bool changed = false;
      data_lock(s);
      for (size_t i = 0; i < n; ++i) {
        if (dst[i] != in[i]) {
          dst[i] = in[i];
          changed = true;
        }
      }
      if (changed) {
        uint64_t v = ++g_data[s].version;
        SHADOW_ASSERT(v != 0);
        (void)v;
      }
      data_unlock(s);
      return;
    }
  }
  for (size_t done = 0; done < n;) {
    size_t w = n - done < kWindowBytes ? n - done : kWindowBytes;
    commit_window(addr + done, w, in + done);
    done += w;
  }
}

bool shadow_compare_commit(uintptr_t addr, size_t n, const label_t *expected,
                           const label_t *replacement) {
  SHADOW_ASSERT(g_initialized);
  if (!range_ok(addr, n)) return true;
  SHADOW_ASSERT(n <= kWindowBytes);
  if (n > kWindowBytes) abort();
  auto op = [expected, replacement](Piece *p, int np) -> bool {
    for (int i = 0; i < np; ++i) {
      const label_t *e = expected + p[i].buf_off;
      if (p[i].ptr) {
        if (memcmp(p[i].labels(), e, p[i].len * sizeof(label_t)) != 0)
          return false;
      } else if (any_nonzero(e, p[i].len)) {
        return false;
      }
    }
    store_pieces(p, np, replacement);
    return true;
  };
  if (any_nonzero(replacement, n)) return write_window_create(addr, n, op);
  if (!shadow_any()) return !any_nonzero(expected, n);
  return write_window_nocreate(addr, n, op);
}

size_t shadow_fill_window(uintptr_t addr, size_t n, label_t label,
                          uint8_t *changed) {
  SHADOW_ASSERT(g_initialized);
  if (changed && n) memset(changed, 0, n);
  if (!range_ok(addr, n)) return 0;
  SHADOW_ASSERT(n <= kWindowBytes);
  if (n > kWindowBytes) abort();
  size_t count = 0;
  auto op = [label, changed, &count](Piece *p, int np) -> bool {
    count = 0;
    for (int i = 0; i < np; ++i) {
      if (!p[i].ptr) continue;  // absent piece: already zero (label == 0)
      label_t *dst = p[i].labels();
      size_t c = 0;
      for (size_t k = 0; k < p[i].len; ++k) {
        if (dst[k] != label) {
          dst[k] = label;
          if (changed) changed[p[i].buf_off + k] = 1;
          ++c;
        }
      }
      p[i].changed = c != 0;
      count += c;
    }
    return true;
  };
  if (label != 0) {
    write_window_create(addr, n, op);
  } else {
    if (!shadow_any()) return 0;  // nothing anywhere: already clear
    write_window_nocreate(addr, n, op);
  }
  return count;
}

void shadow_fill(uintptr_t addr, size_t n, label_t label) {
  if (!range_ok(addr, n)) return;
  if (label == 0 && !shadow_any()) return;
  for (size_t done = 0; done < n;) {
    size_t w = n - done < kWindowBytes ? n - done : kWindowBytes;
    shadow_fill_window(addr + done, w, label, nullptr);
    done += w;
  }
}

void shadow_copy(uintptr_t dst, uintptr_t src, size_t n) {
  if (!range_ok(dst, n) || !range_ok(src, n) || dst == src) return;
  if (!shadow_any()) return;  // all zero everywhere: nothing to copy/clear
  // Overlapping ranges get memmove semantics, which also satisfy memcpy.
  if (dst > src && dst - src < n) {
    shadow_move(dst, src, n);
    return;
  }
  label_t buf[kWindowBytes];
  for (size_t done = 0; done < n;) {
    size_t w = n - done < kWindowBytes ? n - done : kWindowBytes;
    snapshot_window(src + done, w, buf);
    commit_window(dst + done, w, buf);
    done += w;
  }
}

void shadow_move(uintptr_t dst, uintptr_t src, size_t n) {
  if (!range_ok(dst, n) || !range_ok(src, n) || dst == src) return;
  if (!shadow_any()) return;
  label_t buf[kWindowBytes];
  if (dst < src || dst - src >= n) {
    // Forward: destination window k never overlaps a later source window.
    for (size_t done = 0; done < n;) {
      size_t w = n - done < kWindowBytes ? n - done : kWindowBytes;
      snapshot_window(src + done, w, buf);
      commit_window(dst + done, w, buf);
      done += w;
    }
  } else {
    // Backward: dst > src with overlap; process windows from the end.
    for (size_t left = n; left > 0;) {
      size_t w = left < kWindowBytes ? left : kWindowBytes;
      left -= w;
      snapshot_window(src + left, w, buf);
      commit_window(dst + left, w, buf);
    }
  }
}

void shadow_fork_prepare() {
  for (size_t i = 0; i < kShardCount; ++i) g_dir[i].mutex.lock();
  for (size_t i = 0; i < kShardCount; ++i) g_data[i].lock.lock();
}

void shadow_fork_parent() {
  for (size_t i = kShardCount; i-- > 0;) g_data[i].lock.unlock();
  for (size_t i = kShardCount; i-- > 0;) g_dir[i].mutex.unlock();
}

void shadow_fork_child() {
  for (size_t i = 0; i < kShardCount; ++i) g_data[i].lock.reset_in_child();
  for (size_t i = 0; i < kShardCount; ++i) g_dir[i].mutex.reset_in_child();
  t_data_lock_depth = 0;
  cache_clear();
}

ShadowStats shadow_stats() {
  ShadowStats s;
  s.pages_published = __atomic_load_n(&g_stat_published, __ATOMIC_RELAXED);
  s.publish_races_lost = __atomic_load_n(&g_stat_races_lost, __ATOMIC_RELAXED);
  s.read_retries = __atomic_load_n(&g_stat_read_retries, __ATOMIC_RELAXED);
  s.large_retries = __atomic_load_n(&g_stat_large_retries, __ATOMIC_RELAXED);
  s.clear_retries = __atomic_load_n(&g_stat_clear_retries, __ATOMIC_RELAXED);
  return s;
}

size_t shadow_page_count() {
  size_t total = 0;
  for (size_t i = 0; i < kShardCount; ++i) {
    g_dir[i].mutex.lock();
    total += g_dir[i].pages->size();
    g_dir[i].mutex.unlock();
  }
  return total;
}

uint64_t shadow_generation() { return gen_load(); }

void shadow_test_force_shard(int shard) {
  g_forced_shard = shard < 0 ? -1 : (int)((unsigned)shard & (kShardCount - 1));
  cache_clear();
}

void shadow_test_set_cache_enabled(bool enabled) {
  g_cache_enabled = enabled;
  cache_clear();
}

unsigned shadow_test_shard_of(uintptr_t addr) {
  return shard_of_page(page_base(addr));
}

int shadow_test_lock_depth() { return t_data_lock_depth; }

}  // namespace __dfsan_shadow
