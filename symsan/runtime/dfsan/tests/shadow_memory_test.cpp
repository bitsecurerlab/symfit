// Standalone tests for symsan/runtime/dfsan/shadow_memory.{h,cpp}.
//
// Build and run (see Makefile / run_tsan.sh in this directory):
//   make tsan asan plain && ./shadow_memory_test_tsan
//
// Addresses are only keys for the sparse shadow, so tests use synthetic
// "application" addresses without mapping any memory.

#include "../shadow_memory.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <random>
#include <string>
#include <thread>
#include <vector>

using namespace __dfsan_shadow;

namespace {

std::atomic<int> g_failures{0};
std::atomic<int> g_checks{0};

#define CHECK(cond)                                                        \
  do {                                                                     \
    ++g_checks;                                                            \
    if (!(cond)) {                                                         \
      ++g_failures;                                                        \
      fprintf(stderr, "CHECK failed %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      if (getenv("SHADOW_TEST_ABORT")) abort();                            \
    }                                                                      \
  } while (0)

// Each test uses its own address region so tests do not interfere.
uintptr_t g_next_region = 0x100000000ull;
uintptr_t fresh_region(size_t pages) {
  uintptr_t r = g_next_region;
  g_next_region += (pages + 16) * kPageSize;
  return r;
}

std::vector<label_t> snap(uintptr_t a, size_t n) {
  std::vector<label_t> v(n, 0xdeadbeef);
  shadow_snapshot(a, n, v.data());
  CHECK(shadow_test_lock_depth() == 0);
  return v;
}

void commit(uintptr_t a, const std::vector<label_t> &v) {
  shadow_commit(a, v.size(), v.data());
  CHECK(shadow_test_lock_depth() == 0);
}

std::vector<label_t> pattern(size_t n, label_t base) {
  std::vector<label_t> v(n);
  for (size_t i = 0; i < n; ++i) v[i] = base + (label_t)i;
  return v;
}

bool all_eq(const std::vector<label_t> &v, label_t x) {
  for (label_t l : v)
    if (l != x) return false;
  return true;
}

struct Barrier {
  explicit Barrier(int n) : n_(n) {}
  void wait() {
    int gen = gen_.load();
    if (count_.fetch_add(1) + 1 == n_) {
      count_.store(0);
      gen_.fetch_add(1);
    } else {
      while (gen_.load() == gen) std::this_thread::yield();
    }
  }
  int n_;
  std::atomic<int> count_{0};
  std::atomic<int> gen_{0};
};

// ---------------------------------------------------------------------------
// Deterministic single-thread tests
// ---------------------------------------------------------------------------

void test_round_trip() {
  const size_t offs[] = {0, 1, 4094, 4095, 4090, 2048};
  const size_t sizes[] = {1, 2, 4, 8, 16, 64};
  for (size_t off : offs) {
    for (size_t n : sizes) {
      uintptr_t base = fresh_region(3);
      uintptr_t a = base + off;
      auto p = pattern(n, 100);
      commit(a, p);
      CHECK(snap(a, n) == p);
      // Neighbors untouched.
      CHECK(snap(a - 1, 1)[0] == 0);
      CHECK(snap(a + n, 1)[0] == 0);
      // Pieces landed on the right pages.
      for (size_t i = 0; i < n; ++i) CHECK(snap(a + i, 1)[0] == 100 + i);
    }
  }
}

void test_absent_first_page() {
  // Defects 4 and 6: absent first page, tainted second page.
  uintptr_t base = fresh_region(2);
  uintptr_t a = base + kPageSize - 4;  // 4 bytes on page 0, 4 on page 1
  commit(base + kPageSize, pattern(4, 7));
  CHECK(!shadow_page_exists(base));
  auto s = snap(a, 8);
  CHECK(s[0] == 0 && s[3] == 0 && s[4] == 7 && s[7] == 10);
  CHECK(!shadow_is_concrete(a, 8));
  // A clear starting on the absent page must reach page 1 without allocating.
  size_t pages = shadow_page_count();
  shadow_fill(a, 8, 0);
  CHECK(all_eq(snap(a, 8), 0));
  CHECK(shadow_is_concrete(a, 8));
  CHECK(!shadow_page_exists(base));
  CHECK(shadow_page_count() == pages);
}

void test_reads_do_not_allocate() {
  uintptr_t base = fresh_region(4);
  size_t pages = shadow_page_count();
  uint64_t gen = shadow_generation();
  CHECK(all_eq(snap(base + kPageSize - 3, 6), 0));
  CHECK(all_eq(snap(base, 3 * kPageSize + 5), 0));
  CHECK(shadow_is_concrete(base, 3 * kPageSize));
  CHECK(!shadow_page_exists(base));
  label_t zeros[16] = {0};
  CHECK(shadow_compare_commit(base + kPageSize - 8, 16, zeros, zeros));
  shadow_fill(base, 2 * kPageSize, 0);
  shadow_copy(base + 2 * kPageSize, base, kPageSize + 7);  // copy zeros
  CHECK(shadow_page_count() == pages);
  CHECK(shadow_generation() == gen);
}

void test_mixed_cross_page_commit() {
  uintptr_t base = fresh_region(2);
  uintptr_t a = base + kPageSize - 4;
  // Page 1 has old taint; commit zeros there and nonzero on page 0.
  commit(base + kPageSize, pattern(4, 50));
  std::vector<label_t> v = {1, 2, 3, 4, 0, 0, 0, 0};
  commit(a, v);
  CHECK(snap(a, 8) == v);
  CHECK(shadow_page_exists(base) && shadow_page_exists(base + kPageSize));
  // Mixed clear with page 1 present, page 2 absent.
  uintptr_t b = base + 2 * kPageSize - 2;
  commit(b - 2, pattern(4, 9));
  shadow_fill(b, 4, 0);
  CHECK(!shadow_page_exists(base + 2 * kPageSize));
  auto s = snap(b - 2, 6);
  CHECK(s[0] == 9 && s[1] == 10 && s[2] == 0 && s[3] == 0 && s[5] == 0);
}

void test_fill_multi_page() {
  uintptr_t base = fresh_region(5);
  uintptr_t a = base + 123;
  size_t n = 3 * kPageSize + 1000;
  shadow_fill(a, n, 42);
  auto s = snap(a - 1, n + 2);
  CHECK(s[0] == 0 && s[n + 1] == 0);
  bool ok = true;
  for (size_t i = 1; i <= n; ++i) ok &= s[i] == 42;
  CHECK(ok);
  // fill_window change reporting.
  uint8_t changed[64];
  size_t c = shadow_fill_window(a + n - 32, 64, 42, changed);
  CHECK(c == 32);
  bool pat = true;
  for (int i = 0; i < 64; ++i) pat &= changed[i] == (i >= 32 ? 1 : 0);
  CHECK(pat);
  CHECK(shadow_fill_window(a + n - 32, 64, 42, changed) == 0);
  shadow_fill(a, n + 32, 0);
  CHECK(shadow_is_concrete(a, n + 32));
}

void test_zero_size_and_wrap() {
  label_t buf[4] = {9, 9, 9, 9};
  shadow_snapshot(0x5000, 0, buf);
  CHECK(buf[0] == 9);
  shadow_commit(0x5000, 0, buf);
  shadow_fill(0x5000, 0, 3);
  CHECK(shadow_is_concrete(0x5000, 0));
  uintptr_t top = UINTPTR_MAX - 1;
  size_t pages = shadow_page_count();
  shadow_commit(top, 4, buf);  // wraps: rejected
  shadow_fill(top, 4, 1);
  shadow_snapshot(top, 4, buf);
  CHECK(buf[0] == 0 && buf[3] == 0);
  CHECK(shadow_page_count() == pages);
  // Last valid byte of the address space works.
  label_t one = 5;
  shadow_commit(UINTPTR_MAX, 1, &one);
  label_t out = 0;
  shadow_snapshot(UINTPTR_MAX, 1, &out);
  CHECK(out == 5);
}

void test_move_against_reference() {
  std::mt19937_64 rng(1234);
  const size_t kPages = 6;
  for (int iter = 0; iter < 60; ++iter) {
    uintptr_t base = fresh_region(kPages);
    std::vector<label_t> ref(kPages * kPageSize, 0);
    // Random taint, leaving some pages absent.
    for (int k = 0; k < 6; ++k) {
      size_t off = rng() % ref.size();
      size_t n = 1 + rng() % 300;
      if (off + n > ref.size()) n = ref.size() - off;
      label_t l = 1 + rng() % 1000;
      shadow_fill(base + off, n, l);
      for (size_t i = 0; i < n; ++i) ref[off + i] = l;
    }
    const size_t sizes[] = {1, 7, 4095, 4096, 4097, 3 * 4096 + 5};
    size_t n = sizes[iter % 6];
    size_t src = rng() % (ref.size() - n);
    size_t dst = rng() % (ref.size() - n);
    if (iter % 3 == 0) dst = src + (rng() % 64) + 1;  // overlap, backward
    if (iter % 3 == 1 && src > 70) dst = src - (rng() % 64) - 1;  // forward
    if (dst + n > ref.size()) dst = ref.size() - n;
    shadow_move(base + dst, base + src, n);
    memmove(&ref[dst], &ref[src], n * sizeof(label_t));
    CHECK(snap(base, ref.size()) == ref);
  }
}

void test_copy_from_absent() {
  uintptr_t base = fresh_region(4);
  shadow_fill(base + 2 * kPageSize, kPageSize, 77);
  size_t pages = shadow_page_count();
  shadow_copy(base + 2 * kPageSize, base, kPageSize);  // copy absent -> clear
  CHECK(shadow_is_concrete(base + 2 * kPageSize, kPageSize));
  CHECK(shadow_page_count() == pages);
  CHECK(!shadow_page_exists(base));
}

void test_concrete_queries() {
  uintptr_t base = fresh_region(5);
  CHECK(shadow_is_concrete(base, 1024));
  CHECK(shadow_is_concrete(base, 3 * kPageSize + 100));
  label_t l = 3;
  shadow_commit(base + 3 * kPageSize + 50, 1, &l);
  CHECK(shadow_is_concrete(base, 1024));
  CHECK(!shadow_is_concrete(base, 3 * kPageSize + 100));
  CHECK(shadow_is_concrete(base, 3 * kPageSize + 50));
  CHECK(!shadow_is_concrete(base + 3 * kPageSize + 50, 1));
}

void test_compare_commit_basic() {
  uintptr_t a = fresh_region(2) + kPageSize - 2;
  auto p = pattern(4, 10);
  label_t zeros[4] = {0, 0, 0, 0};
  CHECK(!shadow_compare_commit(a, 4, p.data(), p.data()));  // expected wrong
  CHECK(all_eq(snap(a, 4), 0));
  CHECK(shadow_compare_commit(a, 4, zeros, p.data()));
  CHECK(snap(a, 4) == p);
  auto q = pattern(4, 20);
  CHECK(!shadow_compare_commit(a, 4, zeros, q.data()));
  CHECK(snap(a, 4) == p);
  CHECK(shadow_compare_commit(a, 4, p.data(), zeros));
  CHECK(all_eq(snap(a, 4), 0));
}

void test_forced_collision_single_thread() {
  shadow_test_force_shard(5);
  uintptr_t base = fresh_region(3);
  CHECK(shadow_test_shard_of(base) == shadow_test_shard_of(base + kPageSize));
  uintptr_t a = base + kPageSize - 3;
  auto p = pattern(6, 1);
  commit(a, p);
  CHECK(snap(a, 6) == p);
  shadow_fill(a, 6, 0);
  CHECK(shadow_is_concrete(a, 6));
  // Mixed clear in one shard: present page and absent page share a shard.
  uintptr_t b = base + 2 * kPageSize - 2;
  commit(b - 2, pattern(2, 5));
  shadow_fill(b - 2, 6, 0);
  CHECK(shadow_is_concrete(b - 2, 6));
  CHECK(!shadow_page_exists(base + 2 * kPageSize));
  shadow_test_force_shard(-1);
}

void test_small_paths() {
  uintptr_t base = fresh_region(3);
  label_t out[64];
  size_t pages = shadow_page_count();
  // Absent page (cold and cached).
  CHECK(!shadow_load_small(base + 10, 8, out));
  CHECK(!shadow_load_small(base + 10, 8, out));
  shadow_clear_small(base + 10, 8);
  CHECK(shadow_page_count() == pages);
  // Absent first page, tainted second page: cross-page small load.
  commit(base + kPageSize, pattern(4, 70));
  CHECK(shadow_load_small(base + kPageSize - 4, 8, out));
  CHECK(out[0] == 0 && out[3] == 0 && out[4] == 70 && out[7] == 73);
  // Negative entry for page 0 must be invalidated by page 1's publication:
  // publish page 0 by another path and read it through the cached entry.
  CHECK(!shadow_load_small(base + 8, 4, out));        // caches page 0 absent
  commit(base + 8, pattern(4, 90));                   // publishes page 0
  CHECK(shadow_load_small(base + 8, 4, out) && out[0] == 90 && out[3] == 93);
  // Present page, cached: clear and reload.
  shadow_clear_small(base + 8, 4);
  CHECK(!shadow_load_small(base + 8, 4, out));
  CHECK(all_eq(snap(base + 8, 4), 0));
  // Cross-page clear starting on a present page reaching a present page.
  commit(base + kPageSize - 2, pattern(4, 5));
  shadow_clear_small(base + kPageSize - 2, 4);
  CHECK(all_eq(snap(base + kPageSize - 2, 4), 0));
  CHECK(shadow_test_lock_depth() == 0);
}

void run_deterministic_suite(const char *label) {
  fprintf(stderr, "  deterministic suite (%s)\n", label);
  test_round_trip();
  test_absent_first_page();
  test_reads_do_not_allocate();
  test_mixed_cross_page_commit();
  test_fill_multi_page();
  test_zero_size_and_wrap();
  test_move_against_reference();
  test_copy_from_absent();
  test_concrete_queries();
  test_compare_commit_basic();
  test_forced_collision_single_thread();
  test_small_paths();
}

// ---------------------------------------------------------------------------
// Concurrent stress tests
// ---------------------------------------------------------------------------

int g_threads = 8;
int g_iters = 2000;

void run_threads(int n, const std::function<void(int)> &fn) {
  std::vector<std::thread> ts;
  for (int i = 0; i < n; ++i) ts.emplace_back(fn, i);
  for (auto &t : ts) t.join();
}

void stress_first_touch() {
  const int kPagesToTouch = 64;
  uintptr_t base = fresh_region(kPagesToTouch);
  size_t before = shadow_page_count();
  Barrier bar(g_threads);
  run_threads(g_threads, [&](int t) {
    for (int pg = 0; pg < kPagesToTouch; ++pg) {
      bar.wait();
      // Disjoint offsets on the same fresh page, all racing to publish it.
      uintptr_t a = base + pg * kPageSize + t * 16;
      auto p = pattern(16, 1000 * (t + 1) + pg);
      shadow_commit(a, 16, p.data());
    }
  });
  CHECK(shadow_page_count() == before + kPagesToTouch);
  bool ok = true;
  for (int pg = 0; pg < kPagesToTouch; ++pg)
    for (int t = 0; t < g_threads; ++t)
      ok &= snap(base + pg * kPageSize + t * 16, 16) ==
            pattern(16, 1000 * (t + 1) + pg);
  CHECK(ok);
}

void stress_disjoint_pages() {
  const int kPer = 40;
  uintptr_t base = fresh_region(g_threads * kPer);
  run_threads(g_threads, [&](int t) {
    for (int i = 0; i < kPer; ++i) {
      uintptr_t a = base + (t * kPer + i) * kPageSize + 4090;  // cross-page
      auto p = pattern(12, t * 100000 + i * 10 + 1);
      shadow_commit(a, 12, p.data());
    }
  });
  bool ok = true;
  for (int t = 0; t < g_threads; ++t)
    for (int i = 0; i < kPer; ++i) {
      auto s = snap(base + (t * kPer + i) * kPageSize + 4090, 12);
      auto p = pattern(12, t * 100000 + i * 10 + 1);
      // Neighbouring writers overlap at page starts? No: each owns [4090,4102).
      ok &= s == p;
    }
  CHECK(ok);
}

// Snapshots must be all-A, all-B or the initial pattern, never mixed.
void stress_ab(uintptr_t a, size_t n, const char *what) {
  auto A = pattern(n, 10000);
  auto B = pattern(n, 20000);
  commit(a, A);
  std::atomic<bool> stop{false};
  std::atomic<long> bad{0}, reads{0};
  int writers = g_threads / 2 > 0 ? g_threads / 2 : 1;
  int readers = g_threads - writers > 0 ? g_threads - writers : 1;
  std::vector<std::thread> ts;
  for (int w = 0; w < writers; ++w)
    ts.emplace_back([&, w] {
      for (int i = 0; i < g_iters * 4; ++i)
        shadow_commit(a, n, ((i + w) & 1) ? A.data() : B.data());
    });
  for (int r = 0; r < readers; ++r)
    ts.emplace_back([&] {
      std::vector<label_t> s(n);
      bool small = false;
      while (!stop.load()) {
        small = !small;
        if (small && n <= kWindowBytes) {
          if (!shadow_load_small(a, n, s.data())) std::fill(s.begin(), s.end(), 0);
        } else {
          shadow_snapshot(a, n, s.data());
        }
        if (s != A && s != B) bad++;
        if (shadow_is_concrete(a, n)) bad++;
        reads++;
      }
    });
  for (int w = 0; w < writers; ++w) ts[w].join();
  stop = true;
  for (size_t i = writers; i < ts.size(); ++i) ts[i].join();
  fprintf(stderr, "    A/B %-28s reads=%ld bad=%ld\n", what, reads.load(),
          bad.load());
  CHECK(bad.load() == 0);
}

void stress_ab_all() {
  stress_ab(fresh_region(1) + 100, 8, "single page 8B");
  stress_ab(fresh_region(2) + kPageSize - 4, 8, "cross page 8B");
  stress_ab(fresh_region(2) + kPageSize - 32, 64, "cross page 64B");
  stress_ab(fresh_region(2) + 1000, kWindowBytes, "cross page window");
  shadow_test_force_shard(9);
  stress_ab(fresh_region(2) + kPageSize - 4, 8, "cross page forced collision");
  shadow_test_force_shard(-1);
}

// A cross-page reader races a writer that publishes the missing page.
void stress_cross_page_publication() {
  const int kPairs = 300;
  uintptr_t base = fresh_region(2 * kPairs);
  std::vector<uintptr_t> addrs;
  for (int i = 0; i < kPairs; ++i) {
    uintptr_t pg = base + 2 * i * kPageSize;
    // Page 0 present with X in its last 4 bytes; page 1 absent.
    commit(pg + kPageSize - 4, pattern(4, 500));
    addrs.push_back(pg + kPageSize - 4);
  }
  auto X0 = std::vector<label_t>{500, 501, 502, 503, 0, 0, 0, 0};
  auto Y = pattern(8, 900);
  std::atomic<int> next{0};
  std::atomic<long> bad{0};
  Barrier bar(g_threads);
  run_threads(g_threads, [&](int t) {
    for (int i = 0; i < kPairs; ++i) {
      bar.wait();
      uintptr_t a = addrs[i];
      if (t == 0) {
        shadow_commit(a, 8, Y.data());
      } else {
        std::vector<label_t> s(8);
        for (int k = 0; k < 20; ++k) {
          shadow_snapshot(a, 8, s.data());
          if (s != X0 && s != Y) bad++;
        }
      }
    }
  });
  (void)next;
  fprintf(stderr, "    cross-page publication bad=%ld retries=%llu\n",
          bad.load(), (unsigned long long)shadow_stats().read_retries);
  CHECK(bad.load() == 0);
}

// Clears racing publication of the missing page: clear is all-or-nothing.
void stress_mixed_clear() {
  const int kPairs = 300;
  uintptr_t base = fresh_region(2 * kPairs);
  auto X0 = std::vector<label_t>{500, 501, 502, 503, 0, 0, 0, 0};
  auto Y = pattern(8, 900);
  std::vector<label_t> Z(8, 0);
  std::atomic<long> bad{0};
  std::vector<uintptr_t> addrs;
  for (int i = 0; i < kPairs; ++i) {
    uintptr_t pg = base + 2 * i * kPageSize;
    commit(pg + kPageSize - 4, pattern(4, 500));
    addrs.push_back(pg + kPageSize - 4);
  }
  Barrier bar(g_threads < 3 ? 3 : g_threads);
  run_threads(g_threads < 3 ? 3 : g_threads, [&](int t) {
    for (int i = 0; i < kPairs; ++i) {
      bar.wait();
      uintptr_t a = addrs[i];
      if (t == 0) {
        if (i & 1) shadow_clear_small(a, 8); else shadow_fill(a, 8, 0);
      } else if (t == 1) {
        shadow_commit(a, 8, Y.data());
      } else {
        std::vector<label_t> s(8);
        for (int k = 0; k < 20; ++k) {
          shadow_snapshot(a, 8, s.data());
          if (s != X0 && s != Y && s != Z) bad++;
        }
      }
    }
  });
  long final_bad = 0;
  for (uintptr_t a : addrs) {
    auto s = snap(a, 8);
    if (s != Y && s != Z) final_bad++;
  }
  fprintf(stderr, "    mixed clear bad=%ld final_bad=%ld clear_retries=%llu\n",
          bad.load(), final_bad,
          (unsigned long long)shadow_stats().clear_retries);
  CHECK(bad.load() == 0 && final_bad == 0);
}

void stress_opposite_direction() {
  uintptr_t base = fresh_region(3);
  uintptr_t b1 = base + kPageSize - 4;      // pages 0|1
  uintptr_t b2 = base + 2 * kPageSize - 4;  // pages 1|2
  run_threads(g_threads, [&](int t) {
    auto p = pattern(8, 1 + t);
    std::vector<label_t> s(8);
    for (int i = 0; i < g_iters * 2; ++i) {
      uintptr_t a = ((i + t) & 1) ? b1 : b2;
      shadow_commit(a, 8, p.data());
      shadow_fill(a == b1 ? b2 : b1, 8, (label_t)(t & 1));
      shadow_snapshot(a, 8, s.data());
    }
  });
  CHECK(true);  // completing without deadlock is the observation
}

// No lost updates through compare_commit.
void stress_compare_commit() {
  uintptr_t a = fresh_region(2) + kPageSize - 2;
  std::atomic<long> successes{0};
  run_threads(g_threads, [&](int) {
    label_t old[4], nw[4];
    for (int i = 0; i < g_iters; ++i) {
      for (unsigned attempt = 0;; ++attempt) {
        shadow_snapshot(a, 4, old);
        for (int k = 0; k < 4; ++k) nw[k] = old[k] + 1;
        if (shadow_compare_commit(a, 4, old, nw)) break;
        if (attempt > 8) std::this_thread::yield();
      }
      successes++;
    }
  });
  auto s = snap(a, 4);
  fprintf(stderr, "    compare_commit successes=%ld final=%u\n",
          successes.load(), s[0]);
  CHECK(all_eq(s, (label_t)successes.load()));
}

// A label always present somewhere in a 3-window region; a large concreteness
// query must never return true and large snapshots must always contain it.
void stress_large_query() {
  const size_t n = 3 * kWindowBytes + 100;
  uintptr_t base = fresh_region(5);
  label_t one = 1, zero = 0;
  size_t pos = 10;
  shadow_commit(base + pos, 1, &one);
  std::atomic<bool> stop{false};
  std::atomic<long> bad{0}, queries{0};
  std::thread mover([&] {
    std::mt19937 rng(7);
    for (int i = 0; i < g_iters * 4; ++i) {
      // Alternate between the first and last window to defeat naive scans.
      size_t next = (i & 1) ? (n - 1 - rng() % 50) : rng() % 50;
      if (next == pos) continue;
      shadow_commit(base + next, 1, &one);  // set new first ...
      shadow_commit(base + pos, 1, &zero);  // ... then clear old
      pos = next;
    }
    stop = true;
  });
  int nq = g_threads - 1 > 0 ? g_threads - 1 : 1;
  run_threads(nq, [&](int t) {
    std::vector<label_t> s(n);
    while (!stop.load()) {
      if (t & 1) {
        if (shadow_is_concrete(base, n)) bad++;
      } else {
        shadow_snapshot(base, n, s.data());
        int count = 0;
        for (label_t l : s) count += l != 0;
        if (count < 1 || count > 2) bad++;
      }
      queries++;
    }
  });
  mover.join();
  fprintf(stderr, "    large query queries=%ld bad=%ld large_retries=%llu\n",
          queries.load(), bad.load(),
          (unsigned long long)shadow_stats().large_retries);
  CHECK(bad.load() == 0);
}

// Readers of missing pages race many publishers across a big region.
void stress_missing_page_readers() {
  const int kPages = 512;
  uintptr_t base = fresh_region(kPages);
  std::atomic<long> bad{0};
  run_threads(g_threads, [&](int t) {
    std::mt19937 rng(t + 1);
    std::vector<label_t> s(8);
    for (int i = 0; i < g_iters * 2; ++i) {
      uintptr_t pg = base + (rng() % kPages) * kPageSize;
      uintptr_t a = pg + kPageSize - 4;
      if (t % 4 == 0) {
        auto p = pattern(8, 7000);  // every writer writes the same pattern
        shadow_commit(a, 8, p.data());
      } else {
        if (i & 1) {
          if (!shadow_load_small(a, 8, s.data())) std::fill(s.begin(), s.end(), 0);
        } else {
          shadow_snapshot(a, 8, s.data());
        }
        bool zero = all_eq(s, 0);
        bool full = s == pattern(8, 7000);
        if (!zero && !full) bad++;
      }
    }
  });
  fprintf(stderr, "    missing-page readers bad=%ld\n", bad.load());
  CHECK(bad.load() == 0);
}

// Bulk fills/copies/moves running concurrently with scalar traffic.
void stress_bulk_mix() {
  const size_t kPages = 8;
  uintptr_t base = fresh_region(2 * kPages);
  run_threads(g_threads, [&](int t) {
    std::mt19937 rng(100 + t);
    std::vector<label_t> s(64);
    for (int i = 0; i < g_iters / 4; ++i) {
      size_t off = rng() % (kPages * kPageSize);
      size_t n = 1 + rng() % (2 * kPageSize);
      switch ((rng() + t) % 5) {
        case 0: shadow_fill(base + off, n, (label_t)(1 + rng() % 9)); break;
        case 1: shadow_fill(base + off, n, 0); break;
        case 2: shadow_copy(base + kPages * kPageSize + off % 4096, base + off, n); break;
        case 3: shadow_move(base + off, base + (rng() % (kPages * kPageSize)), n); break;
        case 4: shadow_snapshot(base + off, 64, s.data()); break;
      }
      CHECK(shadow_test_lock_depth() == 0);
    }
  });
  CHECK(true);
}

void test_fork_quiescent() {
  uintptr_t a = fresh_region(2) + kPageSize - 4;
  commit(a, pattern(8, 300));
  shadow_fork_prepare();
  pid_t pid = fork();
  if (pid == 0) {
    shadow_fork_child();
    int rc = 0;
    if (snap(a, 8) != pattern(8, 300)) rc = 1;
    uintptr_t b = fresh_region(2) + kPageSize - 4;
    commit(b, pattern(8, 400));
    if (snap(b, 8) != pattern(8, 400)) rc = 2;
    // Threads work in the child too.
    std::thread th([&] { commit(b, pattern(8, 401)); });
    th.join();
    if (snap(b, 8) != pattern(8, 401)) rc = 3;
    _exit(rc + (g_failures ? 10 : 0));
  }
  shadow_fork_parent();
  int status = 0;
  waitpid(pid, &status, 0);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  commit(a, pattern(8, 301));
  CHECK(snap(a, 8) == pattern(8, 301));
}

void test_fork_with_threads() {
  // Background writers keep running while the parent forks.
  uintptr_t base = fresh_region(64);
  std::atomic<bool> stop{false};
  std::vector<std::thread> ts;
  for (int t = 0; t < 4; ++t)
    ts.emplace_back([&, t] {
      std::mt19937 rng(t);
      auto p = pattern(8, 1);
      while (!stop.load())
        shadow_commit(base + (rng() % 64) * kPageSize + 4092, 8, p.data());
    });
  for (int k = 0; k < 20; ++k) {
    shadow_fork_prepare();
    pid_t pid = fork();
    if (pid == 0) {
      shadow_fork_child();
      uintptr_t b = base + (k % 64) * kPageSize + 100;
      label_t l = 9;
      shadow_commit(b, 1, &l);
      label_t out = 0;
      shadow_snapshot(b, 1, &out);
      _exit(out == 9 ? 0 : 1);
    }
    shadow_fork_parent();
    int status = 0;
    waitpid(pid, &status, 0);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
  stop = true;
  for (auto &t : ts) t.join();
}

// ---------------------------------------------------------------------------
// Microbenchmarks
// ---------------------------------------------------------------------------

double now_s() {
  return std::chrono::duration<double>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

void bench() {
  const int N = 2000000;
  label_t buf[8];
  uintptr_t absent = fresh_region(1024);
  uintptr_t present = fresh_region(64);
  label_t one = 1;
  for (int i = 0; i < 64; ++i) shadow_commit(present + i * kPageSize, 1, &one);
  auto run = [&](const char *name, const std::function<void(int)> &fn) {
    double t0 = now_s();
    for (int i = 0; i < N; ++i) fn(i);
    double dt = now_s() - t0;
    printf("  %-44s %7.1f ns/op\n", name, dt * 1e9 / N);
  };
  for (int cache = 1; cache >= 0; --cache) {
    shadow_test_set_cache_enabled(cache != 0);
    printf(" cache %s:\n", cache ? "on" : "off");
    run("snapshot 8B absent page (same page)",
        [&](int) { shadow_snapshot(absent + 64, 8, buf); });
    run("snapshot 8B absent pages (16 rotating)",
        [&](int i) { shadow_snapshot(absent + (i & 15) * kPageSize, 8, buf); });
    run("snapshot 8B absent pages (1024 rotating)",
        [&](int i) { shadow_snapshot(absent + (i & 1023) * kPageSize, 8, buf); });
    run("clear 8B absent page",
        [&](int) { shadow_fill(absent + 64, 8, 0); });
    run("load_small 8B absent page (same page)",
        [&](int) { (void)shadow_load_small(absent + 64, 8, buf); });
    run("load_small 8B absent pages (16 rotating)",
        [&](int i) { (void)shadow_load_small(absent + (i & 15) * kPageSize, 8, buf); });
    run("clear_small 8B absent page",
        [&](int) { shadow_clear_small(absent + 64, 8); });
    run("load_small 8B present page",
        [&](int) { (void)shadow_load_small(present + 64, 8, buf); });
    run("clear_small 8B present page (already clear)",
        [&](int) { shadow_clear_small(present + 64, 8); });
    run("snapshot 8B present page",
        [&](int) { shadow_snapshot(present + 64, 8, buf); });
    run("clear 8B present page (already clear)",
        [&](int) { shadow_fill(present + 64, 8, 0); });
    run("commit 8B present page",
        [&](int i) { label_t l[8] = {(label_t)i, 1, 2, 3, 4, 5, 6, 7};
                     shadow_commit(present + 128, 8, l); });
    run("concrete 1024B present page",
        [&](int) { (void)shadow_is_concrete(present + 1024, 1024); });
  }
  shadow_test_set_cache_enabled(true);
  for (int threads : {1, 2, 4, 8}) {
    uintptr_t region = fresh_region(threads * 4);
    for (int t = 0; t < threads; ++t)
      shadow_commit(region + t * 4 * kPageSize, 1, &one);
    double t0 = now_s();
    run_threads(threads, [&](int t) {
      label_t b[8];
      for (int i = 0; i < N / 2; ++i) {
        shadow_snapshot(region + t * 4 * kPageSize + 8, 8, b);
        b[0] = i;
        shadow_commit(region + t * 4 * kPageSize + 8, 8, b);
      }
    });
    double dt = now_s() - t0;
    printf("  disjoint pages, %d threads: %.1f Mops/s total\n", threads,
           threads * (double)N / dt / 1e6);
  }
  for (int threads : {1, 2, 4, 8}) {
    uintptr_t region = fresh_region(1);
    shadow_commit(region, 1, &one);
    double t0 = now_s();
    run_threads(threads, [&](int t) {
      label_t b[8];
      for (int i = 0; i < N / 2; ++i) {
        shadow_snapshot(region + 8 * t, 8, b);
        shadow_commit(region + 8 * t, 8, b);
      }
    });
    double dt = now_s() - t0;
    printf("  shared page, %d threads: %.1f Mops/s total\n", threads,
           threads * (double)N / dt / 1e6);
  }
}

}  // namespace

int main(int argc, char **argv) {
  bool do_bench = false, do_fork_threads = true;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--bench") do_bench = true;
    else if (a == "--no-fork-threads") do_fork_threads = false;
    else if (a.rfind("--threads=", 0) == 0) g_threads = atoi(a.c_str() + 10);
    else if (a.rfind("--iters=", 0) == 0) g_iters = atoi(a.c_str() + 8);
  }
  shadow_init();
  if (do_bench) {
    bench();
    return 0;
  }
  CHECK(!shadow_any());
  fprintf(stderr, "shadow_memory_test: threads=%d iters=%d\n", g_threads,
          g_iters);
  run_deterministic_suite("cache on");
  CHECK(shadow_any());
  shadow_test_set_cache_enabled(false);
  run_deterministic_suite("cache off");
  shadow_test_set_cache_enabled(true);

  for (int cache = 1; cache >= 0; --cache) {
    shadow_test_set_cache_enabled(cache != 0);
    fprintf(stderr, "  stress (cache %s)\n", cache ? "on" : "off");
    stress_first_touch();
    stress_disjoint_pages();
    stress_ab_all();
    stress_cross_page_publication();
    stress_mixed_clear();
    stress_opposite_direction();
    stress_compare_commit();
    stress_large_query();
    stress_missing_page_readers();
    stress_bulk_mix();
  }
  shadow_test_set_cache_enabled(true);
  fprintf(stderr, "  fork tests\n");
  test_fork_quiescent();
  if (do_fork_threads) test_fork_with_threads();

  ShadowStats st = shadow_stats();
  fprintf(stderr,
          "stats: published=%llu races_lost=%llu read_retries=%llu "
          "large_retries=%llu clear_retries=%llu pages=%zu\n",
          (unsigned long long)st.pages_published,
          (unsigned long long)st.publish_races_lost,
          (unsigned long long)st.read_retries,
          (unsigned long long)st.large_retries,
          (unsigned long long)st.clear_retries, shadow_page_count());
  fprintf(stderr, "%s: %d checks, %d failures\n",
          g_failures ? "FAIL" : "PASS", g_checks.load(), g_failures.load());
  return g_failures ? 1 : 0;
}
