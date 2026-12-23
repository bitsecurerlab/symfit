# SymFit Shadow Memory Concurrency Design

Status: implemented on `hengyin/shadow-memory-concurrency` (Phases 1 to 4 of
Section 13); results are in Section 14.5. Source baseline: `52cd8fcd16`
(`main`). The
previous revision of this document described `f7794ed915`; Section 1.1 lists
what changed in between.

SymFit needs concurrent access to byte shadow memory without holding a lock
while building symbolic expressions. This design separates shadow storage from
expression construction. Loads copy labels into private buffers. Stores
prepare labels in private buffers. Short spinlock critical sections move those
labels to or from shared storage.

The page directory is split into shards, each with its own directory mutex,
because inserting into a hash map can allocate. A separate set of sharded
spinlocks protects label contents. Pages are never freed, so page pointers stay
valid, and a small thread-local lookup cache lets hot pages skip the directory.
A global publication generation lets that cache also remember missing pages
safely. This keeps work on different shards in parallel and keeps allocation,
expression building and telemetry out of spinlocks.

This design makes shadow storage safe. It does not make a concrete guest memory
access and its separately generated shadow access one atomic operation. It
also does not show that the rest of SymFit supports MTTCG; see Section 3.5.

## 1 Goals and scope

The implementation must:

- Prevent concurrent page-directory corruption and duplicate page publication.
- Prevent C++ data races on shadow labels, including concrete writes that clear
  labels and probes that decide whether a region is concrete.
- Give coherent snapshots and commits for ordinary scalar shadow accesses,
  including accesses that cross host shadow-page boundaries.
- Keep symbolic expression construction, allocation, callbacks and logging
  outside the label spinlocks.
- Keep the existing label expression semantics and public SymFit runtime APIs
  wherever those APIs can be made safe.
- Support both system-mode and user-mode callers of the shared runtime.
- Keep mostly concrete workloads close to their current speed. The fast paths
  added by `42fcfc2437` (Section 1.1) are part of the performance baseline.
- Provide a storage component that can be tested apart from QEMU and from the
  runtime's fixed-address mappings.

The first implementation does not add lock-free page reclamation,
reader-writer spinlocks, seqlock reads of non-atomic labels, or a new symbolic
memory model. Device DMA tracking, guest memory ordering, guest atomic
instructions, and concrete/shadow pairing need separate integration work.

The linear "native shadow" mode used by compiler-instrumented programs
(`g_native_shadow`, which `__dfsan_native_shadow` turns on) is out of scope. Its
labels live in a fixed linear mapping and it keeps its current single-threaded
behavior. Every new code path checks `g_native_shadow` first and falls back to
the existing linear code.

### 1.1 Changes since `f7794ed915`

Two commits on `main` changed the shadow path and the shared emulator state
that this design depends on.

`42fcfc2437` ("Removed performance bottlenecks"):

- `g_shadow_pages` became `std::unordered_map<uintptr_t, dfsan_label *>`
  instead of a `std::map`, so a lookup is O(1) on average. It is still one
  global map with no lock.
- `shadow_for` gained a one-entry thread-local memo (`t_memo_page`,
  `t_memo_base`, `t_memo_gen`) placed in front of the map. The memo stores
  negative results (missing pages) as well as positive ones. It is tagged with
  a global `g_shadow_gen` that `getOrCreateShadow` increments with a relaxed
  atomic add after it inserts into the map. Readers load `g_shadow_gen` with a
  relaxed load.
- `g_shadow_any` (a `static volatile int`) is set to 1 when the first shadow
  page is created, and in native-shadow mode. `dfsan_shadow_exists()` returns
  it.
- A translate-time gate, `symsan_shadow_gate` (`accel/tcg/tcg-runtime-symsan.c`,
  declared in `tcg/tcg.h`), stops `tcg/tcg-op.c` from emitting the
  concrete-mode `symsan_check_load_guest` and `symsan_check_store_guest` probes
  while no shadow exists. `symsan_refresh_shadow_gate()` opens the gate when
  `dfsan_shadow_exists()` becomes true. It uses `atomic_read` and `atomic_set`,
  then calls `tb_flush()`. The gate is refreshed when a vCPU leaves symbolic
  mode (`symsan_check_state*`) and after IA-RPC taint introduction. The gate
  never closes again.
- The x86 SSE helpers in `target/i386/ops_sse.h` skip shadow work when
  `dfsan_shadow_exists()` is false.

`d79c220124` ("Added Hackathon fixes to branch"):

- In system mode, `second_ccache_flag` is now `__thread`. `cpu_exec()` loads
  it from the new `CPUState::symfit_symbolic_mode` on entry and saves it back
  on exit, so symbolic or concrete cache selection follows the vCPU across
  scheduling and `EXCP_SWITCH`. User mode still uses one process-global
  `int second_ccache_flag`.
- The symbolic-load metadata ring (`sym_load_metadata`, head and count) in
  `tcg-runtime-symsan.c` is now protected by `G_LOCK(sym_load_metadata)` in
  record, reset and both find functions.

What these changes mean for this design:

- The `unordered_map` and the negative-caching memo show that missing-page
  lookups dominate mostly concrete runs. Any locking scheme must keep a missing
  page lookup lock-free in the common case. Section 5.2 keeps negative caching,
  but with explicit validation rules.
- Neither the map nor the memo is thread-safe today. A relaxed `g_shadow_gen`
  with an unlocked map has the same race as before. The memo does not add a
  new kind of race. It also does not fix the existing one.
- `g_shadow_any` and `symsan_shadow_gate` are now part of the publication
  protocol. Section 5.4 sets out their ordering, and Section 3.5 records the
  MTTCG consequences.
- The two hackathon changes fix two of the shared-state items listed as
  follow-up work in the earlier revision (system-mode `second_ccache_flag` and
  symbolic-load metadata). The user-mode flag remains shared (Section 15).

## 2 Current behavior and problems

Locations are given by symbol so the references survive edits.

| Location | Current behavior (`52cd8fcd16`) | Required change |
| --- | --- | --- |
| [dfsan.cpp](../symsan/runtime/dfsan/dfsan.cpp), `g_shadow_pages`, `shadow_for`, `getOrCreateShadow` | One unsynchronized `std::unordered_map`; a one-entry TLS memo validated by a relaxed `g_shadow_gen`; raw label pointers escape | Encapsulate directory access, publication and caching in `shadow_memory.{h,cpp}` |
| Same file, `g_shadow_any`, `dfsan_shadow_exists` | `volatile int`, set after an unlocked map insert | Atomic flag set only after the first page is published (Section 5.4) |
| Same file, `__taint_union_load` | Reads live labels while looking up metadata and building unions; allocates a second page on a cross-page *load* | Build from a private label snapshot; reads never allocate |
| Same file, `__taint_union_store` | Mixes writes with `Extract` expression creation | Prepare labels, then commit |
| Same file, `dfsan_store_label` | Returns early when the first page is absent and the label is zero, so it can miss a tainted second page | Clear the whole range |
| Same file, `__dfsan_set_label`, `dfsan_add_label` | Direct pointer iteration and updates that assume adjacent shadow pages are adjacent in memory; `dfsan_add_label` dereferences a null page | Range fill and conditional commit APIs |
| Same file, `dfsan_get_label`, `dfsan_region_is_concrete`, `dfsan_concrete_page` | Unsynchronized queries; `dfsan_get_label` dereferences null for a missing page | Use the storage APIs |
| [dfsan_custom.cpp](../symsan/runtime/dfsan/dfsan_custom.cpp) | Copy, move, string and allocation wrappers directly copy or clear shadow pointers; `memmove` uses an unbounded VLA | Replace direct accesses with storage operations |
| [dfsan_interceptors.cpp](../symsan/runtime/dfsan/dfsan_interceptors.cpp), `ReleaseShadowMemoryPagesToOS` | Assumes a contiguous shadow range; has no callers | Remove |
| [tcg-runtime-symsan.c](../accel/tcg/tcg-runtime-symsan.c), `symsan_refresh_shadow_gate` | Plain `int` gate written with `atomic_set`, read without atomics at translate time in `tcg-op.c`; opened lazily | Single-winner open, atomic reads, eager opening (Section 5.4) |
| [usertlb.c](../accel/tcg/usertlb.c) | Uses concreteness queries for fast paths | Keep the query semantics; cached conclusions are follow-up work |
| [ia-rpc-softmmu.c](../ia-rpc-softmmu.c) and [linux-user/ia-rpc.c](../linux-user/ia-rpc.c) | Inspect or update labels through runtime calls, then refresh the gate | Keep; the existing pause requirements are unchanged |

### 2.1 Page-boundary defects

These defects must be fixed while extracting storage operations. Each fix needs
a regression test.

1. The union helpers compute the second page's address as `addr + n` instead of
   the next page boundary. When `addr + n` is exactly on a boundary this
   happens to work. Otherwise it can find the wrong page or no page.
2. The `Extract` fast path in `__taint_union_load` tests `ls[i]` even when byte
   `i` belongs to the second page. Its `info` correctly uses `next_ls`.
3. A cross-page load calls `getOrCreateShadow(next, -1)`, which allocates a
   shadow page as a side effect of a read.
4. `dfsan_store_label(0, ...)` returns early when the first page is absent, so
   a tainted second page is never cleared.
5. `__dfsan_set_label` and `dfsan_add_label` walk one pointer across the page
   end, assuming adjacent application pages have adjacent shadow arrays.
6. A load whose first page is absent returns zero without looking at a symbolic
   second page.

The refactor uses one general range iterator that does not make any of these
assumptions. Unrelated expression semantics stay unchanged.

## 3 Consistency contract

### 3.1 Address identity

Key shadow pages by host application address, as the current runtime does.
Guest virtual addresses and vCPU identifiers are not part of the key: two
guest aliases of the same host RAM share the same shadow bytes.

Keep the runtime shadow page size at `kPageSize`, currently 4096 application
bytes. This is separate from a target's guest page size. A page holds 4096
32-bit labels, which is 16 KiB of label storage.

### 3.2 Scalar operations

Set `kShadowAtomicBytes` to 64 application bytes. This is a storage policy,
not a promise that every expression builder supports 512-bit expressions.
Existing scalar guest helpers normally ask for at most 8 bytes, and SSE paths
for 16. In practice every operation up to the window size (Section 3.3) gets
the same guarantee. The 64-byte value is the minimum that callers may rely on.

For an operation at or below this limit:

- A snapshot sees one consistent set of byte labels.
- A commit publishes the whole prepared set to cooperating readers at once.
- Both guarantees hold across page boundaries and shard collisions.
- A zero-size operation does nothing and never computes `addr + size - 1`.
- Missing pages read as zero, and reads never allocate.
- Clearing missing pages does not allocate storage, but the clear still covers
  the whole requested range.

Each snapshot or commit has a point during its locked copy, or its validated
absence check, at which it can be treated as having happened. Expression
construction happens after a load's snapshot and before a store's commit. The
order in which expression construction finishes does not decide
shadow-memory ordering.

### 3.3 Larger operations

The maximum copy window starts at `kShadowWindowBytes = 4096` application
bytes. A window touches at most two shadow pages, and therefore at most two
directory shards and two data shards. It copies up to 16 KiB of labels. This
is a starting point to benchmark, not a proven optimal spinlock duration.

Bulk fills and copies commit one window at a time. They do not promise
atomicity over an arbitrary-sized region. Ordinary `memcpy`, `memmove` and
allocation clears do not need that promise. All windows still use the same
locks as scalar operations.

When an API needs a coherent read of a larger range, use shard-version
validation across bounded snapshots as described in Section 9. Do not return a
result built from unvalidated windows. A large store may be seen between its
windows. That is an allowed intermediate state of a bulk operation.

### 3.4 Concrete values remain separate

This sequence is still possible after the storage change:

```text
vCPU A: load concrete value X
vCPU B: store concrete value Y and commit label LY
vCPU A: snapshot label LY
```

The label snapshot is internally consistent, but it may not describe X.
Likewise, two concrete stores and their shadow commits can happen in different
orders. Do not claim complete MTTCG symbolic correctness because of this
change. Keeping values and labels paired needs coordination around both
operations, including fault exits, atomic guest operations and other RAM
writers.

### 3.5 MTTCG and the interim mitigation

On an x86_64 host, QEMU 4.1 turns on MTTCG by default for the x86_64 system
target with `-smp` greater than 1. `default_mttcg_enabled()` returns true
because the target sets `TARGET_SUPPORTS_MTTCG` and its memory order is
compatible with the host. AArch64 system mode behaves the same on an x86_64
host. In that configuration each vCPU has its own host thread, and all of the
following run truly in parallel:

- Shadow-memory reads and writes from TCG helpers (Section 2).
- Expression construction in `__taint_union` (Section 11.1).
- Opening the gate and flushing translation blocks (Section 5.4).
- Any remaining shared SymFit state (Section 15).

Until this design is implemented and Section 14.3 has validated it, multi-vCPU
symbolic runs should use `-accel tcg,thread=single` (round-robin TCG on one
host thread). That keeps one vCPU's shadow and expression work from running at
the same time as another's. It does not order concrete and shadow accesses
better than Section 3.4 describes, and it does not close the lazy-gate gap that
Section 5.4 fixes. Single-vCPU runs are unaffected.

User-mode SymFit runs each guest thread on its own host thread regardless of
this option. Multi-threaded guests in user mode always use the storage
concurrently, and they still share the process-global `second_ccache_flag`.

## 4 Storage layout

A private storage component,
[shadow_memory.h](../symsan/runtime/dfsan/shadow_memory.h) and
`shadow_memory.cpp`, owns all mutable sparse shadow labels. It depends only on
the C++ standard library headers already used by the runtime and on compiler
`__atomic` builtins. That lets the same source build inside the runtime and in
a standalone ThreadSanitizer test (Section 14.1).

```cpp
constexpr size_t kShadowShardCount = 256;   // power of two

struct ShadowPage {
    dfsan_label labels[kPageSize];
};

struct alignas(64) DirectoryShard {
    ShadowMutex mutex;                                   // yields when contended
    std::unordered_map<uintptr_t, ShadowPage *> pages;   // page base -> page
};

struct alignas(64) DataShard {
    ShadowSpinLock lock;
    uint64_t version;    // Changed only under lock (Section 9).
};

// Global publication state.
static uint64_t g_shadow_gen;   // __atomic; incremented on every publication
static int      g_shadow_any;   // __atomic; 0 -> 1 once, never reset
```

Directory shards and data shards live in separate arrays, each entry aligned
to 64 bytes. A static assertion checks the alignment.

One deterministic hash of the host page number picks both the directory shard
and the data shard. It multiplies by a 64-bit odd constant and takes the high
bits, so allocations at regular spacing are unlikely to collide. The hash is
internal and fixed for the life of the process. Tests force collisions through
a test hook instead of relying on a workload's spread.

The 256-shard count is a first tuning choice, not a performance claim.
Benchmark 64, 256 and 1024 with the same algorithm.

### 4.1 Why two kinds of lock

Allocating a candidate shadow page before locking does not remove allocation
from `unordered_map::insert`: the map still allocates a node and may rehash.
Therefore:

- Directory lookup and insertion use `ShadowMutex`. Map insertion may allocate
  while it is held. It spins briefly and then yields with `sched_yield()`, so a
  thread preempted inside the allocator does not burn other cores.
- Label copies use `ShadowSpinLock`, which spins with a CPU pause.
- A data spinlock never encloses map insertion or any allocator call.

Both locks are written with `__atomic` acquire/release builtins, so the
standalone TSan build checks the same lock code the runtime uses. The
sanitizer's `BlockingMutex` and `StaticSpinMutex` were considered. They would
work in the runtime, but they cannot build in the standalone test without
sanitizer_common.

### 4.2 Page publication and lifetime

Allocate and zero a candidate `ShadowPage` outside every storage lock. Then:

1. Take the page's directory mutex and look again.
2. If the page is still missing, insert it.
3. Atomically increment `g_shadow_gen` (sequentially consistent) while still
   holding the directory mutex.
4. Release the mutex.
5. Free an unused candidate only after releasing the mutex.

The first successful publisher then changes `g_shadow_any` from 0 to 1 (Section
5.4). Allocation failure is fatal, following the runtime's allocation policy.
A nonzero label write is never silently dropped.

The map and page allocators must be uninstrumented and must not reenter shadow
APIs. In the runtime build they are libc `malloc`, `calloc` and `free`, through
the static libc++ that is already linked.

Published pages are never freed, replaced or erased during normal execution.
This follows the existing grow-only directory and makes cached pointers safe.
An unmap or reused allocation clears labels but does not retire the page.
Guest-memory lifecycle tracking is still needed to avoid stale taint after an
address is reused.

Publishing a zero page changes directory membership but not the logical byte
labels. The page's first nonzero commit takes the data lock like every other
write. Only unpublished candidates can be initialized without that lock.

## 5 Lock ordering and lookup rules

### 5.1 Global lock order

For every operation that holds more than one lock:

1. Take the required directory mutexes in ascending shard index.
2. Take the required data spinlocks in ascending shard index.
3. Release the data spinlocks in reverse order.
4. Release the directory mutexes in reverse order.

Remove duplicate indices before locking. Two pages that hash to the same shard
take that shard only once. A window touches at most two pages, so a two-entry
sorted array is enough for both lock sets. Build these sets outside locks.

Code holding a data spinlock must not take a directory mutex, create a page,
call a public shadow API, allocate, or emit telemetry. Private locked helpers
prevent accidental recursive locking. The locks are deliberately
non-recursive.

A directory holder may wait for a data spinlock. A data holder never waits for
a directory mutex, so this order cannot create a directory/data cycle. No
external callback or QEMU mutex is taken while either kind of storage lock is
held. The storage locks are leaves with respect to QEMU's BQL, `tb_lock`,
`mmap_lock`, `G_LOCK(sym_load_metadata)` and the user-mode fork locks.

### 5.2 Lookup cache: positive entries and validated negative entries

Each thread has a small fixed-size cache, initially 16 direct-mapped entries,
keyed by host page base. An entry holds `{page_base, ShadowPage *page,
uint64_t gen}`.

- A positive entry (`page != nullptr`) is valid forever, because published
  pages never move or disappear. It is filled only from a directory lookup
  made under the shard mutex, or by the thread that published the page.
- A negative entry (`page == nullptr`) records that the page was missing when
  the generation was `gen`. It is valid only while `g_shadow_gen == gen`.

The earlier rule, "never cache absence", was about absence cached without
validation. It is replaced by the following rule, which makes the negative
memo from `42fcfc2437` sound:

1. A reader loads `g_shadow_gen` (sequentially consistent) once, before it
   resolves any page, and calls that value `g`.
2. A cached negative entry may be used only if its `gen == g`. A directory
   lookup that finds nothing records the entry with generation `g`. Because it
   was loaded before the lookup, `g` is never newer than the lookup.
3. A publisher increments `g_shadow_gen` before it releases the directory mutex.
   Every nonzero commit to the new page, including the publisher's own, happens
   after that increment.

Under these rules, a negative entry that matches `g` proves the page had no
nonzero labels when `g` was loaded. Missing pages read as zero, so a
single-page read that resolves to "missing" returns zeros without taking any
lock. That lock-free missing-page path is what keeps mostly concrete
workloads fast.

The cache holds page pointers and absence claims tagged with a generation. It
never holds label contents or a claim that a page is concrete. Cache entries
never replace data locks: reading or writing labels in a cached positive page
still takes that page's data spinlock.

Increasing `g_shadow_gen` invalidates every negative entry in every thread.
After warm-up, publications are rare compared with accesses, so the extra
directory lookups are cheap. Workloads that keep tainting new pages pay one
locked lookup per page per thread after each publication. Section 14.4
measures this.

A build-time switch turns the cache off, for both positive and negative
entries, so tests can compare the cached and uncached paths. Both paths must
have identical semantics.

### 5.3 Missing pages in multi-page operations

A single-page operation needs only Section 5.2. A window that spans two pages
(P1, P2) needs more care when exactly one page is missing.

**Reads (snapshot, concreteness probe, compare).** Use generation validation:

1. Load `g = g_shadow_gen` and resolve both pages (cache or directory).
2. If both pages are present, release every directory mutex (pointers are
   stable), take the data spinlocks and copy.
3. If both pages are missing, return zeros. Both absence claims are validated
   against the same `g`, so no page was published in between.
4. If one page is missing, copy the present page under its data spinlock and
   supply zeros for the missing one. Then load `g_shadow_gen` again. If it
   still equals `g`, return the result. Otherwise retry from step 1.

Step 4 is correct because of the rule in Section 5.2. Suppose a write to the
missing page happened before the copy of the present page; this includes a
cross-page commit that wrote both pages. The publisher's generation increment
then happens before the second load, through the data-lock release and acquire
or through the directory mutex. Coherence makes the second load see a newer
value, so the read retries. Otherwise the combined result existed at the
instant of the copy. Retries happen only while pages are being published,
which is rare.

**Writes whose prepared labels are not all zero.** Make sure every page in the
window exists before taking data locks, even a page that receives only zeros.
The commit then takes only the data spinlocks of both pages. This may allocate
one extra zero page for a cross-page store that has a zero part. That case is
rare and cheap, and it keeps the commit to a single protocol.

**All-zero writes (clears) and conditional commits.**

- If every page is missing, the clear is complete without locks. This is
  validated with the same single-`g` rule as reads.
- If every page is present, the clear runs under the data spinlocks.
- If only some pages are present, the slow path holds the missing pages'
  directory mutexes for the whole operation:
  1. Take the directory mutexes of the missing pages in ascending order.
  2. Check that those pages are still missing. If one has appeared, release
     everything and retry.
  3. Take the present pages' data spinlocks, clear, and release in reverse
     order.

  No page can be published while its directory mutex is held, so the clear is
  atomic with respect to the missing part. Writes cannot retry after the fact,
  which is why this path holds the mutex instead of validating the generation.

**Never** resolve that a page is missing, drop all protection, and then commit
the other page. That can expose a cross-page combination that never existed.

### 5.4 `g_shadow_any`, `symsan_shadow_gate` and MTTCG ordering

`g_shadow_any` becomes an `__atomic` int. The publisher that wins a
compare-and-swap from 0 to 1 sets it, after the page has been inserted and
`g_shadow_gen` incremented. Native-shadow initialization still sets it during
`dfsan_init`. `dfsan_shadow_exists()` loads it with acquire ordering. A
caller that sees 1 is therefore guaranteed to find the first page through the
directory. The flag never returns to 0, so callers may cache a true result but
never a false one.

The translate-time gate is a second, emulator-level cache of that flag. It is
correct only if no translation block that omits the concrete-mode probes can
run after taint becomes reachable by its loads and stores. This design
requires the following:

1. **Single winner.** `symsan_refresh_shadow_gate()` reads the gate with
   `atomic_read`. If the gate is closed and `dfsan_shadow_exists()` is true, it
   opens the gate with `atomic_cmpxchg(&gate, 0, 1)`. Only the caller that wins
   calls `tb_flush()`. This avoids redundant flushes when several vCPUs race to
   open the gate.
2. **Gate before flush.** The gate store comes before the flush request. Under
   MTTCG, `tb_flush()` is `async_safe_run_on_cpu` work that runs only after
   every vCPU has left its execution loop. Any block translated while the gate
   still read 0 already exists when the flush runs, so the flush discards it.
   This includes a block translated by another vCPU at the same moment. Blocks
   translated after the flush see the gate open.
3. **Atomic translate-time reads.** The six gate reads in `tcg-op.c` use
   `atomic_read(&symsan_shadow_gate)`. The emitted code is the same. Under
   C11 this is required to avoid a data race.
4. **Eager opening.** The existing lazy refresh points are leaving symbolic
   mode and IA-RPC. They leave a window: while vCPU A is in symbolic mode and
   has written taint, vCPU B keeps running concrete blocks without probes. B's
   loads miss the taint and B's concrete stores fail to clear it. This happens
   under MTTCG and under round-robin `-smp` greater than 1 alike. The fix has
   two parts:
   - The runtime calls a weak hook, `__dfsan_shadow_first_page_hook()`, once,
     from the thread that won the `g_shadow_any` transition. The call is made
     after all storage locks are released. SymFit defines the hook to call
     `symsan_refresh_shadow_gate(current_cpu ? current_cpu : first_cpu)`.
     `tb_flush` is already called from helper context today. It only queues
     safe work, so it is safe to call from inside a TCG helper and from the
     IA-RPC thread.
   - `cpu_exec()` checks once on entry:
     `if (!atomic_read(&symsan_shadow_gate) && dfsan_shadow_exists())
     symsan_refresh_shadow_gate(cpu)`. This covers a vCPU that starts or
     resumes execution after a publication by some other thread. Once the gate
     is open, the check costs one load.

Remaining window: between the gate store and the moment each other vCPU
reaches the flush's exclusive section, those vCPUs may finish their current
blocks without probes. Their accesses race in real time with the publishing
access. This is the concrete/shadow pairing limitation of Section 3.4, not
a storage failure. Guest code that synchronizes properly through memory sees
the taint once it has passed the exclusive section.

## 6 Internal APIs

The storage API is separate from the expression-building helpers. All counts
are in application bytes, which is also the number of labels.

```cpp
namespace __dfsan_shadow {

// Lifecycle (Section 12).
void shadow_init();
void shadow_fork_prepare();
void shadow_fork_parent();
void shadow_fork_child();

// Queries.
bool shadow_any();                                   // acquire load
bool shadow_page_exists(uintptr_t addr);
bool shadow_is_concrete(uintptr_t addr, size_t n);   // coherent (Section 9)

// Bounded operations: n <= kShadowWindowBytes; at most two pages.
void shadow_snapshot(uintptr_t addr, size_t n, dfsan_label *out);
void shadow_commit(uintptr_t addr, size_t n, const dfsan_label *in);
bool shadow_compare_commit(uintptr_t addr, size_t n,
                           const dfsan_label *expected,
                           const dfsan_label *replacement);
// Fills one window. Records changed offsets in `changed` when it is not null
// (an array of n bytes, allocated by the caller before the call).
size_t shadow_fill_window(uintptr_t addr, size_t n, dfsan_label label,
                          uint8_t *changed);

// Unbounded operations, applied window by window.
void shadow_fill(uintptr_t addr, size_t n, dfsan_label label);
void shadow_copy(uintptr_t dst, uintptr_t src, size_t n);
void shadow_move(uintptr_t dst, uintptr_t src, size_t n);
// Coherent multi-window snapshot with version validation.
void shadow_snapshot_large(uintptr_t addr, size_t n, dfsan_label *out);

// Test hooks (standalone build only): force a shard index, count locked
// sections, count retries, disable the TLS cache.
}  // namespace __dfsan_shadow
```

In `dfsan.cpp`, the pure expression helpers never touch the directory or live
labels:

```cpp
dfsan_label build_load_expression(const dfsan_label *labels,
                                  const void *addr, size_t n);
void build_store_labels(dfsan_label value, size_t n, u64 pc,
                        dfsan_label *out);
```

`build_load_expression` still receives `addr`. In the mixed concrete/symbolic
slow path it reads the concrete guest byte, exactly as the current code does
(Section 7.1).

Overflow checks: every range validates that `addr + n` does not wrap. Page
pieces are computed from the current cursor and the remaining count, never
from the operation's end address. Buffers bigger than the 64-label stack
buffer are allocated before any lock and freed after.

## 7 Load and store algorithms

### 7.1 Load snapshot and expression construction

```cpp
dfsan_label dfsan_read_label(const void *addr, size_t n)
{
    if (n == 0)
        return CONST_LABEL;
    if (g_native_shadow)
        return build_load_expression(linear_shadow(addr), addr, n);
    if (!shadow_any())
        return CONST_LABEL;                 // no shadow anywhere yet
    LabelBuffer labels(n);                  // 64 on the stack, else heap
    shadow_snapshot(...) or shadow_snapshot_large(...);
    return build_load_expression(labels.data(), addr, n);
}
```

`build_load_expression` keeps the existing constant, bounds (`Alloca`),
raw-input `Load`, `Extract` reconstruction, concatenation and zero-extension
behavior. Every label it reads comes from the private array, including the
fast-path predicates, which fixes defect 2. It never calls `shadow_for`,
creates pages, or recovers application addresses from a shadow pointer. It may
allocate expression nodes and emit telemetry, because it holds no storage
locks.

The first refactor keeps the current expression semantics even where they
could be better. For example, mixed concrete bytes still read their value from
live guest memory. A label snapshot is not a snapshot of concrete memory
(Section 3.4).

The exported `__taint_union_load(ls, addr, n)` stays for the LLVM pass ABI. In
native mode it calls `build_load_expression(ls, addr, n)` directly, because the
linear shadow is contiguous. In sparse mode it ignores `ls` and forwards to
`dfsan_read_label`.

### 7.2 Store preparation and commit

```cpp
void dfsan_store_label(dfsan_label value, void *addr, size_t n, u64 pc)
{
    if (n == 0)
        return;
    if (g_native_shadow) { /* existing linear path */ }
    if (value == 0) {
        if (shadow_any())
            shadow_fill(addr, n, 0);        // clears the whole range
        return;
    }
    LabelBuffer labels(n);
    build_store_labels(value, n, pc, labels.data());
    shadow_commit(addr, n, labels.data());  // window-bounded
}
```

Preparation handles every existing store case:

- Concrete zero.
- Bounds labels.
- Single-byte input labels.
- Decomposition of `Load`.
- General `Extract`.
- The initializing sentinel, where the existing ABI allows it.

It depends on the incoming value label, not the current destination labels.
The exported `__taint_union_store` keeps its signature in the same way as
`__taint_union_load`.

The commit follows Section 5.3. For nonzero output it publishes any missing
pages in the window, then copies all labels under the window's data spinlocks.
Publication writes only zeros. Other readers may see those zeros before the
commit, which is fine because the store has not happened yet. Concurrent
creators recheck directory membership and all use the single winning page.

### 7.3 Fill and telemetry

`dfsan_set_label` gives every byte the same label. It does not do the bit
extraction of `dfsan_store_label`. The two operations stay separate.

`__dfsan_set_label` reports each byte that changes when `telemetry_enabled` or
`print_debug` is set. It processes the range window by window. For each window
it:

1. Allocates an `n`-byte change map before locking.
2. Calls `shadow_fill_window(..., changed)`, which records changed positions
   during the locked copy.
3. Formats and sends events only after the call returns.

When neither option is set it calls `shadow_fill_window(..., nullptr)`. Event
arrival order across threads is not the shadow commit order unless an explicit
sequence field is added.

Never call `telemetry_send`, `AOUT`, expression formatting or other logging
inside a data-lock critical section. In `__taint_union`, label-creation
telemetry currently runs before the metadata is copied into the label table.
A consumer that reads a label as soon as its event arrives can see
uninitialized metadata. Move the event after `internal_memcpy` and
`__union_table.insert`. Storage locks are not held there, so this is a pure
ordering fix.

## 8 Read-modify-write operations

`dfsan_add_label` cannot use an unconditional snapshot, compute and commit:
that would overwrite a concurrent update. Use optimistic validation, one window
at a time:

```cpp
for (unsigned attempt = 0;; ++attempt) {
    shadow_snapshot(addr, n, old_labels);
    for (i...) new_labels[i] = __taint_union(old_labels[i], label, op, 1, 0, 0, pc);
    if (shadow_compare_commit(addr, n, old_labels, new_labels))
        break;
    backoff(attempt);   // pause, then sched_yield after 8 attempts; no locks held
}
```

Before taking data locks, conditional commit publishes the pages it needs for
any nonzero replacement labels. Missing pages compare as zero. Under the full
lock set it compares every expected label and then either replaces them all or
changes none. A replacement that is all zero follows the clear rules in
Section 5.3.

Comparing labels is enough here, because the result depends only on the
expected labels and fixed arguments, and metadata is immutable. If a label
changes from A to B and back to A in between, applying the function to A is
still correct. Operations whose semantics depend on intervening events would
have to validate versions instead.

The loop guarantees an atomic update when it returns, but it is neither
wait-free nor starvation-free. Do not fall back to building expressions under
a spinlock. A future blocking admission scheme would have to cover every
overlapping writer. A mutex taken only by `dfsan_add_label` would not provide
that exclusion.

Failed attempts can leave unused immutable expression nodes in the
append-only label table. Do not recycle their IDs. Test builds count retries.

## 9 Large snapshots and concreteness queries

Each data shard keeps a 64-bit version. Every commit that changes labels
increments the version of each affected shard under that shard's data lock.
All writers take part: fills, copies, clears, conditional commits and
compatibility wrappers. Writes that change nothing may skip the increment.
Publishing a zero page changes no logical labels and needs no increment.

An internal window-copy primitive takes the needed locks once and copies at
most `kShadowWindowBytes` application bytes. It never calls version validation
recursively. A coherent read that fits in one window uses that primitive
directly. This covers the current 1024-byte `dfsan_region_is_concrete` probes
from `usertlb.c`.

For a coherent read larger than one window:

1. Compute the set of shards for the whole range outside locks, as a 256-bit
   bitset.
2. Read each shard's version under its data lock. Finish this pass before
   copying any labels. Also load `g_shadow_gen`.
3. Copy the range in bounded windows using the locked primitive. Missing pages
   are validated through `g_shadow_gen`.
4. When all copies are done, read every version again under its lock, and load
   `g_shadow_gen` again.
5. Accept the private buffer only if every version and the generation match.
   Otherwise retry.

Matching versions show that the covered shards did not change during the copy
pass. Each shard's validation interval encloses the whole pass, even though
the version reads are not simultaneous. Unrelated writes in a colliding shard
cause retries, not wrong results. Version reads are locked; this is not a
seqlock and has no data races on ordinary label memory.

A 64-bit version that grows by at most one per commit cannot wrap within any
realistic run (more than 500 years at 10^9 commits per second). A debug
assertion checks for wrap anyway. Silent wrap is forbidden.

`shadow_is_concrete` scans under one lock when the region fits in a window.
For larger regions it scans window by window, without allocating a full-range
buffer, and keeps only versions plus one window buffer. Finding a nonzero
label returns false at once. Returning true requires successful validation.
Under continuous writes, a large coherent read may retry forever. Callers that
need bounded inspection latency should pause guest execution with the existing
control mechanism.

A successful concreteness query describes a moment in the past. It does not
keep the region concrete. Any user-TLB or translation optimization that caches
the result needs its own invalidation protocol (Section 15).

## 10 Bulk copy and direct pointer callers

`shadow_copy` snapshots a bounded source window, releases its locks, and then
commits that private buffer to the destination. It never holds source locks
while allocating destination pages. Reading the source and writing the
destination are separate operations, consistent with the bulk-copy contract.

`shadow_move` handles overlap like `memmove`. It copies forward when the
destination is below the source, and backward otherwise. It snapshots each
whole source window before overwriting any part of it. Overlapping ranges are
computed without integer overflow. Small moves snapshot the whole source into
the stack buffer. This replaces the unbounded variable-length array in
`__dfsw_memmove`.

The new API never hands out a pointer to mutable label storage. In sparse
mode, `shadow_for()` is removed from runtime callers. Its only remaining use is
the linear native mode, where it computes the fixed mapping.

The runtime adds three address-based helpers: `dfsan_shadow_copy`,
`dfsan_shadow_move` and `dfsan_shadow_clear`. Native mode keeps the linear
`internal_memcpy` and `internal_memset`; sparse mode uses the storage API.
Every direct access in `dfsan_custom.cpp` moves to these helpers:

- `memcpy`, `memmove`, `stpcpy` and `strcpy` label copies.
- Formatted-output label copying.
- `malloc`, `calloc`, `realloc`, `posix_memalign` and similar allocation
  clears, plus realloc label copies.

Whether today's system binary can reach an exported runtime entry point is no
reason to leave it with an unsafe implementation.

`dfsan_shadow_for` is declared in the public header but defined nowhere. Leave
it undefined and document it as unsupported. Do not claim a synchronized
raw-pointer interface.

## 11 Expression metadata and compiler compatibility

### 11.1 Metadata publication is a prerequisite

A snapshot contains label IDs, not copies of the expression DAG. Building
expressions after the shadow locks are released requires all of the following:

- Published expression metadata is fully initialized and stays valid.
- IDs are not reused while snapshots can refer to them.
- Metadata is immutable, or its mutations are synchronized separately.
- Every handoff of IDs outside shadow memory uses a valid publication
  mechanism.

The union hash table publishes buckets atomically, and the label allocator
uses an atomic cursor. Keep both and test them with parallel expression
construction. Two threads building the same expression at the same time may
get different IDs. Tests compare structure, not IDs, unless uniqueness is
explicitly guaranteed.

The global label counter advances before all metadata is initialized, so
reading it does not prove that every lower label is ready. Live RPC
enumeration needs a pause or a separate ready/publication protocol.

Bounds tracing breaks a blanket immutability assumption today. Custom wrappers
can change allocation metadata from `Alloca` to `Free`, and stack allocation
metadata has global mutable state. Parallel bounds tracing stays unsupported
until those paths get their own safe lifetime design. Supporting immutable
expressions must not silently imply support for bounds tracing.

The static `unknown_op_buf` and `unknown_pred_buf` used by `get_op_name` and
`get_predicate_name` become thread-local. Storage locks deliberately do not
serialize these functions.

### 11.2 Runtime helper ABI

`dfsan_read_label`, `dfsan_store_label` and `dfsan_set_label` stay callable by
existing SymFit helpers. Expression-only functions are new internal functions.
The exported `__taint_union_*` signatures are not changed to take a snapshot.

Audit public and private headers together. For example, `dfsan_add_label` has
different parameter lists in the public interface and the private header.
Callers and declarations must be resolved together. A prototype mismatch must
not serve as an implicit compatibility shim.

The compiler instrumentation in
[TaintPass.cpp](../symsan/instrumentation/TaintPass.cpp) uses the linear
native-shadow mode. It derives shadow addresses directly and calls
`__taint_union_load` and `__taint_union_store` with linear shadow pointers. That
mode keeps its current behavior (Section 1) and is not covered by the
concurrency guarantees in this document.

## 12 Initialization and process lifecycle

Storage globals are zero-initialized PODs: the lock words, versions,
`g_shadow_gen` and `g_shadow_any`. The per-shard `unordered_map` objects are
constructed by placement-new in `shadow_init()`, which `dfsan_init` calls from
`.preinit_array` before any shadow API can run. Ordinary C++ constructor
ordering is not relied on. Each storage entry point asserts initialization in
debug builds.

The storage implementation stays uninstrumented. Allocation and telemetry must
not call back into it while its locks are held. Signal handlers must not
perform shadow operations: a spinlock is not async-signal-safe.

User-mode fork uses hooks called from `fork_start` and `fork_end` in
[linux-user/main.c](../linux-user/main.c):

- `fork_start` calls `dfsan_shadow_fork_prepare()` after `start_exclusive()`,
  `mmap_fork_start()` and `cpu_list_lock()`, because other vCPU threads are
  already quiesced at that point. The hook takes every directory mutex and
  then every data spinlock, in the standard order.
- In the parent, `fork_end` calls `dfsan_shadow_fork_parent()` before
  `mmap_fork_end()`. That call releases the locks in reverse order.
- In the child, `fork_end` calls `dfsan_shadow_fork_child()`. That call
  reinitializes each lock word to unlocked, which is valid because the child
  has one thread and every structure was quiescent when it was copied. It also
  clears the calling thread's lookup cache. The inherited page directory and
  labels stay.

The shadow hooks never call back into QEMU subsystems. QEMU's own `fork`
path is the only one; host `pthread_atfork` handlers are not used.

The fork freeze is an explicit lifecycle exception to the short lock duration.
It happens only after runtime users have been quiesced and must not run shadow
callbacks. Do not reuse this mechanism for ordinary memory operations.

No storage guard crosses a guest memory access, a QEMU exception, a `longjmp`,
a callback or a return to generated code. RAII cleanup does not run on
`longjmp`, so guards must stay entirely inside ordinary storage operations.

Process teardown may leave grow-only page storage to the operating system.
Any explicit destruction must happen after all users stop. A future reset,
snapshot restore or page reclamation feature needs cache invalidation and a new
lifetime protocol before it can erase directory entries.

## 13 Implementation plan

Work happens on `hengyin/shadow-memory-concurrency`, which starts at
`52cd8fcd16`. Each phase is one or more self-contained commits that build and
pass the tests listed for it. Nothing is merged or pushed until review.

### Phase 0: Documentation (this revision)

Bring the document up to date and add this plan. One commit, containing only
documentation.

### Phase 1: Storage component and standalone tests

Files:

- New `symsan/runtime/dfsan/shadow_memory.h` and `shadow_memory.cpp`.
- New `symsan/runtime/dfsan/tests/shadow_memory_test.cpp`, `Makefile` and
  `run_tsan.sh`.

Contents:

- `ShadowSpinLock` and `ShadowMutex`.
- Directory and data shards and the shard hash.
- Publication, which allocates outside the lock and rechecks after taking it.
- `g_shadow_gen` and `g_shadow_any`.
- The TLS cache (Section 5.2), with a test switch to turn it off.
- A window range iterator.
- The full Section 6 API, including version validation (Section 9) and the
  fork hooks.

Invariants, checked by debug assertions in the standalone build:

- A thread-local lock depth is zero on entry to every public storage function.
  The allocator wrapper asserts that no data lock is held.
- Data locks are always taken in ascending order. Directory locks are never
  taken while a data lock is held.
- Windows never exceed `kShadowWindowBytes`, and pieces never cross a page.
- A published page pointer never changes.

Tests: Section 14.1, built with ThreadSanitizer, AddressSanitizer and plain
`-O2`.

### Phase 2: Pure expression helpers and runtime migration

Files: `dfsan.cpp`, `dfsan.h` and the runtime `CMakeLists.txt`, which adds
`shadow_memory.cpp`.

1. Extract `build_load_expression` and `build_store_labels` from
   `__taint_union_load` and `__taint_union_store`, fixing defects 1 to 3.
2. Rewrite `dfsan_read_label`, `dfsan_store_label`, `__dfsan_set_label`,
   `dfsan_add_label`, `dfsan_get_label`, `dfsan_region_is_concrete`,
   `dfsan_concrete_page` and `dfsan_shadow_exists` over the storage API, fixing
   defects 4 to 6.
3. Remove `g_shadow_pages`, the old memo and `getOrCreateShadow`. Keep
   `shadow_for` for native mode only.
4. Move label-creation telemetry after metadata initialization, and make the
   diagnostic name buffers thread-local.
5. Add the weak `__dfsan_shadow_first_page_hook`.

### Phase 3: Remaining bypasses and lifecycle

Files: `dfsan_custom.cpp`, `dfsan_interceptors.cpp`, `dfsan_interface.h` and
`linux-user/main.c`.

1. Add `dfsan_shadow_copy`, `dfsan_shadow_move` and `dfsan_shadow_clear` and
   migrate every `shadow_for` use in `dfsan_custom.cpp`.
2. Remove the unused `ReleaseShadowMemoryPagesToOS`.
3. Export the fork hooks and call them from `fork_start` and `fork_end`.
4. Document `dfsan_shadow_for` as unsupported.

### Phase 4: Emulator gate ordering

Files: `accel/tcg/tcg-runtime-symsan.c`, `tcg/tcg-op.c` and
`accel/tcg/cpu-exec.c`.

Apply Section 5.4: open the gate with a single compare-and-swap winner, use
atomic translate-time reads, define the first-page hook, and add the
`cpu_exec()` entry check.

### Phase 5: Integration and measurement

Rebuild symsan and SymFit (Section 14.3). Run the existing regression suites,
the multi-vCPU workload and the performance sanity check (Section 14.4).
Record the results in this document. Tuning (shard count, cache size, window
size) goes in separate commits, each with its measurement.

## 14 Validation plan

### 14.1 Standalone storage tests

`symsan/runtime/dfsan/tests/` builds `shadow_memory.cpp` together with a test
driver, without QEMU or sanitizer_common. Run it as follows:

```sh
make -C symsan/runtime/dfsan/tests tsan asan plain   # builds three binaries
symsan/runtime/dfsan/tests/run_tsan.sh               # TSAN_OPTIONS=halt_on_error=1
```

Deterministic single-thread cases:

| Test | Required observation |
| --- | --- |
| Round trip at offsets 0, 4095, 4094 with sizes 1, 2, 4, 8, 16, 64 | Labels read back exactly; cross-page pieces land on the right page |
| Missing first page, tainted second page | Snapshot sees the taint; clear reaches the second page (defects 4 and 6) |
| Reads of missing pages | Return zero; no page published; `shadow_any` unchanged |
| Clear of missing pages | No page published |
| Mixed zero/nonzero cross-page commit | Both pages exist afterwards; zero part cleared |
| `shadow_fill` over 3+ pages and ranges not aligned to pages | Every byte set; no adjacent-allocation assumption |
| Zero size, `addr + n` wrap | No-op or rejected; no out-of-bounds access |
| `shadow_move` both directions with overlap at sizes 1, 4095, 4097, 3 windows | Matches a reference `memmove` on a label array |
| `shadow_copy` from missing pages | Destination cleared, not allocated |
| Concreteness of 1024 bytes and of 3 windows | Correct; no allocation |
| Forced shard collision (test hook) | Same-shard pages take one lock; results correct |
| Cache disabled and enabled | Identical results for the whole suite |
| `compare_commit` mismatch | Nothing changed; returns false |
| Fork hooks (prepare, child in a forked process, parent) | Both processes continue; child can publish and commit |

Concurrent stress cases (2 to 16 threads, run under TSan):

| Test | Required observation |
| --- | --- |
| Concurrent first touch of one page | Exactly one page published; writes to disjoint offsets survive |
| Different pages, many shards | No map corruption; every label survives |
| Scalar A/B stores with readers on one page and across a page boundary (distinct shards and forced collision) | Every snapshot is all-A or all-B, never mixed |
| Cross-page reader while a writer publishes the missing page | Every snapshot is a state that existed (zero/zero, or a whole commit) |
| Opposite-direction cross-page writers | No deadlock |
| Concurrent `compare_commit` increments | Final counter equals the number of successful increments; no lost update |
| Large concrete query while labels move between windows | Never reports concrete while a label is always present somewhere in the range |
| Mixed clears racing publication of the missing page | Clear is atomic: never a half-cleared commit |
| Many threads reading missing pages while others publish | No race reports; readers see zero or a committed value |

The pass criteria are that TSan reports zero data races and that every
assertion passes in all three builds.

### 14.2 Runtime expression regressions

There is no unit harness for the runtime: it reserves fixed address ranges and
links into QEMU. Expression behavior is therefore checked through SymFit. The
tests in Section 14.3 exercise loads and stores of 1, 2, 4 and 8 bytes, raw
input runs, `Extract` recombination, mixed concrete and symbolic bytes, and
symbolic addresses. They are compared with the baseline build.

### 14.3 SymFit integration

Build commands. The toolchain is the clang-12 tree used by `build.sh`; it
needs `LD_LIBRARY_PATH` when installed outside `/usr`.

```sh
export PATH=<llvm-12>/bin:$PATH LD_LIBRARY_PATH=<llvm-12>/lib
BUILD_DIR=$PWD/build SYMFIT_TARGET_LIST=x86_64-softmmu,x86_64-linux-user ./build.sh
```

Regression suites, run against the baseline build and the new build:

- `tests/symfit/system/run_symfit_system_smoke.sh`, which covers QMP boot and
  IA-RPC.
- The `tests/symfit/interactive` IA-RPC smoke tests: expression, trace, path
  constraints, stdin symbolic, symbolic-address load and solve, and terminal
  pause.
- `tests/symfit/run.sh`, the user-mode concolic loop with `fgtest`, where it
  is available.
- `dynamiq` `pytest`, the offline and live suites, including
  `test_qemu_system_smp.py` and the live QEMU regressions that can run in the
  environment.

Multi-vCPU concurrent taint test:

- Boot the x86_64 system target with `-smp 2` and `-smp 4` under the default
  accelerator, which is MTTCG, and under `thread=single`.
- Each vCPU's guest workload marks a private buffer symbolic, copies it across
  a page boundary, and loads it back. It also copies into a shared page, with
  cross-vCPU handoffs synchronized by a spinlock in guest memory.
- Pass criteria: no crash, hang or runtime assertion; each vCPU's expected
  symbolic load reports a nonzero label; concrete clears remove taint.
- Merely launching with `-smp` is not enough: the test must prove that every
  vCPU executed its part.

### 14.4 Performance sanity check

The goal is to make sure mostly concrete workloads do not regress badly. This
is a sanity check, not a tuning study.

- Workloads:
  - System-mode boot to the smoke-test marker, with and without taint
    introduced at the start. With taint, the gate opens and every concrete
    access is probed.
  - A user-mode run of a loop-heavy binary with a small tainted input.
- Configurations: the baseline build and the new build, with the same host and
  the same `taskset`, repeated 5 times. The median is reported.
- Microbenchmark (standalone): single-thread `snapshot` and `fill` of missing
  pages, warm present pages, and cold first touches, cache on and off. Also
  multithreaded throughput on disjoint pages and on one shared page.
- Budget: at most 10% slower wall-clock for the tainted and mostly concrete
  system and user workloads, and no measurable change while the gate is
  closed. Any larger regression blocks merging until it is understood.

### 14.5 Results (implementation on `hengyin/shadow-memory-concurrency`)

The measurements were taken on an x86_64 host with 16 cores, building with
clang-12. The SymFit builds cover x86_64-softmmu and x86_64-linux-user.
"Baseline" is a build of `52cd8fcd16`.

Standalone storage tests (`symsan/runtime/dfsan/tests/run_tsan.sh`, 8 threads):

- About 14,700 checks pass in each of the plain, ThreadSanitizer and
  ASan+UBSan builds, with zero TSan reports. The TSan binary runs under
  `setarch -R`, because recent kernels' mmap randomization breaks the TSan
  runtime.
- Each of the following deliberate bugs in a mutated copy of
  `shadow_memory.cpp` makes the suite fail:
  - No generation validation (cross-page publication and mixed-clear tests).
  - No version validation (large-query test).
  - Per-page instead of window-atomic commit (A/B, publication and
    missing-page tests).
  - A mixed clear that drops the directory mutex (mixed-clear test).

SymFit regressions (new build and baseline give identical results):

- All 9 `tests/symfit/interactive` IA/RPC smoke tests pass.
- `run_symfit_system_smoke.sh` (x86_64) passes.
- `dynamiq` offline pytest: 337 passed, 37 skipped.
- `dynamiq` live `test_live_system_backend.py`: 12 passed, including the
  multi-CPU cases.
- `ia_rpc_terminal_pause_smoke` fails intermittently ("No response for method
  'resume'") about 1 run in 25 on both builds. It is a pre-existing timing
  flake.

Multi-vCPU concurrent taint test
(`tests/symfit/system/smp_taint/symfit_smp_taint_test.py`, 2000 iterations,
repeated 3 times):

- The new build passes all 12 cases: `-smp 2` and `-smp 4`, each under
  MTTCG and `thread=single`.
- The baseline fails all 12 cases:
  - Under MTTCG it segfaults (exit code -11) or hangs.
  - In every configuration it loses labels on page-straddling bytes (defects
    1 and 4) and leaves taint after concrete clears.

Performance sanity check:

- User-mode mostly concrete workload (64 MiB `memcpy`/scan loops, 16-byte
  tainted input, `taskset` to one core, median of 5 runs):

  | Input | Baseline | New |
  | --- | --- | --- |
  | Tainted (gate open) | 0.89 s | 0.86 s |
  | Untainted (gate closed) | 0.46 s | 0.47 s |

- Storage microbenchmark (`shadow_memory_bench --bench`), per 8-byte
  operation with the cache on:

  | Operation | Time |
  | --- | --- |
  | `load_small`, missing page | 2.5 ns |
  | `load_small`, present page | 6.6 ns |
  | `clear_small`, missing page | 2.2 ns |
  | Commit, present page | 15 ns |
  | 1024-byte concreteness probe | 72 ns |

  Snapshot and commit on disjoint pages scale linearly: 81, 160, 315 and 608
  Mops/s at 1, 2, 4 and 8 threads. A single shared page is contended: 90,
  54, 25 and 15 Mops/s.

Follow-up hot-path optimization (2026-12-23): `shadow_commit` now commits
scalar stores to a cached, single, already-published page directly under that
page's data-shard lock. It still compares labels and increments the shard
version only when they change. Cold pages and page-straddling stores retain
the generic publication/window path. Hardware performance counters were not
available on the test host; the storage microbenchmark isolated warm-page
commit overhead (about 15 ns before this change, 6.8 ns after it), and the
end-to-end tainted loop confirmed the benefit.

The same x86_64-linux-user program and `taskset -c 0` setup were run in
alternating baseline/new order, 15 times per configuration. A 16-byte taint
file opens shadow tracking before each timed loop. The concrete case scans
and writes 16,384 otherwise untouched pages for 128 passes; the tainted case
performs 500,000 byte loads/stores on one active shadow page. Median process
wall times and separately timed loop intervals are:

| Workload | Baseline `52cd8fcd16` | Optimized branch | Delta |
| --- | ---: | ---: | ---: |
| Concrete scan/write, wall | 0.1220 s | 0.1195 s | -2.1% |
| Concrete scan/write, loop | 0.0653 s | 0.0640 s | -2.0% |
| Tainted hot page, wall | 0.2650 s | 0.2798 s | +5.6% |
| Tainted hot page, loop | 0.2042 s | 0.2204 s | +7.9% |

Two shorter five-run batches after the optimization put the tainted wall
delta at +0.8% and +8.8%, respectively; the 15-run batch reduces this
sampling noise. The corresponding pre-optimization batch was +8.2% wall and
+10.8% inside the loop.

For the optimized standalone storage benchmark, three-run median aggregate
throughput at 1/2/4 host threads is 119.7/238.7/477.1 Mops/s on disjoint
pages and 119.6/73.6/26.0 Mops/s on a shared page. The shared-page slowdown
is lock contention; no synchronization was weakened to hide it. The plain,
ASan+UBSan, and TSan storage suites each pass 14,727 checks with zero failures
or TSan races. The SymFit build and x86_64 SMP/IA-RPC integration checks were
rerun after the optimization: the SMP taint guest passed all 12 cases (2/4
vCPUs, MTTCG/single-thread TCG, three repetitions each), and the user-mode
IA-RPC core, expression, and trace smokes plus the system-mode smoke passed.

## 15 Acceptance criteria and remaining work

The storage implementation is ready when:

- Every supported sparse-mode caller uses its APIs.
- The standalone deterministic and stress tests pass under TSan and ASan.
- Scalar range operations are coherent, and large coherent queries validate
  versions.
- The lock-depth instrumentation finds no allocation, expression construction,
  callbacks or telemetry inside data-lock critical sections.
- Initialization, fork, zero clears and missing-page behavior are covered by
  tests, not left as assumptions.
- The SymFit regression suites match the baseline.
- The multi-vCPU test passes.
- The performance budget in Section 14.4 is met.

Correctness must not depend on the lookup cache, the shard count or a
particular host scheduling pattern.

Separate follow-up work remains, and the implementation's release notes must
list it so that shadow-memory safety is not mistaken for complete parallel
symbolic execution support:

- Concrete/shadow pairing and guest atomics (Section 3.4).
- Device writers and DMA.
- Cached concreteness invalidation in `usertlb.c`.
- Bounds metadata lifetime.
- Live label enumeration.
- The process-global user-mode `second_ccache_flag`, which multi-threaded
  user-mode guests share.
- Any other global state in `tcg-runtime-symsan.c` that MTTCG reaches, such
  as path-constraint logs, solver state and IA-RPC session state. This needs a
  separate audit; the `sym_load_metadata` ring is already locked.
