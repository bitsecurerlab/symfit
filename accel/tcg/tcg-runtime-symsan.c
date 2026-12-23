#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/exec-all.h"
#include "exec/helper-proto.h"
#include "exec/cpu_ldst.h"
#include "exec/tcg-runtime-symsan-ext.h"
#include "qemu/qemu-print.h"
#include "tcg.h"
#include "qemu/cutils.h"
#include "dfsan_interface.h"
#include "linux-user/ia-rpc.h"
#include "symfit-telemetry/symfit_telemetry.h"
#include "sysemu/sysemu.h"
extern CPUArchState *global_env;
#define CONST_LABEL 0
#define SYMSAN_OP_LOADADDR ((uint16_t)(Ite - 1))

static target_ulong get_pc(CPUArchState *env)
{
    target_ulong pc;

    /*
     * Only the PC is wanted here.  cpu_get_tb_cpu_state() also rebuilds the
     * full TB flag set, which on ARM is an out-of-line function deriving the
     * SVE and FP exception levels, the VA parameters and the MMU index -- all
     * of it discarded below.  It is cheap on x86 (an 8-line inline) but costs
     * roughly 50ns per call on ARM, and this runs per instrumented guest
     * access.  Read the PC directly; cpu_get_tb_cpu_state() assigns it from
     * exactly these fields, so the value is unchanged.
     */
#if defined(TARGET_AARCH64)
    pc = is_a64(env) ? env->pc : env->regs[15];
#elif defined(TARGET_ARM)
    pc = env->regs[15];
#else
    {
        target_ulong cs_base;
        uint32_t flags;
        cpu_get_tb_cpu_state(env, &pc, &cs_base, &flags);
    }
#endif

#if defined(CONFIG_USER_ONLY) || defined(TARGET_AARCH64)
    return ia_get_current_insn_pc(pc);
#else
    return pc;
#endif
}

// For LLM stack monitoring functions:

static inline target_ulong get_stack_pointer(CPUArchState *env);

// Track stack boundaries per-thread
typedef struct {
    target_ulong stack_top;     // Highest address (start of stack)
    target_ulong stack_bottom;  // Lowest address (current SP)
    target_ulong frame_base;    // Current frame pointer (if available)
    bool has_frame_pointer;
} stack_info_t;

static stack_info_t g_stack_info = {0};

#ifdef CONFIG_2nd_CCACHE
#ifndef CONFIG_USER_ONLY
// System-mode definitions (user-mode has them in linux-user/main.c)
int noSymbolicData = 1;
//int second_ccache_flag = 0;
#endif
#endif

/* Translate-time gate for the concrete-mode taint checks.
 *
 * While no shadow memory exists anywhere, symsan_check_load_guest() can only
 * read a zero label and symsan_check_store_guest() can only clear an
 * already-clear shadow, so emitting them costs a helper call, a redundant
 * address resolution and two calls into the runtime per guest memory access
 * for no reachable effect.  Gating emission on this flag removes all of that
 * for fully concrete execution, which is the whole of a guest boot.
 *
 * The flag is monotonic -- dfsan never removes shadow pages -- so symbolic
 * execution is never slowed: once taint has been introduced the gate is open
 * for the rest of the run and the code path is exactly what it was before.
 * A 0->1 transition has to discard TBs translated without the checks, or they
 * would keep running uninstrumented and taint reaching memory would be missed.
 */
int symsan_shadow_gate = 0;

void symsan_refresh_shadow_gate(CPUState *cs)
{
    if (atomic_read(&symsan_shadow_gate)) {
        return;                 /* monotonic; nothing to do */
    }
    if (!dfsan_shadow_exists()) {
        return;
    }
    /* Single winner: under MTTCG several vCPUs (and the IA-RPC thread) can
     * race here; only the one that opens the gate flushes.  The gate store
     * precedes the flush request, and tb_flush() runs as safe work after every
     * vCPU has left its execution loop, so any TB translated while the gate
     * still read 0 -- on any vCPU -- exists by then and is discarded. */
    if (atomic_cmpxchg(&symsan_shadow_gate, 0, 1) != 0) {
        return;
    }
    if (!cs) {
        cs = first_cpu;
    }
    if (cs) {
        tb_flush(cs);
    }
}

/* Called by the dfsan runtime once, outside every shadow-storage lock, by
 * the thread that published the first sparse shadow page.  Opening the gate
 * here instead of waiting for a vCPU to leave symbolic mode closes the window
 * in which other vCPUs keep running concrete TBs without taint probes while
 * taint already exists (docs/shadow_memory_concurrency.md section 5.4). */
void __dfsan_shadow_first_page_hook(void);
void __dfsan_shadow_first_page_hook(void)
{
    symsan_refresh_shadow_gate(current_cpu ? current_cpu : first_cpu);
}

#ifdef TARGET_ARM
// Declaration of exception raising function for ARM CPUs
void raise_exception_ra(CPUARMState *env, uint32_t excp, uint32_t syndrome,
                        uint32_t target_el, uintptr_t ra);
#endif


static void symsan_stop_for_watchpoint(CPUArchState *env, uintptr_t ra)
{
#ifdef TARGET_I386
    raise_exception_err_ra(env, EXCP_SWITCH, 0, ra);
#elif defined(TARGET_ARM)
    raise_exception_ra(env, EXCP_SWITCH, 0, 1, ra);
#else
#error "Unsupported architecture for watchpoints"
#endif
}

typedef union SymsanRuntimeData {
    uint64_t i;
    float f;
    double d;
} SymsanRuntimeData;

typedef struct SymsanRuntimeLabelInfo {
    dfsan_label l1;
    dfsan_label l2;
    SymsanRuntimeData op1;
    SymsanRuntimeData op2;
    uint16_t op;
    uint16_t size;
    uint32_t hash;
} __attribute__((aligned(8), packed)) SymsanRuntimeLabelInfo;

extern SymsanRuntimeLabelInfo *dfsan_get_label_info(dfsan_label label);

typedef struct SymLoadMetadata {
    dfsan_label load_label;
    dfsan_label addr_label;
    target_ulong concrete_addr;
    uint64_t concrete_value;
    uint16_t width;
    uint64_t pc;
} SymLoadMetadata;

G_LOCK_DEFINE_STATIC(sym_load_metadata);
static SymLoadMetadata sym_load_metadata[16384];
static size_t sym_load_metadata_head;
static size_t sym_load_metadata_count;

void symsan_reset_load_metadata(void)
{
    G_LOCK(sym_load_metadata);
    if (sym_load_metadata_count > 0) {
        fprintf(stderr, "[ia-debug] resetting load metadata: %zu entries recorded (capacity %zu)\n",
                sym_load_metadata_count, (size_t)G_N_ELEMENTS(sym_load_metadata));
    }
    sym_load_metadata_head = 0;
    sym_load_metadata_count = 0;
    G_UNLOCK(sym_load_metadata);
}

static void symsan_record_load_metadata(dfsan_label addr_label,
                                        dfsan_label load_label,
                                        target_ulong concrete_addr,
                                        uint64_t concrete_value,
                                        uint16_t width,
                                        uint64_t pc)
{
    size_t idx;

    G_LOCK(sym_load_metadata);

    if (addr_label == 0 || load_label == 0) {
        if (addr_label != 0 && load_label == 0) {
            fprintf(stderr, "[ia-debug] load metadata dropped: addr_label=0x%x but load_label=0 pc=0x%" PRIx64 "\n",
                    addr_label, pc);
        }
        G_UNLOCK(sym_load_metadata);
        return;
    }

    idx = sym_load_metadata_head;
    sym_load_metadata[idx].load_label = load_label;
    sym_load_metadata[idx].addr_label = addr_label;
    sym_load_metadata[idx].concrete_addr = concrete_addr;
    sym_load_metadata[idx].concrete_value = concrete_value;
    sym_load_metadata[idx].width = width;
    sym_load_metadata[idx].pc = pc;
    sym_load_metadata_head =
        (idx + 1) % G_N_ELEMENTS(sym_load_metadata);
    if (sym_load_metadata_count <
        G_N_ELEMENTS(sym_load_metadata)) {
        sym_load_metadata_count++;
    }
    G_UNLOCK(sym_load_metadata);
}

bool symsan_find_load_metadata(dfsan_label addr_label,
                               uint16_t width,
                               target_ulong *concrete_addr,
                               uint64_t *pc)
{
    size_t i;

    G_LOCK(sym_load_metadata);

    if (addr_label == 0) {
        G_UNLOCK(sym_load_metadata);
        return false;
    }

    for (i = 0; i < sym_load_metadata_count; i++) {
        size_t idx = (sym_load_metadata_head +
                      G_N_ELEMENTS(sym_load_metadata) - 1 - i) %
                     G_N_ELEMENTS(sym_load_metadata);
        SymLoadMetadata *entry = &sym_load_metadata[idx];

        if (entry->addr_label != addr_label || entry->width != width) {
            continue;
        }
        if (concrete_addr) {
            *concrete_addr = entry->concrete_addr;
        }
        if (pc) {
            *pc = entry->pc;
        }
        G_UNLOCK(sym_load_metadata);
        return true;
    }

    G_UNLOCK(sym_load_metadata);

    return false;
}

bool symsan_find_load_metadata_for_label(dfsan_label load_label,
                                         dfsan_label *addr_label,
                                         target_ulong *concrete_addr,
                                         uint64_t *concrete_value,
                                         uint64_t *pc)
{
    size_t i;

    G_LOCK(sym_load_metadata);

    if (load_label == 0) {
        G_UNLOCK(sym_load_metadata);
        return false;
    }

    for (i = 0; i < sym_load_metadata_count; i++) {
        size_t idx = (sym_load_metadata_head +
                      G_N_ELEMENTS(sym_load_metadata) - 1 - i) %
                     G_N_ELEMENTS(sym_load_metadata);
        SymLoadMetadata *entry = &sym_load_metadata[idx];

        if (entry->load_label != load_label) {
            continue;
        }
        if (addr_label) {
            *addr_label = entry->addr_label;
        }
        if (concrete_addr) {
            *concrete_addr = entry->concrete_addr;
        }
        if (concrete_value) {
            *concrete_value = entry->concrete_value;
        }
        if (pc) {
            *pc = entry->pc;
        }
        G_UNLOCK(sym_load_metadata);
        return true;
    }

    G_UNLOCK(sym_load_metadata);

    return false;
}

// Removed as part of Pratik fix merge
/*
static dfsan_label symsan_find_load_root_label(dfsan_label value_label)
{
    SymsanRuntimeLabelInfo *info;

    if (value_label == 0) {
        return 0;
    }

    info = dfsan_get_label_info(value_label);
    if (!info) {
        return 0;
    }
    if ((info->op & 0xff) == Load) {
        return value_label;
    }
    if ((info->op & 0xff) == ZExt && info->l1 != 0) {
        SymsanRuntimeLabelInfo *child = dfsan_get_label_info(info->l1);
        if (child && ((child->op & 0xff) == Load)) {
            return info->l1;
        }
    }
    return 0;
}
*/

static uint64_t symsan_read_concrete_load_value(const void *host_addr,
                                                uint64_t load_length)
{
    uint64_t value = 0;

    if (load_length == 0 || load_length > sizeof(value)) {
        return 0;
    }

    memcpy(&value, host_addr, load_length);
    return value;
}

static bool symsan_debug_path_constraints_enabled(void)
{
    static int cached = -1;
    if (cached == -1) {
        const char *env = getenv("IA_DEBUG_PATH_CONSTRAINTS");
        cached = (env && env[0] && strcmp(env, "0") != 0) ? 1 : 0;
    }
    return cached != 0;
}

static void symsan_debug_dump_gpr_shadows(CPUArchState *env, const char *tag)
{
#if defined(TARGET_X86_64) || defined(TARGET_I386)
    if (!symsan_debug_path_constraints_enabled()) {
        return;
    }
    fprintf(stderr,
            "[ia-debug] %s pc=0x%lx rax=0x%lx rbx=0x%lx rcx=0x%lx cc_dst=0x%lx cc_src=0x%lx cc_src2=0x%lx second_ccache=%d\n",
            tag,
            (unsigned long)get_pc(env),
            (unsigned long)env->shadow_regs[R_EAX],
            (unsigned long)env->shadow_regs[R_EBX],
            (unsigned long)env->shadow_regs[R_ECX],
            (unsigned long)env->shadow_cc_dst,
            (unsigned long)env->shadow_cc_src,
            (unsigned long)env->shadow_cc_src2,
            second_ccache_flag);
#else
    (void)env;
    (void)tag;
#endif
}

void __attribute__((weak)) symsan_record_path_constraint(uint64_t pc,
                                                         dfsan_label label,
                                                         bool taken)
{
}

#define UNIMPLEMENTED_HELPER(opcode)                \
        char op[] = opcode;                         \
        dfsan_unimplemented(op);                    \
        return 0;

#define BINARY_HELPER_ENSURE_EXPRESSIONS                                            \
    if (arg1_label == 0 && arg2_label == 0) {                                       \
        return 0;                                                                   \
    }

#define DECL_HELPER_BINARY(name, bit)                                                 \
    uint64_t HELPER(symsan_##name##_i##bit)(uint##bit##_t arg1, uint64_t arg1_label,  \
                                            uint##bit##_t arg2, uint64_t arg2_label)

#define DEF_HELPER_BINARY(qemu_name, symsan_name, bit)                              \
    DECL_HELPER_BINARY(qemu_name, bit) {                                            \
        BINARY_HELPER_ENSURE_EXPRESSIONS;                                           \
        CPUArchState *env = current_cpu->env_ptr;                                   \
        return dfsan_union(arg1_label, arg2_label, symsan_name, bit, arg1, arg2, get_pc(env) );   \
    }

/* The binary helpers */
DEF_HELPER_BINARY(add, Add, 32)
DEF_HELPER_BINARY(sub, Sub, 32)
DEF_HELPER_BINARY(mul, Mul, 32)
DEF_HELPER_BINARY(div, SDiv, 32)
DEF_HELPER_BINARY(divu, UDiv, 32)
DEF_HELPER_BINARY(rem, SRem, 32)
DEF_HELPER_BINARY(remu, URem, 32)
DEF_HELPER_BINARY(and, And, 32)
DEF_HELPER_BINARY(or, Or, 32)
DEF_HELPER_BINARY(xor, Xor, 32)
DEF_HELPER_BINARY(shift_right, LShr, 32)
DEF_HELPER_BINARY(arithmetic_shift_right, AShr, 32)
DEF_HELPER_BINARY(shift_left, Shl, 32)
DEF_HELPER_BINARY(ctz, Ctz, 32)

DEF_HELPER_BINARY(add, Add, 64)
DEF_HELPER_BINARY(sub, Sub, 64)
DEF_HELPER_BINARY(mul, Mul, 64)
DEF_HELPER_BINARY(div, SDiv, 64)
DEF_HELPER_BINARY(divu, UDiv, 64)
DEF_HELPER_BINARY(rem, SRem, 64)
DEF_HELPER_BINARY(remu, URem, 64)
DEF_HELPER_BINARY(and, And, 64)
DEF_HELPER_BINARY(or, Or, 64)
DEF_HELPER_BINARY(xor, Xor, 64)
DEF_HELPER_BINARY(shift_right, LShr, 64)
DEF_HELPER_BINARY(arithmetic_shift_right, AShr, 64)
DEF_HELPER_BINARY(shift_left, Shl, 64)
DEF_HELPER_BINARY(ctz, Ctz, 64)

DECL_HELPER_BINARY(rotate_left, 32)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    // UNIMPLEMENTED_HELPER("rotate_left32")
    // arg1 << arg2 | arg1 >> (32 - arg2)
    CPUArchState *env = current_cpu->env_ptr;
    uint32_t shl = dfsan_union(arg1_label, arg2_label, Shl, 32, arg1, arg2, get_pc(env));
    uint32_t tmp = dfsan_union(CONST_LABEL, arg2_label, Sub, 32, 32, arg2, get_pc(env));
    uint32_t lshr = dfsan_union(arg1_label, tmp, LShr, 32, arg1, 32-arg2, get_pc(env));
    return dfsan_union(shl, lshr, Or, 32, arg1 << arg2, arg1 >> (32 - arg2), get_pc(env));
}
DECL_HELPER_BINARY(rotate_left, 64)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    // UNIMPLEMENTED_HELPER("rotate_left64")
    // arg1 << arg2 | arg1 >> (64 - arg2)
    CPUArchState *env = current_cpu->env_ptr;
    uint32_t shl = dfsan_union(arg1_label, arg2_label, Shl, 64, arg1, arg2, get_pc(env));
    uint32_t tmp = dfsan_union(CONST_LABEL, arg2_label, Sub, 64, 64, arg2, get_pc(env));
    uint32_t lshr = dfsan_union(arg1_label, tmp, LShr, 64, arg1, 64-arg2, get_pc(env));
    return dfsan_union(shl, lshr, Or, 64, arg1 << arg2, arg1 >> (64 - arg2), get_pc(env));
}
DECL_HELPER_BINARY(rotate_right, 32)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    // UNIMPLEMENTED_HELPER("rotate_right32")
    // arg1 >> arg2 | arg1 << (32 - arg2)
    CPUArchState *env = current_cpu->env_ptr;
    uint32_t lshr = dfsan_union(arg1_label, arg2_label, LShr, 32, arg1, arg2, get_pc(env));
    uint32_t tmp = dfsan_union(CONST_LABEL, arg2_label, Sub, 32, 32, arg2, get_pc(env));
    uint32_t shl = dfsan_union(arg1_label, tmp, Shl, 32, arg1, 32-arg2, get_pc(env));
    return dfsan_union(lshr, shl, Or, 32, arg1 >> arg2, arg1 << (32 - arg2), get_pc(env));
}
DECL_HELPER_BINARY(rotate_right, 64)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    // UNIMPLEMENTED_HELPER("rotate_right64")
    CPUArchState *env = current_cpu->env_ptr;
    uint32_t lshr = dfsan_union(arg1_label, arg2_label, LShr, 64, arg1, arg2, get_pc(env));
    uint32_t tmp = dfsan_union(CONST_LABEL, arg2_label, Sub, 64, 64, arg2, get_pc(env));
    uint32_t shl = dfsan_union(arg1_label, tmp, Shl, 64, arg1, 64-arg2, get_pc(env));
    return dfsan_union(lshr, shl, Or, 64, arg1 >> arg2, arg1 << (64 - arg2), get_pc(env));
}

DECL_HELPER_BINARY(nand, 32)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(CONST_LABEL,
                        dfsan_union(arg1_label, arg2_label, And, 32, arg1, arg2, get_pc(env)),
                        Not,
                        32,
                        0, 0, get_pc(env));
}
DECL_HELPER_BINARY(nand, 64)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(CONST_LABEL,
                        dfsan_union(arg1_label, arg2_label, And, 64, arg1, arg2, get_pc(env)),
                        Not,
                        64,
                        0, 0, get_pc(env));
}

DECL_HELPER_BINARY(nor, 32)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(CONST_LABEL,
                        dfsan_union(arg1_label, arg2_label, Or, 32, arg1, arg2, get_pc(env)),
                        Not,
                        32,
                        0, 0, get_pc(env));
}
DECL_HELPER_BINARY(nor, 64)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(CONST_LABEL,
                        dfsan_union(arg1_label, arg2_label, Or, 64, arg1, arg2, get_pc(env)),
                        Not,
                        64,
                        0, 0, get_pc(env));
}

DECL_HELPER_BINARY(orc, 32)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(arg1_label,
                       dfsan_union(arg2_label, CONST_LABEL, Not, 32, arg2, 0, get_pc(env)),
                       Or,
                       32,
                       arg1, arg2, get_pc(env));
}
DECL_HELPER_BINARY(orc, 64)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(arg1_label,
                       dfsan_union(arg2_label, CONST_LABEL, Not, 64, arg2, 0, get_pc(env)),
                       Or,
                       64,
                       arg1, arg2, get_pc(env));
}

/* andc support */
DECL_HELPER_BINARY(andc, 32)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(arg1_label,
                       dfsan_union(arg2_label, CONST_LABEL, Not, 32, arg2, 0, get_pc(env)),
                       And,
                       32,
                       arg1, arg2, get_pc(env));
}
DECL_HELPER_BINARY(andc, 64)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(arg1_label,
                       dfsan_union(arg2_label, CONST_LABEL, Not, 64, arg2, 0, get_pc(env)),
                       And,
                       64,
                       arg1, arg2, get_pc(env));
}
/* eqv support */
DECL_HELPER_BINARY(eqv, 32)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(dfsan_union(arg1_label, arg2_label, Xor, 32, arg1, arg2, get_pc(env)),
                       CONST_LABEL,
                       Not,
                       32,
                       0, 0, get_pc(env));
}

DECL_HELPER_BINARY(eqv, 64)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(dfsan_union(arg1_label, arg2_label, Xor, 64, arg1, arg2, get_pc(env)),
                       CONST_LABEL,
                       Not,
                       64,
                       0, 0, get_pc(env));
}

uint64_t HELPER(symsan_neg_i32)(uint32_t op1, uint64_t label)
{
    if (label == 0)
        return 0;
    CPUArchState *env = current_cpu->env_ptr;
    /* for unary operator Neg/Not, leave the first op as 0 */
    return dfsan_union(CONST_LABEL, label, Neg, 32, 0, op1, get_pc(env));
}
uint64_t HELPER(symsan_neg_i64)(uint64_t op1, uint64_t label)
{
    if (label == 0)
        return 0;
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(CONST_LABEL, label, Neg, 64, 0, op1, get_pc(env));
}

uint64_t HELPER(symsan_not_i32)(uint32_t op1, uint64_t label)
{
    if (label == 0)
        return 0;
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(CONST_LABEL, label, Not, 32, 0, op1, get_pc(env));
}
uint64_t HELPER(symsan_not_i64)(uint64_t op1, uint64_t label)
{
    if (label == 0)
        return 0;
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(CONST_LABEL, label, Not, 64, 0, op1, get_pc(env));
}

uint64_t HELPER(symsan_muluh_i64)(uint64_t arg1, uint64_t arg1_label,
                                  uint64_t arg2, uint64_t arg2_label)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    CPUArchState *env = current_cpu->env_ptr;
    uint64_t arg1_new = dfsan_union(arg1_label, CONST_LABEL, ZExt, 64, arg1, 64, get_pc(env));
    uint64_t arg2_new = dfsan_union(arg2_label, CONST_LABEL, ZExt, 64, arg2, 64, get_pc(env));
    uint64_t res = dfsan_union(arg1_new, arg2_new, Mul, 64, arg1, arg2, get_pc(env));
    return dfsan_union(res,
                       CONST_LABEL,
                       Extract,
                       64,
                       127,
                       64, get_pc(env));
}

/* z/sext_i32/64 is not real ext operation. */
uint64_t HELPER(symsan_sext_i32)(uint32_t op1, uint64_t op1_label, uint64_t ext_bit)
{
    if (op1_label == 0) return 0; /* op2 label is alway zero */
    size_t bits_to_keep = 32 - ext_bit;
    CPUArchState *env = current_cpu->env_ptr;
    uint64_t tmp = dfsan_union(op1_label, CONST_LABEL, Shl, 32, op1, bits_to_keep, get_pc(env));
    return dfsan_union(tmp, CONST_LABEL, AShr, 32, op1 << bits_to_keep, bits_to_keep, get_pc(env));
}
uint64_t HELPER(symsan_sext_i64)(uint64_t op1, uint64_t op1_label, uint64_t ext_bit)
{
    if (op1_label == 0) return 0; /* op2 label is alway zero */
    size_t bits_to_keep = 64 - ext_bit;
    CPUArchState *env = current_cpu->env_ptr;
    uint64_t tmp = dfsan_union(op1_label, CONST_LABEL, Shl, 64, op1, bits_to_keep, get_pc(env));
    return dfsan_union(tmp, CONST_LABEL, AShr, 64, op1 << bits_to_keep, bits_to_keep, get_pc(env));
}

uint64_t HELPER(symsan_zext_i32)(uint32_t op1, uint64_t op1_label, uint64_t ext_bit)
{
    if (op1_label == 0) return 0; /* op2 label is alway zero */
    CPUArchState *env = current_cpu->env_ptr;
    // bitwise and
    return dfsan_union(op1_label, CONST_LABEL, And, 32, op1, (1ull << ext_bit) - 1, get_pc(env));
}
uint64_t HELPER(symsan_zext_i64)(uint64_t op1, uint64_t op1_label, uint64_t ext_bit)
{
    if (op1_label == 0) return 0; /* op2 label is alway zero */
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(op1_label, CONST_LABEL, And, 64, op1, (1ull << ext_bit) - 1, get_pc(env));
}

/* *ext_i32_i64 equals to the ext operation in z3 */
uint64_t HELPER(symsan_zext_i32_i64)(uint32_t op1, uint64_t op1_label)
{
    if (op1_label == 0) return 0; /* op2 label is alway zero */
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(op1_label, CONST_LABEL, ZExt, 64, op1, 32, get_pc(env)); // extend by 32 bits.
}
uint64_t HELPER(symsan_sext_i32_i64)(uint32_t op1, uint64_t op1_label)
{
    if (op1_label == 0) return 0; /* op2 label is alway zero */
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(op1_label, CONST_LABEL, SExt, 64, op1, 32, get_pc(env)); // extend by 32 bits.
}

/* Truncate a 64-bit value to 32-bit */
uint64_t HELPER(symsan_trunc_i64_i32)(uint64_t op1, uint64_t op1_label)
{
    if (op1_label == 0) return 0;
    // Result is 32-bit.
    CPUArchState *env = current_cpu->env_ptr;
    return dfsan_union(op1_label, CONST_LABEL, Trunc, 32, op1, 32, get_pc(env));
}
// https://github.com/chenju2k6/symsan/commit/3392e5b1d33b8ac6e350eeefb37ae861848ba9b2
// bswap support
uint64_t HELPER(symsan_bswap_i32)(uint32_t op1, uint64_t op1_label, uint64_t length)
{
    if (op1_label == 0) return 0;
    CPUArchState *env = current_cpu->env_ptr;
    uint64_t arg1, arg2, tmp, tmp1, tmp2, first_block, second_block;
    switch (length) {
        case 2:
            arg1 = dfsan_union(
                dfsan_union(op1_label, CONST_LABEL, ZExt, 64, op1, 1, get_pc(env)),
                CONST_LABEL,
                Shl,
                64,
                op1,
                8,
                get_pc(env));
            arg2 = dfsan_union(
                op1_label,
                CONST_LABEL,
                LShr,
                64,
                op1,
                8,
                get_pc(env));
            return dfsan_union(arg1, arg2, Or, 64, 0, 0, get_pc(env));
        case 4:
            tmp = dfsan_union(op1_label, CONST_LABEL, LShr, 64, op1, 8, get_pc(env));
            arg1 = dfsan_union(
                tmp,
                CONST_LABEL,
                And,
                64,
                op1,
                0x00ff00ff,
                get_pc(env)
            );
            arg2 = dfsan_union(
                dfsan_union(op1_label, CONST_LABEL, And, 64, op1, 0x00ff00ff, get_pc(env)),
                CONST_LABEL,
                Shl,
                64,
                op1,
                8,
                get_pc(env)
            );
            first_block = dfsan_union(arg1, arg2, Or, 64, 0, 0, get_pc(env));
            tmp1 = dfsan_union(first_block, CONST_LABEL, LShr, 64, op1, 16, get_pc(env));
            tmp2 = dfsan_union(first_block, CONST_LABEL, Shl, 64, op1, 16, get_pc(env));
            return dfsan_union(tmp1, tmp2, Or, 64, 0, 0, get_pc(env));
        case 8:
            tmp1 = dfsan_union(
                dfsan_union(op1_label, CONST_LABEL, LShr, 64, op1, 8, get_pc(env)),
                CONST_LABEL,
                And,
                64,
                op1,
                0x00ff00ff00ff00ffull,
                get_pc(env)
            );
            tmp2 = dfsan_union(
                dfsan_union(op1_label, CONST_LABEL, And, 64, op1, 0x00ff00ff00ff00ffull, get_pc(env)),
                CONST_LABEL,
                Shl,
                64,
                op1,
                8,
                get_pc(env)
            );
            first_block = dfsan_union(tmp1, tmp2, Or, 64, 0, 0, get_pc(env));
            tmp1 = dfsan_union(
                dfsan_union(first_block, CONST_LABEL, LShr, 64, op1, 16, get_pc(env)),
                CONST_LABEL,
                And,
                64,
                op1,
                0x0000ffff0000ffffull,
                get_pc(env)
            );
            tmp2 = dfsan_union(
                dfsan_union(first_block, CONST_LABEL, And, 64, op1, 0x0000ffff0000ffffull, get_pc(env)),
                CONST_LABEL,
                Shl,
                64,
                op1,
                16,
                get_pc(env)
            );
            second_block = dfsan_union(tmp1, tmp2, Or, 64, 0, 0, get_pc(env));
            return dfsan_union(
                dfsan_union(
                    second_block,
                    CONST_LABEL,
                    LShr,
                    64,
                    op1,
                    32,
                    get_pc(env)
                ),
                dfsan_union(
                    second_block,
                    CONST_LABEL,
                    Shl,
                    64,
                    op1,
                    32,
                    get_pc(env)
                ),
                Or,
                64,
                0,
                0,
                get_pc(env)
            );
        default:
            g_assert_not_reached();
    }
}

uint64_t HELPER(symsan_bswap_i64)(uint64_t op1, uint64_t op1_label, uint64_t length)
{
    if (op1_label == 0) return 0;
    CPUArchState *env = current_cpu->env_ptr;
    uint64_t arg1, arg2, tmp, tmp1, tmp2, first_block, second_block;
    switch (length) {
        case 2:
            arg1 = dfsan_union(
                dfsan_union(op1_label, CONST_LABEL, ZExt, 64, op1, 1, get_pc(env)),
                CONST_LABEL,
                Shl,
                64,
                op1,
                8,
                get_pc(env));
            arg2 = dfsan_union(
                op1_label,
                CONST_LABEL,
                LShr,
                64,
                op1,
                8,
                get_pc(env));
            return dfsan_union(arg1, arg2, Or, 64, 0, 0, get_pc(env));
        case 4:
            tmp = dfsan_union(op1_label, CONST_LABEL, LShr, 64, op1, 8, get_pc(env));
            arg1 = dfsan_union(
                tmp,
                CONST_LABEL,
                And,
                64,
                op1,
                0x00ff00ff,
                get_pc(env)
            );
            arg2 = dfsan_union(
                dfsan_union(op1_label, CONST_LABEL, And, 64, op1, 0x00ff00ff, get_pc(env)),
                CONST_LABEL,
                Shl,
                64,
                op1,
                8,
                get_pc(env)
            );
            first_block = dfsan_union(arg1, arg2, Or, 64, 0, 0, get_pc(env));
            tmp1 = dfsan_union(first_block, CONST_LABEL, LShr, 64, op1, 16, get_pc(env));
            tmp2 = dfsan_union(
                dfsan_union(first_block, CONST_LABEL, Shl, 64, op1, 48, get_pc(env)),
                CONST_LABEL,
                LShr,
                64,
                op1,
                32,
                get_pc(env)
            );
            return dfsan_union(tmp1, tmp2, Or, 64, 0, 0, get_pc(env));
        case 8:
            tmp1 = dfsan_union(
                dfsan_union(op1_label, CONST_LABEL, LShr, 64, op1, 8, get_pc(env)),
                CONST_LABEL,
                And,
                64,
                op1,
                0x00ff00ff00ff00ffull,
                get_pc(env)
            );
            tmp2 = dfsan_union(
                dfsan_union(op1_label, CONST_LABEL, And, 64, op1, 0x00ff00ff00ff00ffull, get_pc(env)),
                CONST_LABEL,
                Shl,
                64,
                op1,
                8,
                get_pc(env)
            );
            first_block = dfsan_union(tmp1, tmp2, Or, 64, 0, 0, get_pc(env));
            tmp1 = dfsan_union(
                dfsan_union(first_block, CONST_LABEL, LShr, 64, op1, 16, get_pc(env)),
                CONST_LABEL,
                And,
                64,
                op1,
                0x0000ffff0000ffffull,
                get_pc(env)
            );
            tmp2 = dfsan_union(
                dfsan_union(first_block, CONST_LABEL, And, 64, op1, 0x0000ffff0000ffffull, get_pc(env)),
                CONST_LABEL,
                Shl,
                64,
                op1,
                16,
                get_pc(env)
            );
            second_block = dfsan_union(tmp1, tmp2, Or, 64, 0, 0, get_pc(env));
            return dfsan_union(
                dfsan_union(
                    second_block,
                    CONST_LABEL,
                    LShr,
                    64,
                    op1,
                    32,
                    get_pc(env)
                ),
                dfsan_union(
                    second_block,
                    CONST_LABEL,
                    Shl,
                    64,
                    op1,
                    32,
                    get_pc(env)
                ),
                Or,
                64,
                0,
                0,
                get_pc(env)
            );
        default:
            g_assert_not_reached();
    }
}

/* Extract syntax
    dfsan_union(label, CONST_LABEL, Extract, 8, 0, i * 8);
    size = 8
    op2 = offset (bit-wise)
    Extract one byte (8-bit) from a 8-byte value
    extract2_i32/i64 can be handled by extract_i32/i64, the len is fixed (32 or 64).
    sextract_i32/i64 is also handled by extract_i32/i64 now. Maybe need a FIXME.
 */
uint64_t HELPER(symsan_extract_i32)(uint32_t arg, uint64_t arg_label, uint32_t ofs, uint32_t len)
{
    if (arg_label == 0) return 0;
    /* len is the extract length.
       ofs is the offset to start extract.
     */
    CPUArchState *env = current_cpu->env_ptr;
    // len replaced 32 in Pratik fix
    uint32_t out = dfsan_union(arg_label, CONST_LABEL, Extract, len, ofs + len - 1, ofs, get_pc(env));
    return dfsan_union(out, CONST_LABEL, ZExt, 32, 0, 32 - len, get_pc(env));
}
uint64_t HELPER(symsan_extract_i64)(uint64_t arg, uint64_t arg_label, uint64_t ofs, uint64_t len)
{
    if (arg_label == 0) return 0;
    /* len is the extract length.
       ofs is the offset to start extract.
     */
    CPUArchState *env = current_cpu->env_ptr;
    // len replaced 64 in Pratik fix
    uint32_t out = dfsan_union(arg_label, CONST_LABEL, Extract, len, ofs + len - 1, ofs, get_pc(env));
    return dfsan_union(out, CONST_LABEL, ZExt, 64, 0, 64 - len, get_pc(env));
}

uint64_t HELPER(symsan_sextract_i32)(uint32_t arg, uint64_t arg_label, uint32_t ofs, uint32_t len)
{
    if (arg_label == 0) return 0;
    /* len is the extract length.
       ofs is the offset to start extract.
     */
    CPUArchState *env = current_cpu->env_ptr;
    // len replaced 32 in Pratik fix
    uint32_t out = dfsan_union(arg_label, CONST_LABEL, Extract, len, ofs + len - 1, ofs, get_pc(env));
    return dfsan_union(out, CONST_LABEL, SExt, 32, 0, 32 - len, get_pc(env));
}
uint64_t HELPER(symsan_sextract_i64)(uint64_t arg, uint64_t arg_label, uint64_t ofs, uint64_t len)
{
    if (arg_label == 0) return 0;
    /* len is the extract length.
       ofs is the offset to start extract.
     */
    CPUArchState *env = current_cpu->env_ptr;
    // len replaced 64 in Pratik fix
    uint32_t out = dfsan_union(arg_label, CONST_LABEL, Extract, len, ofs + len - 1, ofs, get_pc(env));
    return dfsan_union(out, CONST_LABEL, SExt, 64, 0, 64 - len, get_pc(env));
}

uint64_t HELPER(symsan_deposit_i32)(uint32_t arg1, uint64_t arg1_label,
                              uint32_t arg2, uint64_t arg2_label,
                              uint32_t ofs, uint32_t len)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    /* The symbolic implementation follows the alternative concrete
     * implementation of tcg_gen_deposit_i64 in tcg-op.c (which handles
     * architectures that don't support deposit directly). */
    CPUArchState *env = current_cpu->env_ptr;
    uint64_t mask = (1ull << len) - 1;
    uint64_t arg1_new_label = dfsan_union(arg1_label, CONST_LABEL, And, 32, arg1, ~(mask << ofs), get_pc(env));
    uint64_t arg2_new_label = dfsan_union(arg2_label, CONST_LABEL, And, 32, arg2, mask, get_pc(env));
    arg2_new_label = dfsan_union(arg2_new_label, CONST_LABEL, Shl, 32, arg2 & mask, ofs, get_pc(env));
    return dfsan_union(arg1_new_label, arg2_new_label, Or, 32, arg1 & ~(mask << ofs), (arg2 & mask) << ofs, get_pc(env));
}

uint64_t HELPER(symsan_deposit_i64)(uint64_t arg1, uint64_t arg1_label,
                              uint64_t arg2, uint64_t arg2_label,
                              uint64_t ofs, uint64_t len)
{
    BINARY_HELPER_ENSURE_EXPRESSIONS
    /* The symbolic implementation follows the alternative concrete
     * implementation of tcg_gen_deposit_i64 in tcg-op.c (which handles
     * architectures that don't support deposit directly). */
    CPUArchState *env = current_cpu->env_ptr;
    uint64_t mask = (1ull << len) - 1;
    uint64_t arg1_new_label = dfsan_union(arg1_label, CONST_LABEL, And, 64, arg1, ~(mask << ofs), get_pc(env));
    uint64_t arg2_new_label = dfsan_union(arg2_label, CONST_LABEL, And, 64, arg2, mask, get_pc(env));
    arg2_new_label = dfsan_union(arg2_new_label, CONST_LABEL, Shl, 64, arg2 & mask, ofs, get_pc(env));
    return dfsan_union(arg1_new_label, arg2_new_label, Or, 64, arg1 & ~(mask << ofs), (arg2 & mask) << ofs, get_pc(env));
}

uint64_t HELPER(symsan_extract2_i32)(uint32_t ah, uint64_t ah_label,
                                     uint32_t al, uint64_t al_label,
                                     uint64_t ofs)
{
    if (ah_label == 0 && al_label == 0)
        return 0;

    /* The implementation follows the alternative implementation of
     * tcg_gen_extract2_i32 in tcg-op.c (which handles architectures that don't
     * support extract2 directly). */

    if (ofs == 0)
        return al_label;
    if (ofs == 32)
        return ah_label;
    CPUArchState *env = current_cpu->env_ptr;
    uint64_t al_new = dfsan_union(al_label, CONST_LABEL, LShr, 32, al, ofs, get_pc(env));
    return HELPER(symsan_deposit_i32)(al >> ofs, al_new, ah, ah_label, 32-ofs, ofs);
}

uint64_t HELPER(symsan_extract2_i64)(uint64_t ah, uint64_t ah_label,
                                     uint64_t al, uint64_t al_label,
                                     uint64_t ofs)
{
    if (ah_label == 0 && al_label == 0)
        return 0;

    /* The implementation follows the alternative implementation of
     * tcg_gen_extract2_i64 in tcg-op.c (which handles architectures that don't
     * support extract2 directly). */

    if (ofs == 0)
        return al_label;
    if (ofs == 64)
        return ah_label;
    CPUArchState *env = current_cpu->env_ptr;
    uint64_t al_new = dfsan_union(al_label, CONST_LABEL, LShr, 64, al, ofs, get_pc(env));
    return HELPER(symsan_deposit_i64)(al >> ofs, al_new, ah, ah_label, 64-ofs, ofs);
}

static uint64_t symsan_setcond_internal(CPUArchState *env, uint64_t arg1, uint64_t arg1_label,
                                  uint64_t arg2, uint64_t arg2_label,
                                  int32_t cond, uint64_t result, uint8_t result_bits)
{
    dfsan_label label;

    // if (!noSymbolicData)
    // fprintf(stderr, "setcond_i%d push constraint eip: 0x%lx %s arg1: 0x%ld arg2: 0x%ld\n",
    //          result_bits, env->eip, (arg1_label == 0 && arg2_label == 0) ? "Concrete" : "Symbolic",
    //          arg1, arg2);

    BINARY_HELPER_ENSURE_EXPRESSIONS;

    if (symsan_debug_path_constraints_enabled()) {
        fprintf(stderr,
                "[ia-pc] setcond pc=0x%lx bits=%u cond=%d arg1=0x%lx label1=0x%lx arg2=0x%lx label2=0x%lx result=%lu\n",
                (unsigned long)get_pc(env), result_bits, cond,
                (unsigned long)arg1, (unsigned long)arg1_label,
                (unsigned long)arg2, (unsigned long)arg2_label,
                (unsigned long)result);
    }

    uint32_t predicate = 0;
    switch (cond) {
    case TCG_COND_EQ:
        predicate = bveq;
        break;
    case TCG_COND_NE:
        predicate = bvneq;
        break;
    case TCG_COND_LT:
        predicate = bvslt;
        break;
    case TCG_COND_GE:
        predicate = bvsge;
        break;
    case TCG_COND_LE:
        predicate = bvsle;
        break;
    case TCG_COND_GT:
        predicate = bvsgt;
        break;
    case TCG_COND_LTU:
        predicate = bvult;
        break;
    case TCG_COND_GEU:
        predicate = bvuge;
        break;
    case TCG_COND_LEU:
        predicate = bvule;
        break;
    case TCG_COND_GTU:
        predicate = bvugt;
        break;
    default:
        g_assert_not_reached();
    }
    // fprintf(stderr, "sym branch 0x%lx\n", env->eip);
    {
        dfsan_label cmp_label =
            dfsan_union(arg1_label, arg2_label, (predicate << 8) | ICmp,
                        result_bits, arg1, arg2, get_pc(env));
        // Changed to architecture-independent program counter from env->eip
        /*
        __taint_trace_cmp(arg1_label, arg2_label, result_bits, predicate,
                          arg1, arg2, get_pc(env));
        */
        label = dfsan_union(cmp_label, CONST_LABEL, Ite,
                            result_bits, 0, 0, get_pc(env));
        if (symsan_debug_path_constraints_enabled()) {
            fprintf(stderr,
                    "[ia-pc] traced pc=0x%lx cmp=0x%x ite=0x%x taken=%lu predicate=%u\n",
                    (unsigned long)get_pc(env), cmp_label, label,
                    (unsigned long)(result != 0), predicate);
        }
    }
    return label;
}

static void symsan_trace_cond_internal(CPUArchState *env, uint64_t result,
                                       dfsan_label label, uint8_t result_bits)
{
    SymsanRuntimeLabelInfo *info;
    dfsan_label cmp_label;

    if (label == 0) {
        return;
    }

    info = dfsan_get_label_info(label);
    if (!info || info->op != Ite || info->l1 == 0) {
        return;
    }

    cmp_label = info->l1;
    if (!dfsan_is_branch_condition_label(cmp_label)) {
        return;
    }

    if (symsan_debug_path_constraints_enabled()) {
        fprintf(stderr,
                "[ia-pc] branch pc=0x%lx bits=%u cmp=0x%x ite=0x%x taken=%lu\n",
                (unsigned long)get_pc(env), result_bits, cmp_label, label,
                (unsigned long)(result != 0));
    }

    __taint_trace_cond(cmp_label, result != 0, get_pc(env));
    symsan_record_path_constraint(get_pc(env), cmp_label, result != 0);
}


uint64_t HELPER(symsan_setcond_i32)(CPUArchState *env, uint32_t arg1, uint64_t arg1_label,
                              uint32_t arg2, uint64_t arg2_label,
                              int32_t cond, uint32_t result)
{
    return symsan_setcond_internal(env, arg1, arg1_label, arg2, arg2_label, cond, result, 32);
}

uint64_t HELPER(symsan_setcond_i64)(CPUArchState *env, uint64_t arg1, uint64_t arg1_label,
                              uint64_t arg2, uint64_t arg2_label,
                              int32_t cond, uint64_t result)
{
    return symsan_setcond_internal(env, arg1, arg1_label, arg2, arg2_label, cond, result, 64);
}

void HELPER(symsan_trace_cond_i32)(CPUArchState *env, uint32_t result,
                                   uint64_t label)
{
    symsan_trace_cond_internal(env, result, label, 32);
}

void HELPER(symsan_trace_cond_i64)(CPUArchState *env, uint64_t result,
                                   uint64_t label)
{
    symsan_trace_cond_internal(env, result, label, 64);
}


static inline bool is_stack_addr(target_ulong addr, CPUArchState *env) {
    target_ulong sp = get_stack_pointer(env);
    
    if (sp == 0) return false;  // Invalid SP
    
    // Stack typically occupies ~1-2MB max per thread
    // Check if addr is within reasonable distance of CURRENT SP
    const target_ulong MAX_STACK_SIZE = 0x200000;  // 2MB max
    
    // For x86-64 kernel, stack grows DOWN from high to low addresses
    // So valid stack addresses are: (SP - MAX_STACK_SIZE) to (SP + small_offset)
    return (addr >= sp - MAX_STACK_SIZE && addr <= sp + 0x10000);
}

/* For any stack analysis we might happen to do in symbolic execution.  *
 * A number of architectures are covered here to encourage all analysis *
 * techniques to be architecture-agnostic.                              */

static inline target_ulong get_stack_pointer(CPUArchState *env) {
#if defined(TARGET_X86_64)
    return env->regs[R_ESP];  // RSP
#elif defined(TARGET_I386)
    return env->regs[R_ESP];  // ESP
#elif defined(TARGET_AARCH64)
    if (env->aarch64) {
        return env->xregs[31];  // AArch64 SP
    }
    return env->regs[13];       // AArch32 R13 (SP)
#elif defined(TARGET_ARM)
    return env->regs[13];     // R13 (SP)
#elif defined(TARGET_PPC) || defined(TARGET_PPC64)
    return env->gpr[1];       // R1 (SP)
#elif defined(TARGET_MIPS) || defined(TARGET_MIPS64)
    return env->active_tc.gpr[29];  // $sp ($29)
#elif defined(TARGET_SPARC) || defined(TARGET_SPARC64)
    return env->regwptr[14];  // %sp (%o6/%i6)
#else
    // Insert your architecture here
    #warning "Stack pointer not defined for this architecture"
    return 0;
#endif
}

static inline target_ulong get_frame_pointer(CPUArchState *env) {
#if defined(TARGET_X86_64) || defined(TARGET_I386)
    return env->regs[R_EBP];  // RBP/EBP
#elif defined(TARGET_AARCH64)
    if (env->aarch64) {
        return env->xregs[29];  // AArch64 X29 (FP)
    }
    return env->regs[11];       // AArch32 R11 (FP)
#elif defined(TARGET_ARM)
    return env->regs[11];     // R11 (FP) - by convention, not guaranteed
#elif defined(TARGET_PPC) || defined(TARGET_PPC64)
    return env->gpr[1];       // R1 also used as frame base (same as SP)
#elif defined(TARGET_MIPS) || defined(TARGET_MIPS64)
    return env->active_tc.gpr[30];  // $fp ($30) - if used
#elif defined(TARGET_SPARC) || defined(TARGET_SPARC64)
    return env->regwptr[30];  // %fp (%i6)
#else
    return 0;
#endif
}

/* Guest memory opreation */
static uint64_t symsan_load_guest_internal(CPUArchState *env, target_ulong addr, uint64_t addr_label,
                                     uint64_t load_length, uint8_t result_length, uint64_t mmu_idx)
{
    void *host_addr = tlb_vaddr_to_host(env, addr, MMU_DATA_LOAD, mmu_idx);
    if (host_addr == NULL) return 0;
    uint64_t concrete_value = symsan_read_concrete_load_value(host_addr,
                                                              load_length);
    uint64_t res_label = dfsan_read_label((uint8_t*)host_addr, load_length);
    if (addr_label) {
        dfsan_label load_label = 0;

        /*
         * Preserve content-based precision when the memory bytes are already
         * symbolic. Otherwise, create a first-class Load label so the result
         * remains symbolic and the side metadata can drive formatting/solving.
         */
        if (res_label != 0) {
            if (is_stack_addr(addr, env)) {
                target_ulong sp = get_stack_pointer(env);
                target_ulong fp = get_frame_pointer(env);
                int64_t sp_offset = (int64_t)addr - (int64_t)sp;
                int64_t fp_offset = (int64_t)addr - (int64_t)fp;
                if (telemetry_enabled) {
                    char jsonbuffer[512];
                    snprintf(jsonbuffer, sizeof(jsonbuffer) - 1,
                        "{"
                        "\"source\": \"qemu\","
                        "\"trigger\": \"symbolic_load\","
                        "\"addr\": \"0x%lx\","
                        "\"sp\": \"%s0x%llx\","
                        "\"fp\": \"%s0x%llx\","
                        "\"label\": %lu,"
                        "\"size\": %ld,"
                        "\"pc\": \"0x%llx\""
                        "}",
                    addr,
                    (sp_offset >= 0) ? "+" : "-", (unsigned long long)abs(sp_offset),
                    (fp_offset >= 0) ? "+" : "-", (unsigned long long)abs(fp_offset),
                    res_label, load_length, get_pc(env));
                    telemetry_send(jsonbuffer);
                }
                fprintf(stderr, "[SYMBOLIC_LOAD] addr=0x%lx SP%s0x%llx FP%s0x%llx label=%lu size=%ld PC=0x%llx\n",
                        addr, (sp_offset >= 0) ? "+" : "-", (unsigned long long) abs(sp_offset), (fp_offset >=0) ? "+" : "-", (unsigned long long) abs(fp_offset), res_label, load_length, get_pc(env));
            }
            load_label = dfsan_union(addr_label, (dfsan_label)res_label,
                                     SYMSAN_OP_LOADADDR, load_length * 8, addr,
                                     concrete_value, get_pc(env));
        } else if (load_length > 0 && load_length <= UINT16_MAX) {
            load_label = dfsan_union(addr_label, CONST_LABEL,
                                     SYMSAN_OP_LOADADDR, load_length * 8, addr,
                                     concrete_value, get_pc(env));
        }

        if (load_label != 0) {
            if (load_length < 8 && result_length == 8) {
                res_label = dfsan_union(load_label, CONST_LABEL, ZExt, 64, 0, 0, get_pc(env));
            } else {
                res_label = load_label;
            }
        }

        symsan_record_load_metadata(addr_label, load_label, addr,
                                    concrete_value, load_length,
                                    get_pc(env));
        if (symsan_debug_path_constraints_enabled()) {
            fprintf(stderr,
                    "[ia-debug] load_guest pc=0x%lx addr=0x%lx addr_label=0x%lx content_label=0x%lx load_label=0x%x concrete=0x%lx width=%lu\n",
                    (unsigned long)get_pc(env),
                    (unsigned long)addr,
                    (unsigned long)addr_label,
                    (unsigned long)dfsan_read_label((uint8_t *)host_addr, load_length),
                    load_label,
                    (unsigned long)concrete_value,
                    (unsigned long)load_length);
        }
    }
    if (qemu_loglevel_mask(CPU_LOG_SYM_LDST_GUEST) && !noSymbolicData) {
        fprintf(stderr, "[memtrace:symbolic]op: load_guest_i%d addr: 0x%lx host_addr: %p size: %ld memory_expr: %ld\n",
                     result_length*8, addr, host_addr, load_length, res_label);
    }
    return res_label;
}

uint64_t HELPER(symsan_load_guest_i32)(CPUArchState *env, target_ulong addr, uint64_t addr_label,
                                 uint64_t length, uint64_t mmu_idx)
{
    return symsan_load_guest_internal(env, addr, addr_label, length, 4, mmu_idx);
}

uint64_t HELPER(symsan_load_guest_i64)(CPUArchState *env, target_ulong addr, uint64_t addr_label,
                                 uint64_t length, uint64_t mmu_idx)
{
    return symsan_load_guest_internal(env, addr, addr_label, length, 8, mmu_idx);
}


static uint64_t symsan_load_host_internal(void *addr, uint64_t offset,
                                    uint64_t load_length, uint64_t result_length)
{
    uint64_t res_label = dfsan_read_label((uint8_t*)addr + offset, load_length);
    if (qemu_loglevel_mask(CPU_LOG_SYM_LDST_HOST) && !noSymbolicData) {
        fprintf(stderr, "[memtrace:symbolic]op: load_host_i%ld addr: %p size: %ld memory_expr: %ld\n",
                     result_length*8, (uint8_t *)addr + offset, load_length, res_label);
    }
    return res_label;
}

uint64_t HELPER(symsan_load_host_i32)(void *addr, uint64_t offset, uint64_t length)
{
    return symsan_load_host_internal(addr, offset, length, 4);
}

uint64_t HELPER(symsan_load_host_i64)(void *addr, uint64_t offset, uint64_t length)
{
    return symsan_load_host_internal(addr, offset, length, 8);
}

static void symsan_store_guest_internal(CPUArchState *env, uint64_t value_label,
                                     target_ulong addr, uint64_t addr_label, uint64_t length, uint64_t mmu_idx)
{
    if (qemu_loglevel_mask(CPU_LOG_SYM_LDST_GUEST) && !noSymbolicData) {
        fprintf(stderr, "[memtrace:symbolic]op: store_guest_i%ld addr: 0x%lx size: %ld value_expr: %ld\n",
                     length*8, addr, length, value_label);
    }
    
    void *host_addr = tlb_vaddr_to_host(env, addr, MMU_DATA_LOAD, mmu_idx);

    if (host_addr == NULL) return; // Don't store labels for a null address
        if (value_label != 0 && is_stack_addr(addr, env)) {
            // TO DO: Should this only work within a limited range of the stack?
            target_ulong fp = get_frame_pointer(env);
            target_ulong sp = get_stack_pointer(env);
            int64_t fp_offset = (int64_t)addr - (int64_t)fp;
            int64_t sp_offset = (int64_t)addr - (int64_t)sp;
            if (telemetry_enabled) {
                char jsonbuffer[512];
                snprintf(jsonbuffer, sizeof(jsonbuffer) - 1,
                    "{"
                    "\"source\": \"qemu\","
                    "\"trigger\": \"symbolic_store\","
                    "\"addr\": \"0x%lx\","
                    "\"sp\": \"%s0x%llx\","
                    "\"fp\": \"%s0x%llx\","
                    "\"label\": %lu,"
                    "\"size\": %ld,"
                    "\"pc\": \"0x%llx\""
                    "}",
                    addr,
                    (sp_offset >= 0) ? "+" : "-", (unsigned long long)abs(sp_offset),
                    (fp_offset >= 0) ? "+" : "-", (unsigned long long)abs(fp_offset),
                    value_label, length, get_pc(env));
                telemetry_send(jsonbuffer);
            }
            /*
            fprintf(stderr, "[SYMBOLIC_STORE] FP%s0x%llx SP%s0x%llx label=%lu len=%ld PC=0x%llx\n",
                    (fp_offset >=0) ? "+" : "-", (unsigned long long) abs(fp_offset), (sp_offset >= 0) ? "+" : "-", (unsigned long long) abs(sp_offset),  value_label, length, get_pc(env));
            */
    }
    
    dfsan_store_label(value_label, (uint8_t*)host_addr, length, get_pc(env));
    // g_assert_not_reached();

}

void HELPER(symsan_store_guest_i32)(CPUArchState *env, uint64_t value_label,
                                 target_ulong addr, uint64_t addr_label, uint64_t length, uint64_t mmu_idx)
{
    symsan_store_guest_internal(env, value_label, addr, addr_label, length, mmu_idx);
}

void HELPER(symsan_store_guest_i64)(CPUArchState *env, uint64_t value_label,
                                 target_ulong addr, uint64_t addr_label, uint64_t length, uint64_t mmu_idx)
{
    symsan_store_guest_internal(env, value_label, addr, addr_label, length, mmu_idx);
}

//#ifdef CONFIG_USER_ONLY // Removed for softmmu watchpoint test
void HELPER(symsan_watch_store_guest)(CPUArchState *env, target_ulong addr,
                                      uint64_t length)
{
    if (!atomic_read(&ia_instrumentation_active)) {
        return;
    }
    if (ia_rpc_check_write_watchpoint(env_cpu(env), addr, length, get_pc(env))) {
    #ifdef CONFIG_USER_ONLY
        symsan_stop_for_watchpoint(env, GETPC());
    #else
        vm_stop(RUN_STATE_PAUSED);
        cpu_loop_exit_restore(env_cpu(env), GETPC());
    #endif
    }
}

void HELPER(symsan_watch_read_guest)(CPUArchState *env, target_ulong addr,
                                      uint64_t length)
{
    if (!atomic_read(&ia_instrumentation_active)) {
        return;
    }
    if (ia_rpc_check_read_watchpoint(env_cpu(env), addr, length, get_pc(env))) {
    #ifdef CONFIG_USER_ONLY
        symsan_stop_for_watchpoint(env, GETPC());
    #else
        vm_stop(RUN_STATE_PAUSED);
        cpu_loop_exit_restore(env_cpu(env), GETPC());
    #endif
    }
}


//#endif

void HELPER(symsan_store_host_i32)(uint64_t value_label,
                                void *addr,
                                uint64_t offset, uint64_t length)
{
    if (qemu_loglevel_mask(CPU_LOG_SYM_LDST_HOST) && !noSymbolicData) {
        fprintf(stderr, "[memtrace:symbolic] op: store_host_i32 addr: %p value_label: %ld length %ld\n",
                        (uint8_t *)addr + offset, value_label, length);
    }
    CPUArchState *env = current_cpu->env_ptr;
    dfsan_store_label(value_label, (uint8_t*)addr + offset, length, get_pc(env));
}

void HELPER(symsan_store_host_i64)(uint64_t value_label,
                                void *addr,
                                uint64_t offset, uint64_t length)
{
    if (qemu_loglevel_mask(CPU_LOG_SYM_LDST_HOST) && !noSymbolicData) {
        fprintf(stderr, "[memtrace:symbolic] op: store_host_i64 addr: %p value_label: %ld length %ld\n",
                        (uint8_t *)addr + offset, value_label, length);
    }
    CPUArchState *env = current_cpu->env_ptr;
    dfsan_store_label(value_label, (uint8_t*)addr + offset, length, get_pc(env));
}


// concrete mode
/* Monitor load in concrete mode, if load symbolic data, switch to symbolic mode
 * currently, we do this in the translation backend.
 */
void HELPER(symsan_check_load_guest)(CPUArchState *env, target_ulong addr, uint64_t length, uint64_t mmu_idx) {
    void *host_addr = tlb_vaddr_to_host(env, addr, MMU_DATA_LOAD, mmu_idx);
    if (host_addr == NULL) return;
    uint32_t res_label = dfsan_read_label((uint8_t*)host_addr, length);
    if (res_label != 0) {
        if (qemu_loglevel_mask(CPU_LOG_SYM_LDST_GUEST) && !noSymbolicData) {
            // fprintf(stderr, "[memtrace:switch] op: load_guest addr: 0x%lx host_addr %p mode: concrete\n",
            //                         addr, host_addr);
        }
        // Guard introduced - issues were occurring in system mode
        if (second_ccache_flag == 0) { 
            second_ccache_flag = 1;
            CPUState *cs = env_cpu(env);
            tb_flush(cs);
        }
        else return; 
        // Don't raise an exception if we're already in symbolic mode
        //raise_exception_err_ra(env, EXCP_SWITCH, 0, GETPC());
        #ifdef TARGET_I386
        raise_exception_err_ra(env, EXCP_SWITCH, 0, GETPC());
        #elif defined(TARGET_ARM)
        raise_exception_ra(env, EXCP_SWITCH, 0, 1, GETPC());
        #else
        #error "Unsupported architecture for symbolic execution"
        #endif
    }
}
void HELPER(symsan_check_store_guest)(CPUArchState *env, target_ulong addr, uint64_t length, uint64_t mmu_idx){
    if (second_ccache_flag == 1) return;
    uint32_t value_label = 0;
    void *host_addr = tlb_vaddr_to_host(env, addr, MMU_DATA_LOAD, mmu_idx);
    if (host_addr == NULL) return;
    dfsan_store_label(value_label, (uint8_t*)host_addr, length, get_pc(env));
}

/* Check the register status at the end of one basic block in symbolic mode
 * if there is no symbolic registers, switch to concrete mode
 */
void HELPER(symsan_check_state_switch)(CPUArchState *env) {
    int symbolic_flag = 0;
    #ifdef TARGET_AARCH64 // TO DO: Do this in the rest of the for loops

    /* ARM is a little different; 64/32 bit mode switches involve using
     * a fundamentally different set of registers rather than the 32 LSBs of
     * the first half. 32-bit x86 on an x86-64 chip, by contrast, shares the
     * same registers in both modes. 
     */
    if (env->aarch64) {
        // Register 31 is always zero/sp register, so we're not checking it
        for (unsigned char i=0; i<31;i++) {
            if (env->shadow_xregs[i]) {
                symbolic_flag = 1;
                break;
            }
        }
    }
    else {
        // 32-bit mode check
        for (unsigned char i=0; i<16;i++) {
            if (env->shadow_regs[i]) {
                symbolic_flag = 1;
                break;
            }
        }
    }
    #elif defined(TARGET_ARM)
    for (unsigned char i=0; i<16;i++) {
        if (env->shadow_regs[i]) {
            symbolic_flag = 1;
            break;
        }
    }
    #else
    for (unsigned char i=0; i<CPU_NB_REGS;i++) {
        if (env->shadow_regs[i]){
            symbolic_flag = 1;
            break;
        }
    }
    #endif
    if (symbolic_flag) {
        second_ccache_flag = 1;
        //if (!noSymbolicData) fprintf(stderr, "block 0x%lx state symbolic\n", env->eip);
        return;
    }
    #ifdef TARGET_I386
    if (env->shadow_cc_dst || env->shadow_cc_src || env->shadow_cc_src2) {
        symbolic_flag = 1;
    }
    #elif defined(TARGET_AARCH64)
    if (env->shadow_CF || env->shadow_NF || env->shadow_VF || env->shadow_ZF) {
        symbolic_flag = 1;
    }
    #endif

    // TO DO: Should we add support for the equivalent NEON registers in ARM?
    #ifdef TARGET_I386
    if (!symbolic_flag && sse_operation) {
        int size = sizeof(env->xmm_regs);
        uintptr_t xmm_reg_addr = (uintptr_t)env->xmm_regs;
        uint64_t xmm_reg = 0;
        for (uintptr_t addr = xmm_reg_addr; addr < xmm_reg_addr + size; addr+=8) {
            xmm_reg = dfsan_read_label((uint8_t *)addr, 8);
            if (xmm_reg != 0) {
                symbolic_flag = 1;
                break;
            }
        }
    }
    #endif
    second_ccache_flag = symbolic_flag;
    if (second_ccache_flag == 0) {
        CPUState *cs = env_cpu(env);
        /* Leaving symbolic mode: the concrete-mode taint checks matter
         * again, so make sure they are being emitted.  This is the catch-all
         * for the gate -- whatever introduced the taint, execution has to
         * come back through here before concrete TBs run again. */
        symsan_refresh_shadow_gate(cs);
        cpu_loop_exit_noexc(cs);
    }
}
void HELPER(symsan_check_state)(CPUArchState *env) {
    int symbolic_flag = 0;
    #ifdef TARGET_AARCH64 // TO DO: Do this in the rest of the for loops

    /* ARM is a little different; 64/32 bit mode switches involve using
     * a fundamentally different set of registers rather than the 32 LSBs of
     * the first half. 32-bit x86 on an x86-64 chip, by contrast, shares the
     * same registers in both modes.
     */
    if (env->aarch64) {
        // Register 31 is always zero/sp register, so we're not checking it
        for (unsigned char i=0; i<31;i++) {
            if (env->shadow_xregs[i]) {
                symbolic_flag = 1;
                break;
            }
        }
    }
    else {
        // 32-bit mode check
        for (unsigned char i=0; i<16;i++) {
            if (env->shadow_regs[i]) {
                symbolic_flag = 1;
                break;
            }
        }
    }
    #elif defined(TARGET_ARM)
    for (unsigned char i=0; i<16;i++) {
        if (env->shadow_regs[i]) {
            symbolic_flag = 1;
            break;
        }
    }
    #else
    for (unsigned char i=0; i<CPU_NB_REGS;i++) {
        if (env->shadow_regs[i]){
            symbolic_flag = 1;
            break;
        }
    }
    #endif
    if (symbolic_flag) {
        second_ccache_flag = 1;
        return;
    }
    #ifdef TARGET_I386
    if (env->shadow_cc_dst || env->shadow_cc_src || env->shadow_cc_src2) {
        symbolic_flag = 1;
    }
    #elif defined(TARGET_AARCH64)
    if (env->shadow_CF || env->shadow_NF || env->shadow_VF || env->shadow_ZF) {
        symbolic_flag = 1;
    }
    #endif

    #ifdef TARGET_I386
    if (!symbolic_flag && sse_operation) {
        int size = sizeof(env->xmm_regs);
        uintptr_t xmm_reg_addr = (uintptr_t)env->xmm_regs;
        uint64_t xmm_reg = 0;
        for (uintptr_t addr = xmm_reg_addr; addr < xmm_reg_addr + size; addr+=8) {
            xmm_reg = dfsan_read_label((uint8_t *)addr, 8);
            if (xmm_reg != 0) {
                symbolic_flag = 1;
                break;
            }
        }
    }
    #endif
    second_ccache_flag = symbolic_flag;
    if (second_ccache_flag == 0) {
        /* See symsan_check_state_switch(): re-arm the concrete-mode checks on
         * the way out of symbolic mode.  This path does not exit the cpu loop,
         * so the tb_flush() inside is what makes the new TBs take effect. */
        symsan_refresh_shadow_gate(env_cpu(env));
    }
}

void HELPER(symsan_check_state_no_sse)(CPUArchState *env) {
    int symbolic_flag = 0;
    #ifdef TARGET_AARCH64 // TO DO: Do this in the rest of the for loops

    /* ARM is a little different; 64/32 bit mode switches involve using
     * a fundamentally different set of registers rather than the 32 LSBs of
     * the first half. 32-bit x86 on an x86-64 chip, by contrast, shares the
     * same registers in both modes.
     */
    if (env->aarch64) {
        // Register 31 is always zero/sp register, so we're not checking it
        for (unsigned char i=0; i<31;i++) {
            if (env->shadow_xregs[i]) {
                symbolic_flag = 1;
                break;
            }
        }
    }
    else {
        // 32-bit mode check
        for (unsigned char i=0; i<16;i++) {
            if (env->shadow_regs[i]) {
                symbolic_flag = 1;
                break;
            }
        }
    }
    #elif defined(TARGET_ARM)
    for (unsigned char i=0; i<16;i++) {
        if (env->shadow_regs[i]) {
            symbolic_flag = 1;
            break;
        }
    }
    #else
    for (unsigned char i=0; i<CPU_NB_REGS;i++) {
        if (env->shadow_regs[i]){
            symbolic_flag = 1;
            break;
        }
    }
    #endif
    if (symbolic_flag) {
        second_ccache_flag = 1;
        //if (!noSymbolicData) fprintf(stderr, "block 0x%lx state symbolic\n", env->eip);
        return;
    }
    #ifdef TARGET_I386
    if (env->shadow_cc_dst || env->shadow_cc_src || env->shadow_cc_src2) {
        symbolic_flag = 1;
    }
    #elif defined(TARGET_AARCH64)
    if (env->shadow_CF || env->shadow_NF || env->shadow_VF || env->shadow_ZF) {
        symbolic_flag = 1;
    }

    /* AArch64 Qn is the low 128 bits of Zn. Keep using the symbolic code
     * cache while any NEON register contains symbolic data. */

    // Isn't env->aarch64 redundant? This is already in an #ifdef for TARGET_AARCH64.
    // Let's not waste CPU cycles on checks that'll always evaluate to true.

    //if (!symbolic_flag && env->aarch64) {
    if (!symbolic_flag) {
        // We're iterating from 0 to 32; we don't need 32 bits of precision. Changed from unsigned int to unsigned char accordingly.
        for (unsigned char i = 0; i < 32; i++) {
            if (!dfsan_region_is_concrete(env->vfp.zregs[i].d,
                                          2 * sizeof(env->vfp.zregs[i].d[0]))) {
                symbolic_flag = 1;
                break;
            }
        }
    }

    #endif
    second_ccache_flag = symbolic_flag;
    // if (!noSymbolicData) fprintf(stderr, "block 0x%lx state %s\n", env->eip, second_ccache_flag?"symbolic":"concrete");
    if (second_ccache_flag == 0) {
        CPUState *cs = env_cpu(env);
        /* Leaving symbolic mode: the concrete-mode taint checks matter
         * again, so make sure they are being emitted.  This is the catch-all
         * for the gate -- whatever introduced the taint, execution has to
         * come back through here before concrete TBs run again. */
        symsan_refresh_shadow_gate(cs);
        cpu_loop_exit_noexc(cs);
    }
}

void HELPER(symsan_block_count)(uint64_t is_print) {
    if (second_ccache_flag) {
        ++symbolic_count;
    } else {
        ++concrete_count;
    }
    if (is_print) {
        fprintf(stderr, "symbolic count %ld concrete count %ld total %ld\n",
                symbolic_count, concrete_count,
                symbolic_count + concrete_count);
    }
}

// void HELPER(symsan_notify_call)(uint64_t func_addr)
// {
//     addContextRecording(func_addr);
// }
