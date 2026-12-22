#include "qemu/osdep.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "cpu.h"
#include "dfsan_interface.h"
#include "disas/capstone.h"
#include "exec/address-spaces.h"
#include "exec/cpu-all.h"
#include "exec/exec-all.h"
#include "exec/cpu_ldst.h"
#include "exec/tcg-runtime-symsan-ext.h"
#include "linux-user/ia-rpc.h"
#include "qapi/error.h"
#include "qapi/qmp/qdict.h"
#include "qapi/qmp/qjson.h"
#include "qapi/qmp/qlist.h"
#include "qapi/qmp/qnum.h"
#include "qapi/qmp/qstring.h"
#include "qemu/cutils.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"
#include "qemu/rcu.h"
#include "qemu/thread.h"
#include "migration/snapshot.h"
#include "sysemu/cpus.h"
#include "sysemu/sysemu.h"

typedef union IADfsanData {
    uint64_t i;
    float f;
    double d;
} IADfsanData;

typedef struct IADfsanLabelInfo {
    dfsan_label l1;
    dfsan_label l2;
    IADfsanData op1;
    IADfsanData op2;
    uint16_t op;
    uint16_t size;
    uint32_t hash;
    uint64_t pc;
} __attribute__((aligned(8), packed)) IADfsanLabelInfo;

#define IA_OP_LOADADDR ((uint16_t)(Ite - 1))

typedef struct IAPathConstraintEntry {
    uint64_t pc;
    uint64_t context;
    dfsan_label label;
    bool taken;
    bool exportable;
} IAPathConstraintEntry;

#ifndef DFSAN_SOLVE_PATH_CONSTRAINT_TYPES
#define DFSAN_SOLVE_PATH_CONSTRAINT_TYPES
typedef struct {
    uint64_t offset;
    uint8_t value;
} dfsan_solve_assignment;

typedef struct {
    dfsan_label load_label;
    dfsan_label addr_label;
    uint64_t concrete_addr;
    uint64_t concrete_value;
    uint64_t pc;
    uint16_t size;
} dfsan_solve_assumption;
#endif

extern IADfsanLabelInfo *dfsan_get_label_info(dfsan_label label);
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"
extern int __attribute__((weak)) dfsan_is_branch_condition_label(dfsan_label label);
extern int __attribute__((weak)) dfsan_get_branch_direction(dfsan_label label,
                                                            uint8_t *taken);
extern size_t __attribute__((weak)) dfsan_get_nested_constraint_count(dfsan_label label);
extern size_t __attribute__((weak)) dfsan_get_nested_constraints(dfsan_label label,
                                                                 dfsan_label *out,
                                                                 size_t capacity);
extern size_t __attribute__((weak)) dfsan_get_nested_constraint_directions(dfsan_label label,
                                                                           uint8_t *out,
                                                                           size_t capacity);
extern int __attribute__((weak)) dfsan_solve_path_constraint(
    dfsan_label label, uint8_t desired_taken,
    dfsan_solve_assignment *assignments, size_t assignment_capacity,
    size_t *assignment_count, dfsan_solve_assumption *assumptions,
    size_t assumption_capacity, size_t *assumption_count,
    char *error, size_t error_capacity);

extern int __attribute__((weak)) dfsan_query_value_range(
    dfsan_label label, uint64_t lo_bound, uint64_t hi_bound, uint64_t base,
    uint64_t *out_seed, uint64_t *out_min, uint64_t *out_max, size_t *assumption_count,
    char *error, size_t error_capacity);

extern int __attribute__((weak)) dfsan_query_value_eq(
    dfsan_label label, uint64_t target, dfsan_solve_assignment *assignments,
    size_t assignment_capacity, size_t *assignment_count,
    size_t *assumption_count, char *error, size_t error_capacity);

extern int __attribute__((weak)) dfsan_query_value_candidate(
    dfsan_label label, uint64_t minimum, uint64_t maximum, uint64_t *out_value,
    dfsan_solve_assignment *assignments, size_t assignment_capacity,
    size_t *assignment_count, size_t *assumption_count,
    char *error, size_t error_capacity);

extern int __attribute__((weak)) dfsan_get_path_constraint_text(
    dfsan_label label, uint8_t desired_taken, uint8_t want_evaluated,
    char *smt2_out, size_t smt2_capacity, size_t *smt2_len,
    char *evaluated_out, size_t evaluated_capacity, size_t *evaluated_len,
    char *error, size_t error_capacity);

extern void __attribute__((weak)) dfsan_begin_value_solver_capture(void);
extern void __attribute__((weak)) dfsan_begin_value_query_capture(void);
extern int __attribute__((weak)) dfsan_set_value_query_relaxation_profile(unsigned profile);
extern int __attribute__((weak)) dfsan_get_value_query_seed(
    dfsan_label label, uint64_t *out_value, dfsan_solve_assignment *assignments,
    size_t assignment_capacity, size_t *assignment_count,
    char *error, size_t error_capacity);

extern int __attribute__((weak)) dfsan_export_value_solver(
    dfsan_label label, char *json_out, size_t json_capacity, size_t *json_len,
    char *error, size_t error_capacity);

typedef struct { uint64_t start; uint64_t end; } dfsan_pc_range;
#define DFSAN_MAX_PC_FILTER_RANGES 64

extern int __attribute__((weak)) dfsan_set_constraint_pc_filter(
    const dfsan_pc_range *ranges, size_t count);

extern void __attribute__((weak)) dfsan_clear_constraint_pc_filter(void);

extern size_t __attribute__((weak)) dfsan_get_constraint_pc_filter(
    dfsan_pc_range *out, size_t capacity);

extern int __attribute__((weak)) dfsan_set_taint_pc_filter(
    const dfsan_pc_range *ranges, size_t count);

extern void __attribute__((weak)) dfsan_clear_taint_pc_filter(void);
#pragma GCC diagnostic pop

#define IA_EXPR_MAX_DEPTH 24
#define IA_MAX_BREAKPOINTS 256
#define IA_MAX_SYMBOLIZE_BYTES 65536
#define IA_INDIRECT_EDGE_SLOTS 8192
#define IA_INDIRECT_EDGE_MAX 4096
#define IA_CALLSTACK_MAX 64

typedef struct IAIndirectEdgeSlot {
    uint64_t from_pc;
    uint64_t to_pc;
    uint8_t is_call;
    uint8_t used;
} IAIndirectEdgeSlot;

typedef struct IACallFrame {
    uint64_t callsite_pc;
    uint64_t ret_pc;
    uint64_t sp;
    uint64_t hash;
} IACallFrame;
#define IA_EXPR_MAX_CHARS 2048

typedef struct IAState {
    QemuMutex lock;
    QemuCond cond;
    bool primitives_initialized;
    bool enabled;
    bool attached;
    bool shutting_down;
    IAExecState exec_state;
    int exit_code;
    bool has_exit_code;
    int listen_fd;
    char *socket_path;
    CPUState *current_cpu;
    /* CPU latched at a stop decision. current_cpu is overwritten by any
     * vCPU still executing during the vm_stop() handshake, so it cannot
     * identify which CPU stopped; paused-state queries use this instead.
     * NULL when the pause did not originate from a stop decision. */
    CPUState *stop_cpu;
    CPUState *step_cpu;
    uint64_t block_budget;
    uint64_t instruction_budget;
    bool stop_address_enabled;
    bool stop_address_set_enabled;
    bool stop_address_matched;
    uint64_t stop_address;
    uint64_t stop_addresses[64];
    size_t stop_address_count;
    struct {
        uint64_t address;
        uint64_t size;
    } write_watchpoints[1024];
    size_t write_watchpoint_count;
    bool write_watchpoint_matched;
    uint64_t write_watchpoint_address;
    uint64_t write_watchpoint_size;
    uint64_t write_watchpoint_hit_address;
    uint64_t write_watchpoint_hit_size;
    uint64_t write_watchpoint_hit_pc;
    bool write_watchpoint_skip_once;
    uint64_t write_watchpoint_skip_address;
    uint64_t write_watchpoint_skip_size;
    uint64_t write_watchpoint_skip_pc;

    struct {
        uint64_t address;
        uint64_t size;
    } read_watchpoints[1024];
    size_t read_watchpoint_count;
    bool read_watchpoint_matched;
    uint64_t read_watchpoint_address;
    uint64_t read_watchpoint_size;
    uint64_t read_watchpoint_hit_address;
    uint64_t read_watchpoint_hit_size;
    uint64_t read_watchpoint_hit_pc;
    bool read_watchpoint_skip_once;
    uint64_t read_watchpoint_skip_address;
    uint64_t read_watchpoint_skip_size;
    uint64_t read_watchpoint_skip_pc;

    uint64_t last_block_pc;
    uint64_t last_insn_pc;
    uint64_t last_matched_pc;
    /* Persistent breakpoints: survive resumes until replaced/cleared. Only
     * instructions at these PCs get the stop hook when no other
     * instrumentation is active, so armed breakpoints cost ~nothing. */
    struct {
        uint64_t address;
        uint64_t root;      /* cr3 / ttbr0_el1 page-table root, 0 = any */
        int privilege;      /* x86 CPL / AArch64 EL, -1 = any */
    } breakpoints[IA_MAX_BREAKPOINTS];
    size_t breakpoint_count;
    bool breakpoint_matched;
    uint64_t breakpoint_hit_pc;
    /* The instruction a CPU stopped at must not re-trigger a breakpoint on
     * the first execution after resuming (GDB continue semantics). */
    uint64_t resume_skip_pc;
    CPUState *resume_skip_cpu;
    FILE *trace_file;
    char *trace_path;
    uint64_t trace_seq;
    /*
    struct {
        uint64_t pc;
        dfsan_label label;
        bool taken;
        bool exportable;
    } path_constraints[256];
    */
    GArray *path_constraints;
    uint64_t symbolic_value_next_offset;
    IAIndirectEdgeSlot indirect_edges[IA_INDIRECT_EDGE_SLOTS];
    size_t indirect_edges_count;
    QemuThread server_thread;
} IAState;

static __thread uint64_t ia_insn_pc;
static __thread IACallFrame ia_callstack[IA_CALLSTACK_MAX];
static __thread size_t ia_callstack_depth;
static __thread uint64_t ia_callstack_hash;

uint64_t ia_get_current_insn_pc(uint64_t fallback_pc)
{
    return ia_insn_pc ? ia_insn_pc : fallback_pc;
}

static IAState ia_state = {
    .listen_fd = -1,
};

bool ia_instrumentation_active = false; // To prevent performance penalty
bool ia_breakpoints_armed = false; /* read lock-free by translators/helpers */
static void ia_update_active_flag_locked(void); // Function declaration for active flag updater

static QDict *ia_make_error_response(int64_t id, const char *code,
                                     const char *message);
static QDict *ia_make_ok_response(int64_t id, QDict *result);
static void ia_trace_close_locked(void);

static target_ulong get_pc(CPUArchState *env)
{
    target_ulong pc, cs_base;
    uint32_t flags;

    cpu_get_tb_cpu_state(env, &pc, &cs_base, &flags);
    return pc;
}

static void ia_clear_watchpoint_match_locked(void)
{
    ia_state.write_watchpoint_matched = false;
    ia_state.write_watchpoint_address = 0;
    ia_state.write_watchpoint_size = 0;
    ia_state.write_watchpoint_hit_address = 0;
    ia_state.write_watchpoint_hit_size = 0;
    ia_state.write_watchpoint_hit_pc = 0;
}

static void ia_clear_watchpoint_skip_locked(void)
{
    ia_state.write_watchpoint_skip_once = false;
    ia_state.write_watchpoint_skip_address = 0;
    ia_state.write_watchpoint_skip_size = 0;
    ia_state.write_watchpoint_skip_pc = 0;
}

static void ia_clear_read_watchpoint_match_locked(void)
{
    ia_state.read_watchpoint_matched = false;
    ia_state.read_watchpoint_address = 0;
    ia_state.read_watchpoint_size = 0;
    ia_state.read_watchpoint_hit_address = 0;
    ia_state.read_watchpoint_hit_size = 0;
    ia_state.read_watchpoint_hit_pc = 0;
}

static void ia_clear_read_watchpoint_skip_locked(void)
{
    ia_state.read_watchpoint_skip_once = false;
    ia_state.read_watchpoint_skip_address = 0;
    ia_state.read_watchpoint_skip_size = 0;
    ia_state.read_watchpoint_skip_pc = 0;
}

static bool ia_ranges_overlap(uint64_t left_start, uint64_t left_size,
                              uint64_t right_start, uint64_t right_size)
{
    uint64_t left_end = left_start + left_size;
    uint64_t right_end = right_start + right_size;
    if (left_end < left_start) left_end = UINT64_MAX;
    if (right_end < right_start) right_end = UINT64_MAX;
    return left_start < right_end && right_start < left_end;
}

static bool ia_debug_path_constraints_enabled(void)
{
    static int cached = -1;

    if (cached == -1) {
        const char *env = getenv("IA_DEBUG_PATH_CONSTRAINTS");
        cached = (env && env[0] && strcmp(env, "0") != 0) ? 1 : 0;
    }
    return cached != 0;
}

static bool ia_symbolic_mode_active(void)
{
#ifdef CONFIG_2nd_CCACHE
    return ia_state.current_cpu && ia_state.current_cpu->symfit_symbolic_mode != 0;
#else
    return false;
#endif
}

static void ia_ensure_symbolic_mode_active(CPUState *cpu)
{
#ifdef CONFIG_2nd_CCACHE
    cpu->symfit_symbolic_mode = 1;
    if (noSymbolicData != 0) {
        noSymbolicData = 0;
    }
#endif
    /* Taint may have just been introduced, which makes the concrete-mode
     * taint checks necessary again.  Idempotent and cheap once the gate is
     * open; see symsan_refresh_shadow_gate(). */
    symsan_refresh_shadow_gate(ia_state.current_cpu);
}

static void ia_init_primitives_once(void)
{
    if (!ia_state.primitives_initialized) {
        qemu_mutex_init(&ia_state.lock);
        qemu_cond_init(&ia_state.cond);
        ia_state.primitives_initialized = true;
    }
}

static void ia_softmmu_vm_start(void)
{
    qemu_mutex_lock(&ia_state.lock);
    ia_state.breakpoint_matched = false;
    qemu_mutex_unlock(&ia_state.lock);
    qemu_mutex_lock_iothread();
    vm_start();
    qemu_mutex_unlock_iothread();
}

static void ia_softmmu_vm_stop(void)
{
    if (qemu_in_vcpu_thread()) {
        vm_stop(RUN_STATE_PAUSED);
        return;
    }

    qemu_mutex_lock_iothread();
    vm_stop(RUN_STATE_PAUSED);
    qemu_mutex_unlock_iothread();
}

static const char *ia_status_string_locked(void)
{
    switch (ia_state.exec_state) {
    case IA_EXEC_IDLE:
        return "idle";
    case IA_EXEC_RUNNING:
        return "running";
    case IA_EXEC_PAUSED:
        return "paused";
    case IA_EXEC_EXITED:
        return "exited";
    default:
        return "idle";
    }
}

static bool ia_inspection_available_locked(void)
{
    return ia_state.exec_state != IA_EXEC_RUNNING;
}

static void ia_set_paused_locked(void)
{
    ia_state.block_budget = 0;
    ia_state.instruction_budget = 0;
    ia_state.stop_address_enabled = false;
    ia_state.stop_address_set_enabled = false;
    ia_state.stop_address_count = 0;
    ia_state.stop_cpu = NULL;
    ia_state.resume_skip_cpu = NULL;
    ia_state.exec_state = IA_EXEC_PAUSED;
    ia_update_active_flag_locked(); // For performance issue fix
    qemu_cond_broadcast(&ia_state.cond);
}

/* Execution deadlines belong to the server; a client socket timeout cannot
 * cancel a handler occupying this single-client endpoint. */
static int64_t ia_execution_deadline(QDict *params)
{
    int64_t ms = params ? qdict_get_try_int(params, "timeout_ms", 30000) : 30000;
    ms = MAX(1, MIN(ms, 3600000));
    return g_get_monotonic_time() + ms * 1000;
}

static bool ia_wait_execution_locked(int64_t deadline)
{
    int64_t remaining = deadline - g_get_monotonic_time();
    if (remaining > 0) {
        /* This QEMU version has no portable timed QemuCond wait. Poll only
         * on the RPC thread, releasing the state mutex for the vCPUs. */
        qemu_mutex_unlock(&ia_state.lock);
        g_usleep(MIN(remaining, 10000));
        qemu_mutex_lock(&ia_state.lock);
        return false;
    }
    ia_state.exec_state = IA_EXEC_PAUSED;
    ia_update_active_flag_locked();
    qemu_cond_broadcast(&ia_state.cond);
    return true;
}

static void ia_trace_emit_basic_block(CPUState *cpu, vaddr pc)
{
    if (!ia_state.trace_file) {
        return;
    }

    ia_state.trace_seq++;
    fprintf(
        ia_state.trace_file,
        "{\"event_id\":\"e-%" PRIu64 "\",\"seq\":%" PRIu64 ",\"type\":\"basic_block\","
        "\"timestamp\":%.6f,\"pc\":\"0x%" PRIx64 "\",\"thread_id\":\"1\",\"cpu_id\":%d,"
        "\"payload\":{\"start\":\"0x%" PRIx64 "\",\"end\":\"0x%" PRIx64 "\",\"instruction_count\":1}}\n",
        ia_state.trace_seq,
        ia_state.trace_seq,
        (double)g_get_real_time() / 1000000.0,
        (uint64_t)pc,
        cpu ? cpu->cpu_index : 0,
        (uint64_t)pc,
        (uint64_t)pc);
    fflush(ia_state.trace_file);
}

static void ia_trace_emit_backend_ready(void)
{
    if (!ia_state.trace_file) {
        return;
    }

    ia_state.trace_seq++;
    fprintf(
        ia_state.trace_file,
        "{\"event_id\":\"e-%" PRIu64 "\",\"seq\":%" PRIu64 ",\"type\":\"backend_ready\","
        "\"timestamp\":%.6f,\"pc\":null,\"thread_id\":null,\"cpu_id\":null,"
        "\"payload\":{\"status\":\"attached\"}}\n",
        ia_state.trace_seq,
        ia_state.trace_seq,
        (double)g_get_real_time() / 1000000.0);
    fflush(ia_state.trace_file);
}

static bool ia_trace_open_locked(const char *requested_path, Error **errp)
{
    g_autofree char *trace_path = NULL;
    g_autofree char *trace_dir = NULL;
    int fd;

    ia_trace_close_locked();
    g_clear_pointer(&ia_state.trace_path, g_free);
    ia_state.trace_seq = 0;

    if (requested_path && requested_path[0] != '\0') {
        trace_path = g_strdup(requested_path);
        fd = open(trace_path, O_CREAT | O_TRUNC | O_RDWR, 0600);
    } else {
        const char *socket_path = ia_state.socket_path ? ia_state.socket_path : g_get_tmp_dir();
        trace_dir = g_path_get_dirname(socket_path);
        trace_path = g_strdup_printf("%s/symfit-trace-XXXXXX", trace_dir);
        fd = g_mkstemp(trace_path);
    }

    if (fd < 0) {
        error_setg(errp, "failed to create trace file: %s", strerror(errno));
        return false;
    }

    ia_state.trace_file = fdopen(fd, "a+");
    if (!ia_state.trace_file) {
        close(fd);
        error_setg(errp, "failed to open trace file stream: %s", strerror(errno));
        return false;
    }

    setvbuf(ia_state.trace_file, NULL, _IOLBF, 0);
    ia_state.trace_path = g_strdup(trace_path);
    ia_trace_emit_backend_ready();
    return true;
}

static void ia_trace_close_locked(void)
{
    if (ia_state.trace_file) {
        fclose(ia_state.trace_file);
        ia_state.trace_file = NULL;
    }
}

static void ia_trace_append_status_locked(QDict *dict)
{
    qdict_put_bool(dict, "trace_active", ia_state.trace_file != NULL);
    if (ia_state.trace_path) {
        qdict_put_str(dict, "trace_file", ia_state.trace_path);
    }
    if (ia_state.trace_file) {
        qdict_put_str(dict, "trace_kind", "basic_block");
    }
}

static const char *ia_label_op_name(uint16_t op)
{
    switch (op & 0xff) {
    case 0: return "Input";
    case Not: return "Not";
    case Neg: return "Neg";
    case Add: return "Add";
    case Sub: return "Sub";
    case Mul: return "Mul";
    case UDiv: return "UDiv";
    case SDiv: return "SDiv";
    case URem: return "URem";
    case SRem: return "SRem";
    case Shl: return "Shl";
    case LShr: return "LShr";
    case AShr: return "AShr";
    case And: return "And";
    case Or: return "Or";
    case Xor: return "Xor";
    case Trunc: return "Trunc";
    case ZExt: return "ZExt";
    case SExt: return "SExt";
    case PtrToInt: return "PtrToInt";
    case IntToPtr: return "IntToPtr";
    case ICmp: return "ICmp";
    case Alloca: return "Alloca";
    case Load: return "Load";
    case IA_OP_LOADADDR: return "LoadAddr";
    case Extract: return "Extract";
    case Concat: return "Concat";
    case Arg: return "Arg";
    case fmemcmp: return "fmemcmp";
    case fsize: return "fsize";
    case Ite: return "Ite";
    default: return "Unknown";
    }
}

static bool ia_parse_label_param(QDict *params, const char *name,
                                 dfsan_label *out_label, Error **errp)
{
    const char *label_str = qdict_get_try_str(params, name);
    uint64_t label_raw;

    if (!label_str || qemu_strtou64(label_str, NULL, 0, &label_raw) != 0) {
        error_setg(errp, "%s must be a hex string", name);
        return false;
    }
    if (label_raw > UINT32_MAX) {
        error_setg(errp, "%s is out of range", name);
        return false;
    }

    *out_label = (dfsan_label)label_raw;
    return true;
}

static QDict *ia_make_symbolic_label_entry(dfsan_label label)
{
    IADfsanLabelInfo *info = NULL;
    g_autofree char *label_hex = NULL;
    g_autofree char *simplified = NULL;
    QDict *entry = qdict_new();
    size_t needed;
    size_t max_label = dfsan_get_label_count();

    if (label != 0 && label <= max_label) {
        info = dfsan_get_label_info(label);
    }

    needed = 0;
    if (info != NULL) {
        needed = dfsan_format_simplified_expression(label, NULL, 0);
    }
    if (needed == 0) {
        simplified = g_strdup("<unavailable>");
    } else {
        simplified = g_malloc(needed + 1);
        if (dfsan_format_simplified_expression(label, simplified, needed + 1) == 0) {
            g_free(simplified);
            simplified = g_strdup("<unavailable>");
        }
    }
    label_hex = g_strdup_printf("0x%x", label);

    qdict_put_str(entry, "label", label_hex);
    qdict_put_str(entry, "expression", simplified);
    qdict_put_str(entry, "op", ia_label_op_name(info ? info->op : 0xffff));
    if (info) {
        qdict_put_int(entry, "size", info->size);
        qdict_put_int(entry, "left_label", info->l1);
        qdict_put_int(entry, "right_label", info->l2);
        qdict_put_int(entry, "op1", info->op1.i);
        qdict_put_int(entry, "op2", info->op2.i);

        if ((info->op & 0xff) == Load || (info->op & 0xff) == IA_OP_LOADADDR) {
            dfsan_label addr_label = 0;
            target_ulong concrete_addr = 0;
            uint64_t concrete_value = 0;
            uint64_t pc = 0;
            QDict *load = qdict_new();

            /*
            qdict_put_int(load, "byte_count", info->l2);
            if (symsan_find_load_metadata_for_label(
            */
            qdict_put_int(load, "byte_count", info->size / 8);
            if ((info->op & 0xff) == IA_OP_LOADADDR) {
                g_autofree char *addr_label_hex =
                    g_strdup_printf("0x%x", info->l1);
                g_autofree char *content_label_hex =
                    g_strdup_printf("0x%x", info->l2);
                g_autofree char *concrete_addr_hex =
                    g_strdup_printf("0x%" PRIx64, info->op1.i);
                g_autofree char *concrete_value_hex =
                    g_strdup_printf("0x%" PRIx64, info->op2.i);
                g_autofree char *pc_hex =
                    g_strdup_printf("0x%" PRIx64, info->pc);

                qdict_put_str(load, "kind", "symbolic_address");
                qdict_put_str(load, "address_label", addr_label_hex);
                qdict_put_str(load, "content_label", content_label_hex);
                qdict_put_str(load, "concrete_address", concrete_addr_hex);
                qdict_put_str(load, "concrete_value", concrete_value_hex);
                qdict_put_str(load, "pc", pc_hex);
            } else if (symsan_find_load_metadata_for_label(
                    label, &addr_label, &concrete_addr, &concrete_value, &pc)) {
                g_autofree char *addr_label_hex =
                    g_strdup_printf("0x%x", addr_label);
                g_autofree char *concrete_addr_hex =
                    g_strdup_printf("0x%" PRIx64, (uint64_t)concrete_addr);
                g_autofree char *concrete_value_hex =
                    g_strdup_printf("0x%" PRIx64, concrete_value);
                g_autofree char *pc_hex =
                    g_strdup_printf("0x%" PRIx64, pc);

                qdict_put_str(load, "kind", "symbolic_address");
                qdict_put_str(load, "address_label", addr_label_hex);
                qdict_put_str(load, "concrete_address", concrete_addr_hex);
                qdict_put_str(load, "concrete_value", concrete_value_hex);
                qdict_put_str(load, "pc", pc_hex);
            } else {
                IADfsanLabelInfo *first = dfsan_get_label_info(info->l1);

                if (first && (first->op & 0xff) == 0 && first->size == 8) {
                    qdict_put_str(load, "kind", "input_bytes");
                    qdict_put_int(load, "first_input_offset", first->op1.i);
                } else {
                    qdict_put_str(load, "kind", "unresolved");
                }
            }
            qdict_put(entry, "load", load);
        }
    }
    return entry;
}

static QDict *ia_make_symbolic_label_entry_with_taken(dfsan_label label, bool taken)
{
    QDict *entry = ia_make_symbolic_label_entry(label);

    qdict_put_bool(entry, "taken", taken);
    return entry;
}

static void ia_append_path_constraint_entry(QList *entries, uint64_t pc,
                                            dfsan_label label, bool taken,
                                            bool exportable, uint64_t context)
{
    QDict *entry = ia_make_symbolic_label_entry(label);
    g_autofree char *pc_hex = g_strdup_printf("0x%" PRIx64, pc);
    g_autofree char *ctx_hex = g_strdup_printf("0x%" PRIx64, context);

    qdict_put_str(entry, "pc", pc_hex);
    qdict_put_str(entry, "context", ctx_hex);
    qdict_put_bool(entry, "taken", taken);
    qdict_put_bool(entry, "exportable", exportable);
    qlist_append(entries, entry);
}

static uint64_t ia_mask_for_bits(uint16_t size)
{
    if (size == 0 || size >= 64) {
        return UINT64_MAX;
    }
    return (1ULL << size) - 1ULL;
}

static void ia_append_subexpr_label(GString *out, dfsan_label label)
{
    g_string_append_printf(out, "<0x%x>", label);
}

static const char *ia_c_int_type_name(uint16_t size, bool is_signed)
{
    switch (size) {
    case 8:
        return is_signed ? "int8_t" : "uint8_t";
    case 16:
        return is_signed ? "int16_t" : "uint16_t";
    case 32:
        return is_signed ? "int32_t" : "uint32_t";
    case 64:
        return is_signed ? "int64_t" : "uint64_t";
    default:
        return is_signed ? "int64_t" : "uint64_t";
    }
}

static int64_t ia_sign_extend_immediate(uint16_t size, uint64_t imm)
{
    uint64_t masked = imm & ia_mask_for_bits(size);

    if (size == 0 || size >= 64) {
        return (int64_t)masked;
    }
    if ((masked & (1ULL << (size - 1))) == 0) {
        return (int64_t)masked;
    }
    return (int64_t)(masked | ~ia_mask_for_bits(size));
}

static void ia_append_immediate(GString *out, uint16_t size, uint64_t imm)
{
    uint64_t masked;
    int64_t signed_value;

    if (size == 1) {
        g_string_append(out, imm ? "true" : "false");
        return;
    }

    masked = imm & ia_mask_for_bits(size);
    signed_value = ia_sign_extend_immediate(size, imm);
    if (signed_value < 0 && signed_value >= -4096) {
        g_string_append_printf(out, "%" PRId64, signed_value);
        return;
    }
    if (masked <= 9) {
        g_string_append_printf(out, "%" PRIu64, masked);
        return;
    }
    g_string_append_printf(out, "0x%" PRIx64, masked);
}

static bool ia_format_symbolic_expression_inner(GString *out, dfsan_label label,
                                                unsigned depth);

static bool ia_append_operand(GString *out, dfsan_label child, uint16_t size,
                              uint64_t imm, unsigned depth)
{
    if (child != 0) {
        return ia_format_symbolic_expression_inner(out, child, depth + 1);
    }
    ia_append_immediate(out, size, imm);
    return true;
}

static const char *ia_c_binary_op(uint16_t op)
{
    switch (op) {
    case Add: return "+";
    case Sub: return "-";
    case Mul: return "*";
    case UDiv:
    case SDiv: return "/";
    case URem:
    case SRem: return "%";
    case Shl: return "<<";
    case LShr:
    case AShr: return ">>";
    case And: return "&";
    case Or: return "|";
    case Xor: return "^";
    case Concat: return "/* concat */";
    default: return NULL;
    }
}

static const char *ia_icmp_predicate_symbol(uint64_t predicate)
{
    switch ((uint32_t)predicate) {
    case bveq: return "==";
    case bvneq: return "!=";
    case bvugt:
    case bvsgt: return ">";
    case bvuge:
    case bvsge: return ">=";
    case bvult:
    case bvslt: return "<";
    case bvule:
    case bvsle: return "<=";
    default: return "??";
    }
}

static bool ia_icmp_predicate_is_signed(uint64_t predicate)
{
    switch ((uint32_t)predicate) {
    case bvsgt:
    case bvsge:
    case bvslt:
    case bvsle:
        return true;
    default:
        return false;
    }
}

static bool ia_format_symbolic_expression_inner(GString *out, dfsan_label label,
                                                unsigned depth)
{
    IADfsanLabelInfo *info;
    uint16_t op;
    const char *binary_op;

    if (label == 0) {
        g_string_append(out, "concrete");
        return true;
    }
    if (depth > IA_EXPR_MAX_DEPTH || out->len > IA_EXPR_MAX_CHARS) {
        ia_append_subexpr_label(out, label);
        return true;
    }

    info = dfsan_get_label_info(label);
    if (!info) {
        g_string_append(out, "<invalid-label>");
        return false;
    }

    op = info->op & 0xff;
    if (info->op == 0) {
        g_string_append_printf(out, "input(%" PRIu64 ")", info->op1.i);
        return true;
    }

    switch (op) {
    case ZExt:
    case Trunc:
        g_string_append_printf(out, "((%s) ", ia_c_int_type_name(info->size, false));
        ia_append_operand(out, info->l1, info->size, info->op1.i, depth);
        g_string_append(out, ")");
        return true;
    case SExt:
        g_string_append_printf(out, "((%s) ", ia_c_int_type_name(info->size, true));
        ia_append_operand(out, info->l1, info->size, info->op1.i, depth);
        g_string_append(out, ")");
        return true;
    case IntToPtr:
        g_string_append(out, "((uintptr_t) ");
        ia_append_operand(out, info->l1, info->size, info->op1.i, depth);
        g_string_append(out, ")");
        return true;
    case PtrToInt:
        g_string_append_printf(out, "((%s) ", ia_c_int_type_name(info->size, false));
        ia_append_operand(out, info->l1, info->size, info->op1.i, depth);
        g_string_append(out, ")");
        return true;
    case Extract:
        g_string_append(out, "(((");
        ia_append_operand(out, info->l1, info->size, info->op1.i, depth);
        g_string_append_printf(out, ") >> %" PRIu64 ") & ", info->op2.i);
        ia_append_immediate(out, info->size, ia_mask_for_bits(info->size));
        g_string_append(out, ")");
        return true;
    case Load:
        g_string_append_printf(out, "load_%s(", ia_c_int_type_name(info->size, false));
        ia_append_operand(out, info->l1, info->size, info->op1.i, depth);
        g_string_append_printf(out, ", %u)", info->l2);
        return true;
    case IA_OP_LOADADDR:
        g_string_append_printf(out, "load_%s(", ia_c_int_type_name(info->size, false));
        ia_append_operand(out, info->l1, 64, info->op1.i, depth);
        g_string_append_printf(out, " == 0x%" PRIx64 ")", info->op1.i);
        return true;
    case Not:
        g_string_append(out, "(~");
        ia_append_operand(out, info->l2, info->size, info->op2.i, depth);
        g_string_append(out, ")");
        return true;
    case Neg:
        g_string_append(out, "(-");
        ia_append_operand(out, info->l2, info->size, info->op2.i, depth);
        g_string_append(out, ")");
        return true;
    case ICmp:
        g_string_append(out, "(");
        if (ia_icmp_predicate_is_signed(info->op >> 8)) {
            g_string_append_printf(out, "(%s)(", ia_c_int_type_name(info->size, true));
            ia_append_operand(out, info->l1, info->size, info->op1.i, depth);
            g_string_append(out, ")");
        } else {
            ia_append_operand(out, info->l1, info->size, info->op1.i, depth);
        }
        g_string_append_printf(out, " %s ", ia_icmp_predicate_symbol(info->op >> 8));
        if (ia_icmp_predicate_is_signed(info->op >> 8)) {
            g_string_append_printf(out, "(%s)(", ia_c_int_type_name(info->size, true));
            ia_append_operand(out, info->l2, info->size, info->op2.i, depth);
            g_string_append(out, ")");
        } else {
            ia_append_operand(out, info->l2, info->size, info->op2.i, depth);
        }
        g_string_append(out, ")");
        return true;
    case fmemcmp:
        g_string_append(out, "fmemcmp(");
        ia_append_operand(out, info->l1, info->size, info->op1.i, depth);
        g_string_append(out, ", ");
        ia_append_operand(out, info->l2, info->size, info->op2.i, depth);
        g_string_append_printf(out, ", size=%u)", info->size);
        return true;
    case fsize:
        g_string_append_printf(out, "fsize(%" PRIu64 ")", info->op1.i);
        return true;
    case Ite:
        g_string_append(out, "(");
        ia_append_operand(out, info->l1, 1, info->op1.i, depth);
        g_string_append(out, " ? ");
        ia_append_immediate(out, info->size, 1);
        g_string_append(out, " : ");
        ia_append_immediate(out, info->size, 0);
        g_string_append(out, ")");
        return true;
    default:
        binary_op = ia_c_binary_op(op);
        if (binary_op) {
            g_string_append(out, "(");
            ia_append_operand(out, info->l1, info->size, info->op1.i, depth);
            g_string_append_printf(out, " %s ", binary_op);
            ia_append_operand(out, info->l2, info->size, info->op2.i, depth);
            g_string_append(out, ")");
            return true;
        }
        g_string_append_printf(out, "%s(", ia_label_op_name(info->op));
        ia_append_operand(out, info->l1, info->size, info->op1.i, depth);
        if (info->l2 != 0 || info->op2.i != 0) {
            g_string_append(out, ", ");
            ia_append_operand(out, info->l2, info->size, info->op2.i, depth);
        }
        g_string_append(out, ")");
        return true;
    }
}

static QDict *ia_make_symbolic_byte_entry(size_t offset, dfsan_label label)
{
    QDict *entry = qdict_new();
    g_autofree char *label_hex = g_strdup_printf("0x%x", label);

    qdict_put_int(entry, "offset", (int64_t)offset);
    qdict_put_str(entry, "label", label_hex);
    qdict_put_bool(entry, "symbolic", label != 0);
    return entry;
}

/*
 * Return the best-known guest PC for the current stop point.
 *
 * The instruction hook records the exact guest address in last_insn_pc before
 * signalling the RPC thread, so that value is always race-free.  Reading the
 * CPU architectural register (env->eip / env->pc) after unlocking the state
 * mutex is racy: the vCPU thread may still be inside cpu_loop_exit_restore
 * updating it.  Prefer last_insn_pc when available; fall back to the
 * architectural register only when no hook has fired yet.
 */
static bool ia_current_cpu_pc(CPUState *cpu, uint64_t *out)
{
    if (!cpu || !out) {
        return false;
    }
    if (ia_state.last_insn_pc != 0) {
        *out = ia_state.last_insn_pc;
        return true;
    }
#if defined(TARGET_X86_64) || defined(TARGET_I386)
    {
        CPUX86State *env = (CPUX86State *)cpu->env_ptr;
        *out = env->eip;
        return true;
    }
#elif defined(TARGET_AARCH64)
    {
        CPUARMState *env = (CPUARMState *)cpu->env_ptr;
        *out = env->pc;
        return true;
    }
#else
    return false;
#endif
}

#if defined(TARGET_X86_64) || defined(TARGET_I386)
static bool ia_lookup_register_binding(CPUX86State *env, const char *name,
                                       target_ulong **out_shadow,
                                       uint64_t *out_value,
                                       uint32_t *out_width_bits)
{
    int reg_index = -1;

    if (strcmp(name, "esp") == 0 || strcmp(name, "rsp") == 0) {
        reg_index = R_ESP;
    } else if (strcmp(name, "ebp") == 0 || strcmp(name, "rbp") == 0) {
        reg_index = R_EBP;
    } else if (strcmp(name, "eax") == 0 || strcmp(name, "rax") == 0) {
        reg_index = R_EAX;
    } else if (strcmp(name, "ebx") == 0 || strcmp(name, "rbx") == 0) {
        reg_index = R_EBX;
    } else if (strcmp(name, "ecx") == 0 || strcmp(name, "rcx") == 0) {
        reg_index = R_ECX;
    } else if (strcmp(name, "edx") == 0 || strcmp(name, "rdx") == 0) {
        reg_index = R_EDX;
    } else if (strcmp(name, "esi") == 0 || strcmp(name, "rsi") == 0) {
        reg_index = R_ESI;
    } else if (strcmp(name, "edi") == 0 || strcmp(name, "rdi") == 0) {
        reg_index = R_EDI;
#if defined(TARGET_X86_64)
    } else if (strcmp(name, "r8") == 0) {
        reg_index = R_R8;
    } else if (strcmp(name, "r9") == 0) {
        reg_index = R_R9;
    } else if (strcmp(name, "r10") == 0) {
        reg_index = R_R10;
    } else if (strcmp(name, "r11") == 0) {
        reg_index = R_R11;
    } else if (strcmp(name, "r12") == 0) {
        reg_index = R_R12;
    } else if (strcmp(name, "r13") == 0) {
        reg_index = R_R13;
    } else if (strcmp(name, "r14") == 0) {
        reg_index = R_R14;
    } else if (strcmp(name, "r15") == 0) {
        reg_index = R_R15;
#endif
    } else {
        return false;
    }

    if (out_shadow) {
        *out_shadow = &env->shadow_regs[reg_index];
    }
    if (out_value) {
        *out_value = env->regs[reg_index];
    }
    if (out_width_bits) {
#if defined(TARGET_X86_64)
        *out_width_bits = (name[0] == 'e') ? 32 : 64;
#else
        *out_width_bits = 32;
#endif
    }
    return true;
}

static bool ia_lookup_register_shadow(CPUX86State *env, const char *name,
                                      uint64_t *out_value, dfsan_label *out_label,
                                      uint32_t *out_width_bits)
{
    target_ulong *shadow = NULL;

    if (strcmp(name, "pc") == 0 || strcmp(name, "eip") == 0) {
        *out_value = env->eip;
        *out_label = 0;
        if (out_width_bits) {
            *out_width_bits = 32;
        }
        return true;
#if defined(TARGET_X86_64)
    } else if (strcmp(name, "rip") == 0) {
        *out_value = env->eip;
        *out_label = 0;
        if (out_width_bits) {
            *out_width_bits = 64;
        }
        return true;
    } else if (strcmp(name, "cr0") == 0) {
        *out_value = env->cr[0];
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 64; }
        return true;
    } else if (strcmp(name, "cr2") == 0) {
        *out_value = env->cr[2];
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 64; }
        return true;
    } else if (strcmp(name, "cr3") == 0) {
        *out_value = env->cr[3];
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 64; }
        return true;
    } else if (strcmp(name, "cr4") == 0) {
        *out_value = env->cr[4];
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 64; }
        return true;
    } else if (strcmp(name, "cs") == 0) {
        *out_value = env->segs[R_CS].selector;
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 16; }
        return true;
    } else if (strcmp(name, "ss") == 0) {
        *out_value = env->segs[R_SS].selector;
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 16; }
        return true;
    } else if (strcmp(name, "cpl") == 0) {
        *out_value = env->hflags & HF_CPL_MASK;
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 8; }
        return true;
    } else if (strcmp(name, "fs_base") == 0) {
        *out_value = env->segs[R_FS].base;
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 64; }
        return true;
    } else if (strcmp(name, "gs_base") == 0) {
        *out_value = env->segs[R_GS].base;
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 64; }
        return true;
    } else if (strcmp(name, "kernelgsbase") == 0 || strcmp(name, "kernel_gs_base") == 0) {
        *out_value = env->kernelgsbase;
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 64; }
        return true;
    } else if (strcmp(name, "efer") == 0) {
        *out_value = env->efer;
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 64; }
        return true;
    } else if (strcmp(name, "rflags") == 0 || strcmp(name, "eflags") == 0) {
        *out_value = cpu_compute_eflags(env);
        *out_label = 0;
        if (out_width_bits) { *out_width_bits = 64; }
        return true;
#endif
    } else if (!ia_lookup_register_binding(env, name, &shadow, out_value,
                                           out_width_bits)) {
        return false;
    }

    *out_label = *shadow;
    return true;
}

static bool ia_lookup_register(CPUX86State *env, const char *name, uint64_t *out)
{
    dfsan_label label;

    return ia_lookup_register_shadow(env, name, out, &label, NULL);
}
#endif

#if defined(TARGET_AARCH64)
static bool ia_parse_aarch64_xreg(const char *name, unsigned int *out_index)
{
    unsigned int index = 0;
    const char *p = name;

    if (*p != 'x') {
        return false;
    }
    p++;
    if (*p < '0' || *p > '9') {
        return false;
    }
    while (*p >= '0' && *p <= '9') {
        index = index * 10 + (unsigned int)(*p - '0');
        if (index > 31) {
            return false;
        }
        p++;
    }
    if (*p != '\0') {
        return false;
    }
    *out_index = index;
    return true;
}

static bool ia_lookup_register_shadow(CPUARMState *env, const char *name,
                                      uint64_t *out_value, dfsan_label *out_label,
                                      uint32_t *out_width_bits)
{
    unsigned int index;

    if (strcmp(name, "pc") == 0) {
        *out_value = env->pc;
        *out_label = 0;
    } else if (strcmp(name, "sp") == 0) {
        *out_value = env->xregs[31];
        *out_label = env->shadow_xregs[31];
    } else if (ia_parse_aarch64_xreg(name, &index)) {
        *out_value = env->xregs[index];
        *out_label = env->shadow_xregs[index];
    } else if (strcmp(name, "cpsr") == 0 || strcmp(name, "pstate") == 0) {
        *out_value = pstate_read(env);
        *out_label = 0;
        if (out_width_bits) {
            *out_width_bits = 32;
        }
        return true;
    } else if (strcmp(name, "ttbr0_el1") == 0) {
        *out_value = env->cp15.ttbr0_el[1];
        *out_label = 0;
    } else if (strcmp(name, "ttbr1_el1") == 0) {
        *out_value = env->cp15.ttbr1_el[1];
        *out_label = 0;
    } else if (strcmp(name, "tpidr_el0") == 0) {
        *out_value = env->cp15.tpidr_el[0];
        *out_label = 0;
    } else if (strcmp(name, "tpidr_el1") == 0) {
        *out_value = env->cp15.tpidr_el[1];
        *out_label = 0;
    } else if (strcmp(name, "vbar_el1") == 0) {
        *out_value = env->cp15.vbar_el[1];
        *out_label = 0;
    } else if (strcmp(name, "el") == 0) {
        *out_value = (uint64_t)arm_current_el(env);
        *out_label = 0;
        if (out_width_bits) {
            *out_width_bits = 8;
        }
        return true;
    } else {
        return false;
    }
    if (out_width_bits) {
        *out_width_bits = 64;
    }
    return true;
}

static bool ia_lookup_register(CPUARMState *env, const char *name, uint64_t *out)
{
    dfsan_label label;

    return ia_lookup_register_shadow(env, name, out, &label, NULL);
}

static bool ia_lookup_register_binding(CPUARMState *env, const char *name,
                                       target_ulong **out_shadow,
                                       uint64_t *out_value,
                                       uint32_t *out_width_bits)
{
    unsigned int index;

    if (strcmp(name, "pc") == 0) {
        return false;
    } else if (strcmp(name, "sp") == 0) {
        index = 31;
    } else if (!ia_parse_aarch64_xreg(name, &index)) {
        return false;
    }

    if (out_shadow) {
        *out_shadow = &env->shadow_xregs[index];
    }
    if (out_value) {
        *out_value = env->xregs[index];
    }
    if (out_width_bits) {
        *out_width_bits = 64;
    }
    return true;
}
#endif

static bool ia_copy_requested_names(QList *names, const char **out_names,
                                    size_t *out_count)
{
    const QListEntry *entry;
    size_t i = 0;

    QLIST_FOREACH_ENTRY(names, entry) {
        QString *name = qobject_to(QString, qlist_entry_obj(entry));

        if (!name || i >= 64) {
            return false;
        }
        out_names[i++] = qstring_get_str(name);
    }
    *out_count = i;
    return true;
}

/* Page-table root and privilege level of a CPU, for breakpoint conditions. */
static void ia_cpu_context(CPUState *cpu, uint64_t *root, int *privilege)
{
#if defined(TARGET_X86_64) || defined(TARGET_I386)
    CPUX86State *env = (CPUX86State *)cpu->env_ptr;
    *root = env->cr[3] & ~0xfffULL;
    *privilege = env->hflags & HF_CPL_MASK;
#elif defined(TARGET_AARCH64)
    CPUARMState *env = (CPUARMState *)cpu->env_ptr;
    *root = env->cp15.ttbr0_el[1] & 0x0000fffffffff000ULL;
    *privilege = arm_current_el(env);
#else
    *root = 0;
    *privilege = -1;
#endif
}

static bool ia_breakpoint_matches_locked(CPUState *cpu, uint64_t pc)
{
    size_t i;
    bool have_ctx = false;
    uint64_t root = 0;
    int privilege = -1;

    for (i = 0; i < ia_state.breakpoint_count; i++) {
        if (ia_state.breakpoints[i].address != pc) {
            continue;
        }
        if (ia_state.breakpoints[i].root || ia_state.breakpoints[i].privilege >= 0) {
            if (!have_ctx) {
                ia_cpu_context(cpu, &root, &privilege);
                have_ctx = true;
            }
            if (ia_state.breakpoints[i].root &&
                (ia_state.breakpoints[i].root & ~0xfffULL) != root) {
                continue;
            }
            if (ia_state.breakpoints[i].privilege >= 0 &&
                ia_state.breakpoints[i].privilege != privilege) {
                continue;
            }
        }
        return true;
    }
    return false;
}

/* Translation-time query: does this PC need the stop hook for a breakpoint? */
bool ia_rpc_is_breakpoint_pc(uint64_t pc)
{
    size_t i;
    bool found = false;

    if (!atomic_read(&ia_breakpoints_armed)) {
        return false;
    }
    qemu_mutex_lock(&ia_state.lock);
    for (i = 0; i < ia_state.breakpoint_count; i++) {
        if (ia_state.breakpoints[i].address == pc) {
            found = true;
            break;
        }
    }
    qemu_mutex_unlock(&ia_state.lock);
    return found;
}

static void ia_put_breakpoint_stop_locked(QDict *result)
{
    if (ia_state.breakpoint_matched) {
        QDict *bp = qdict_new();
        g_autofree char *pc_hex = g_strdup_printf("0x%" PRIx64, ia_state.breakpoint_hit_pc);

        qdict_put_str(result, "stop_reason", "breakpoint");
        qdict_put_str(bp, "address", pc_hex);
        qdict_put(result, "breakpoint", bp);
    }
}

static QDict *ia_breakpoint_list_locked(void)
{
    QDict *result = qdict_new();
    QList *list = qlist_new();
    size_t i;

    for (i = 0; i < ia_state.breakpoint_count; i++) {
        QDict *bp = qdict_new();
        g_autofree char *addr_hex = g_strdup_printf("0x%" PRIx64, ia_state.breakpoints[i].address);

        qdict_put_str(bp, "address", addr_hex);
        if (ia_state.breakpoints[i].root) {
            g_autofree char *root_hex = g_strdup_printf("0x%" PRIx64, ia_state.breakpoints[i].root);
            qdict_put_str(bp, "root", root_hex);
        }
        if (ia_state.breakpoints[i].privilege >= 0) {
            qdict_put_int(bp, "privilege", ia_state.breakpoints[i].privilege);
        }
        qlist_append(list, bp);
    }
    qdict_put(result, "breakpoints", list);
    qdict_put_int(result, "count", ia_state.breakpoint_count);
    return result;
}

static bool ia_parse_u64_field(QDict *d, const char *key, uint64_t *out)
{
    QObject *obj = qdict_get(d, key);
    QString *str;
    QNum *num;
    int64_t v;

    if (!obj) {
        return false;
    }
    str = qobject_to(QString, obj);
    if (str) {
        return qemu_strtou64(qstring_get_str(str), NULL, 0, out) == 0;
    }
    num = qobject_to(QNum, obj);
    if (num && qnum_get_try_int(num, &v) && v >= 0) {
        *out = (uint64_t)v;
        return true;
    }
    return false;
}

/*
 * set_breakpoints replaces the whole persistent set.
 *   {"addresses": ["0x..", ...]}                       unconditional
 *   {"breakpoints": [{"address": "0x..", "root": "0x..", "privilege": 0}, ...]}
 * "root" matches cr3 (x86) / ttbr0_el1 (AArch64), low 12 bits ignored;
 * "privilege" matches CPL (x86) / EL (AArch64). Aliases: cr3, ttbr0_el1, cpl, el.
 */
static QDict *ia_handle_set_breakpoints(int64_t id, QDict *params)
{
    QList *addresses = params ? qobject_to(QList, qdict_get(params, "addresses")) : NULL;
    QList *bps = params ? qobject_to(QList, qdict_get(params, "breakpoints")) : NULL;
    const QListEntry *entry;
    size_t count = 0;
    typeof(ia_state.breakpoints[0]) parsed[IA_MAX_BREAKPOINTS];
    QDict *result;

    if (!addresses && !bps) {
        return ia_make_error_response(id, "invalid_params",
                                      "addresses or breakpoints list is required");
    }
    if (addresses) {
        QLIST_FOREACH_ENTRY(addresses, entry) {
            QString *item = qobject_to(QString, qlist_entry_obj(entry));
            uint64_t address;

            if (!item || count >= IA_MAX_BREAKPOINTS ||
                qemu_strtou64(qstring_get_str(item), NULL, 0, &address) != 0) {
                return ia_make_error_response(id, "invalid_params",
                                              "addresses must be up to 256 hex strings");
            }
            parsed[count].address = address;
            parsed[count].root = 0;
            parsed[count].privilege = -1;
            count++;
        }
    }
    if (bps) {
        QLIST_FOREACH_ENTRY(bps, entry) {
            QDict *item = qobject_to(QDict, qlist_entry_obj(entry));
            uint64_t address = 0, root = 0, priv = 0;
            bool has_priv;

            if (!item || count >= IA_MAX_BREAKPOINTS ||
                !ia_parse_u64_field(item, "address", &address)) {
                return ia_make_error_response(id, "invalid_params",
                                              "each breakpoint needs a hex address (max 256)");
            }
            if (!ia_parse_u64_field(item, "root", &root) &&
                !ia_parse_u64_field(item, "cr3", &root)) {
                ia_parse_u64_field(item, "ttbr0_el1", &root);
            }
            has_priv = ia_parse_u64_field(item, "privilege", &priv) ||
                       ia_parse_u64_field(item, "cpl", &priv) ||
                       ia_parse_u64_field(item, "el", &priv);
            parsed[count].address = address;
            parsed[count].root = root & ~0xfffULL;
            parsed[count].privilege = has_priv ? (int)priv : -1;
            count++;
        }
    }

    qemu_mutex_lock(&ia_state.lock);
    memcpy(ia_state.breakpoints, parsed, count * sizeof(parsed[0]));
    ia_state.breakpoint_count = count;
    ia_state.breakpoint_matched = false;
    if (ia_state.resume_skip_cpu) {
        /* Keep resume_skip only if the skipped PC is still in the breakpoint set. */
        bool still_present = false;
        size_t i;
        for (i = 0; i < count; i++) {
            if (ia_state.breakpoints[i].address == ia_state.resume_skip_pc) {
                still_present = true;
                break;
            }
        }
        if (!still_present) {
            ia_state.resume_skip_cpu = NULL;
        }
    }
    atomic_set(&ia_breakpoints_armed, count > 0);
    result = ia_breakpoint_list_locked();
    qemu_mutex_unlock(&ia_state.lock);

    /* Retranslate so exactly the breakpoint PCs carry the stop hook. */
    if (first_cpu) {
        tb_flush(first_cpu);
    }
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_list_breakpoints(int64_t id)
{
    QDict *result;

    qemu_mutex_lock(&ia_state.lock);
    result = ia_breakpoint_list_locked();
    qemu_mutex_unlock(&ia_state.lock);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_query_status(int64_t id)
{
    QDict *result = qdict_new();

    qemu_mutex_lock(&ia_state.lock);
    qdict_put_str(result, "status", ia_status_string_locked());
    qdict_put_str(result, "execution_mode",
                  ia_symbolic_mode_active() ? "symbolic" : "concrete");
    if (ia_state.has_exit_code) {
        qdict_put_int(result, "exit_code", ia_state.exit_code);
    }
    ia_put_breakpoint_stop_locked(result);
    if (ia_state.write_watchpoint_matched) {
        QDict *watchpoint = qdict_new();
        g_autofree char *address_hex = g_strdup_printf(
            "0x%" PRIx64, ia_state.write_watchpoint_address);
        g_autofree char *hit_address_hex = g_strdup_printf(
            "0x%" PRIx64, ia_state.write_watchpoint_hit_address);
        g_autofree char *hit_pc_hex = g_strdup_printf(
            "0x%" PRIx64, ia_state.write_watchpoint_hit_pc);

        qdict_put_str(result, "stop_reason", "watchpoint");
        qdict_put_str(watchpoint, "mode", "write");
        qdict_put_str(watchpoint, "address", address_hex);
        qdict_put_int(watchpoint, "size", ia_state.write_watchpoint_size);
        qdict_put_str(watchpoint, "hit_address", hit_address_hex);
        qdict_put_int(watchpoint, "hit_size", ia_state.write_watchpoint_hit_size);
        qdict_put_str(watchpoint, "pc", hit_pc_hex);
        qdict_put(result, "watchpoint", watchpoint);
    }

    if (ia_state.read_watchpoint_matched) {
        QDict *watchpoint = qdict_new();
        g_autofree char *address_hex = g_strdup_printf(
            "0x%" PRIx64, ia_state.read_watchpoint_address);
        g_autofree char *hit_address_hex = g_strdup_printf(
            "0x%" PRIx64, ia_state.read_watchpoint_hit_address);
        g_autofree char *hit_pc_hex = g_strdup_printf(
            "0x%" PRIx64, ia_state.read_watchpoint_hit_pc);

        qdict_put_str(result, "stop_reason", "watchpoint");
        qdict_put_str(watchpoint, "mode", "read");
        qdict_put_str(watchpoint, "address", address_hex);
        qdict_put_int(watchpoint, "size", ia_state.read_watchpoint_size);
        qdict_put_str(watchpoint, "hit_address", hit_address_hex);
        qdict_put_int(watchpoint, "hit_size", ia_state.read_watchpoint_hit_size);
        qdict_put_str(watchpoint, "pc", hit_pc_hex);
        qdict_put(result, "watchpoint", watchpoint);
    }
    ia_trace_append_status_locked(result);
    qemu_mutex_unlock(&ia_state.lock);

    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_capabilities(int64_t id)
{
    QDict *result = qdict_new();
    QDict *caps = qdict_new();
#if defined(TARGET_X86_64) || defined(TARGET_I386) || defined(TARGET_AARCH64)
    bool register_access = true;
#else
    bool register_access = false;
#endif

    qdict_put_int(result, "protocol_version", 1);
    qdict_put_bool(caps, "pause_resume", true);
    qdict_put_bool(caps, "read_registers", register_access);
    qdict_put_bool(caps, "select_cpu", true);
    qdict_put_bool(caps, "write_registers", register_access);
    qdict_put_bool(caps, "read_memory", true);
    qdict_put_bool(caps, "write_memory", true);
    qdict_put_bool(caps, "read_symbolic_memory", true);
    qdict_put_bool(caps, "read_symbolic_expression", true);
    qdict_put_bool(caps, "read_path_constraints", true);
    qdict_put_bool(caps, "read_recent_path_constraints", true);
    qdict_put_bool(caps, "solve_path_constraints", dfsan_solve_path_constraint != NULL);
    qdict_put_bool(caps, "query_value_range", dfsan_query_value_range != NULL);
    qdict_put_bool(caps, "query_value_eq", dfsan_query_value_eq != NULL);
    qdict_put_bool(caps, "begin_value_query_capture",
                   dfsan_begin_value_query_capture != NULL);
    qdict_put_bool(caps, "begin_value_solver_capture",
                   dfsan_begin_value_solver_capture != NULL);
    qdict_put_bool(caps, "export_value_solver",
                   dfsan_export_value_solver != NULL);
    qdict_put_bool(caps, "get_path_constraint_smt2", dfsan_get_path_constraint_text != NULL);
    qdict_put_bool(caps, "get_path_constraint_evaluated", dfsan_get_path_constraint_text != NULL);
    qdict_put_bool(caps, "queue_stdin_chunk", false);
    qdict_put_bool(caps, "close", true);
    qdict_put_bool(caps, "symbolize_memory", true);
    qdict_put_bool(caps, "symbolize_register", register_access);
#ifdef CONFIG_CAPSTONE
    qdict_put_bool(caps, "disassemble", true);
#else
    qdict_put_bool(caps, "disassemble", false);
#endif
    qdict_put_bool(caps, "list_memory_maps", false);
    qdict_put_bool(caps, "take_snapshot", true);
    qdict_put_bool(caps, "restore_snapshot", true);
    qdict_put_bool(caps, "trace_basic_block", true);
    qdict_put_bool(caps, "trace_branch", false);
    qdict_put_bool(caps, "trace_memory", false);
    qdict_put_bool(caps, "trace_syscall", false);
    qdict_put_bool(caps, "run_until_address", true);
    qdict_put_bool(caps, "run_until_any_address", true);
    qdict_put_bool(caps, "single_step", true);
    qdict_put_bool(caps, "watchpoints", true);
    qdict_put_bool(caps, "breakpoints", true);
    qdict_put_bool(caps, "breakpoint_conditions", true);
    qdict_put_int(caps, "max_symbolize_bytes", IA_MAX_SYMBOLIZE_BYTES);
    qdict_put_bool(caps, "indirect_edges", true);
    qdict_put_bool(caps, "branch_calling_context", true);
    qdict_put(result, "capabilities", caps);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_get_indirect_edges(int64_t id)
{
    QDict *result = qdict_new();
    QList *edges = qlist_new();
    size_t i;

    qemu_mutex_lock(&ia_state.lock);
    for (i = 0; i < IA_INDIRECT_EDGE_SLOTS; i++) {
        if (!ia_state.indirect_edges[i].used) {
            continue;
        }
        QDict *entry = qdict_new();
        g_autofree char *from_hex = g_strdup_printf(
            "0x%" PRIx64, ia_state.indirect_edges[i].from_pc);
        g_autofree char *to_hex = g_strdup_printf(
            "0x%" PRIx64, ia_state.indirect_edges[i].to_pc);
        qdict_put_str(entry, "from", from_hex);
        qdict_put_str(entry, "to", to_hex);
        qdict_put_str(entry, "kind",
                      ia_state.indirect_edges[i].is_call ? "icall" : "ijmp");
        qlist_append(edges, entry);
    }
    qdict_put_int(result, "count", ia_state.indirect_edges_count);
    qemu_mutex_unlock(&ia_state.lock);

    qdict_put(result, "edges", edges);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_resume(int64_t id)
{
    QDict *result = qdict_new();

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    ia_state.block_budget = 0;
    ia_state.instruction_budget = 0;
    ia_state.stop_address_enabled = false;
    ia_state.stop_address_set_enabled = false;
    ia_state.stop_address_count = 0;
    ia_clear_watchpoint_match_locked();
    ia_state.stop_cpu = NULL;
    ia_state.exec_state = IA_EXEC_RUNNING;
    ia_update_active_flag_locked(); // For performance issue fix
    fprintf(stderr, "[DIAG] resume: exec_state -> RUNNING\n");
    qemu_mutex_unlock(&ia_state.lock);

    ia_softmmu_vm_start();
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_pause(int64_t id)
{
    QDict *result = qdict_new();
    const char *status;

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    qemu_mutex_unlock(&ia_state.lock);

    ia_softmmu_vm_stop();

    qemu_mutex_lock(&ia_state.lock);
    ia_set_paused_locked();
    status = ia_status_string_locked();
    fprintf(stderr, "[DIAG] pause: exec_state -> PAUSED\n");
    qemu_mutex_unlock(&ia_state.lock);

    qdict_put_str(result, "status", status);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_close(int64_t id)
{
    QDict *result = qdict_new();

    qemu_mutex_lock(&ia_state.lock);
    ia_state.exec_state = IA_EXEC_EXITED;
    ia_update_active_flag_locked(); // For performance issue fix
    qemu_cond_broadcast(&ia_state.cond);
    qemu_mutex_unlock(&ia_state.lock);

    qemu_system_shutdown_request(SHUTDOWN_CAUSE_HOST_QMP_QUIT);
    return ia_make_ok_response(id, result);
}

static bool ia_stop_address_set_contains_locked(uint64_t address)
{
    size_t i;

    if (ia_state.stop_address_enabled && ia_state.stop_address == address) {
        return true;
    }
    if (!ia_state.stop_address_set_enabled) {
        return false;
    }
    for (i = 0; i < ia_state.stop_address_count; i++) {
        if (ia_state.stop_addresses[i] == address) {
            return true;
        }
    }
    return false;
}

static QDict *ia_handle_resume_until_basic_block(int64_t id, QDict *params)
{
    int64_t count;
    uint64_t blocks_executed;
    uint64_t stop_pc;
    const char *status;
    CPUState *cpu;
    g_autofree char *pc_hex = NULL;
    QDict *result = qdict_new();

    if (!params) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    count = qdict_get_try_int(params, "count", -1);
    if (count <= 0) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "count must be a positive integer");
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state", "backend is already running");
    }

    ia_state.block_budget = (uint64_t)count;
    ia_state.instruction_budget = 0;
    ia_state.stop_address_enabled = false;
    ia_state.stop_address_set_enabled = false;
    ia_state.stop_address_count = 0;
    ia_clear_watchpoint_match_locked();
    ia_state.stop_cpu = NULL;
    ia_state.exec_state = IA_EXEC_RUNNING;
    ia_update_active_flag_locked(); // For performance issue fix
    qemu_mutex_unlock(&ia_state.lock);

    ia_softmmu_vm_start();

    qemu_mutex_lock(&ia_state.lock);
    while (ia_state.block_budget > 0 &&
           ia_state.exec_state != IA_EXEC_EXITED &&
           ia_state.exec_state != IA_EXEC_PAUSED &&
           !ia_state.shutting_down) {
        qemu_cond_wait(&ia_state.cond, &ia_state.lock);
    }
    blocks_executed = (uint64_t)count - ia_state.block_budget;
    stop_pc = ia_state.last_block_pc;
    cpu = ia_state.current_cpu;
    status = ia_status_string_locked();

    bool wp_write_matched = ia_state.write_watchpoint_matched;
    bool wp_read_matched = ia_state.read_watchpoint_matched;
    uint64_t wp_address = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_address
                        : ia_state.read_watchpoint_address;
    uint64_t wp_size = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_size
                     : ia_state.read_watchpoint_size;
    uint64_t wp_hit_address = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_address
                            : ia_state.read_watchpoint_hit_address;
    uint64_t wp_hit_size = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_size
                         : ia_state.read_watchpoint_hit_size;
    uint64_t wp_hit_pc = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_pc
                       : ia_state.read_watchpoint_hit_pc;
    const char *wp_mode = ia_state.write_watchpoint_matched ? "write" : "read";
    ia_put_breakpoint_stop_locked(result);

    qemu_mutex_unlock(&ia_state.lock);

    if (strcmp(status, "paused") == 0) {
        ia_softmmu_vm_stop();
        ia_current_cpu_pc(cpu, &stop_pc);
    }

    if (wp_write_matched || wp_read_matched) {
        QDict *watchpoint = qdict_new();
        g_autofree char *wp_addr_hex = g_strdup_printf("0x%" PRIx64, wp_address);
        g_autofree char *wp_hit_addr_hex = g_strdup_printf("0x%" PRIx64, wp_hit_address);
        g_autofree char *wp_pc_hex = g_strdup_printf("0x%" PRIx64, wp_hit_pc);

        qdict_put_str(result, "stop_reason", "watchpoint");
        qdict_put_str(watchpoint, "mode", wp_mode);
        qdict_put_str(watchpoint, "address", wp_addr_hex);
        qdict_put_int(watchpoint, "size", wp_size);
        qdict_put_str(watchpoint, "hit_address", wp_hit_addr_hex);
        qdict_put_int(watchpoint, "hit_size", wp_hit_size);
        qdict_put_str(watchpoint, "pc", wp_pc_hex);
        qdict_put(result, "watchpoint", watchpoint);
    }

    qdict_put_str(result, "status", status);
    qdict_put_int(result, "blocks_executed", blocks_executed);
    pc_hex = g_strdup_printf("0x%" PRIx64, stop_pc);
    qdict_put_str(result, "pc", pc_hex);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_single_step(int64_t id, QDict *params)
{
    int64_t count;
    uint64_t budget_remaining;
    uint64_t executed;
    uint64_t stop_pc;
    const char *status;
    CPUState *cpu;
    g_autofree char *pc_hex = NULL;
    QDict *result = qdict_new();
    int64_t deadline = ia_execution_deadline(params);
    bool timed_out = false;

    if (!params) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    count = qdict_get_try_int(params, "count", -1);
    if (count <= 0) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "count must be a positive integer");
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (!ia_inspection_available_locked()) {
        fprintf(stderr, "[DIAG] single_step REJECTED: exec_state=%d (RUNNING)\n",
                ia_state.exec_state);
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state", "backend is already running");
    }

    fprintf(stderr, "[DIAG] single_step: count=%" PRId64 " exec_state=%d -> RUNNING\n",
            count, ia_state.exec_state);
    ia_state.block_budget = 0;
    ia_state.stop_address_enabled = false;
    ia_state.stop_address_set_enabled = false;
    ia_state.stop_address_count = 0;
    ia_state.stop_address_matched = false;
    ia_state.stop_address = 0;
    ia_state.last_matched_pc = 0;
    ia_state.step_cpu = ia_state.current_cpu;
    ia_state.instruction_budget = (uint64_t)count + 1;
    ia_clear_watchpoint_match_locked();
    ia_state.stop_cpu = NULL;
    ia_state.exec_state = IA_EXEC_RUNNING;
    ia_update_active_flag_locked(); // For performance issue fix
    qemu_mutex_unlock(&ia_state.lock);

    ia_softmmu_vm_start();

    qemu_mutex_lock(&ia_state.lock);
    while (ia_state.instruction_budget > 0 &&
           ia_state.exec_state != IA_EXEC_EXITED &&
           ia_state.exec_state != IA_EXEC_PAUSED &&
           !ia_state.shutting_down) {
        if (ia_wait_execution_locked(deadline)) {
            timed_out = true;
            break;
        }
    }

    budget_remaining = ia_state.instruction_budget;
    stop_pc = ia_state.last_insn_pc;
    cpu = ia_state.current_cpu;
    status = ia_status_string_locked();

    // New state capture for watchpoints. This is done inside the mutex lock now to avoid potential race conditions.
    bool wp_write_matched = ia_state.write_watchpoint_matched;
    bool wp_read_matched = ia_state.read_watchpoint_matched;
    uint64_t wp_address = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_address
                        : ia_state.read_watchpoint_address;
    uint64_t wp_size = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_size
                     : ia_state.read_watchpoint_size;
    uint64_t wp_hit_address = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_address
                            : ia_state.read_watchpoint_hit_address;
    uint64_t wp_hit_size = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_size
                         : ia_state.read_watchpoint_hit_size;
    uint64_t wp_hit_pc = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_pc
                       : ia_state.read_watchpoint_hit_pc;
    const char *wp_mode = ia_state.write_watchpoint_matched ? "write" : "read";
    ia_put_breakpoint_stop_locked(result);

    qemu_mutex_unlock(&ia_state.lock);

    if (budget_remaining >= (uint64_t)count + 1) {
        executed = 0;
    } else {
        executed = ((uint64_t)count + 1) - budget_remaining;
        if (executed > 0) {
            executed--;
        }
    }
    if (strcmp(status, "paused") == 0) {
        ia_softmmu_vm_stop();
        ia_current_cpu_pc(cpu, &stop_pc);
    }

    if (wp_write_matched || wp_read_matched) {
      QDict *watchpoint = qdict_new();
      g_autofree char *wp_addr_hex = g_strdup_printf("0x%" PRIx64, wp_address);
      g_autofree char *wp_hit_addr_hex = g_strdup_printf("0x%" PRIx64, wp_hit_address);
      g_autofree char *wp_pc_hex = g_strdup_printf("0x%" PRIx64, wp_hit_pc);

      qdict_put_str(result, "stop_reason", "watchpoint");
      qdict_put_str(watchpoint, "mode", wp_mode);
      qdict_put_str(watchpoint, "address", wp_addr_hex);
      qdict_put_int(watchpoint, "size", wp_size);
      qdict_put_str(watchpoint, "hit_address", wp_hit_addr_hex);
      qdict_put_int(watchpoint, "hit_size", wp_hit_size);
      qdict_put_str(watchpoint, "pc", wp_pc_hex);
      qdict_put(result, "watchpoint", watchpoint);
    }
    qdict_put_bool(result, "timed_out", timed_out);
    qdict_put_str(result, "status", status);
    qdict_put_int(result, "count", count);
    qdict_put_int(result, "executed", executed);
    pc_hex = g_strdup_printf("0x%" PRIx64, stop_pc);
    qdict_put_str(result, "pc", pc_hex);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_resume_until_address(int64_t id, QDict *params)
{
    const char *addr_str;
    uint64_t address;
    uint64_t stop_pc;
    uint64_t last_insn_pc;
    uint64_t last_matched_pc;
    bool matched;
    const char *status;
    CPUState *cpu;
    g_autofree char *pc_hex = NULL;
    g_autofree char *last_insn_hex = NULL;
    g_autofree char *matched_hex = NULL;
    QDict *result = qdict_new();
    int64_t deadline = ia_execution_deadline(params);
    bool timed_out = false;

    if (!params) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    addr_str = qdict_get_try_str(params, "address");
    if (!addr_str || qemu_strtou64(addr_str, NULL, 0, &address) != 0) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "address must be a hex string");
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }

    // This dooesn't have a check for ia_state.exec_state == IA_EXEC_RUNNING, unlike the userland ia-rpc file. Why?

    if (!ia_inspection_available_locked() && !ia_stop_address_set_contains_locked(address)) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state", "backend is already running");
    }

    if (ia_inspection_available_locked()) {
        ia_state.stop_address_enabled = true;
        ia_state.stop_address_set_enabled = false;
        ia_state.stop_address_count = 0;
        ia_state.stop_address_matched = false;
        ia_state.stop_address = address;
        ia_state.instruction_budget = 0;
        ia_state.last_matched_pc = 0;
        ia_clear_watchpoint_match_locked();
        ia_state.stop_cpu = NULL;
        ia_state.exec_state = IA_EXEC_RUNNING;
        ia_update_active_flag_locked(); // For performance issue fix
        qemu_mutex_unlock(&ia_state.lock);
        ia_softmmu_vm_start();
        qemu_mutex_lock(&ia_state.lock);
    }

    // Check for IA_EXEC_PAUSED added for future state additions

    while ((ia_state.stop_address_enabled || ia_state.stop_address_set_enabled) &&
           ia_state.exec_state != IA_EXEC_EXITED && ia_state.exec_state != IA_EXEC_PAUSED &&
           !ia_state.shutting_down) {
        if (ia_wait_execution_locked(deadline)) {
            timed_out = true;
            break;
        }
    }

    stop_pc = ia_state.last_block_pc;
    last_insn_pc = ia_state.last_insn_pc;
    last_matched_pc = ia_state.last_matched_pc;
    matched = ia_state.stop_address_matched;
    cpu = ia_state.current_cpu;
    status = ia_status_string_locked();

    bool wp_write_matched = ia_state.write_watchpoint_matched;
    bool wp_read_matched = ia_state.read_watchpoint_matched;
    uint64_t wp_address = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_address
                        : ia_state.read_watchpoint_address;
    uint64_t wp_size = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_size
                     : ia_state.read_watchpoint_size;
    uint64_t wp_hit_address = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_address
                            : ia_state.read_watchpoint_hit_address;
    uint64_t wp_hit_size = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_size
                         : ia_state.read_watchpoint_hit_size;
    uint64_t wp_hit_pc = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_pc
                       : ia_state.read_watchpoint_hit_pc;
    const char *wp_mode = ia_state.write_watchpoint_matched ? "write" : "read";
    ia_put_breakpoint_stop_locked(result);

    qemu_mutex_unlock(&ia_state.lock);

    if (strcmp(status, "paused") == 0) {
        ia_softmmu_vm_stop();
        ia_current_cpu_pc(cpu, &stop_pc);
    }

    if (wp_write_matched || wp_read_matched) {
        QDict *watchpoint = qdict_new();
        g_autofree char *wp_addr_hex = g_strdup_printf("0x%" PRIx64, wp_address);
        g_autofree char *wp_hit_addr_hex = g_strdup_printf("0x%" PRIx64, wp_hit_address);
        g_autofree char *wp_pc_hex = g_strdup_printf("0x%" PRIx64, wp_hit_pc);

        qdict_put_str(result, "stop_reason", "watchpoint");
        qdict_put_str(watchpoint, "mode", wp_mode);
        qdict_put_str(watchpoint, "address", wp_addr_hex);
        qdict_put_int(watchpoint, "size", wp_size);
        qdict_put_str(watchpoint, "hit_address", wp_hit_addr_hex);
        qdict_put_int(watchpoint, "hit_size", wp_hit_size);
        qdict_put_str(watchpoint, "pc", wp_pc_hex);
        qdict_put(result, "watchpoint", watchpoint);
    }

    qdict_put_bool(result, "timed_out", timed_out);
    qdict_put_str(result, "status", status);
    qdict_put_bool(result, "matched", matched);
    pc_hex = g_strdup_printf("0x%" PRIx64, stop_pc);
    qdict_put_str(result, "pc", pc_hex);
    last_insn_hex = g_strdup_printf("0x%" PRIx64, last_insn_pc);
    qdict_put_str(result, "last_insn_pc", last_insn_hex);
    matched_hex = g_strdup_printf("0x%" PRIx64, last_matched_pc);
    qdict_put_str(result, "matched_pc", matched_hex);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_resume_until_any_address(int64_t id, QDict *params)
{
    QList *addresses;
    const QListEntry *entry;
    size_t count = 0;
    uint64_t stop_pc;
    uint64_t last_insn_pc;
    uint64_t last_matched_pc;
    bool matched;
    const char *status;
    CPUState *cpu;
    g_autofree char *pc_hex = NULL;
    g_autofree char *last_insn_hex = NULL;
    g_autofree char *matched_hex = NULL;
    QDict *result = qdict_new();
    int64_t deadline = ia_execution_deadline(params);
    bool timed_out = false;

    if (!params) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    addresses = qobject_to(QList, qdict_get(params, "addresses"));
    if (!addresses) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "addresses must be a list");
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state", "backend is already running");
    }

    QLIST_FOREACH_ENTRY(addresses, entry) {
        QString *item = qobject_to(QString, qlist_entry_obj(entry));
        uint64_t address = 0;

        if (!item || count >= G_N_ELEMENTS(ia_state.stop_addresses) ||
            qemu_strtou64(qstring_get_str(item), NULL, 0, &address) != 0) {
            qemu_mutex_unlock(&ia_state.lock);
            qobject_unref(result);
            return ia_make_error_response(id, "invalid_params",
                                          "addresses must contain 1-64 hex strings");
        }
        ia_state.stop_addresses[count++] = address;
    }
    if (count == 0) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "addresses must not be empty");
    }

    ia_state.stop_address_enabled = false;
    ia_state.stop_address_set_enabled = true;
    ia_state.stop_address_count = count;
    ia_state.stop_address_matched = false;
    ia_state.stop_address = 0;
    ia_state.instruction_budget = 0;
    ia_state.last_matched_pc = 0;
    ia_clear_watchpoint_match_locked();
    ia_state.stop_cpu = NULL;
    ia_state.exec_state = IA_EXEC_RUNNING;
    ia_update_active_flag_locked(); // For performance issue fix
    qemu_mutex_unlock(&ia_state.lock);

    ia_softmmu_vm_start();

    qemu_mutex_lock(&ia_state.lock);
    while ((ia_state.stop_address_enabled || ia_state.stop_address_set_enabled) &&
           ia_state.exec_state != IA_EXEC_EXITED && ia_state.exec_state != IA_EXEC_PAUSED &&
           !ia_state.shutting_down) {
        if (ia_wait_execution_locked(deadline)) {
            timed_out = true;
            break;
        }
    }

    stop_pc = ia_state.last_block_pc;
    last_insn_pc = ia_state.last_insn_pc;
    last_matched_pc = ia_state.last_matched_pc;
    matched = ia_state.stop_address_matched;
    cpu = ia_state.current_cpu;
    status = ia_status_string_locked();

    bool wp_write_matched = ia_state.write_watchpoint_matched;
    bool wp_read_matched = ia_state.read_watchpoint_matched;
    uint64_t wp_address = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_address
                        : ia_state.read_watchpoint_address;
    uint64_t wp_size = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_size
                     : ia_state.read_watchpoint_size;
    uint64_t wp_hit_address = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_address
                            : ia_state.read_watchpoint_hit_address;
    uint64_t wp_hit_size = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_size
                         : ia_state.read_watchpoint_hit_size;
    uint64_t wp_hit_pc = ia_state.write_watchpoint_matched ? ia_state.write_watchpoint_hit_pc
                       : ia_state.read_watchpoint_hit_pc;
    const char *wp_mode = ia_state.write_watchpoint_matched ? "write" : "read";
    ia_put_breakpoint_stop_locked(result);

    qemu_mutex_unlock(&ia_state.lock);

    if (strcmp(status, "paused") == 0) {
        ia_softmmu_vm_stop();
        ia_current_cpu_pc(cpu, &stop_pc);
    }

    if (wp_write_matched || wp_read_matched) {
        QDict *watchpoint = qdict_new();
        g_autofree char *wp_addr_hex = g_strdup_printf("0x%" PRIx64, wp_address);
        g_autofree char *wp_hit_addr_hex = g_strdup_printf("0x%" PRIx64, wp_hit_address);
        g_autofree char *wp_pc_hex = g_strdup_printf("0x%" PRIx64, wp_hit_pc);

        qdict_put_str(result, "stop_reason", "watchpoint");
        qdict_put_str(watchpoint, "mode", wp_mode);
        qdict_put_str(watchpoint, "address", wp_addr_hex);
        qdict_put_int(watchpoint, "size", wp_size);
        qdict_put_str(watchpoint, "hit_address", wp_hit_addr_hex);
        qdict_put_int(watchpoint, "hit_size", wp_hit_size);
        qdict_put_str(watchpoint, "pc", wp_pc_hex);
        qdict_put(result, "watchpoint", watchpoint);
    }

    qdict_put_bool(result, "timed_out", timed_out);
    qdict_put_str(result, "status", status);
    qdict_put_bool(result, "matched", matched);
    pc_hex = g_strdup_printf("0x%" PRIx64, stop_pc);
    qdict_put_str(result, "pc", pc_hex);
    last_insn_hex = g_strdup_printf("0x%" PRIx64, last_insn_pc);
    qdict_put_str(result, "last_insn_pc", last_insn_hex);
    matched_hex = g_strdup_printf("0x%" PRIx64, last_matched_pc);
    qdict_put_str(result, "matched_pc", matched_hex);
    return ia_make_ok_response(id, result);
}

/* The CPU a paused-state query must resolve against: the CPU latched when
 * execution stopped, falling back to the last-seen CPU for pauses that did
 * not come from a stop decision (explicit pause RPC, initial state). */
static CPUState *ia_query_cpu(void)
{
    return ia_state.stop_cpu ? ia_state.stop_cpu : ia_state.current_cpu;
}

/* Select the paused vCPU for register, memory, and stepping operations. */
static QDict *ia_handle_select_cpu(int64_t id, QDict *params)
{
    int64_t index = params ? qdict_get_try_int(params, "cpu_index", -1) : -1;
    CPUState *cpu;
    QDict *result;

    if (index < 0 || index > INT_MAX) {
        return ia_make_error_response(id, "invalid_params", "cpu_index must be a nonnegative CPU index");
    }
    qemu_mutex_lock_iothread();
    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || runstate_is_running()) {
        qemu_mutex_unlock(&ia_state.lock);
        qemu_mutex_unlock_iothread();
        return ia_make_error_response(id, "invalid_state", "CPU selection requires a paused VM");
    }
    cpu = qemu_get_cpu(index);
    if (!cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qemu_mutex_unlock_iothread();
        return ia_make_error_response(id, "invalid_params", "CPU index does not exist");
    }
    ia_state.current_cpu = cpu;
    ia_state.stop_cpu = cpu;
    qemu_mutex_unlock(&ia_state.lock);
    qemu_mutex_unlock_iothread();

    result = qdict_new();
    qdict_put_int(result, "cpu_index", index);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_get_registers(int64_t id, QDict *params)
{
#if !defined(TARGET_X86_64) && !defined(TARGET_I386) && !defined(TARGET_AARCH64)
    return ia_make_error_response(id, "unsupported_arch",
                                  "get_registers is only implemented for x86 and AArch64 targets");
#else
#if defined(TARGET_AARCH64)
    static const char *default_names[] = {
        "pc", "sp", "cpsr",
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
        "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
        "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
        "x24", "x25", "x26", "x27", "x28", "x29", "x30",
    };
#elif defined(TARGET_X86_64)
    static const char *default_names[] = {
        "rip", "rsp", "rbp", "rax", "rbx", "rcx", "rdx", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    };
#elif defined(TARGET_I386)
    static const char *default_names[] = {
        "eip", "esp", "ebp", "eax", "ebx", "ecx", "edx", "esi", "edi",
    };
#endif
    const char *requested[64];
    size_t count = G_N_ELEMENTS(default_names);
    QList *names = NULL;
    const char *const *name_list = default_names;
    CPUState *cpu;
    CPUArchState *env;
    QDict *regs = qdict_new();
    QDict *symbolic_regs = qdict_new();
    QDict *result = qdict_new();
    size_t i;

    if (params) {
        names = qobject_to(QList, qdict_get(params, "names"));
    }
    if (names && !qlist_empty(names)) {
        if (!ia_copy_requested_names(names, requested, &count)) {
            qobject_unref(regs);
            qobject_unref(symbolic_regs);
            qobject_unref(result);
            return ia_make_error_response(id, "invalid_params",
                                          "names must be an array of register strings");
        }
        name_list = requested;
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(regs);
        qobject_unref(symbolic_regs);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(regs);
        qobject_unref(symbolic_regs);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state",
                                      "registers are only available while paused");
    }
    cpu = ia_query_cpu();
    qemu_mutex_unlock(&ia_state.lock);

    env = (CPUArchState *)cpu->env_ptr;
    for (i = 0; i < count; i++) {
        uint64_t value;
        dfsan_label label;
        g_autofree char *hex = NULL;
        g_autofree char *label_hex = NULL;
        QDict *sym_reg;

        if (!ia_lookup_register(env, name_list[i], &value)) {
            continue;
        }
        hex = g_strdup_printf("0x%" PRIx64, value);
        qdict_put_str(regs, name_list[i], hex);

        if (!ia_lookup_register_shadow(env, name_list[i], &value, &label, NULL)) {
            continue;
        }
        sym_reg = qdict_new();
        label_hex = g_strdup_printf("0x%x", label);
        qdict_put_bool(sym_reg, "symbolic", label != 0);
        qdict_put_str(sym_reg, "label", label_hex);
        qdict_put(symbolic_regs, name_list[i], sym_reg);
    }
    qdict_put(result, "registers", regs);
    qdict_put(result, "symbolic_registers", symbolic_regs);
    return ia_make_ok_response(id, result);
#endif
}

static void ia_append_zero_labels(QList *bytes, size_t base_offset, size_t size)
{
    size_t i;

    for (i = 0; i < size; i++) {
        qlist_append(bytes, ia_make_symbolic_byte_entry(base_offset + i, 0));
    }
}

/* Passively translate a guest virtual address to a host RAM pointer without
 * faulting or modifying the TCG TLB (safe from the IA-RPC thread while paused). */
static uint8_t *ia_guest_vaddr_to_host_ram(CPUState *cpu, target_ulong vaddr,
                                           size_t *out_avail)
{
    MemTxAttrs attrs = MEMTXATTRS_UNSPECIFIED;
    hwaddr page_phys = cpu_get_phys_page_attrs_debug(
        cpu, vaddr & TARGET_PAGE_MASK, &attrs);
    hwaddr phys;
    hwaddr xlat = 0;
    hwaddr len;
    MemoryRegion *mr;
    uint8_t *host = NULL;

    if (page_phys == (hwaddr)-1) {
        return NULL;
    }
    phys = page_phys | (vaddr & ~TARGET_PAGE_MASK);
    len = TARGET_PAGE_SIZE - (vaddr & ~TARGET_PAGE_MASK);

    rcu_read_lock();
    mr = address_space_translate(cpu->as ? cpu->as : &address_space_memory,
                                 phys, &xlat, &len, false, attrs);
    if (mr && memory_region_is_ram(mr) && !memory_region_is_romd(mr)) {
        uint8_t *ram = memory_region_get_ram_ptr(mr);
        if (ram) {
            host = ram + xlat;
            if (out_avail) {
                *out_avail = (size_t)len;
            }
        }
    }
    rcu_read_unlock();
    return host;
}

static void ia_append_guest_memory_labels(QList *bytes, CPUState *cpu,
                                          uint64_t addr, size_t size)
{
    size_t done = 0;

    while (done < size) {
        target_ulong cur = (target_ulong)(addr + done);
        size_t avail = TARGET_PAGE_SIZE - (cur & ~TARGET_PAGE_MASK);
        uint8_t *host = ia_guest_vaddr_to_host_ram(cpu, cur, &avail);
        size_t chunk = MIN(size - done, avail > 0 ? avail : (size_t)(TARGET_PAGE_SIZE - (cur & ~TARGET_PAGE_MASK)));
        size_t i;

        if (!host) {
            ia_append_zero_labels(bytes, done, chunk);
            done += chunk;
            continue;
        }
        for (i = 0; i < chunk; i++) {
            dfsan_label label = dfsan_read_label(host + i, 1);
            qlist_append(bytes, ia_make_symbolic_byte_entry(done + i, label));
        }
        done += chunk;
    }
}

static bool ia_symbolize_guest_memory(CPUState *cpu, uint64_t addr, size_t size,
                                      uint64_t pc, QList *bytes,
                                      uint64_t *out_base_offset)
{
    size_t done = 0;

    /* First passively verify every page in [addr, addr + size) maps to RAM. */
    while (done < size) {
        target_ulong cur = (target_ulong)(addr + done);
        size_t avail = 0;
        if (!ia_guest_vaddr_to_host_ram(cpu, cur, &avail) || avail == 0) {
            return false;
        }
        done += MIN(size - done, avail);
    }

    qemu_mutex_lock(&ia_state.lock);
    uint64_t base_offset = ia_state.symbolic_value_next_offset;
    ia_state.symbolic_value_next_offset += (uint64_t)size;
    qemu_mutex_unlock(&ia_state.lock);
    if (out_base_offset) {
        *out_base_offset = base_offset;
    }

    done = 0;
    while (done < size) {
        target_ulong cur = (target_ulong)(addr + done);
        size_t avail = 0;
        uint8_t *host = ia_guest_vaddr_to_host_ram(cpu, cur, &avail);
        size_t chunk;
        size_t i;

        if (!host || avail == 0) {
            return false;
        }
        chunk = MIN(size - done, avail);
        for (i = 0; i < chunk; i++) {
            dfsan_label label = dfsan_create_label_with_value(
                (off_t)(base_offset + done + i), host[i]);
            dfsan_store_label(label, host + i, 1, pc);
            qlist_append(bytes, ia_make_symbolic_byte_entry(done + i, label));
        }
        done += chunk;
    }
    ia_ensure_symbolic_mode_active(cpu);
    return true;
}

static bool ia_read_physical_memory(uint64_t addr, uint8_t *buf, size_t size)
{
    MemTxResult rc = address_space_read(&address_space_memory, addr,
                                        MEMTXATTRS_UNSPECIFIED, buf, size);
    return rc == MEMTX_OK;
}

static bool ia_write_physical_memory(uint64_t addr, const uint8_t *buf, size_t size)
{
    MemTxResult rc = address_space_write(&address_space_memory, addr,
                                         MEMTXATTRS_UNSPECIFIED, buf, size);
    return rc == MEMTX_OK;
}

static QDict *ia_handle_read_memory(int64_t id, QDict *params)
{
    const char *addr_str;
    const char *space;
    uint64_t addr;
    int64_t size;
    int rc = 0;
    bool physical = false;
    g_autofree uint8_t *buf = NULL;
    g_autofree char *bytes_hex = NULL;
    g_autofree char *norm_addr = NULL;
    CPUState *cpu;
    QDict *result = qdict_new();
    QList *symbolic_bytes = qlist_new();

    if (!params) {
        qobject_unref(symbolic_bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    addr_str = qdict_get_try_str(params, "address");
    if (!addr_str || qemu_strtou64(addr_str, NULL, 0, &addr) != 0) {
        qobject_unref(symbolic_bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "address must be a hex string");
    }
    size = qdict_get_try_int(params, "size", -1);
    if (size < 0 || size > 256) {
        qobject_unref(symbolic_bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "size must be between 0 and 256");
    }
    space = qdict_get_try_str(params, "address_space");
    physical = space && strcmp(space, "physical") == 0;

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(symbolic_bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(symbolic_bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state",
                                      "memory reads are only available while paused");
    }
    cpu = ia_query_cpu();
    qemu_mutex_unlock(&ia_state.lock);

    buf = g_malloc0(size > 0 ? (size_t)size : 1);
    if (physical) {
        if (!ia_read_physical_memory(addr, buf, (size_t)size)) {
            qobject_unref(symbolic_bytes);
            qobject_unref(result);
            return ia_make_error_response(id, "invalid_address",
                                          "guest physical memory read failed");
        }
        ia_append_zero_labels(symbolic_bytes, 0, (size_t)size);
    } else {
        rc = cpu_memory_rw_debug(cpu, (target_ulong)addr, buf, (target_ulong)size, 0);
        if (rc != 0) {
            qobject_unref(symbolic_bytes);
            qobject_unref(result);
            return ia_make_error_response(id, "invalid_address",
                                          "guest memory read failed");
        }
        ia_append_guest_memory_labels(symbolic_bytes, cpu, addr, (size_t)size);
    }

    bytes_hex = g_malloc0((size_t)size * 2 + 1);
    for (int64_t i = 0; i < size; i++) {
        sprintf(bytes_hex + (i * 2), "%02x", buf[i]);
    }
    norm_addr = g_strdup_printf("0x%" PRIx64, addr);
    qdict_put_str(result, "address", norm_addr);
    qdict_put_int(result, "size", size);
    qdict_put_str(result, "bytes", bytes_hex);
    qdict_put_str(result, "address_space", physical ? "physical" : "virtual");
    qdict_put(result, "symbolic_bytes", symbolic_bytes);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_write_memory(int64_t id, QDict *params)
{
    const char *addr_str;
    const char *data_hex;
    const char *space;
    uint64_t addr;
    size_t data_len;
    size_t byte_count;
    int rc = 0;
    bool physical = false;
    g_autofree uint8_t *buf = NULL;
    g_autofree char *norm_addr = NULL;
    CPUState *cpu;
    QDict *result = qdict_new();

    if (!params) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    addr_str = qdict_get_try_str(params, "address");
    if (!addr_str || qemu_strtou64(addr_str, NULL, 0, &addr) != 0) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "address must be a hex string");
    }
    data_hex = qdict_get_try_str(params, "data");
    if (!data_hex) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "data must be a hex string");
    }
    data_len = strlen(data_hex);
    if (data_len % 2 != 0 || data_len == 0 || data_len > 512) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params",
                                      "data must be an even-length hex string (max 256 bytes)");
    }
    byte_count = data_len / 2;

    space = qdict_get_try_str(params, "address_space");
    physical = space && strcmp(space, "physical") == 0;

    buf = g_malloc0(byte_count);
    for (size_t i = 0; i < byte_count; i++) {
        unsigned int byte_val;
        char tmp[3] = { data_hex[i * 2], data_hex[i * 2 + 1], '\0' };
        if (sscanf(tmp, "%02x", &byte_val) != 1) {
            qobject_unref(result);
            return ia_make_error_response(id, "invalid_params",
                                          "data contains invalid hex characters");
        }
        buf[i] = (uint8_t)byte_val;
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state",
                                      "memory writes are only available while paused");
    }
    cpu = ia_query_cpu();
    qemu_mutex_unlock(&ia_state.lock);

    if (physical) {
        if (!ia_write_physical_memory(addr, buf, byte_count)) {
            qobject_unref(result);
            return ia_make_error_response(id, "invalid_address",
                                          "guest physical memory write failed");
        }
    } else {
        rc = cpu_memory_rw_debug(cpu, (target_ulong)addr, buf,
                                 (target_ulong)byte_count, 1);
        if (rc != 0) {
            qobject_unref(result);
            return ia_make_error_response(id, "invalid_address",
                                          "guest memory write failed");
        }
    }

    norm_addr = g_strdup_printf("0x%" PRIx64, addr);
    qdict_put_str(result, "address", norm_addr);
    qdict_put_int(result, "size", (int64_t)byte_count);
    qdict_put_str(result, "address_space", physical ? "physical" : "virtual");
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_set_registers(int64_t id, QDict *params)
{
#if !defined(TARGET_X86_64) && !defined(TARGET_I386) && !defined(TARGET_AARCH64)
    return ia_make_error_response(id, "unsupported_arch",
                                  "set_registers is only implemented for x86 and AArch64 targets");
#else
    QDict *reg_dict;
    const QDictEntry *entry;
    CPUState *cpu;
    CPUArchState *env;
    QDict *result = qdict_new();
    QDict *written = qdict_new();
    int count = 0;

    if (!params) {
        qobject_unref(result);
        qobject_unref(written);
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    reg_dict = qobject_to(QDict, qdict_get(params, "registers"));
    if (!reg_dict || qdict_size(reg_dict) == 0) {
        qobject_unref(result);
        qobject_unref(written);
        return ia_make_error_response(id, "invalid_params",
                                      "registers must be a non-empty dict of {name: hex_value}");
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        qobject_unref(written);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        qobject_unref(written);
        return ia_make_error_response(id, "invalid_state",
                                      "register writes are only available while paused");
    }
    cpu = ia_query_cpu();
    qemu_mutex_unlock(&ia_state.lock);

    env = (CPUArchState *)cpu->env_ptr;
    for (entry = qdict_first(reg_dict); entry; entry = qdict_next(reg_dict, entry)) {
        const char *name = qdict_entry_key(entry);
        QString *val_qstr = qobject_to(QString, qdict_entry_value(entry));
        const char *val_str = val_qstr ? qstring_get_str(val_qstr) : NULL;
        uint64_t val;
        g_autofree char *hex = NULL;

        if (!val_str || qemu_strtou64(val_str, NULL, 0, &val) != 0) {
            continue;
        }

        if (strcmp(name, "pc") == 0 || strcmp(name, "eip") == 0
#if defined(TARGET_X86_64)
            || strcmp(name, "rip") == 0
#endif
#if defined(TARGET_AARCH64)
            || strcmp(name, "pc") == 0
#endif
            ) {
#if defined(TARGET_X86_64) || defined(TARGET_I386)
            env->eip = (target_ulong)val;
#elif defined(TARGET_AARCH64)
            env->pc = val;
#endif
        } else {
            target_ulong *shadow = NULL;
            uint64_t old_val;
            if (!ia_lookup_register_binding(env, name, &shadow, &old_val, NULL)) {
                continue;
            }
#if defined(TARGET_X86_64) || defined(TARGET_I386)
            {
                int reg_index = -1;
                if (strcmp(name, "esp") == 0 || strcmp(name, "rsp") == 0) reg_index = R_ESP;
                else if (strcmp(name, "ebp") == 0 || strcmp(name, "rbp") == 0) reg_index = R_EBP;
                else if (strcmp(name, "eax") == 0 || strcmp(name, "rax") == 0) reg_index = R_EAX;
                else if (strcmp(name, "ebx") == 0 || strcmp(name, "rbx") == 0) reg_index = R_EBX;
                else if (strcmp(name, "ecx") == 0 || strcmp(name, "rcx") == 0) reg_index = R_ECX;
                else if (strcmp(name, "edx") == 0 || strcmp(name, "rdx") == 0) reg_index = R_EDX;
                else if (strcmp(name, "esi") == 0 || strcmp(name, "rsi") == 0) reg_index = R_ESI;
                else if (strcmp(name, "edi") == 0 || strcmp(name, "rdi") == 0) reg_index = R_EDI;
#if defined(TARGET_X86_64)
                else if (strcmp(name, "r8") == 0) reg_index = R_R8;
                else if (strcmp(name, "r9") == 0) reg_index = R_R9;
                else if (strcmp(name, "r10") == 0) reg_index = R_R10;
                else if (strcmp(name, "r11") == 0) reg_index = R_R11;
                else if (strcmp(name, "r12") == 0) reg_index = R_R12;
                else if (strcmp(name, "r13") == 0) reg_index = R_R13;
                else if (strcmp(name, "r14") == 0) reg_index = R_R14;
                else if (strcmp(name, "r15") == 0) reg_index = R_R15;
#endif
                if (reg_index >= 0) {
                    env->regs[reg_index] = (target_ulong)val;
                    env->shadow_regs[reg_index] = 0;
                }
            }
#elif defined(TARGET_AARCH64)
            {
                unsigned int index;
                if (strcmp(name, "sp") == 0) {
                    env->xregs[31] = val;
                    env->shadow_xregs[31] = 0;
                } else if (ia_parse_aarch64_xreg(name, &index)) {
                    env->xregs[index] = val;
                    env->shadow_xregs[index] = 0;
                }
            }
#endif
        }
        hex = g_strdup_printf("0x%" PRIx64, val);
        qdict_put_str(written, name, hex);
        count++;
    }

    qdict_put(result, "registers", written);
    qdict_put_int(result, "count", count);
    return ia_make_ok_response(id, result);
#endif
}

static QDict *ia_handle_read_symbolic_memory(int64_t id, QDict *params)
{
    const char *addr_str;
    uint64_t addr;
    int64_t size;
    CPUState *cpu;
    QList *bytes = qlist_new();
    g_autofree char *norm_addr = NULL;
    QDict *result = qdict_new();

    if (!params) {
        qobject_unref(bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    addr_str = qdict_get_try_str(params, "address");
    if (!addr_str || qemu_strtou64(addr_str, NULL, 0, &addr) != 0) {
        qobject_unref(bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "address must be a hex string");
    }
    size = qdict_get_try_int(params, "size", -1);
    if (size < 0 || size > 256) {
        qobject_unref(bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "size must be between 0 and 256");
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state",
                                      "symbolic memory reads are only available while paused");
    }
    cpu = ia_query_cpu();
    qemu_mutex_unlock(&ia_state.lock);

    ia_append_guest_memory_labels(bytes, cpu, addr, (size_t)size);
    norm_addr = g_strdup_printf("0x%" PRIx64, addr);
    qdict_put_str(result, "address", norm_addr);
    qdict_put_int(result, "size", size);
    qdict_put(result, "bytes", bytes);
    return ia_make_ok_response(id, result);
}

static dfsan_label ia_create_symbolic_value_label(uint32_t width_bits,
                                                  uint64_t base_offset,
                                                  uint64_t value,
                                                  uint64_t pc)
{
    dfsan_label acc = 0;
    uint32_t byte_count;
    uint32_t i;

    if (width_bits == 0 || (width_bits % 8) != 0) {
        return 0;
    }

    byte_count = width_bits / 8;
    for (i = 0; i < byte_count; i++) {
        //dfsan_label byte_label = dfsan_create_label((off_t)(base_offset + i));
        dfsan_label byte_label = dfsan_create_label_with_value((off_t)(base_offset + i), (value >> (i * 8)) & 0xff);

        if (byte_label == 0) {
            return 0;
        }
        if (acc == 0) {
            acc = byte_label;
        } else {
            acc = dfsan_union(acc, byte_label, Concat, (i + 1) * 8, 0, 0, pc);
            if (acc == 0) {
                return 0;
            }
        }
    }
    return acc;
}

static QDict *ia_handle_symbolize_memory(int64_t id, QDict *params)
{
    const char *addr_str;
    uint64_t addr;
    int64_t size;
    CPUState *cpu;
    CPUArchState *env;
    uint64_t pc;
    QList *bytes = qlist_new();
    g_autofree char *norm_addr = NULL;
    QDict *result = qdict_new();

    if (!params) {
        qobject_unref(bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    addr_str = qdict_get_try_str(params, "address");
    if (!addr_str || qemu_strtou64(addr_str, NULL, 0, &addr) != 0) {
        qobject_unref(bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "address must be a hex string");
    }
    size = qdict_get_try_int(params, "size", -1);
    if (size <= 0 || size > IA_MAX_SYMBOLIZE_BYTES) {
        qobject_unref(bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "size must be between 1 and 65536");
    }
    /* Per-byte label lists are only useful (and cheap) for small regions. */
    bool include_bytes = qdict_haskey(params, "include_bytes")
                             ? qdict_get_bool(params, "include_bytes")
                             : size <= 256;

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state",
                                      "symbolization is only available while paused");
    }
    cpu = ia_query_cpu();
    env = (CPUArchState *)cpu->env_ptr;
    pc = get_pc(env);
    qemu_mutex_unlock(&ia_state.lock);

    uint64_t base_offset = 0;
    if (!ia_symbolize_guest_memory(cpu, addr, (size_t)size, pc, bytes, &base_offset)) {
        qobject_unref(bytes);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_address",
                                      "guest memory symbolization failed");
    }

    norm_addr = g_strdup_printf("0x%" PRIx64, addr);
    qdict_put_str(result, "address", norm_addr);
    qdict_put_int(result, "size", size);
    qdict_put_int(result, "base_offset", (int64_t)base_offset);
    if (include_bytes) {
        qdict_put(result, "bytes", bytes);
    } else {
        QDict *first = qobject_to(QDict, qlist_peek(bytes));

        if (first && qdict_haskey(first, "label")) {
            qdict_put(result, "first_byte", qobject_ref(first));
        }
        qdict_put_bool(result, "bytes_omitted", true);
        qobject_unref(bytes);
    }
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_symbolize_register(int64_t id, QDict *params)
{
#if !defined(TARGET_X86_64) && !defined(TARGET_I386) && !defined(TARGET_AARCH64)
    return ia_make_error_response(id, "unsupported_arch",
                                  "symbolize_register is only implemented for x86 and AArch64 targets");
#else
    const char *name;
    CPUState *cpu;
    CPUArchState *env;
    target_ulong *shadow = NULL;
    uint64_t value = 0;
    uint32_t width_bits = 0;
    uint64_t base_offset;
    dfsan_label reg_label;
    QDict *result = qdict_new();
    g_autofree char *value_hex = NULL;
    g_autofree char *label_hex = NULL;

    if (!params) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    name = qdict_get_try_str(params, "register");
    if (!name) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "register must be provided");
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state",
                                      "symbolization is only available while paused");
    }
    cpu = ia_query_cpu();
    env = (CPUArchState *)cpu->env_ptr;
    if (!ia_lookup_register_binding(env, name, &shadow, &value, &width_bits)) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params",
                                      "register is not supported for symbolization");
    }
    base_offset = ia_state.symbolic_value_next_offset;
    ia_state.symbolic_value_next_offset += MAX(1u, width_bits / 8);
    qemu_mutex_unlock(&ia_state.lock);

    reg_label = ia_create_symbolic_value_label(width_bits, base_offset, value, get_pc(env));
    if (reg_label == 0) {
        qobject_unref(result);
        return ia_make_error_response(id, "internal_error",
                                      "failed to create symbolic register label");
    }
    *shadow = reg_label;
    ia_ensure_symbolic_mode_active(cpu);
    value_hex = g_strdup_printf("0x%" PRIx64, value);
    label_hex = g_strdup_printf("0x%x", reg_label);
    qdict_put_str(result, "register", name);
    qdict_put_str(result, "value", value_hex);
    qdict_put_bool(result, "symbolic", true);
    qdict_put_str(result, "label", label_hex);
    return ia_make_ok_response(id, result);
#endif
}

static QDict *ia_handle_get_symbolic_expression(int64_t id, QDict *params)
{
    dfsan_label label;
    IADfsanLabelInfo *info;
    Error *err = NULL;
    QDict *result;

    if (!params) {
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    if (!ia_parse_label_param(params, "label", &label, &err)) {
        const char *message = error_get_pretty(err);
        QDict *resp = ia_make_error_response(id, "invalid_params", message);
        error_free(err);
        return resp;
    }

    info = dfsan_get_label_info(label);
    if (!info) {
        return ia_make_error_response(id, "invalid_params", "label is not valid");
    }

    result = ia_make_symbolic_label_entry(label);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_get_path_constraints(int64_t id, QDict *params)
{
    dfsan_label label;
    size_t constraint_count;
    dfsan_label *constraint_labels = NULL;
    uint8_t *constraint_directions = NULL;
    uint8_t root_taken = 0;
    Error *err = NULL;
    QDict *result = NULL;
    QList *constraints = NULL;
    size_t i;

    if (!params) {
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    if (!ia_parse_label_param(params, "label", &label, &err)) {
        const char *message = error_get_pretty(err);
        QDict *resp = ia_make_error_response(id, "invalid_params", message);
        error_free(err);
        return resp;
    }
    if (label == 0 || label > dfsan_get_label_count() || !dfsan_get_label_info(label)) {
        return ia_make_error_response(id, "invalid_params", "label is not valid");
    }
    if (!dfsan_is_branch_condition_label ||
        !dfsan_get_branch_direction ||
        !dfsan_get_nested_constraint_count ||
        !dfsan_get_nested_constraints ||
        !dfsan_get_nested_constraint_directions) {
        return ia_make_error_response(id, "unsupported",
                                      "path-constraint introspection is unavailable in the current Symsan runtime");
    }
    if (!dfsan_is_branch_condition_label(label)) {
        return ia_make_error_response(id, "invalid_params",
                                      "label is not a branch-condition label");
    }

    constraint_count = dfsan_get_nested_constraint_count(label);
    if (constraint_count > 0) {
        constraint_labels = g_new(dfsan_label, constraint_count);
        constraint_directions = g_new0(uint8_t, constraint_count);
        constraint_count = dfsan_get_nested_constraints(label, constraint_labels,
                                                        constraint_count);
        if (constraint_count > 0) {
            size_t direction_count = dfsan_get_nested_constraint_directions(
                label, constraint_directions, constraint_count);
            if (direction_count < constraint_count) {
                constraint_count = direction_count;
            }
        }
    }

    if (!dfsan_get_branch_direction(label, &root_taken)) {
        g_free(constraint_directions);
        g_free(constraint_labels);
        return ia_make_error_response(id, "internal_error",
                                      "failed to recover branch direction for label");
    }

    result = qdict_new();
    constraints = qlist_new();
    qdict_put(result, "root",
              ia_make_symbolic_label_entry_with_taken(label, root_taken != 0));
    for (i = 0; i < constraint_count; i++) {
        qlist_append(constraints,
                     ia_make_symbolic_label_entry_with_taken(constraint_labels[i],
                                                             constraint_directions[i] != 0));
    }
    qdict_put(result, "constraints", constraints);
    qdict_put_int(result, "count", constraint_count);

    g_free(constraint_directions);
    g_free(constraint_labels);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_get_recent_path_constraints(int64_t id, QDict *params)
{
    int64_t limit = 16;
    size_t available;
    size_t count;
    size_t i;
    QDict *result = qdict_new();
    QList *entries = qlist_new();

    if (params && qdict_haskey(params, "limit")) {
        if (qdict_get_try_str(params, "limit") != NULL) {
            qobject_unref(entries);
            qobject_unref(result);
            return ia_make_error_response(id, "invalid_params",
                                          "limit must be an integer");
        }
        limit = qdict_get_try_int(params, "limit", -1);
        if (limit <= 0) {
            qobject_unref(entries);
            qobject_unref(result);
            return ia_make_error_response(id, "invalid_params",
                                          "limit must be positive");
        }
    }

    qemu_mutex_lock(&ia_state.lock);
    available = ia_state.path_constraints ? ia_state.path_constraints->len : 0;
    count = MIN((size_t)limit, available);
    for (i = 0; i < count; i++) {
        size_t idx = available - 1 - i;
        IAPathConstraintEntry *entry =
            &g_array_index(ia_state.path_constraints, IAPathConstraintEntry, idx);
        ia_append_path_constraint_entry(entries,
                                        entry->pc, entry->label, entry->taken,
                                        entry->exportable, entry->context);
    }
    qemu_mutex_unlock(&ia_state.lock);

    qdict_put(result, "constraints", entries);
    qdict_put_int(result, "count", count);
    qdict_put_int(result, "total", available);
    qdict_put_bool(result, "truncated", available > count);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_solve_path_constraint(int64_t id, QDict *params)
{
    dfsan_label label;
    uint8_t root_taken = 0;
    uint8_t desired_taken;
    bool negate;
    int solved;
    size_t assignment_count = 0;
    size_t assumption_count = 0;
    dfsan_solve_assignment *assignments = NULL;
    dfsan_solve_assumption *assumptions = NULL;
    char error[256] = { 0 };
    Error *err = NULL;
    QDict *result = NULL;
    QList *assignment_list = NULL;
    QList *assumption_list = NULL;
    size_t i;
    g_autofree char *label_hex = NULL;

    if (!params) {
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    if (!ia_parse_label_param(params, "label", &label, &err)) {
        const char *message = error_get_pretty(err);
        QDict *resp = ia_make_error_response(id, "invalid_params", message);
        error_free(err);
        return resp;
    }
    if (label == 0 || label > dfsan_get_label_count() || !dfsan_get_label_info(label)) {
        return ia_make_error_response(id, "invalid_params", "label is not valid");
    }
    if (!dfsan_is_branch_condition_label ||
        !dfsan_get_branch_direction ||
        !dfsan_solve_path_constraint) {
        return ia_make_error_response(id, "unsupported",
                                      "path-constraint solving is unavailable in the current Symsan runtime");
    }
    if (!dfsan_is_branch_condition_label(label)) {
        return ia_make_error_response(id, "invalid_params",
                                      "label is not a branch-condition label");
    }
    if (!dfsan_get_branch_direction(label, &root_taken)) {
        return ia_make_error_response(id, "invalid_params",
                                      "failed to recover branch direction for label");
    }

    negate = qdict_get_try_bool(params, "negate", true);
    desired_taken = negate ? !root_taken : root_taken;
    solved = dfsan_solve_path_constraint(label, desired_taken, NULL, 0,
                                         &assignment_count, NULL, 0,
                                         &assumption_count, error, sizeof(error));
    if (solved < 0) {
        return ia_make_error_response(id,
                                      solved == -2 ? "solver_unknown" : "solver_error",
                                      error[0] ? error : "path constraint solve failed");
    }
    if (assignment_count > 0) {
        assignments = g_new0(dfsan_solve_assignment, assignment_count);
    }
    if (assumption_count > 0) {
        assumptions = g_new0(dfsan_solve_assumption, assumption_count);
    }

    solved = dfsan_solve_path_constraint(label, desired_taken, assignments,
                                         assignment_count, &assignment_count,
                                         assumptions, assumption_count,
                                         &assumption_count, error, sizeof(error));
    if (solved < 0) {
        g_free(assignments);
        g_free(assumptions);
        return ia_make_error_response(id,
                                      solved == -2 ? "solver_unknown" : "solver_error",
                                      error[0] ? error : "path constraint solve failed");
    }

    result = qdict_new();
    assignment_list = qlist_new();
    assumption_list = qlist_new();
    label_hex = g_strdup_printf("0x%x", label);
    qdict_put_str(result, "label", label_hex);
    qdict_put_bool(result, "negate", negate);
    qdict_put_bool(result, "root_taken", root_taken != 0);
    qdict_put_bool(result, "desired_taken", desired_taken != 0);
    qdict_put_str(result, "status", solved == 1 ? "sat" : "unsat");
    qdict_put_str(result, "soundness", assumption_count > 0 ? "conditional" : "sound");

    for (i = 0; i < assignment_count; i++) {
        QDict *entry = qdict_new();
        g_autofree char *offset_hex = g_strdup_printf("0x%" PRIx64, assignments[i].offset);
        g_autofree char *value_hex = g_strdup_printf("0x%02x", assignments[i].value);

        qdict_put_str(entry, "offset", offset_hex);
        qdict_put_int(entry, "value", assignments[i].value);
        qdict_put_str(entry, "value_hex", value_hex);
        qlist_append(assignment_list, entry);
    }
    for (i = 0; i < assumption_count; i++) {
        QDict *entry = qdict_new();
        g_autofree char *load_label_hex = g_strdup_printf("0x%x", assumptions[i].load_label);
        g_autofree char *addr_label_hex = g_strdup_printf("0x%x", assumptions[i].addr_label);
        g_autofree char *addr_hex = g_strdup_printf("0x%" PRIx64, assumptions[i].concrete_addr);
        g_autofree char *value_hex = g_strdup_printf("0x%" PRIx64, assumptions[i].concrete_value);
        g_autofree char *pc_hex = g_strdup_printf("0x%" PRIx64, assumptions[i].pc);

        qdict_put_str(entry, "kind", "concretized_symbolic_load");
        qdict_put_str(entry, "load_label", load_label_hex);
        qdict_put_str(entry, "addr_label", addr_label_hex);
        qdict_put_str(entry, "concrete_address", addr_hex);
        qdict_put_str(entry, "concrete_value", value_hex);
        qdict_put_str(entry, "pc", pc_hex);
        qdict_put_int(entry, "size", assumptions[i].size);
        qlist_append(assumption_list, entry);
    }

    qdict_put(result, "assignments", assignment_list);
    qdict_put_int(result, "assignment_count", assignment_count);
    qdict_put(result, "assumptions", assumption_list);
    qdict_put_int(result, "assumption_count", assumption_count);

    g_free(assignments);
    g_free(assumptions);
    return ia_make_ok_response(id, result);
}

/* Shared core for get_path_constraint_smt2 and get_path_constraint_evaluated.
 * Both RPC verbs parse the same params and drive the same two-pass call into
 * dfsan_get_path_constraint_text() -- they differ only in want_evaluated (and
 * therefore in whether the "evaluated" buffer is worth allocating at all).
 * Mirrors the probe-then-fill shape of ia_make_symbolic_label_entry()'s
 * dfsan_format_simplified_expression() call, extended to two independent
 * strings instead of one.
 *
 * Returns an ok or error QDict* ready to hand back to the caller; never
 * returns NULL. */
static QDict *ia_dump_path_constraint_common(int64_t id, QDict *params,
                                             bool want_evaluated)
{
    dfsan_label label;
    uint8_t root_taken = 0;
    uint8_t desired_taken;
    bool negate;
    int solved;
    size_t smt2_len = 0;
    size_t evaluated_len = 0;
    char *smt2_buf = NULL;
    char *evaluated_buf = NULL;
    char error[256] = { 0 };
    Error *err = NULL;
    QDict *result = NULL;
    g_autofree char *label_hex = NULL;

    if (!params) {
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    if (!ia_parse_label_param(params, "label", &label, &err)) {
        const char *message = error_get_pretty(err);
        QDict *resp = ia_make_error_response(id, "invalid_params", message);
        error_free(err);
        return resp;
    }
    if (label == 0 || label > dfsan_get_label_count() || !dfsan_get_label_info(label)) {
        return ia_make_error_response(id, "invalid_params", "label is not valid");
    }
    if (!dfsan_is_branch_condition_label ||
        !dfsan_get_branch_direction ||
        !dfsan_get_path_constraint_text) {
        return ia_make_error_response(id, "unsupported",
                                      "path-constraint text dumping is unavailable in the current Symsan runtime");
    }
    if (!dfsan_is_branch_condition_label(label)) {
        return ia_make_error_response(id, "invalid_params",
                                      "label is not a branch-condition label");
    }
    if (!dfsan_get_branch_direction(label, &root_taken)) {
        return ia_make_error_response(id, "invalid_params",
                                      "failed to recover branch direction for label");
    }

    negate = qdict_get_try_bool(params, "negate", true);
    desired_taken = negate ? !root_taken : root_taken;

    /* Pass 1: buffers null, capacities zero -- just learn the lengths. */
    solved = dfsan_get_path_constraint_text(label, desired_taken,
                                            want_evaluated ? 1 : 0,
                                            NULL, 0, &smt2_len,
                                            NULL, 0, &evaluated_len,
                                            error, sizeof(error));
    if (solved < 0) {
        return ia_make_error_response(id,
                                      solved == -2 ? "solver_unknown" : "solver_error",
                                      error[0] ? error : "path constraint dump failed");
    }

    /* smt2 is always populated (sat or unsat); evaluated only on sat and
     * only when requested, per dfsan_get_path_constraint_text()'s contract. */
    smt2_buf = g_malloc(smt2_len + 1);
    if (want_evaluated && solved == 1 && evaluated_len > 0) {
        evaluated_buf = g_malloc(evaluated_len + 1);
    }

    /* Pass 2: fill. Re-check the return code -- the label's underlying
     * constraint tree can't change between passes within a single RPC call,
     * but treat a mismatch defensively rather than trusting pass 1 blindly. */
    solved = dfsan_get_path_constraint_text(label, desired_taken,
                                            want_evaluated ? 1 : 0,
                                            smt2_buf, smt2_len + 1, &smt2_len,
                                            evaluated_buf,
                                            evaluated_buf ? evaluated_len + 1 : 0,
                                            &evaluated_len,
                                            error, sizeof(error));
    if (solved < 0) {
        g_free(smt2_buf);
        g_free(evaluated_buf);
        return ia_make_error_response(id,
                                      solved == -2 ? "solver_unknown" : "solver_error",
                                      error[0] ? error : "path constraint dump failed");
    }

    result = qdict_new();
    label_hex = g_strdup_printf("0x%x", label);
    qdict_put_str(result, "label", label_hex);
    qdict_put_bool(result, "negate", negate);
    qdict_put_bool(result, "root_taken", root_taken != 0);
    qdict_put_bool(result, "desired_taken", desired_taken != 0);
    qdict_put_str(result, "status", solved == 1 ? "sat" : "unsat");
    qdict_put_str(result, "smt2", smt2_buf ? smt2_buf : "");
    if (want_evaluated) {
        qdict_put_str(result, "evaluated", evaluated_buf ? evaluated_buf : "");
    }

    g_free(smt2_buf);
    g_free(evaluated_buf);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_get_path_constraint_smt2(int64_t id, QDict *params)
{
    return ia_dump_path_constraint_common(id, params, false);
}

static QDict *ia_handle_get_path_constraint_evaluated(int64_t id, QDict *params)
{
    return ia_dump_path_constraint_common(id, params, true);
}

static QDict *ia_handle_begin_value_solver_capture(int64_t id)
{
    QDict *result = qdict_new();

    if (!dfsan_begin_value_solver_capture) {
        qobject_unref(result);
        return ia_make_error_response(id, "unsupported",
                                      "native value-solver capture is unavailable");
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state",
                                      "backend must be paused before starting value-solver capture");
    }
    if (ia_state.path_constraints) {
        g_array_set_size(ia_state.path_constraints, 0);
    }
    qemu_mutex_unlock(&ia_state.lock);

    dfsan_begin_value_solver_capture();
    qdict_put_str(result, "status", "started");
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_begin_value_query_capture(int64_t id)
{
    QDict *result = qdict_new();

    if (!dfsan_begin_value_query_capture) {
        qobject_unref(result);
        return ia_make_error_response(id, "unsupported",
                                      "native value-query capture is unavailable");
    }
    qemu_mutex_lock(&ia_state.lock);
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state",
                                      "backend must be paused before starting value-query capture");
    }
    if (ia_state.path_constraints) {
        g_array_set_size(ia_state.path_constraints, 0);
    }
    qemu_mutex_unlock(&ia_state.lock);
    dfsan_begin_value_query_capture();
    qdict_put_str(result, "status", "started");
    return ia_make_ok_response(id, result);
}


static QDict *ia_handle_export_value_solver(int64_t id, QDict *params)
{
    dfsan_label label;
    size_t json_len = 0;
    int rc;
    char *json_buf = NULL;
    char error[256] = { 0 };
    Error *err = NULL;
    QDict *result = NULL;

    if (!params) {
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    if (!ia_parse_label_param(params, "label", &label, &err)) {
        const char *message = error_get_pretty(err);
        QDict *resp = ia_make_error_response(id, "invalid_params", message);
        error_free(err);
        return resp;
    }
    if (label == 0 || label > dfsan_get_label_count() || !dfsan_get_label_info(label)) {
        return ia_make_error_response(id, "invalid_params", "label is not valid");
    }
    if (!dfsan_export_value_solver) {
        return ia_make_error_response(id, "unsupported",
                                      "native value-solver export is unavailable");
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        return ia_make_error_response(id, "invalid_state",
                                      "backend must be paused before exporting value-solver state");
    }
    qemu_mutex_unlock(&ia_state.lock);

    rc = dfsan_export_value_solver(label, NULL, 0, &json_len,
                                   error, sizeof(error));
    if (rc < 0) {
        return ia_make_error_response(id, "solver_error",
                                      error[0] ? error : "value-solver export failed");
    }

    json_buf = g_malloc(json_len + 1);
    rc = dfsan_export_value_solver(label, json_buf, json_len + 1, &json_len,
                                   error, sizeof(error));
    if (rc < 0) {
        g_free(json_buf);
        return ia_make_error_response(id, "solver_error",
                                      error[0] ? error : "value-solver export failed");
    }

    result = qdict_new();
    qdict_put_str(result, "export_json", json_buf ? json_buf : "");
    qdict_put_int(result, "export_json_len", json_len);
    g_free(json_buf);
    return ia_make_ok_response(id, result);
}

/* Parse a 64-bit unsigned value that may arrive either as a JSON integer or as
 * a "0x..."/decimal string. Kernel addresses exceed the positive int64 range,
 * so callers pass them as hex strings; small bounds may come as plain ints. */
static uint64_t ia_parse_u64_param(QDict *params, const char *name, uint64_t dflt)
{
    const char *s;

    if (!params) {
        return dflt;
    }
    s = qdict_get_try_str(params, name);
    if (s != NULL && s[0] != '\0') {
        return (uint64_t)g_ascii_strtoull(s, NULL, 0);
    }
    return (uint64_t)qdict_get_try_int(params, name, (int64_t)dflt);
}

static const char *ia_value_query_profile_name(unsigned profile)
{
    static const char *names[] = {
        "full-path-and-loads",
        "path-without-branch-loads",
        "target-and-target-loads",
        "target-with-observed-loads",
    };
    return profile < G_N_ELEMENTS(names) ? names[profile] : "unknown";
}

static QList *ia_value_query_assignments(dfsan_label label, uint64_t target,
                                         size_t *out_count)
{
    dfsan_solve_assignment *assignments = NULL;
    size_t count = 0;
    size_t assumptions = 0;
    char error[256] = { 0 };
    QList *result = qlist_new();
    int rc = dfsan_query_value_eq(label, target, NULL, 0, &count, &assumptions,
                                  error, sizeof(error));
    size_t i;

    if (rc == 1 && count > 0) {
        assignments = g_new0(dfsan_solve_assignment, count);
        rc = dfsan_query_value_eq(label, target, assignments, count, &count,
                                  &assumptions, error, sizeof(error));
    }
    if (rc == 1) {
        for (i = 0; i < count; i++) {
            QDict *entry = qdict_new();
            g_autofree char *symbol = g_strdup_printf("symfit_input_%" PRIu64,
                                                       assignments[i].offset);
            g_autofree char *value_hex = g_strdup_printf("0x%02x", assignments[i].value);
            qdict_put_str(entry, "symbol", symbol);
            qdict_put_int(entry, "offset", assignments[i].offset);
            qdict_put_int(entry, "value", assignments[i].value);
            qdict_put_str(entry, "value_hex", value_hex);
            qlist_append(result, entry);
        }
    }
    if (out_count) {
        *out_count = rc == 1 ? count : 0;
    }
    g_free(assignments);
    return result;
}

static QList *ia_assignment_list(const dfsan_solve_assignment *assignments,
                                 size_t count)
{
    QList *result = qlist_new();
    size_t i;
    for (i = 0; i < count; i++) {
        QDict *entry = qdict_new();
        g_autofree char *symbol = g_strdup_printf("symfit_input_%" PRIu64,
                                                   assignments[i].offset);
        g_autofree char *value_hex = g_strdup_printf("0x%02x", assignments[i].value);
        qdict_put_str(entry, "symbol", symbol);
        qdict_put_int(entry, "offset", assignments[i].offset);
        qdict_put_int(entry, "value", assignments[i].value);
        qdict_put_str(entry, "value_hex", value_hex);
        qlist_append(result, entry);
    }
    return result;
}

static QDict *ia_value_query_seed_candidate(dfsan_label label, uint64_t base,
                                            uint64_t *out_target,
                                            char *error, size_t error_capacity)
{
    dfsan_solve_assignment *assignments = NULL;
    size_t count = 0;
    uint64_t raw = 0;
    int rc;
    QDict *candidate;
    g_autofree char *target_hex = NULL;

    if (!dfsan_get_value_query_seed) {
        g_strlcpy(error, "value-query seed extraction is unavailable", error_capacity);
        return NULL;
    }
    rc = dfsan_get_value_query_seed(label, &raw, NULL, 0, &count,
                                    error, error_capacity);
    if (rc != 1 || raw < base) {
        if (rc == 1) {
            g_strlcpy(error, "seed target is below the requested base", error_capacity);
        }
        return NULL;
    }
    if (count > 0) {
        assignments = g_new0(dfsan_solve_assignment, count);
        rc = dfsan_get_value_query_seed(label, &raw, assignments, count, &count,
                                        error, error_capacity);
        if (rc != 1) {
            g_free(assignments);
            return NULL;
        }
    }
    candidate = qdict_new();
    target_hex = g_strdup_printf("0x%" PRIx64, raw - base);
    qdict_put_str(candidate, "name", "seed");
    qdict_put_int(candidate, "target", raw - base);
    qdict_put_str(candidate, "target_hex", target_hex);
    qdict_put(candidate, "assignments", ia_assignment_list(assignments, count));
    qdict_put_int(candidate, "assignment_count", count);
    if (out_target) {
        *out_target = raw - base;
    }
    g_free(assignments);
    return candidate;
}

static QDict *ia_value_query_candidate(dfsan_label label, const char *name,
                                       uint64_t target, uint64_t raw_target,
                                       const char *profile)
{
    QDict *candidate = qdict_new();
    size_t count = 0;
    QList *assignments = ia_value_query_assignments(label, raw_target, &count);
    g_autofree char *target_hex = g_strdup_printf("0x%" PRIx64, target);

    qdict_put_str(candidate, "name", name);
    qdict_put_int(candidate, "target", target);
    qdict_put_str(candidate, "target_hex", target_hex);
    if (profile) {
        qdict_put_str(candidate, "profile", profile);
    }
    qdict_put(candidate, "assignments", assignments);
    qdict_put_int(candidate, "assignment_count", count);
    return candidate;
}

static QDict *ia_value_query_sample(dfsan_label label, const char *name,
                                    uint64_t minimum, uint64_t maximum,
                                    uint64_t base, const char *profile)
{
    dfsan_solve_assignment *assignments = NULL;
    size_t count = 0;
    size_t assumptions = 0;
    uint64_t target = 0;
    char error[256] = { 0 };
    int rc;
    QDict *candidate;
    g_autofree char *target_hex = NULL;

    if (!dfsan_query_value_candidate) {
        return NULL;
    }
    rc = dfsan_query_value_candidate(label, minimum + base, maximum + base,
                                     &target, NULL, 0, &count, &assumptions,
                                     error, sizeof(error));
    if (rc != 1 || target < base) {
        return NULL;
    }
    if (count > 0) {
        assignments = g_new0(dfsan_solve_assignment, count);
        rc = dfsan_query_value_candidate(label, minimum + base, maximum + base,
                                         &target, assignments, count, &count,
                                         &assumptions, error, sizeof(error));
        if (rc != 1 || target < base) {
            g_free(assignments);
            return NULL;
        }
    }
    candidate = qdict_new();
    target_hex = g_strdup_printf("0x%" PRIx64, target - base);
    qdict_put_str(candidate, "name", name);
    qdict_put_int(candidate, "target", target - base);
    qdict_put_str(candidate, "target_hex", target_hex);
    qdict_put_str(candidate, "profile", profile);
    qdict_put(candidate, "assignments", ia_assignment_list(assignments, count));
    qdict_put_int(candidate, "assignment_count", count);
    g_free(assignments);
    return candidate;
}

static QDict *ia_handle_query_value_range(int64_t id, QDict *params)
{
    dfsan_label label;
    uint64_t lo_bound = 0;
    uint64_t hi_bound = 0;
    uint64_t base = 0;
    uint64_t seed_val = 0;
    uint64_t anchor_val = 0;
    uint64_t min_val = 0;
    uint64_t max_val = 0;
    uint64_t selected_min = 0;
    uint64_t selected_max = 0;
    size_t assumption_count = 0;
    size_t selected_assumption_count = 0;
    int rc;
    char error[256] = { 0 };
    Error *err = NULL;
    QDict *result = NULL;
    g_autofree char *label_hex = NULL;
    g_autofree char *min_hex = NULL;
    g_autofree char *max_hex = NULL;

    if (!params) {
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    if (!ia_parse_label_param(params, "label", &label, &err)) {
        const char *message = error_get_pretty(err);
        QDict *resp = ia_make_error_response(id, "invalid_params", message);
        error_free(err);
        return resp;
    }
    if (label == 0 || label > dfsan_get_label_count() || !dfsan_get_label_info(label)) {
        return ia_make_error_response(id, "invalid_params", "label is not valid");
    }
    if (!dfsan_query_value_range) {
        return ia_make_error_response(id, "unsupported",
                                      "value-range querying is unavailable in the current Symsan runtime");
    }

    lo_bound = ia_parse_u64_param(params, "lo", 0);
    hi_bound = ia_parse_u64_param(params, "hi", 0);
    base = ia_parse_u64_param(params, "base", 0);

    if (hi_bound != 0 && lo_bound > hi_bound) {
        return ia_make_error_response(id, "invalid_params",
                                      "range lower bound exceeds upper bound");
    }

    QDict *seed_candidate = ia_value_query_seed_candidate(
        label, base, &seed_val, error, sizeof(error));
    const char *relaxation = qdict_get_try_str(params, "relaxation");
    QList *attempts = qlist_new();
    int selected = -1;
    int last_success = -1;
    unsigned profile;
    if (!seed_candidate) {
        return ia_make_error_response(id, "solver_error",
                                      error[0] ? error : "cannot extract observed seed");
    }
    if (relaxation && strcmp(relaxation, "auto") != 0) {
        qobject_unref(seed_candidate);
        qobject_unref(attempts);
        return ia_make_error_response(id, "invalid_params", "relaxation must be \"auto\"");
    }
    for (profile = 0; profile < 4; profile++) {
        QDict *attempt = qdict_new();
        qdict_put_str(attempt, "profile", ia_value_query_profile_name(profile));
        if (!dfsan_set_value_query_relaxation_profile ||
            !dfsan_set_value_query_relaxation_profile(profile)) {
            rc = -1;
            g_strlcpy(error, "relaxation profile is unavailable", sizeof(error));
        } else {
            error[0] = '\0';
            rc = dfsan_query_value_range(label, lo_bound, hi_bound, base,
                                         &anchor_val, &min_val, &max_val,
                                         &assumption_count, error, sizeof(error));
        }
        if (rc == 1) {
            qdict_put_str(attempt, "status", "success");
            qdict_put_int(attempt, "minimum", min_val);
            qdict_put_int(attempt, "maximum", max_val);
            qdict_put_int(attempt, "assumption_count", assumption_count);
            qlist_append(attempts, attempt);
            last_success = profile;
            selected_min = min_val;
            selected_max = max_val;
            selected_assumption_count = assumption_count;
            /* A path-specific singleton is useful evidence, but not a reason to
             * hide a broader profile that may expose a replayable capability. */
            if (min_val != max_val || profile == 3) {
                selected = profile;
                break;
            }
            continue;
        }
        qdict_put_str(attempt, "status", rc == -3 ? "unsat" : "error");
        qdict_put_str(attempt, "error", error[0] ? error : "value range query failed");
        qlist_append(attempts, attempt);
    }
    if (selected < 0 && last_success >= 0) {
        selected = last_success;
    }
    if (selected >= 0) {
        min_val = selected_min;
        max_val = selected_max;
        assumption_count = selected_assumption_count;
        dfsan_set_value_query_relaxation_profile((unsigned)selected);
    }

    result = qdict_new();
    label_hex = g_strdup_printf("0x%x", label);
    min_hex = g_strdup_printf("0x%" PRIx64, min_val);
    max_hex = g_strdup_printf("0x%" PRIx64, max_val);
    qdict_put_str(result, "label", label_hex);
    qdict_put_str(result, "status", "complete");
    qdict_put_str(result, "relaxation", "auto");
    qdict_put(result, "relaxation_attempts", attempts);
    if (selected >= 0) {
        QList *candidates = qlist_new();
        const char *profile_name = ia_value_query_profile_name(selected);
        uint64_t span = max_val - min_val;
        unsigned i;
        qdict_put_str(result, "selected_profile", profile_name);
        qlist_append(candidates, seed_candidate);
        qlist_append(candidates, ia_value_query_candidate(label, "minimum", min_val,
                                                          min_val + base, profile_name));
        qlist_append(candidates, ia_value_query_candidate(label, "maximum", max_val,
                                                          max_val + base, profile_name));
        for (i = 1; i <= 4; i++) {
            g_autofree char *sample_name = g_strdup_printf("sample-%u", i);
            uint64_t sample_lo = min_val +
                (uint64_t)(((__uint128_t)span * (i - 1)) / 4);
            uint64_t sample_hi = min_val +
                (uint64_t)(((__uint128_t)span * i) / 4);
            QDict *sample = ia_value_query_sample(
                label, sample_name, sample_lo, sample_hi, base, profile_name);
            if (!sample) {
                uint64_t fallback = (i & 1) ? min_val : max_val;
                sample = ia_value_query_candidate(label, sample_name,
                                                  fallback, fallback + base,
                                                  profile_name);
            }
            qlist_append(candidates, sample);
        }
        qdict_put(result, "candidates", candidates);
    } else {
        QList *candidates = qlist_new();
        qlist_append(candidates, seed_candidate);
        qdict_put(result, "candidates", candidates);
    }
    qdict_put_int(result, "seed", seed_val);
    qdict_put_int(result, "min", min_val);
    qdict_put_str(result, "min_hex", min_hex);
    qdict_put_int(result, "max", max_val);
    qdict_put_str(result, "max_hex", max_hex);
    qdict_put_int(result, "assumption_count", assumption_count);
    qdict_put_str(result, "soundness", assumption_count > 0 ? "conditional" : "sound");
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_set_watchpoints(int64_t id, QDict *params) {
    if (!params) {
        return ia_make_error_response(id, "invalid_params", "params are required");
    }

    QList *watchpoints = qobject_to(QList, qdict_get(params, "watchpoints"));
    if (!watchpoints) {
        return ia_make_error_response(id, "invalid_params", "watchpoints must be a list");
    }

    qemu_mutex_lock(&ia_state.lock);

    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }

    const QListEntry *entry;
    bool is_read = false;
    size_t write_count = 0;
    size_t read_count = 0;
    QDict *result = qdict_new();
    QList *installed = qlist_new();

    QLIST_FOREACH_ENTRY(watchpoints, entry) {
        QDict *item = qobject_to(QDict, qlist_entry_obj(entry));
        const char *address_str;
        const char *mode;
        uint64_t address = 0;
        int64_t size;
        QDict *installed_item;
        g_autofree char *address_hex = NULL;

        if (!item) {
            qemu_mutex_unlock(&ia_state.lock);
            return ia_make_error_response(
                id,
                "invalid_params",
                "watchpoints must contain objects"
            );
        }
        mode = qdict_get_try_str(item, "mode");

        if (mode && strcmp(mode, "read") == 0) {
            is_read = true;
        } else if (!mode || strcmp(mode, "write") == 0) {
            is_read = false;
        } else {
            qemu_mutex_unlock(&ia_state.lock);
            return ia_make_error_response(id, "invalid_params", "watchpoint mode must be \"read\" or \"write\"");
        }

        if (is_read && read_count >= G_N_ELEMENTS(ia_state.read_watchpoints)) {
            qemu_mutex_unlock(&ia_state.lock);
            qobject_unref(installed);
            qobject_unref(result);
            return ia_make_error_response(id, "invalid_params",
                                          "too many read watchpoints (max 1024)");
        }
        if (!is_read && write_count >= G_N_ELEMENTS(ia_state.write_watchpoints)) {
            qemu_mutex_unlock(&ia_state.lock);
            qobject_unref(installed);
            qobject_unref(result);
            return ia_make_error_response(id, "invalid_params",
                                          "too many write watchpoints (max 1024)");
        }

        address_str = qdict_get_try_str(item, "address");
        size = qdict_get_try_int(item, "size", -1);
        if (!address_str || qemu_strtou64(address_str, NULL, 0, &address) != 0 ||
            size <= 0) {
            qemu_mutex_unlock(&ia_state.lock);
            qobject_unref(installed);
            qobject_unref(result);
            return ia_make_error_response(
                id,
                "invalid_params",
                "watchpoints require address hex strings and positive sizes"
            );
        }

        if (is_read) {
            ia_state.read_watchpoints[read_count].address = address;
            ia_state.read_watchpoints[read_count].size = (uint64_t)size;
            read_count++;
        } else {
            ia_state.write_watchpoints[write_count].address = address;
            ia_state.write_watchpoints[write_count].size = (uint64_t)size;
            write_count++;
        }

        installed_item = qdict_new();
        address_hex = g_strdup_printf("0x%" PRIx64, address);
        qdict_put_str(installed_item, "mode", is_read ? "read" : "write");
        qdict_put_str(installed_item, "address", address_hex);
        qdict_put_int(installed_item, "size", size);
        qlist_append(installed, installed_item);
    }

    ia_state.write_watchpoint_count = write_count;
    ia_state.read_watchpoint_count = read_count;
    ia_clear_watchpoint_match_locked();
    ia_clear_watchpoint_skip_locked();
    ia_clear_read_watchpoint_match_locked();
    ia_clear_read_watchpoint_skip_locked();
    ia_update_active_flag_locked();
    fprintf(stderr, "[DIAG] set_watchpoints: write=%zu read=%zu exec_state=%d\n",
            write_count, read_count, ia_state.exec_state);
    qdict_put_str(result, "status", ia_status_string_locked());
    qdict_put_bool(result, "armed", (write_count > 0 || read_count > 0));
    qdict_put(result, "watchpoints", installed);
    qemu_mutex_unlock(&ia_state.lock);

    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_query_value_eq(int64_t id, QDict *params)
{
    dfsan_label label;
    uint64_t target = 0;
    int rc;
    size_t assignment_count = 0;
    size_t assumption_count = 0;
    size_t selected_assumption_count = 0;
    dfsan_solve_assignment *assignments = NULL;
    char error[256] = { 0 };
    Error *err = NULL;
    QDict *result = NULL;
    QList *assignment_list = NULL;
    size_t i;
    g_autofree char *label_hex = NULL;
    g_autofree char *target_hex = NULL;
    QList *attempts = NULL;
    QDict *seed_candidate = NULL;
    int selected = -1;
    int last_unsat = -1;
    unsigned profile;
    const char *relaxation;

    if (!params) {
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    if (!ia_parse_label_param(params, "label", &label, &err)) {
        const char *message = error_get_pretty(err);
        QDict *resp = ia_make_error_response(id, "invalid_params", message);
        error_free(err);
        return resp;
    }
    if (label == 0 || label > dfsan_get_label_count() || !dfsan_get_label_info(label)) {
        return ia_make_error_response(id, "invalid_params", "label is not valid");
    }
    if (!dfsan_query_value_eq) {
        return ia_make_error_response(id, "unsupported",
                                      "value targeting is unavailable in the current Symsan runtime");
    }
    if (!qdict_get(params, "target")) {
        return ia_make_error_response(id, "invalid_params", "target is required");
    }
    target = ia_parse_u64_param(params, "target", 0);

    relaxation = qdict_get_try_str(params, "relaxation");
    if (relaxation && strcmp(relaxation, "auto") != 0) {
        return ia_make_error_response(id, "invalid_params", "relaxation must be \"auto\"");
    }
    seed_candidate = ia_value_query_seed_candidate(
        label, 0, NULL, error, sizeof(error));
    if (!seed_candidate) {
        return ia_make_error_response(id, "solver_error",
                                      error[0] ? error : "cannot extract observed seed");
    }

    attempts = qlist_new();
    rc = -1;
    for (profile = 0; profile < 4; profile++) {
        QDict *attempt = qdict_new();
        qdict_put_str(attempt, "profile", ia_value_query_profile_name(profile));
        if (!dfsan_set_value_query_relaxation_profile ||
            !dfsan_set_value_query_relaxation_profile(profile)) {
            rc = -1;
            g_strlcpy(error, "relaxation profile is unavailable", sizeof(error));
        } else {
            error[0] = '\0';
            rc = dfsan_query_value_eq(label, target, NULL, 0, &assignment_count,
                                      &assumption_count, error, sizeof(error));
        }
        if (rc >= 0) {
            qdict_put_str(attempt, "status", "success");
            qdict_put_str(attempt, "query_status", rc == 1 ? "sat" : "unsat");
            qdict_put_int(attempt, "assumption_count", assumption_count);
            qlist_append(attempts, attempt);
            if (rc == 1) {
                selected = profile;
                break;
            }
            last_unsat = profile;
            selected_assumption_count = assumption_count;
            continue;
        }
        qdict_put_str(attempt, "status", rc == -2 ? "unknown" : "error");
        qdict_put_str(attempt, "error", error[0] ? error : "value targeting failed");
        qlist_append(attempts, attempt);
    }
    if (selected < 0 && last_unsat >= 0) {
        selected = last_unsat;
        assumption_count = selected_assumption_count;
        dfsan_set_value_query_relaxation_profile((unsigned)selected);
    }
    if (rc == 1 && assignment_count > 0) {
        assignments = g_new0(dfsan_solve_assignment, assignment_count);
        rc = dfsan_query_value_eq(label, target, assignments, assignment_count,
                                  &assignment_count, &assumption_count, error,
                                  sizeof(error));
        if (rc < 0) {
            g_free(assignments);
            assignments = NULL;
            assignment_count = 0;
        }
    }

    result = qdict_new();
    assignment_list = qlist_new();
    label_hex = g_strdup_printf("0x%x", label);
    target_hex = g_strdup_printf("0x%" PRIx64, target);
    qdict_put_str(result, "label", label_hex);
    qdict_put_str(result, "target", target_hex);
    qdict_put_str(result, "status", "complete");
    qdict_put_str(result, "query_status",
                  selected < 0 ? "seed-only" : (rc == 1 ? "sat" : "unsat"));
    qdict_put_str(result, "relaxation", "auto");
    qdict_put(result, "relaxation_attempts", attempts);
    if (selected >= 0) {
        qdict_put_str(result, "selected_profile",
                      ia_value_query_profile_name(selected));
    }
    qdict_put_str(result, "soundness", assumption_count > 0 ? "conditional" : "sound");

    for (i = 0; rc == 1 && i < assignment_count; i++) {
        QDict *entry = qdict_new();
        g_autofree char *offset_hex = g_strdup_printf("0x%" PRIx64, assignments[i].offset);
        g_autofree char *value_hex = g_strdup_printf("0x%02x", assignments[i].value);

        qdict_put_str(entry, "offset", offset_hex);
        g_autofree char *symbol = g_strdup_printf("symfit_input_%" PRIu64,
                                                   assignments[i].offset);
        qdict_put_str(entry, "symbol", symbol);
        qdict_put_int(entry, "value", assignments[i].value);
        qdict_put_str(entry, "value_hex", value_hex);
        qlist_append(assignment_list, entry);
    }
    qdict_put(result, "assignments", assignment_list);
    qdict_put_int(result, "assignment_count", rc == 1 ? assignment_count : 0);
    {
        QList *candidates = qlist_new();
        qlist_append(candidates, seed_candidate);
        if (rc == 1) {
            qlist_append(candidates, ia_value_query_candidate(
                label, "equality", target, target,
                ia_value_query_profile_name(selected)));
        }
        qdict_put(result, "candidates", candidates);
    }

    g_free(assignments);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_start_trace(int64_t id, QDict *params)
{
    bool basic_block = true;
    QDict *result = qdict_new();
    Error *err = NULL;
    g_autofree char *message = NULL;

    if (params) {
        basic_block = qdict_get_try_bool(params, "basic_block", true);
    }
    if (!basic_block) {
        qobject_unref(result);
        return ia_make_error_response(id, "unsupported_feature",
                                      "only basic_block tracing is supported");
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (ia_state.trace_file == NULL &&
        !ia_trace_open_locked(NULL, &err)) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(result);
        message = g_strdup(error_get_pretty(err));
        error_free(err);
        return ia_make_error_response(id, "internal_error",
                                      message ? message : "failed to start trace");
    }
    ia_trace_append_status_locked(result);
    qemu_mutex_unlock(&ia_state.lock);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_stop_trace(int64_t id)
{
    QDict *result = qdict_new();

    qemu_mutex_lock(&ia_state.lock);
    ia_trace_close_locked();
    ia_trace_append_status_locked(result);
    qemu_mutex_unlock(&ia_state.lock);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_take_snapshot(int64_t id, QDict *params)
{
    QDict *result = qdict_new();
    const char *name = NULL;
    Error *err = NULL;
    int ret;

    if (params) {
        name = qdict_get_try_str(params, "name");
    }
    if (!name || !*name) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params",
                                      "snapshot name is required");
    }

    ia_softmmu_vm_stop();

    qemu_mutex_lock(&ia_state.lock);
    ia_set_paused_locked();
    qemu_mutex_unlock(&ia_state.lock);

    qemu_mutex_lock_iothread();
    ret = save_snapshot(name, &err);
    qemu_mutex_unlock_iothread();

    if (ret < 0) {
        g_autofree char *msg = g_strdup_printf("save_snapshot failed: %s",
            err ? error_get_pretty(err) : "unknown error");
        error_free(err);
        qobject_unref(result);
        return ia_make_error_response(id, "snapshot_failed", msg);
    }

    qdict_put_str(result, "snapshot_id", name);
    qdict_put_str(result, "name", name);
    qdict_put_int(result, "created_at", (int64_t)time(NULL));

    if (ia_state.last_insn_pc) {
        g_autofree char *pc_hex = g_strdup_printf("0x%" PRIx64,
                                                  ia_state.last_insn_pc);
        qdict_put_str(result, "pc", pc_hex);
    }

    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_restore_snapshot(int64_t id, QDict *params)
{
    QDict *result = qdict_new();
    const char *name = NULL;
    Error *err = NULL;
    int ret;

    if (params) {
        name = qdict_get_try_str(params, "snapshot_id");
        if (!name) {
            name = qdict_get_try_str(params, "name");
        }
    }
    if (!name || !*name) {
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params",
                                      "snapshot_id is required");
    }

    ia_softmmu_vm_stop();

    qemu_mutex_lock(&ia_state.lock);
    ia_set_paused_locked();
    ia_state.resume_skip_cpu = NULL;
    ia_state.breakpoint_matched = false;
    qemu_mutex_unlock(&ia_state.lock);

    qemu_mutex_lock_iothread();
    ret = load_snapshot(name, &err);
    qemu_mutex_unlock_iothread();

    if (ret < 0) {
        g_autofree char *msg = g_strdup_printf("load_snapshot failed: %s",
            err ? error_get_pretty(err) : "unknown error");
        error_free(err);
        qobject_unref(result);
        return ia_make_error_response(id, "snapshot_failed", msg);
    }

    qdict_put_str(result, "snapshot_id", name);
    qdict_put_str(result, "status", "restored");

    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_unsupported(int64_t id, const char *method)
{
    g_autofree char *message = g_strdup_printf("%s is not supported in system mode", method);

    return ia_make_error_response(id, "unsupported", message);
}

static void ia_write_response(FILE *out, QDict *resp)
{
    QString *json = qobject_to_json(QOBJECT(resp));

    fprintf(out, "%s\n", qstring_get_str(json));
    fflush(out);
    qobject_unref(json);
}

static QDict *ia_make_error_response(int64_t id, const char *code,
                                     const char *message)
{
    QDict *resp = qdict_new();
    QDict *err = qdict_new();

    qdict_put_int(resp, "id", id);
    qdict_put_bool(resp, "ok", false);
    qdict_put_str(err, "code", code);
    qdict_put_str(err, "message", message);
    qdict_put(resp, "error", err);
    return resp;
}

static QDict *ia_make_ok_response(int64_t id, QDict *result)
{
    QDict *resp = qdict_new();

    qdict_put_int(resp, "id", id);
    qdict_put_bool(resp, "ok", true);
    qdict_put(resp, "result", result);
    return resp;
}

static QDict *ia_handle_set_constraint_pc_filter(int64_t id, QDict *params)
{
    QList *ranges_list;
    const QListEntry *entry;
    dfsan_pc_range ranges[DFSAN_MAX_PC_FILTER_RANGES];
    size_t count = 0;
    QDict *result;

    if (!params) {
        return ia_make_error_response(id, "invalid_params", "params are required");
    }

    ranges_list = qobject_to(QList, qdict_get(params, "ranges"));
    if (!ranges_list) {
        return ia_make_error_response(id, "invalid_params",
                                      "ranges must be a list of {start, end} objects");
    }

    if (!dfsan_set_constraint_pc_filter) {
        return ia_make_error_response(id, "not_available",
                                      "constraint PC filter not linked");
    }

    QLIST_FOREACH_ENTRY(ranges_list, entry) {
        QDict *item = qobject_to(QDict, qlist_entry_obj(entry));
        const char *start_str, *end_str;
        uint64_t start_val, end_val;

        if (!item) {
            return ia_make_error_response(id, "invalid_params",
                                          "each range must be an object");
        }
        if (count >= DFSAN_MAX_PC_FILTER_RANGES) {
            return ia_make_error_response(id, "invalid_params",
                                          "too many ranges (max 64)");
        }
        start_str = qdict_get_try_str(item, "start");
        end_str = qdict_get_try_str(item, "end");
        if (!start_str || qemu_strtou64(start_str, NULL, 0, &start_val) != 0 ||
            !end_str   || qemu_strtou64(end_str,   NULL, 0, &end_val)   != 0) {
            return ia_make_error_response(id, "invalid_params",
                                          "start and end must be hex strings");
        }
        ranges[count].start = start_val;
        ranges[count].end   = end_val;
        count++;
    }

    dfsan_set_constraint_pc_filter(ranges, count);
    if (dfsan_set_taint_pc_filter) {
        fprintf(stderr, "[RPC] dfsan_set_taint_pc_filter resolved — calling with %zu ranges\n", count);
        dfsan_set_taint_pc_filter(ranges, count);
    } else {
        fprintf(stderr, "[RPC] dfsan_set_taint_pc_filter is NULL — taint filter NOT installed\n");
    }

    result = qdict_new();
    qdict_put_int(result, "count", (int64_t)count);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_clear_constraint_pc_filter(int64_t id, QDict *params)
{
    QDict *result;
    (void)params;

    if (!dfsan_clear_constraint_pc_filter) {
        return ia_make_error_response(id, "not_available",
                                      "constraint PC filter not linked");
    }
    dfsan_clear_constraint_pc_filter();
    if (dfsan_clear_taint_pc_filter) {
        dfsan_clear_taint_pc_filter();
    }
    result = qdict_new();
    qdict_put_bool(result, "cleared", true);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_get_constraint_pc_filter(int64_t id, QDict *params)
{
    dfsan_pc_range out[DFSAN_MAX_PC_FILTER_RANGES];
    size_t total;
    QDict *result;
    QList *list;
    (void)params;

    if (!dfsan_get_constraint_pc_filter) {
        return ia_make_error_response(id, "not_available",
                                      "constraint PC filter not linked");
    }
    total = dfsan_get_constraint_pc_filter(out, DFSAN_MAX_PC_FILTER_RANGES);

    list = qlist_new();
    for (size_t i = 0; i < total && i < DFSAN_MAX_PC_FILTER_RANGES; i++) {
        QDict *r = qdict_new();
        g_autofree char *s = g_strdup_printf("0x%" PRIx64, out[i].start);
        g_autofree char *e = g_strdup_printf("0x%" PRIx64, out[i].end);
        qdict_put_str(r, "start", s);
        qdict_put_str(r, "end", e);
        qlist_append(list, r);
    }
    result = qdict_new();
    qdict_put(result, "ranges", list);
    qdict_put_int(result, "count", (int64_t)total);
    return ia_make_ok_response(id, result);
}

static QDict *ia_handle_disassemble(int64_t id, QDict *params)
{
#ifndef CONFIG_CAPSTONE
    return ia_make_error_response(id, "unsupported_feature",
                                  "qemu was built without capstone support");
#else
    const char *addr_str;
    uint64_t pc;
    int64_t count;
    CPUState *cpu;
    csh handle;
    cs_insn *insn = NULL;
#if defined(TARGET_X86_64)
    cs_arch arch = CS_ARCH_X86;
    cs_mode mode = CS_MODE_64;
#elif defined(TARGET_I386)
    cs_arch arch = CS_ARCH_X86;
    cs_mode mode = CS_MODE_32;
#elif defined(TARGET_AARCH64)
    cs_arch arch = CS_ARCH_ARM64;
    cs_mode mode = CS_MODE_ARM;
#else
    cs_arch arch = -1;
    cs_mode mode = 0;
#endif
    QDict *result = qdict_new();
    QList *instructions = qlist_new();

    if (!params) {
        qobject_unref(instructions);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params", "params are required");
    }
    addr_str = qdict_get_try_str(params, "address");
    if (!addr_str || qemu_strtou64(addr_str, NULL, 0, &pc) != 0) {
        qobject_unref(instructions);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params",
                                      "address must be a hex string");
    }
    count = qdict_get_try_int(params, "count", -1);
    if (count <= 0 || count > 64) {
        qobject_unref(instructions);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_params",
                                      "count must be between 1 and 64");
    }

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.attached || !ia_state.current_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(instructions);
        qobject_unref(result);
        return ia_make_error_response(id, "not_attached", "backend is not attached");
    }
    if (!ia_inspection_available_locked()) {
        qemu_mutex_unlock(&ia_state.lock);
        qobject_unref(instructions);
        qobject_unref(result);
        return ia_make_error_response(id, "invalid_state",
                                      "disassembly is only available while paused");
    }
    cpu = ia_query_cpu();
#if defined(TARGET_X86_64)
    {
        CPUX86State *env = (CPUX86State *)cpu->env_ptr;
        mode = (env->hflags & HF_CS64_MASK ? CS_MODE_64
                : env->hflags & HF_CS32_MASK ? CS_MODE_32
                : CS_MODE_16);
    }
#elif defined(TARGET_I386)
    mode = CS_MODE_32;
#endif
    qemu_mutex_unlock(&ia_state.lock);

#if defined(TARGET_WORDS_BIGENDIAN)
    mode += CS_MODE_BIG_ENDIAN;
#else
    mode += CS_MODE_LITTLE_ENDIAN;
#endif

    if (arch < 0) {
        qobject_unref(instructions);
        qobject_unref(result);
        return ia_make_error_response(id, "unsupported_arch",
                                      "disassemble is not implemented for this target");
    }
    if (cs_open(arch, mode, &handle) != CS_ERR_OK) {
        qobject_unref(instructions);
        qobject_unref(result);
        return ia_make_error_response(id, "internal_error",
                                      "failed to initialize capstone");
    }
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_OFF);
    if (arch == CS_ARCH_X86) {
        cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_ATT);
    }
    insn = cs_malloc(handle);
    if (!insn) {
        cs_close(&handle);
        qobject_unref(instructions);
        qobject_unref(result);
        return ia_make_error_response(id, "internal_error",
                                      "failed to allocate capstone instruction");
    }

    for (int64_t i = 0; i < count; i++) {
        uint8_t buf[32] = {0};
        const uint8_t *code = buf;
        size_t code_size = sizeof(buf);
        uint64_t cur_pc = pc;
        QDict *entry;
        g_autofree char *addr_hex = NULL;
        g_autofree char *bytes_hex = NULL;
        g_autofree char *text_repr = NULL;
        uint64_t insn_addr = cur_pc;
        size_t insn_size = 0;
        const uint8_t *insn_bytes = buf;

        if (cpu_memory_rw_debug(cpu, (target_ulong)cur_pc, buf, sizeof(buf), 0) != 0) {
            if (!ia_read_physical_memory(cur_pc, buf, sizeof(buf))) {
                code_size = 0;
                while (code_size < sizeof(buf) &&
                       cpu_memory_rw_debug(cpu, (target_ulong)(cur_pc + code_size),
                                           buf + code_size, 1, 0) == 0) {
                    code_size++;
                }
                if (code_size == 0) {
                    if (i == 0) {
                        cs_free(insn, 1);
                        cs_close(&handle);
                        qobject_unref(instructions);
                        qobject_unref(result);
                        return ia_make_error_response(
                            id, "invalid_address",
                            "guest memory read failed during disassembly");
                    }
                    break;
                }
            }
        }
        if (cs_disasm_iter(handle, &code, &code_size, &pc, insn)) {
            insn_addr = insn->address;
            insn_size = insn->size;
            insn_bytes = insn->bytes;
            if (insn->op_str[0] != '\0') {
                text_repr = g_strdup_printf("%s %s", insn->mnemonic, insn->op_str);
            } else {
                text_repr = g_strdup(insn->mnemonic);
            }
        } else if (arch == CS_ARCH_X86 && code_size >= 4 &&
                   buf[0] == 0xf3 && buf[1] == 0x0f && buf[2] == 0x1e &&
                   (buf[3] == 0xfa || buf[3] == 0xfb)) {
            insn_addr = cur_pc;
            insn_size = 4;
            insn_bytes = buf;
            text_repr = g_strdup(buf[3] == 0xfa ? "endbr64" : "endbr32");
            pc = cur_pc + 4;
        } else {
            insn_addr = cur_pc;
            insn_size = 1;
            insn_bytes = buf;
            text_repr = g_strdup_printf(".byte 0x%02x", buf[0]);
            pc = cur_pc + 1;
        }

        entry = qdict_new();
        addr_hex = g_strdup_printf("0x%" PRIx64, insn_addr);
        bytes_hex = g_malloc0(insn_size * 2 + 1);
        for (size_t j = 0; j < insn_size; j++) {
            sprintf(bytes_hex + (j * 2), "%02x", insn_bytes[j]);
        }
        qdict_put_str(entry, "address", addr_hex);
        qdict_put_int(entry, "size", insn_size);
        qdict_put_str(entry, "bytes", bytes_hex);
        qdict_put_str(entry, "text", text_repr);
        qlist_append(instructions, entry);
    }

    cs_free(insn, 1);
    cs_close(&handle);
    qdict_put(result, "instructions", instructions);
    return ia_make_ok_response(id, result);
#endif
}

static QDict *ia_dispatch_request(QDict *request)
{
    QObject *id_obj = qdict_get(request, "id");
    QDict *params = qobject_to(QDict, qdict_get(request, "params"));
    const char *method = qdict_get_try_str(request, "method");
    int64_t id = 0;

    if (!qobject_to(QNum, id_obj)) {
        return ia_make_error_response(0, "invalid_request", "id must be an integer");
    }
    id = qnum_get_int(qobject_to(QNum, id_obj));
    if (!method) {
        return ia_make_error_response(id, "invalid_request", "method is required");
    }
    if (strcmp(method, "capabilities") == 0) {
        return ia_handle_capabilities(id);
    }
    if (strcmp(method, "query_status") == 0) {
        return ia_handle_query_status(id);
    }
    if (strcmp(method, "resume") == 0) {
        return ia_handle_resume(id);
    }
    if (strcmp(method, "pause") == 0) {
        return ia_handle_pause(id);
    }
    if (strcmp(method, "close") == 0) {
        return ia_handle_close(id);
    }
    if (strcmp(method, "start_trace") == 0) {
        return ia_handle_start_trace(id, params);
    }
    if (strcmp(method, "stop_trace") == 0) {
        return ia_handle_stop_trace(id);
    }
    if (strcmp(method, "resume_until_basic_block") == 0) {
        return ia_handle_resume_until_basic_block(id, params);
    }
    if (strcmp(method, "single_step") == 0) {
        return ia_handle_single_step(id, params);
    }
    if (strcmp(method, "resume_until_address") == 0) {
        return ia_handle_resume_until_address(id, params);
    }
    if (strcmp(method, "resume_until_any_address") == 0) {
        return ia_handle_resume_until_any_address(id, params);
    }
    if (strcmp(method, "select_cpu") == 0) {
        return ia_handle_select_cpu(id, params);
    }
    if (strcmp(method, "get_registers") == 0 ||
        strcmp(method, "read_registers") == 0 ||
        strcmp(method, "read_register") == 0) {
        return ia_handle_get_registers(id, params);
    }
    if (strcmp(method, "read_memory") == 0 ||
        strcmp(method, "read_mem") == 0) {
        return ia_handle_read_memory(id, params);
    }
    if (strcmp(method, "write_memory") == 0 ||
        strcmp(method, "write_mem") == 0) {
        return ia_handle_write_memory(id, params);
    }
    if (strcmp(method, "set_registers") == 0 ||
        strcmp(method, "write_registers") == 0 ||
        strcmp(method, "write_register") == 0) {
        return ia_handle_set_registers(id, params);
    }
    if (strcmp(method, "read_symbolic_memory") == 0) {
        return ia_handle_read_symbolic_memory(id, params);
    }
    if (strcmp(method, "symbolize_memory") == 0) {
        return ia_handle_symbolize_memory(id, params);
    }
    if (strcmp(method, "symbolize_register") == 0) {
        return ia_handle_symbolize_register(id, params);
    }
    if (strcmp(method, "get_symbolic_expression") == 0) {
        return ia_handle_get_symbolic_expression(id, params);
    }
    if (strcmp(method, "get_path_constraints") == 0) {
        return ia_handle_get_path_constraints(id, params);
    }
    if (strcmp(method, "get_recent_path_constraints") == 0) {
        return ia_handle_get_recent_path_constraints(id, params);
    }
    if (strcmp(method, "get_indirect_edges") == 0) {
        return ia_handle_get_indirect_edges(id);
    }
    if (strcmp(method, "solve_path_constraint") == 0) {
        return ia_handle_solve_path_constraint(id, params);
    }
    if (strcmp(method, "get_path_constraint_smt2") == 0) {
        return ia_handle_get_path_constraint_smt2(id, params);
    }
    if (strcmp(method, "get_path_constraint_evaluated") == 0) {
        return ia_handle_get_path_constraint_evaluated(id, params);
    }
    if (strcmp(method, "begin_value_solver_capture") == 0) {
        return ia_handle_begin_value_solver_capture(id);
    }
    if (strcmp(method, "begin_value_query_capture") == 0) {
        return ia_handle_begin_value_query_capture(id);
    }
    if (strcmp(method, "export_value_solver") == 0) {
        return ia_handle_export_value_solver(id, params);
    }
    if (strcmp(method, "query_value_range") == 0) {
        return ia_handle_query_value_range(id, params);
    }
    if (strcmp(method, "query_value_eq") == 0) {
        return ia_handle_query_value_eq(id, params);
    }
    if (strcmp(method, "set_constraint_pc_filter") == 0) {
        return ia_handle_set_constraint_pc_filter(id, params);
    }
    if (strcmp(method, "clear_constraint_pc_filter") == 0) {
        return ia_handle_clear_constraint_pc_filter(id, params);
    }
    if (strcmp(method, "get_constraint_pc_filter") == 0) {
        return ia_handle_get_constraint_pc_filter(id, params);
    }
    if (strcmp(method, "set_watchpoints") == 0) {
        return ia_handle_set_watchpoints(id, params);
    }
    if (strcmp(method, "take_snapshot") == 0) {
        return ia_handle_take_snapshot(id, params);
    }
    if (strcmp(method, "restore_snapshot") == 0) {
        return ia_handle_restore_snapshot(id, params);
    }
    if (strcmp(method, "disassemble") == 0) {
        return ia_handle_disassemble(id, params);
    }

    if (strcmp(method, "set_breakpoints") == 0) {
        return ia_handle_set_breakpoints(id, params);
    }
    if (strcmp(method, "list_breakpoints") == 0) {
        return ia_handle_list_breakpoints(id);
    }
    if (strcmp(method, "queue_stdin_chunk") == 0 ||
        //strcmp(method, "set_watchpoints") == 0 || // Commented out for experimental watchpoint support
        strcmp(method, "list_memory_maps") == 0) {
        return ia_handle_unsupported(id, method);
    }
    return ia_make_error_response(id, "unknown_method",
                                  "unknown instrumentation RPC method");
}

static void ia_handle_client(int fd)
{
    FILE *io = fdopen(fd, "r+");
    char *line = NULL;
    size_t cap = 0;

    if (!io) {
        close(fd);
        return;
    }

    while (getline(&line, &cap, io) >= 0) {
        Error *err = NULL;
        QObject *obj = qobject_from_json(line, &err);
        QDict *resp = NULL;
        QDict *req;

        if (err || !obj) {
            resp = ia_make_error_response(0, "invalid_request",
                                          "malformed JSON request");
            ia_write_response(io, resp);
            qobject_unref(resp);
            error_free(err);
            continue;
        }
        req = qobject_to(QDict, obj);
        if (!req) {
            resp = ia_make_error_response(0, "invalid_request",
                                          "request must be a JSON object");
            ia_write_response(io, resp);
            qobject_unref(resp);
            qobject_unref(obj);
            continue;
        }
        resp = ia_dispatch_request(req);
        ia_write_response(io, resp);
        qobject_unref(resp);
        qobject_unref(obj);
    }

    g_free(line);
    fclose(io);
}

static void *ia_server_thread(void *opaque)
{
    while (true) {
        int client_fd;

        qemu_mutex_lock(&ia_state.lock);
        if (ia_state.shutting_down) {
            qemu_mutex_unlock(&ia_state.lock);
            break;
        }
        qemu_mutex_unlock(&ia_state.lock);

        client_fd = accept(ia_state.listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        ia_handle_client(client_fd);
    }
    return NULL;
}

void ia_rpc_init(CPUState *cpu)
{
    struct sockaddr_un addr;
    const char *socket_path = getenv("IA_RPC_SOCKET");
    const char *trace_path = getenv("IA_TRACE_FILE");
    Error *err = NULL;

    if (!socket_path || !*socket_path) {
        return;
    }

    ia_init_primitives_once();
    symsan_reset_load_metadata();
    if (dfsan_begin_value_solver_capture) {
        dfsan_begin_value_solver_capture();
    }

    qemu_mutex_lock(&ia_state.lock);
    if (ia_state.enabled) {
        ia_state.current_cpu = cpu;
        ia_state.attached = true;
        qemu_mutex_unlock(&ia_state.lock);
        return;
    }

    ia_state.listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (ia_state.listen_fd < 0) {
        qemu_mutex_unlock(&ia_state.lock);
        error_report("ia-rpc: failed to create socket: %s", strerror(errno));
        return;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    pstrcpy(addr.sun_path, sizeof(addr.sun_path), socket_path);
    unlink(socket_path);
    if (bind(ia_state.listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        error_report("ia-rpc: failed to bind %s: %s", socket_path, strerror(errno));
        close(ia_state.listen_fd);
        ia_state.listen_fd = -1;
        qemu_mutex_unlock(&ia_state.lock);
        return;
    }
    if (listen(ia_state.listen_fd, 1) < 0) {
        error_report("ia-rpc: failed to listen on %s: %s", socket_path, strerror(errno));
        close(ia_state.listen_fd);
        ia_state.listen_fd = -1;
        unlink(socket_path);
        qemu_mutex_unlock(&ia_state.lock);
        return;
    }

    ia_state.socket_path = g_strdup(socket_path);
    ia_state.current_cpu = cpu;
    ia_state.attached = true;
    ia_state.block_budget = 0;
    ia_state.instruction_budget = 0;
    ia_state.stop_address_enabled = false;
    ia_state.stop_address_set_enabled = false;
    ia_state.stop_address_count = 0;
    ia_state.stop_address_matched = false;
    ia_state.stop_address = 0;
    ia_state.last_block_pc = 0;
    ia_state.last_insn_pc = 0;
    ia_state.last_matched_pc = 0;
    ia_state.trace_seq = 0;
    if (!ia_state.path_constraints) {
        ia_state.path_constraints = g_array_new(FALSE, FALSE,
                                                sizeof(IAPathConstraintEntry));
    } else {
        g_array_set_size(ia_state.path_constraints, 0);
    }
    ia_state.stop_cpu = NULL;
    ia_state.exec_state = IA_EXEC_PAUSED;
    ia_state.enabled = true;
    ia_state.shutting_down = false;
    ia_trace_close_locked();
    g_clear_pointer(&ia_state.trace_path, g_free);
    if (trace_path && trace_path[0] != '\0' &&
        !ia_trace_open_locked(trace_path, &err)) {
        error_report("ia-rpc: %s", error_get_pretty(err));
        error_free(err);
    }
    qemu_thread_create(&ia_state.server_thread, "ia-rpc", ia_server_thread,
                       NULL, QEMU_THREAD_DETACHED);
    qemu_mutex_unlock(&ia_state.lock);
}

void ia_rpc_shutdown(void)
{
    if (!ia_state.enabled) {
        return;
    }

    symsan_reset_load_metadata();
    qemu_mutex_lock(&ia_state.lock);
    ia_state.shutting_down = true;
    ia_state.attached = false;
    ia_state.exec_state = IA_EXEC_EXITED;
    qemu_cond_broadcast(&ia_state.cond);
    if (ia_state.listen_fd >= 0) {
        close(ia_state.listen_fd);
        ia_state.listen_fd = -1;
    }
    if (ia_state.socket_path) {
        unlink(ia_state.socket_path);
        g_clear_pointer(&ia_state.socket_path, g_free);
    }
    ia_trace_close_locked();
    g_clear_pointer(&ia_state.trace_path, g_free);
    if (ia_state.path_constraints) {
        g_array_free(ia_state.path_constraints, TRUE);
        ia_state.path_constraints = NULL;
    }
    qemu_mutex_unlock(&ia_state.lock);
}

void ia_rpc_set_exec_state(IAExecState state)
{
    if (!ia_state.enabled) {
        return;
    }

    qemu_mutex_lock(&ia_state.lock);
    ia_state.exec_state = state;
    if (state == IA_EXEC_PAUSED || state == IA_EXEC_EXITED) {
        qemu_cond_broadcast(&ia_state.cond);
    }
    qemu_mutex_unlock(&ia_state.lock);
}

void ia_wait_if_paused(void)
{
}

bool ia_rpc_should_pause_after_trap(void)
{
    return false;
}

void ia_rpc_set_exit_code(int code)
{
    if (!ia_state.enabled) {
        return;
    }

    qemu_mutex_lock(&ia_state.lock);
    ia_state.exit_code = code;
    ia_state.has_exit_code = true;
    ia_state.exec_state = IA_EXEC_EXITED;
    qemu_cond_broadcast(&ia_state.cond);
    qemu_mutex_unlock(&ia_state.lock);
}

bool ia_rpc_pause_on_exit(int code, bool group_exit)
{
    ia_rpc_set_exit_code(code);
    return ia_state.enabled;
}

bool ia_rpc_pause_on_signal(int sig, int si_code, uint64_t fault_addr)
{
    if (!ia_state.enabled) {
        return false;
    }

    qemu_mutex_lock(&ia_state.lock);
    ia_set_paused_locked();
    qemu_mutex_unlock(&ia_state.lock);
    return true;
}

bool ia_rpc_finalize_pending_termination(CPUArchState *env)
{
    return false;
}

void ia_rpc_enter_blocking_syscall(int syscall_nr, const char *name)
{
}

void ia_rpc_enter_blocking_syscall_fd(int syscall_nr, const char *name, int fd)
{
}

void ia_rpc_leave_blocking_syscall(void)
{
}

bool ia_rpc_queue_stdin_chunk(uint64_t size, bool symbolic,
                              uint64_t *stream_offset, Error **errp)
{
    error_setg(errp, "stdin chunk queueing is not supported in system mode");
    return false;
}

void ia_rpc_consume_stdin_read(int fd, void *host_buf, size_t size)
{
}

bool ia_rpc_check_read_watchpoint(CPUState *cpu, uint64_t address,
                                  uint64_t size, uint64_t pc)
{
    bool matched = false;
    uint64_t current_pc;

    if (!ia_state.enabled || size == 0) {
        return false;
    }

    qemu_mutex_lock(&ia_state.lock);
    if (ia_state.exec_state != IA_EXEC_RUNNING ||
        (ia_state.instruction_budget && cpu != ia_state.step_cpu)) {
        qemu_mutex_unlock(&ia_state.lock);
        return false;
    }
    current_pc = pc;
    if (ia_state.exec_state == IA_EXEC_RUNNING &&
        ia_state.read_watchpoint_count > 0) {
        size_t i;

        if (ia_state.read_watchpoint_skip_once &&
            ia_state.read_watchpoint_skip_address == address &&
            ia_state.read_watchpoint_skip_size == size &&
            (ia_state.read_watchpoint_skip_pc == 0 ||
             ia_state.read_watchpoint_skip_pc == current_pc)) {
            ia_clear_read_watchpoint_skip_locked();
            qemu_mutex_unlock(&ia_state.lock);
            return false;
        }

        for (i = 0; i < ia_state.read_watchpoint_count; i++) {
            uint64_t watch_address = ia_state.read_watchpoints[i].address;
            uint64_t watch_size = ia_state.read_watchpoints[i].size;

            if (!ia_ranges_overlap(address, size, watch_address, watch_size)) {
                continue;
            }

            ia_state.read_watchpoint_matched = true;
            ia_state.read_watchpoint_address = watch_address;
            ia_state.read_watchpoint_size = watch_size;
            ia_state.read_watchpoint_hit_address = address;
            ia_state.read_watchpoint_hit_size = size;
            ia_state.read_watchpoint_hit_pc = current_pc;
            ia_state.read_watchpoint_skip_once = true;
            ia_state.read_watchpoint_skip_address = address;
            ia_state.read_watchpoint_skip_size = size;
            ia_state.read_watchpoint_skip_pc = current_pc;
            ia_state.block_budget = 0;
            ia_state.instruction_budget = 0;
            ia_state.stop_cpu = cpu;
            ia_state.stop_address_enabled = false;
            ia_state.stop_address_set_enabled = false;
            ia_state.stop_address_count = 0;
            ia_state.stop_address_matched = false;
            ia_state.current_cpu = cpu;
            ia_state.exec_state = IA_EXEC_PAUSED;
            ia_update_active_flag_locked();
            qemu_cond_broadcast(&ia_state.cond);
            /*
            ia_state.start_paused = true;
            ia_state.run_requested = false;
            ia_state.pause_pending = true;
            */
            fprintf(stderr, "[DIAG] READ WP HIT: addr=0x%" PRIx64 " size=%" PRIu64
                    " pc=0x%" PRIx64 " -> PAUSED\n",
                    address, size, current_pc);
            matched = true;
            break;
        }
    }
    qemu_mutex_unlock(&ia_state.lock);
    return matched;
}

bool ia_rpc_check_write_watchpoint(CPUState *cpu, uint64_t address,
                                   uint64_t size, uint64_t pc)
{
    bool matched = false;
    uint64_t current_pc;

    if (!ia_state.enabled || size == 0) {
        return false;
    }

    qemu_mutex_lock(&ia_state.lock);
    if (ia_state.exec_state != IA_EXEC_RUNNING ||
        (ia_state.instruction_budget && cpu != ia_state.step_cpu)) {
        qemu_mutex_unlock(&ia_state.lock);
        return false;
    }
    current_pc = pc;
    if (ia_state.exec_state == IA_EXEC_RUNNING &&
        ia_state.write_watchpoint_count > 0) {
        size_t i;

        if (ia_state.write_watchpoint_skip_once &&
            ia_state.write_watchpoint_skip_address == address &&
            ia_state.write_watchpoint_skip_size == size &&
            (ia_state.write_watchpoint_skip_pc == 0 ||
             ia_state.write_watchpoint_skip_pc == current_pc)) {
            ia_clear_watchpoint_skip_locked();
            qemu_mutex_unlock(&ia_state.lock);
            return false;
        }

        for (i = 0; i < ia_state.write_watchpoint_count; i++) {
            uint64_t watch_address = ia_state.write_watchpoints[i].address;
            uint64_t watch_size = ia_state.write_watchpoints[i].size;

            if (!ia_ranges_overlap(address, size, watch_address, watch_size)) {
                continue;
            }

            ia_state.write_watchpoint_matched = true;
            ia_state.write_watchpoint_address = watch_address;
            ia_state.write_watchpoint_size = watch_size;
            ia_state.write_watchpoint_hit_address = address;
            ia_state.write_watchpoint_hit_size = size;
            ia_state.write_watchpoint_hit_pc = current_pc;
            ia_state.write_watchpoint_skip_once = true;
            ia_state.write_watchpoint_skip_address = address;
            ia_state.write_watchpoint_skip_size = size;
            ia_state.write_watchpoint_skip_pc = current_pc;
            ia_state.block_budget = 0;
            ia_state.instruction_budget = 0;
            ia_state.stop_cpu = cpu;
            ia_state.stop_address_enabled = false;
            ia_state.stop_address_set_enabled = false;
            ia_state.stop_address_count = 0;
            ia_state.stop_address_matched = false;
            /*
            ia_state.start_paused = true;
            ia_state.run_requested = false;
            ia_state.pause_pending = true;
            */
            ia_state.current_cpu = cpu;
            ia_state.exec_state = IA_EXEC_PAUSED;
            ia_update_active_flag_locked();
            qemu_cond_broadcast(&ia_state.cond);
            fprintf(stderr, "[DIAG] WRITE WP HIT: addr=0x%" PRIx64 " size=%" PRIu64
                    " pc=0x%" PRIx64 " -> PAUSED\n",
                    address, size, current_pc);
            matched = true;
            break;
        }
    }
    qemu_mutex_unlock(&ia_state.lock);

    return matched;
}

void symsan_record_path_constraint(uint64_t pc, dfsan_label label, bool taken)
{
    //size_t idx;
    size_t max_label;
    uint8_t solver_taken = 0;
    //bool exportable;
    IAPathConstraintEntry entry;

    if (label == 0 || !ia_state.enabled) {
        return;
    }

    max_label = dfsan_get_label_count();
    if (label > max_label) {
        fprintf(stderr,
                "[ia-pc] dropping invalid path constraint label=0x%x pc=0x%" PRIx64
                " taken=%d max_label=0x%zx\n",
                label, pc, taken ? 1 : 0, max_label);
        return;
    }

    entry.pc = pc;
    entry.context = ia_rpc_get_calling_context();
    entry.label = label;
    entry.taken = taken;
    entry.exportable = dfsan_get_branch_direction != NULL &&
                       dfsan_get_branch_direction(label, &solver_taken) &&
                       solver_taken == (taken ? 1 : 0);

    qemu_mutex_lock(&ia_state.lock);
    if (!ia_state.path_constraints) {
        ia_state.path_constraints = g_array_new(FALSE, FALSE, sizeof(IAPathConstraintEntry));
    }
    g_array_append_val(ia_state.path_constraints, entry);
    qemu_mutex_unlock(&ia_state.lock);

    if (ia_debug_path_constraints_enabled()) {
        fprintf(stderr, "[ia-pc] record pc=0x%" PRIx64 " label=0x%x taken=%d\n",
                pc, label, taken ? 1 : 0);
    }
}

bool ia_should_stop_before_instruction(CPUState *cpu, vaddr pc)
{
    ia_insn_pc = pc;
    if (!ia_state.enabled) {
        return false;
    }

    qemu_mutex_lock(&ia_state.lock);

    /* A stop belongs to the CPU that hit it. Other vCPUs may still be
     * winding down until the main loop completes vm_stop(). */
    if (ia_state.exec_state != IA_EXEC_RUNNING) {
        bool paused = ia_state.exec_state == IA_EXEC_PAUSED;
        qemu_mutex_unlock(&ia_state.lock);
        return paused;
    }
    if (ia_state.instruction_budget && cpu != ia_state.step_cpu) {
        qemu_mutex_unlock(&ia_state.lock);
        return false;
    }
    ia_state.last_insn_pc = pc;
    ia_state.current_cpu = cpu;

    bool skip_breakpoints = false;
    if (ia_state.resume_skip_cpu == cpu) {
        skip_breakpoints = ia_state.resume_skip_pc == (uint64_t)pc;
        ia_state.resume_skip_cpu = NULL;
    }
    bool breakpoint_match = !skip_breakpoints && ia_state.breakpoint_count > 0 &&
                            ia_breakpoint_matches_locked(cpu, (uint64_t)pc);

    bool address_match = false;

    if (ia_state.stop_address_enabled &&
        ia_state.stop_address == (uint64_t)pc) {
        address_match = true;
    } else if (ia_state.stop_address_set_enabled) {
        for (size_t i = 0; i < ia_state.stop_address_count; i++) {
            if (ia_state.stop_addresses[i] == (uint64_t)pc) {
                address_match = true;
                break;
            }
        }
    }

    bool budget_expired = false;
    if (!address_match && ia_state.instruction_budget > 0) {
        ia_state.instruction_budget--;
        if (ia_state.instruction_budget == 0) {
            budget_expired = true;
        }
    }

    if (address_match || budget_expired || breakpoint_match) {
        ia_state.stop_address_enabled = false;
        if (address_match) {
            ia_state.stop_address_set_enabled = false;
            ia_state.stop_address_count = 0;
            ia_state.stop_address_matched = true;
            ia_state.last_matched_pc = pc;
        } else if (breakpoint_match) {
            ia_state.stop_address_set_enabled = false;
            ia_state.stop_address_count = 0;
            ia_state.instruction_budget = 0;
            ia_state.breakpoint_matched = true;
            ia_state.breakpoint_hit_pc = pc;
        }
        ia_state.resume_skip_pc = pc;
        ia_state.resume_skip_cpu = cpu;
        ia_state.stop_cpu = cpu;
        ia_state.exec_state = IA_EXEC_PAUSED;
        ia_update_active_flag_locked();
        qemu_cond_broadcast(&ia_state.cond);
        qemu_mutex_unlock(&ia_state.lock);
        return true;
    }

    qemu_mutex_unlock(&ia_state.lock);
    return false;
}

void ia_on_basic_block_executed(CPUState *cpu, vaddr pc)
{
    bool request_stop = false;

    if (!ia_state.enabled) {
        return;
    }

    qemu_mutex_lock(&ia_state.lock);
    if (ia_state.exec_state != IA_EXEC_RUNNING ||
        (ia_state.instruction_budget && cpu != ia_state.step_cpu)) {
        qemu_mutex_unlock(&ia_state.lock);
        return;
    }
            ia_state.stop_cpu = cpu;
    ia_state.current_cpu = cpu;
    ia_state.last_block_pc = pc;
    ia_trace_emit_basic_block(cpu, pc);
    if (ia_state.exec_state == IA_EXEC_RUNNING && ia_state.block_budget > 0) {
        ia_state.block_budget--;
        if (ia_state.block_budget == 0) {
            ia_state.current_cpu = cpu;
            ia_state.exec_state = IA_EXEC_PAUSED;
            qemu_cond_broadcast(&ia_state.cond);
            request_stop = true;
        }
    }
    qemu_mutex_unlock(&ia_state.lock);

    if (request_stop) {
        ia_softmmu_vm_stop();
    }
}

// To fix performance issues
static void ia_update_active_flag_locked(void)
{
    bool active = ia_state.enabled && (
        ia_state.exec_state == IA_EXEC_RUNNING &&
        (ia_state.stop_address_enabled ||
         ia_state.stop_address_set_enabled ||
         ia_state.instruction_budget > 0 ||
         ia_state.block_budget > 0 ||
         ia_state.write_watchpoint_count > 0 ||
         ia_state.read_watchpoint_count > 0 ||
         ia_state.trace_file != NULL)
    );
    bool was_active = atomic_read(&ia_instrumentation_active);
    atomic_set(&ia_instrumentation_active, active);
    /* Flush on either transition.  Turning instrumentation on must discard
     * TBs translated without the hooks, or they keep running uninstrumented
     * and watchpoints are missed; turning it off discards the instrumented
     * ones so the fast path returns.  */
    if (was_active != active && ia_state.current_cpu) {
        tb_flush(ia_state.current_cpu);
    }
}

static inline uint64_t ia_mix64(uint64_t x)
{
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

void ia_rpc_record_indirect_branch(uint64_t from_pc, uint64_t to_pc, bool is_call)
{
    uint64_t h;
    size_t idx, probe;
    uint8_t call_flag = is_call ? 1 : 0;

    if (!ia_state.enabled || from_pc == 0 || to_pc == 0) {
        return;
    }

    h = (from_pc * 0x9e3779b97f4a7c15ULL) ^ (to_pc * 0xbf58476d1ce4e5b9ULL);
    idx = (size_t)((h >> 51) & (IA_INDIRECT_EDGE_SLOTS - 1));

    /* Lock-free fast path: already recorded in this VM session. */
    for (probe = 0; probe < 16; probe++) {
        size_t slot = (idx + probe) & (IA_INDIRECT_EDGE_SLOTS - 1);
        uint8_t used = atomic_read(&ia_state.indirect_edges[slot].used);
        if (!used) {
            break;
        }
        if (ia_state.indirect_edges[slot].from_pc == from_pc &&
            ia_state.indirect_edges[slot].to_pc == to_pc &&
            ia_state.indirect_edges[slot].is_call == call_flag) {
            return;
        }
    }

    if (atomic_read(&ia_state.indirect_edges_count) >= IA_INDIRECT_EDGE_MAX) {
        return;
    }

    qemu_mutex_lock(&ia_state.lock);
    if (ia_state.indirect_edges_count < IA_INDIRECT_EDGE_MAX) {
        for (probe = 0; probe < IA_INDIRECT_EDGE_SLOTS; probe++) {
            size_t slot = (idx + probe) & (IA_INDIRECT_EDGE_SLOTS - 1);
            if (!ia_state.indirect_edges[slot].used) {
                ia_state.indirect_edges[slot].from_pc = from_pc;
                ia_state.indirect_edges[slot].to_pc = to_pc;
                ia_state.indirect_edges[slot].is_call = call_flag;
                atomic_set(&ia_state.indirect_edges[slot].used, 1);
                ia_state.indirect_edges_count++;
                break;
            }
            if (ia_state.indirect_edges[slot].from_pc == from_pc &&
                ia_state.indirect_edges[slot].to_pc == to_pc &&
                ia_state.indirect_edges[slot].is_call == call_flag) {
                break;
            }
        }
    }
    qemu_mutex_unlock(&ia_state.lock);
}

void ia_rpc_record_call(uint64_t callsite_pc, uint64_t ret_pc, uint64_t sp,
                        bool pushed_ret)
{
    uint64_t parent_hash;
    uint64_t new_hash;

    if (!ia_state.enabled) {
        return;
    }

    if (pushed_ret) {
        while (ia_callstack_depth > 0 &&
               ia_callstack[ia_callstack_depth - 1].sp <= sp) {
            ia_callstack_depth--;
        }
    } else {
        while (ia_callstack_depth > 0 &&
               ia_callstack[ia_callstack_depth - 1].sp < sp) {
            ia_callstack_depth--;
        }
    }

    parent_hash = ia_callstack_depth > 0 ?
                  ia_callstack[ia_callstack_depth - 1].hash : 0;
    new_hash = ia_mix64(parent_hash ^ ia_mix64(callsite_pc));

    if (ia_callstack_depth < IA_CALLSTACK_MAX) {
        ia_callstack[ia_callstack_depth].callsite_pc = callsite_pc;
        ia_callstack[ia_callstack_depth].ret_pc = ret_pc;
        ia_callstack[ia_callstack_depth].sp = sp;
        ia_callstack[ia_callstack_depth].hash = new_hash;
        ia_callstack_depth++;
    }
    ia_callstack_hash = new_hash;
}

void ia_rpc_record_ret(uint64_t ret_pc, uint64_t sp)
{
    if (!ia_state.enabled || ia_callstack_depth == 0) {
        return;
    }

    while (ia_callstack_depth > 0 &&
           ia_callstack[ia_callstack_depth - 1].sp < sp) {
        ia_callstack_depth--;
    }
    if (ia_callstack_depth > 0 &&
        ia_callstack[ia_callstack_depth - 1].sp == sp &&
        ia_callstack[ia_callstack_depth - 1].ret_pc == ret_pc) {
        ia_callstack_depth--;
    }

    ia_callstack_hash = ia_callstack_depth > 0 ?
                        ia_callstack[ia_callstack_depth - 1].hash : 0;
}

uint64_t ia_rpc_get_calling_context(void)
{
    return ia_callstack_hash;
}
