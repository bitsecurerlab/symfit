// SPDX-License-Identifier: GPL-2.0
/*
 * Kernel-side harness for SymFit system-mode reachability benchmarks.
 *
 * Each benchmark module links one program object (a Test-Comp task compiled
 * freestanding for the kernel, with main renamed to target_main) against this
 * harness. Bytes written to /dev/target in a single write() become the
 * program's nondeterministic input stream (__VERIFIER_nondet_*), using the
 * same little-endian encoding as the user-mode adapters. Reading /dev/target
 * reports how the last run ended.
 *
 * Envelope (selected at build time with -DTC_ENVELOPE_*):
 *   none  : raw typed little-endian stream
 *   crc32 : u32 payload_len | u32 crc32(payload) | payload (zlib crc32)
 */
#include <linux/crc32.h>
#include <linux/fs.h>
#include <linux/kstrtox.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#ifdef TC_ENVELOPE_ZLIB
#include <linux/zlib.h>
#endif
#ifdef TC_USE_FPU
#include <asm/fpu/api.h>
#endif

#define TC_MAX_INPUT 65536
#define TC_MAX_ALLOCS 4096

enum tc_status {
	TC_IDLE = 0,
	TC_RETURNED,
	TC_REACHED,
	TC_ABORTED,
	TC_EXITED,
	TC_INPUT_EXHAUSTED,
	TC_BAD_ENVELOPE,
	TC_OUT_OF_MEMORY,
};

static const char *const tc_status_names[] = {
	[TC_IDLE] = "idle",
	[TC_RETURNED] = "returned",
	[TC_REACHED] = "reached",
	[TC_ABORTED] = "aborted",
	[TC_EXITED] = "exited",
	[TC_INPUT_EXHAUSTED] = "input_exhausted",
	[TC_BAD_ENVELOPE] = "bad_envelope",
	[TC_OUT_OF_MEMORY] = "out_of_memory",
};

extern int target_main(void);

static DEFINE_MUTEX(tc_lock);
static void *tc_jmp[5];
static int tc_in_run;
static enum tc_status tc_last_status;
static long tc_last_code;
static bool tc_reached;

static const unsigned char *tc_buf;
static size_t tc_len;
static size_t tc_pos;

static void *tc_allocs[TC_MAX_ALLOCS];
static size_t tc_nallocs;

static noinline __noreturn void tc_finish(enum tc_status status, long code)
{
	tc_last_status = status;
	tc_last_code = code;
	__builtin_longjmp(tc_jmp, 1);
}

/* Called from the (source-instrumented) entry of the program's reach_error(). */
noinline void tc_mark_reached(void)
{
	tc_reached = true;
}

/* ---- nondeterministic input ------------------------------------------- */

static u64 tc_read_le(size_t n)
{
	u64 v = 0;
	size_t i;

	if (tc_pos + n > tc_len)
		tc_finish(TC_INPUT_EXHAUSTED, 0);
	for (i = 0; i < n; i++)
		v |= ((u64)tc_buf[tc_pos + i]) << (8 * i);
	tc_pos += n;
	return v;
}

unsigned char __VERIFIER_nondet_uchar(void) { return (unsigned char)tc_read_le(1); }
char __VERIFIER_nondet_char(void) { return (char)(u8)tc_read_le(1); }
_Bool __VERIFIER_nondet_bool(void) { return (tc_read_le(1) & 1u) != 0; }
unsigned short __VERIFIER_nondet_ushort(void) { return (unsigned short)tc_read_le(2); }
short __VERIFIER_nondet_short(void) { return (short)(u16)tc_read_le(2); }
unsigned int __VERIFIER_nondet_uint(void) { return (unsigned int)tc_read_le(4); }
int __VERIFIER_nondet_int(void) { return (int)(u32)tc_read_le(4); }
unsigned long __VERIFIER_nondet_ulong(void) { return (unsigned long)tc_read_le(8); }
long __VERIFIER_nondet_long(void) { return (long)tc_read_le(8); }
unsigned long __VERIFIER_nondet_size_t(void) { return (unsigned long)tc_read_le(8); }
long long __VERIFIER_nondet_loff_t(void) { return (long long)tc_read_le(8); }
void *__VERIFIER_nondet_pointer(void) { return (void *)(uintptr_t)tc_read_le(8); }
/* Float/double wrappers live in tc_prog_shim.c, compiled with the program flags. */
unsigned int __tc_nondet_f32_bits(void) { return (unsigned int)tc_read_le(4); }
unsigned long long __tc_nondet_f64_bits(void) { return tc_read_le(8); }

/* ---- minimal libc surface used by Test-Comp programs ------------------ */

__noreturn void abort(void) { tc_finish(TC_ABORTED, 0); }
__noreturn void exit(int code) { tc_finish(TC_EXITED, code); }
__noreturn void _exit(int code) { tc_finish(TC_EXITED, code); }
__noreturn void __assert_fail(const char *a, const char *f, unsigned int l, const char *fn)
{
	tc_finish(TC_ABORTED, 0);
}

static void *tc_track(void *p)
{
	if (!p)
		return NULL;
	if (tc_nallocs >= TC_MAX_ALLOCS) {
		kvfree(p);
		tc_finish(TC_OUT_OF_MEMORY, 0);
	}
	tc_allocs[tc_nallocs++] = p;
	return p;
}

/* Blocks carry a 16-byte size header so realloc can copy; free is deferred. */
#define TC_HDR 16
#define TC_MAX_ALLOC (64UL << 20)

static void *tc_alloc(size_t n, bool zero)
{
	unsigned char *p;

	if (n > TC_MAX_ALLOC)
		return NULL;
	p = tc_track(zero ? kvzalloc(n + TC_HDR, GFP_KERNEL) : kvmalloc(n + TC_HDR, GFP_KERNEL));
	if (!p)
		return NULL;
	*(size_t *)p = n;
	return p + TC_HDR;
}

void *malloc(size_t n) { return tc_alloc(n, true); }
void *calloc(size_t a, size_t b)
{
	size_t n;

	if (check_mul_overflow(a, b, &n))
		return NULL;
	return tc_alloc(n, true);
}
void free(void *p) { /* released in bulk after each run */ }
void *realloc(void *p, size_t n)
{
	void *q = tc_alloc(n, false);

	if (q && p)
		memcpy(q, p, min_t(size_t, n, *(size_t *)((unsigned char *)p - TC_HDR)));
	return q;
}

/* Output is discarded (the user-mode tasks are graded on reachability only). */
void *stdout;
void *stderr;
void *stdin;
static int tc_errno;
int printf(const char *fmt, ...) { return 0; }
int fprintf(void *f, const char *fmt, ...) { return 0; }
int puts(const char *s) { return 0; }
int fputs(const char *s, void *f) { return 0; }
int fputs_unlocked(const char *s, void *f) { return 0; }
int putchar(int c) { return c; }
int fputc(int c, void *f) { return c; }
int putc(int c, void *f) { return c; }
size_t fwrite(const void *p, size_t sz, size_t n, void *f) { return n; }
size_t fwrite_unlocked(const void *p, size_t sz, size_t n, void *f) { return n; }
int fflush(void *f) { return 0; }
int *__errno_location(void) { return &tc_errno; }
char *gettext(const char *msgid) { return (char *)msgid; }
char *dcgettext(const char *domain, const char *msgid, int category) { return (char *)msgid; }
void error(int status, int errnum, const char *fmt, ...)
{
	if (status)
		tc_finish(TC_EXITED, status);
}
/* The kernel defines these as macros; programs call them as functions. */
#undef htonl
#undef ntohl
#undef htons
#undef ntohs
unsigned int htonl(unsigned int x) { return __builtin_bswap32(x); }
unsigned int ntohl(unsigned int x) { return __builtin_bswap32(x); }
unsigned short htons(unsigned short x) { return __builtin_bswap16(x); }
unsigned short ntohs(unsigned short x) { return __builtin_bswap16(x); }
char *strerror(int e) { return (char *)"error"; }
char *optarg;
int optind = 1;
unsigned long strtoul(const char *s, char **end, int base)
{
	unsigned long long v = simple_strtoull(s, end, base);
	return (unsigned long)v;
}
unsigned long long strtoull(const char *s, char **end, int base) { return simple_strtoull(s, end, base); }
long strtol(const char *s, char **end, int base) { return simple_strtol(s, end, base); }
struct tc_timespec { long tv_sec; long tv_nsec; };
int clock_gettime(int clk, struct tc_timespec *ts)
{
	if (ts) {
		ts->tv_sec = 0;
		ts->tv_nsec = 0;
	}
	return 0;
}
/* No filesystem: stdio opens fail, reads hit EOF. */
void *fopen(const char *path, const char *mode) { return NULL; }
int fclose(void *f) { return 0; }
size_t fread(void *p, size_t sz, size_t n, void *f) { return 0; }
int fseek(void *f, long off, int whence) { return -1; }
int ferror(void *f) { return 0; }
char *strdup(const char *s)
{
	size_t n = strlen(s) + 1;
	char *d = malloc(n);

	if (d)
		memcpy(d, s, n);
	return d;
}

static void tc_release_allocs(void)
{
	while (tc_nallocs)
		kvfree(tc_allocs[--tc_nallocs]);
}

/* ---- run -------------------------------------------------------------- */

static noinline int tc_run_payload(const unsigned char *buf, size_t len)
{
	tc_buf = buf;
	tc_len = len;
	tc_pos = 0;
	return target_main();
}

static enum tc_status tc_check_envelope(const unsigned char *raw, size_t total,
					const unsigned char **payload, size_t *plen)
{
#ifdef TC_ENVELOPE_CRC32
	u32 len, crc, actual;

	if (total < 9)
		return TC_BAD_ENVELOPE;
	memcpy(&len, raw, 4);
	memcpy(&crc, raw + 4, 4);
	if (len == 0 || len != total - 8)
		return TC_BAD_ENVELOPE;
	actual = ~crc32_le(~0U, raw + 8, len);
	if (actual != crc)
		return TC_BAD_ENVELOPE;
	*payload = raw + 8;
	*plen = len;
#elif defined(TC_ENVELOPE_ZLIB)
	static unsigned char decoded[TC_MAX_INPUT];
	struct z_stream_s strm;
	void *ws;
	int rc;

	if (total < 2)
		return TC_BAD_ENVELOPE;
	ws = kvmalloc(zlib_inflate_workspacesize(), GFP_KERNEL);
	if (!ws)
		return TC_OUT_OF_MEMORY;
	memset(&strm, 0, sizeof(strm));
	strm.workspace = ws;
	strm.next_in = (unsigned char *)raw;
	strm.avail_in = total;
	strm.next_out = decoded;
	strm.avail_out = sizeof(decoded);
	rc = zlib_inflateInit(&strm);
	if (rc != Z_OK) {
		kvfree(ws);
		return TC_BAD_ENVELOPE;
	}
	rc = zlib_inflate(&strm, Z_FINISH);
	zlib_inflateEnd(&strm);
	kvfree(ws);
	if (rc != Z_STREAM_END || strm.total_out == 0)
		return TC_BAD_ENVELOPE;
	*payload = decoded;
	*plen = strm.total_out;
#else
	*payload = raw;
	*plen = total;
#endif
	return TC_RETURNED;
}

static void tc_execute(const unsigned char *raw, size_t total)
{
	const unsigned char *payload = NULL;
	size_t plen = 0;
	enum tc_status env;

	tc_reached = false;
	tc_last_code = 0;
	env = tc_check_envelope(raw, total, &payload, &plen);
	if (env != TC_RETURNED) {
		tc_last_status = env;
		return;
	}
#ifdef TC_USE_FPU
	kernel_fpu_begin();
#endif
	if (__builtin_setjmp(tc_jmp) == 0) {
		tc_in_run = 1;
		tc_last_code = tc_run_payload(payload, plen);
		tc_last_status = TC_RETURNED;
	}
	tc_in_run = 0;
#ifdef TC_USE_FPU
	kernel_fpu_end();
#endif
	tc_release_allocs();
	if (tc_reached)
		tc_last_status = TC_REACHED;
}

static ssize_t tc_write(struct file *file, const char __user *ubuf, size_t count, loff_t *ppos)
{
	unsigned char *raw;

	if (count == 0 || count > TC_MAX_INPUT)
		return -EINVAL;
	raw = kvmalloc(count, GFP_KERNEL);
	if (!raw)
		return -ENOMEM;
	if (copy_from_user(raw, ubuf, count)) {
		kvfree(raw);
		return -EFAULT;
	}
	mutex_lock(&tc_lock);
	tc_execute(raw, count);
	if (tc_last_status == TC_REACHED)
		pr_info("target: goal reached\n");
	mutex_unlock(&tc_lock);
	kvfree(raw);
	return count;
}

static ssize_t tc_read(struct file *file, char __user *ubuf, size_t count, loff_t *ppos)
{
	char msg[64];
	int n;

	mutex_lock(&tc_lock);
	n = scnprintf(msg, sizeof(msg), "status=%s code=%ld\n",
		      tc_status_names[tc_last_status], tc_last_code);
	mutex_unlock(&tc_lock);
	return simple_read_from_buffer(ubuf, count, ppos, msg, n);
}

static const struct file_operations tc_fops = {
	.owner = THIS_MODULE,
	.write = tc_write,
	.read = tc_read,
	.llseek = no_llseek,
};

static struct miscdevice tc_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "target",
	.fops = &tc_fops,
	.mode = 0666,
};

static int __init tc_init(void)
{
	return misc_register(&tc_dev);
}

static void __exit tc_exit(void)
{
	misc_deregister(&tc_dev);
}

module_init(tc_init);
module_exit(tc_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("SymFit system-mode reachability benchmark target");
