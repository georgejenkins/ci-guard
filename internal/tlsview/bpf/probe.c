// The kernel part of tlsview. It copies what programs hand to their TLS
// library, before the library encrypts it, and reports when processes start,
// connect and end. It only reads.
//
// It uses no kernel structures, so one build fits every kernel from 6.0 on, and
// no helpers that are reserved for GPL programs. scripts/build-probe.sh
// compiles it to probe.o.
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/types.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name
#define inline inline __attribute__((always_inline))

static void *(*map_lookup)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static long (*map_update)(void *map, const void *key, const void *value, __u64 flags) = (void *)BPF_FUNC_map_update_elem;
static long (*map_delete)(void *map, const void *key) = (void *)BPF_FUNC_map_delete_elem;
static __u64 (*now)(void) = (void *)BPF_FUNC_ktime_get_boot_ns;
static __u64 (*current)(void) = (void *)BPF_FUNC_get_current_pid_tgid;
static __u64 (*cookie)(void *ctx) = (void *)BPF_FUNC_get_attach_cookie;
static long (*copy_from_user)(void *dst, __u32 size, const void *src) = (void *)BPF_FUNC_copy_from_user;
static long (*loop)(__u32 times, void *callback, void *context, __u64 flags) = (void *)BPF_FUNC_loop;
static long (*output)(void *ring, void *data, __u64 size, __u64 flags) = (void *)BPF_FUNC_ringbuf_output;

enum kind {
	KIND_EXEC = 1, // a process runs another program
	KIND_EXIT,     // a process ends
	KIND_CONNECT,  // a process begins a TCP connection
	KIND_DATA,     // a program sends data
	KIND_CLOSE,    // a program is done with a connection
	KIND_MISSED,   // some of what a program sent wasn't copied
};

// MAX_DATA is how much of one write is copied. A request's headers are at its
// start, and what follows only matters for its length. HTTP/2 mixes requests
// with other data, so there only the parts with headers are copied, and all of
// those.
#define MAX_DATA 8192

// MAX_FRAMES is how many parts of an HTTP/2 write are looked at.
#define MAX_FRAMES 1024

// PREFACE is the length of what every HTTP/2 connection begins with.
#define PREFACE 24

struct event {
	__u64 time; // since the VM started
	__u64 conn; // the library's object for the connection
	__u64 total; // bytes in the write
	__u32 pid;
	__u32 size; // bytes copied
	__u32 lost; // events that didn't fit, so far
	__u16 kind;
	__u16 probe; // which probe saw it
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 32 << 20);
} events SEC(".maps");

// lost counts events that didn't fit.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} lost SEC(".maps");

// ignored are processes that are never read, such as the GitHub runner, whose
// requests aren't the job's.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, __u8);
} ignored SEC(".maps");

struct conn {
	__u64 conn;
	__u64 pid;
};

// walk is what remains of a write on an HTTP/2 connection.
struct walk {
	struct conn key;
	__u64 data, left;
};

// buffer holds an event with data until it is complete. An event can't be put
// together in the queue: copying from a program can wait for as long as the
// program likes, and that would hold up all later events.
struct buffer {
	struct event e;
	__u8 data[MAX_DATA];
	struct walk walk;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 512);
	__type(key, __u64); // the thread
	__type(value, struct buffer);
} buffers SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct buffer);
} empty SEC(".maps");

// call is a write that a C library is working on.
struct call {
	__u64 conn, data, written;
	__u64 stack;
	__u64 cookie;
	__u64 time;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64); // the thread
	__type(value, struct call);
} calls SEC(".maps");

// A probe's cookie has its number, and for a C function how that reports what
// it wrote.
#define PROBE(cookie) ((cookie) & 0xffff)
#define RESULT(cookie) ((cookie) >> 16 & 0xf)

enum result {
	RETURNS_INT = 1, // SSL_write
	RETURNS_SIZE,	 // gnutls_record_send
	WRITES_SIZE,	 // SSL_write_ex, to its fourth argument
};

static inline int skip(__u32 pid)
{
	return map_lookup(&ignored, &pid) != 0;
}

static inline void lose(void)
{
	__u32 zero = 0;
	__u32 *n = map_lookup(&lost, &zero);
	if (n)
		__sync_fetch_and_add(n, 1);
}

static inline void fill(struct event *e, __u32 kind, __u64 conn, __u64 total, __u64 probe)
{
	__u32 zero = 0;
	__u32 *n = map_lookup(&lost, &zero);
	e->time = now();
	e->conn = conn;
	e->total = total;
	e->pid = current() >> 32;
	e->size = 0;
	e->lost = n ? *n : 0;
	e->kind = kind;
	e->probe = probe;
}

static inline void signal(__u32 kind, __u64 conn, __u64 probe)
{
	struct event e;
	fill(&e, kind, conn, 0, probe);
	if (output(&events, &e, sizeof(e), 0))
		lose();
}

// http2 is the place in an HTTP/2 connection.
struct http2 {
	__u32 left; // bytes of the current frame that remain
	__u32 have; // bytes of the next frame's header that are known
	__u8 header[24];
	__u8 wanted; // the current frame has headers
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 16384);
	__type(key, struct conn);
	__type(value, struct http2);
} http2 SEC(".maps");

// copy sends part of a write.
static inline void copy(struct buffer *b, __u64 data, __u32 n, __u64 total)
{
	b->e.total = total;
	b->e.size = 0;
	if (n > MAX_DATA)
		n = MAX_DATA;
	if (copy_from_user(b->data, n, (void *)data) == 0)
		b->e.size = n;
	else
		n = 0;
	if (output(&events, b, sizeof(b->e) + n, 0))
		lose();
}

// step handles the next part of a write on an HTTP/2 connection. It returns 1
// to stop. All it needs is in maps, whose values the kernel's verifier makes no
// assumptions about: it would follow a loop with known values a million times.
static long step(__u32 i, void *unused)
{
	__u64 thread = current();
	struct buffer *b = map_lookup(&buffers, &thread);
	if (!b)
		return 1;
	struct walk *w = &b->walk;
	struct http2 *h = map_lookup(&http2, &w->key);
	if (!h)
		return 1;

	if (h->left) {
		__u32 n = h->left < w->left ? h->left : w->left;
		if (h->wanted) {
			if (n > MAX_DATA)
				n = MAX_DATA;
			copy(b, w->data, n, n);
		}
		h->left -= n;
		w->data += n;
		w->left -= n;
		return w->left == 0;
	}
	// Each frame begins with nine bytes: its length, type, flags and stream.
	__u32 have = h->have;
	if (have > 8)
		have = 0;
	__u32 n = 9 - have;
	if (n > w->left)
		n = w->left;
	if (n > 9 || copy_from_user(&h->header[have], n, (void *)w->data))
		return 1;
	w->data += n;
	w->left -= n;
	h->have = have + n;
	if (h->have < 9)
		return 1;
	h->have = 0;
	h->left = (__u32)h->header[0] << 16 | (__u32)h->header[1] << 8 | h->header[2];
	h->wanted = h->header[3] == 1 || h->header[3] == 9; // HEADERS or CONTINUATION
	if (h->wanted) {
		__builtin_memcpy(b->data, h->header, 9);
		b->e.total = b->e.size = 9;
		if (output(&events, b, sizeof(b->e) + 9, 0))
			lose();
	}
	return w->left == 0;
}

static inline void send(__u64 conn, __u64 data, __u64 total, __u64 probe)
{
	__u64 thread = current();
	__u32 zero = 0;

	if (total == 0 || total > 1ULL << 40)
		return;
	struct buffer *b = map_lookup(&buffers, &thread);
	if (!b) {
		struct buffer *e = map_lookup(&empty, &zero);
		if (!e)
			return;
		map_update(&buffers, &thread, e, BPF_ANY);
		b = map_lookup(&buffers, &thread);
		if (!b) {
			lose();
			return;
		}
	}
	fill(&b->e, KIND_DATA, conn, total, probe);

	struct conn key = {conn, thread >> 32};
	if (total >= PREFACE && copy_from_user(b->data, PREFACE, (void *)data) == 0 &&
	    __builtin_memcmp(b->data, "PRI * HTTP/2.0\r\n", 16) == 0) {
		struct http2 new = {};
		map_update(&http2, &key, &new, BPF_ANY);
		b->e.total = b->e.size = PREFACE;
		if (output(&events, b, sizeof(b->e) + PREFACE, 0))
			lose();
		data += PREFACE;
		total -= PREFACE;
	}
	struct http2 *h = map_lookup(&http2, &key);
	if (!h) {
		copy(b, data, total < MAX_DATA ? total : MAX_DATA, total);
		return;
	}
	b->walk.key = key;
	b->walk.data = data;
	b->walk.left = total;
	if (total)
		loop(MAX_FRAMES, step, 0, 0);
	if (b->walk.left)
		signal(KIND_MISSED, conn, probe);
}

static inline void done(__u64 conn, __u64 probe)
{
	struct conn key = {conn, current() >> 32};
	map_delete(&http2, &key);
	signal(KIND_CLOSE, conn, probe);
}

// A C library's write can fail and be repeated with the same data, so it only
// counts when it returns.
SEC("uprobe.s/enter")
int on_enter(struct pt_regs *ctx)
{
	__u64 thread = current();
	if (skip(thread >> 32))
		return 0;
	struct call c = {
		.conn = ctx->rdi, .data = ctx->rsi, .written = ctx->rcx, .stack = ctx->rsp, .cookie = cookie(ctx), .time = now(),
	};
	// A call within another one is about the same data, or sends what the
	// other one encrypted. A call from long ago never returned.
	struct call *outer = map_lookup(&calls, &thread);
	if (outer && outer->stack > c.stack && outer->stack - c.stack < 1 << 16 && c.time - outer->time < 60000000000ULL)
		return 0;
	map_update(&calls, &thread, &c, BPF_ANY);
	return 0;
}

SEC("uretprobe.s/leave")
int on_leave(struct pt_regs *ctx)
{
	__u64 thread = current();
	__u64 function = cookie(ctx);
	struct call *found = map_lookup(&calls, &thread);
	// Returning removed the return address from the stack.
	if (!found || found->cookie != function || found->stack + 8 != ctx->rsp)
		return 0;
	struct call c = *found;
	map_delete(&calls, &thread);

	__s64 n = 0;
	switch (RESULT(function)) {
	case RETURNS_INT:
		n = (__s32)ctx->rax;
		break;
	case RETURNS_SIZE:
		n = ctx->rax;
		break;
	case WRITES_SIZE:
		if ((__s32)ctx->rax != 1 || copy_from_user(&n, sizeof(n), (void *)c.written) != 0)
			return 0;
	}
	if (n > 0)
		send(c.conn, c.data, n, PROBE(function));
	return 0;
}

SEC("uprobe.s/close")
int on_close(struct pt_regs *ctx)
{
	if (!skip(current() >> 32))
		done(ctx->rdi, PROBE(cookie(ctx)));
	return 0;
}

// Go passes arguments in other registers. Its write returns only when all is
// sent, and Go programs can't stand a probe on a return.
SEC("uprobe.s/go_write")
int on_go_write(struct pt_regs *ctx)
{
	if (!skip(current() >> 32))
		send(ctx->rax, ctx->rbx, ctx->rcx, PROBE(cookie(ctx)));
	return 0;
}

SEC("uprobe.s/go_close")
int on_go_close(struct pt_regs *ctx)
{
	if (!skip(current() >> 32))
		done(ctx->rax, PROBE(cookie(ctx)));
	return 0;
}

SEC("raw_tracepoint/sched_process_exec")
int on_exec(struct bpf_raw_tracepoint_args *ctx)
{
	if (!skip(current() >> 32))
		signal(KIND_EXEC, 0, 0);
	return 0;
}

SEC("raw_tracepoint/sched_process_exit")
int on_exit(struct bpf_raw_tracepoint_args *ctx)
{
	__u64 thread = current();
	// Only when the process's first thread ends.
	if (thread >> 32 == (__u32)thread && !skip(thread >> 32))
		signal(KIND_EXIT, 0, 0);
	return 0;
}

// TCP states, from the kernel's tcp_states.h.
#define TCP_SYN_SENT 2
#define TCP_CLOSE 7

SEC("raw_tracepoint/inet_sock_set_state")
int on_connect(struct bpf_raw_tracepoint_args *ctx)
{
	if (ctx->args[1] == TCP_CLOSE && ctx->args[2] == TCP_SYN_SENT && !skip(current() >> 32))
		signal(KIND_CONNECT, 0, 0);
	return 0;
}
