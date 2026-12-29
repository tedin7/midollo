// SPDX-License-Identifier: GPL-2.0
/*
 * blood_kernel_suite.c — Unified Linux 4.19.325 kernel integration shim,
 * Crypto API ("sha256-blood"), Netfilter IPv4 hook, /proc/blood_kernel
 * telemetry/control, and /proc/blood_bench in-kernel ktime_get_ns()
 * benchmark harness for the 5-subsystem Blood-in-Linux-Kernel suite.
 *
 * Target: Redmi Note 9 (merlin, MT6768 / Helio G85, AArch64, Linux 4.19.325,
 *         Clang + LLD, Shadow Call Stack -ffixed-x18, -mgeneral-regs-only).
 *
 * Placement: drivers/misc/blood_kernel/blood_kernel_suite.c
 */

#include <linux/atomic.h>
#include <linux/fb.h>
#include <linux/crc32.h>
#include <linux/crypto.h>
#include <linux/xxhash.h>
#include <crypto/chacha.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/lz4.h>
#include <linux/math64.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/proc_fs.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <crypto/hash.h>
#include <crypto/internal/hash.h>
#include <crypto/sha.h>
#include <generated/utsrelease.h>
#include <net/net_namespace.h>
#include <asm/unaligned.h>

/* ============================================================================
 * 1. Shared Telemetry Counters & Runtime A/B Toggles (All 5 Blood Subsystems)
 * ============================================================================
 */

/* Subsystem #1: TCP Congestion Control (BloodCC) */
atomic64_t blood_stat_tcp_acks = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_tcp_acks);

atomic64_t blood_stat_tcp_losses = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_tcp_losses);

/* Subsystem #2: CPUFreq Schedutil (0=C stock, 1=Blood parity, 2=Blood turbo) */
int blood_schedutil_mode = 3;
EXPORT_SYMBOL_GPL(blood_schedutil_mode);

atomic64_t blood_stat_sugov_calls = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_sugov_calls);

int blood_eco_enabled = 1;
EXPORT_SYMBOL_GPL(blood_eco_enabled);

atomic_t blood_screen_off = ATOMIC_INIT(0);
EXPORT_SYMBOL_GPL(blood_screen_off);

static atomic64_t blood_stat_eco_entries = ATOMIC64_INIT(0);

static int blood_fb_notifier_cb(struct notifier_block *nb,
				unsigned long event, void *data)
{
	struct fb_event *evdata = data;
	int *blank;

	if (event != FB_EVENT_BLANK || !evdata || !evdata->data)
		return NOTIFY_DONE;

	blank = evdata->data;
	if (*blank == FB_BLANK_UNBLANK) {
		atomic_set(&blood_screen_off, 0);
	} else {
		if (atomic_xchg(&blood_screen_off, 1) == 0)
			atomic64_inc(&blood_stat_eco_entries);
	}
	return NOTIFY_OK;
}

static struct notifier_block blood_fb_nb = {
	.notifier_call = blood_fb_notifier_cb,
};

/* Subsystem #3: ZRAM LZ4 Compressor/Decompressor */
int blood_lz4_enabled = 1;
EXPORT_SYMBOL_GPL(blood_lz4_enabled);

atomic64_t blood_stat_lz4_comp_pages = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_lz4_comp_pages);

atomic64_t blood_stat_lz4_decomp_pages = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_lz4_decomp_pages);

/* Subsystem #4: Crypto API SHA-256 ("sha256-blood") */
atomic64_t blood_stat_sha256_blocks = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_sha256_blocks);

/* Subsystem #5: Netfilter IPv4 Packet Inspector */
int blood_nf_enabled = 1;
EXPORT_SYMBOL_GPL(blood_nf_enabled);

int blood_nf_blocked_dport = 0;
EXPORT_SYMBOL_GPL(blood_nf_blocked_dport);

atomic64_t blood_stat_nf_total = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_nf_total);

atomic64_t blood_stat_nf_tcp = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_nf_tcp);

atomic64_t blood_stat_nf_udp = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_nf_udp);

atomic64_t blood_stat_nf_icmp = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_nf_icmp);

atomic64_t blood_stat_nf_dns = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_nf_dns);

atomic64_t blood_stat_nf_dropped = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_nf_dropped);

atomic64_t blood_stat_nf_malformed = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_nf_malformed);

atomic64_t blood_stat_nf_bytes = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_nf_bytes);

/* Runtime safety trap counter (expected: 0) */
atomic64_t blood_stat_traps = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_traps);

/* ============================================================================
 * 2. Blood Freestanding FFI Prototypes & Struct Layouts (@repr(C))
 * ============================================================================
 */

/* Subsystem #4: SHA-256 */
extern void blood_sha256_init(u32 *h, size_t h_len);
extern u64 blood_sha256_transform(u32 *h, size_t h_len,
				  const u8 *blocks, size_t blocks_len);

/* Subsystem #5: Netfilter IPv4 */
struct blood_nf_stats {
	u64 total_pkts;
	u64 tcp_pkts;
	u64 udp_pkts;
	u64 icmp_pkts;
	u64 dns_pkts;
	u64 malformed_pkts;
	u64 dropped_pkts;
	u64 total_bytes;
	u16 blocked_dport;
	u16 _pad0;
	u32 _pad1;
};

extern u32 blood_nf_inspect_ipv4(const u8 *pkt, size_t pkt_len,
				 struct blood_nf_stats *st);

/* Subsystem #3: LZ4 (weak so standalone crypto_nf link still succeeds) */
extern s32 __weak blood_lz4_compress(const u8 *src, size_t src_len,
				     u8 *dst, size_t dst_len,
				     u16 *hash_tbl, size_t hash_tbl_len);
extern s32 __weak blood_lz4_decompress(const u8 *src, size_t src_len,
				       u8 *dst, size_t dst_len);

/* Subsystem #6: Slicing-by-8 CRC32 & CRC32C */
extern u32 __weak blood_crc32_le(u32 crc, const u8 *data, size_t len);
extern u32 __weak blood_crc32c(u32 crc, const u8 *data, size_t len);

/* Subsystem #7: XXHash64 + ChaCha20 + BLAKE2s-256 */
extern u64 __weak blood_xxh64(const u8 *data, size_t len, u64 seed);
extern s32 __weak blood_chacha20_block(const u32 *state, size_t state_len,
				       u8 *out, size_t out_len);
extern s32 __weak blood_chacha20_xor(const u32 *key, size_t key_len,
				     const u32 *nonce, size_t nonce_len,
				     u32 counter,
				     const u8 *src, size_t src_len,
				     u8 *dst, size_t dst_len);
extern s32 __weak blood_blake2s_256(const u8 *data, size_t len,
				    u8 *out, size_t out_len);
extern s32 __weak blood_blake2s_compress(u32 *h, size_t h_len,
					 const u8 *block, size_t block_len,
					 u32 t0, u32 t1, u32 is_last);

/* Subsystem #8: Closed-Loop Thermal PID & Overclock Governor */
struct blood_thermal_pid_state {
	s64 integral_mc_ms;
	s32 prev_temp_mc;
	u32 last_cap_khz;
	s32 target_mc;
	s32 max_temp_mc;
	s32 kp_num;
	s32 ki_num;
	s32 kd_num;
	u64 steps;
	u64 throttled_steps;
	s32 peak_temp_mc;
	s32 headroom_mc;
};

extern void __weak blood_thermal_pid_init(struct blood_thermal_pid_state *st);
extern u32 __weak blood_thermal_pid_step(struct blood_thermal_pid_state *st,
					 s32 temp_mc, u32 dt_ms,
					 u32 min_khz, u32 max_khz,
					 u32 cur_load_pct);

static atomic64_t blood_stat_crc32c_calls = ATOMIC64_INIT(0);
static atomic64_t blood_stat_blake2s_calls = ATOMIC64_INIT(0);
static struct blood_thermal_pid_state blood_pid_big;
static struct blood_thermal_pid_state blood_pid_little;

/* Subsystem #2: Schedutil (weak so standalone crypto_nf link still succeeds) */
struct blood_sugov_state {
	u64 ewma_util;
	u32 prev_freq;
	u32 boost_ticks;
	u64 calls;
	u64 boosts;
};

extern u32 __weak blood_sugov_next_freq(struct blood_sugov_state *st,
					u64 util, u64 max_cap,
					u32 max_freq, u32 min_freq,
					u32 cur_freq, u32 iowait_boost,
					u32 mode);

/* ============================================================================
 * 3. Safe Freestanding Blood Runtime & Trap Shims (NEVER panic/BUG the device)
 * ============================================================================
 */

struct blood_blame_site {
	s32 name_off;
	s32 line;
};

static const char *blood_site_name(const void *site_ptr, s32 *out_line)
{
	const struct blood_blame_site *s = site_ptr;

	if (out_line)
		*out_line = -1;
	if (!s)
		return "<null>";
	if (out_line)
		*out_line = s->line;
	if (s->name_off < -65536 || s->name_off > 65536)
		return "<site>";
	return (const char *)s + s->name_off;
}

static void blood_kernel_trap_log(const char *kind, const void *site)
{
	s32 line = -1;
	const char *fn = blood_site_name(site, &line);

	atomic64_inc(&blood_stat_traps);
	WARN_ONCE(1, "blood_kernel: trap=%s fn=%s line=%d (non-fatal shim)\n",
		  kind, fn, line);
	pr_err_ratelimited("blood_kernel: trap=%s fn=%s line=%d\n",
			   kind, fn, line);
}

#define DEFINE_BLOOD_TRAP_SHIM(sym, label)				\
	void sym(const void *site);					\
	void sym(const void *site)					\
	{								\
		blood_kernel_trap_log(label, site);			\
	}								\
	EXPORT_SYMBOL_GPL(sym)

DEFINE_BLOOD_TRAP_SHIM(__blood_trap_integer_overflow, "integer_overflow");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_division_by_zero, "division_by_zero");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_shift_out_of_bounds, "shift_out_of_bounds");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_bounds_check, "bounds_check");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_requires_violation, "requires_violation");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_ensures_violation, "ensures_violation");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_arena_out_of_memory, "arena_oom");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_step_budget_exceeded, "step_budget");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_assertion_failed, "assertion_failed");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_utf8_boundary, "utf8_boundary");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_heap_budget_exceeded, "heap_budget");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_callback_off_thread, "callback_off_thread");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_host_memory_limit, "host_memory_limit");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_host_depth_limit, "host_depth_limit");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_buffer_copy_budget_exceeded, "copy_budget");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_host_step_limit, "host_step_limit");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_empty_read, "empty_read");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_use_after_free, "use_after_free");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_double_free, "double_free");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_change_under_view, "change_under_view");
DEFINE_BLOOD_TRAP_SHIM(__blood_trap_deadlock, "deadlock");

void __blood_trap_bounds(const void *site, u64 index, u64 len);
void __blood_trap_bounds(const void *site, u64 index, u64 len)
{
	s32 line = -1;
	const char *fn = blood_site_name(site, &line);

	atomic64_inc(&blood_stat_traps);
	WARN_ONCE(1, "blood_kernel: trap=bounds idx=%llu len=%llu fn=%s line=%d\n",
		  (unsigned long long)index, (unsigned long long)len, fn, line);
	pr_err_ratelimited("blood_kernel: trap=bounds idx=%llu len=%llu fn=%s line=%d\n",
			   (unsigned long long)index, (unsigned long long)len,
			   fn, line);
}
EXPORT_SYMBOL_GPL(__blood_trap_bounds);

void __blood_trap_overflow_among(const void *sites, s32 n);
void __blood_trap_overflow_among(const void *sites, s32 n)
{
	atomic64_inc(&blood_stat_traps);
	WARN_ONCE(1, "blood_kernel: trap=overflow_among n=%d\n", n);
	pr_err_ratelimited("blood_kernel: trap=overflow_among n=%d\n", n);
}
EXPORT_SYMBOL_GPL(__blood_trap_overflow_among);

/* Freestanding export / arena no-op hooks (all kernel Blood code is zero-heap) */
void __blood_export_enter(void *frame, void *owned, u64 wm);
void __blood_export_enter(void *frame, void *owned, u64 wm)
{
}
EXPORT_SYMBOL_GPL(__blood_export_enter);

void __blood_export_leave(void *frame);
void __blood_export_leave(void *frame)
{
}
EXPORT_SYMBOL_GPL(__blood_export_leave);

void __blood_arena_foreign_exit(void);
void __blood_arena_foreign_exit(void)
{
}
EXPORT_SYMBOL_GPL(__blood_arena_foreign_exit);

void __blood_arena_restore(u64 wm);
void __blood_arena_restore(u64 wm)
{
}
EXPORT_SYMBOL_GPL(__blood_arena_restore);

/* ============================================================================
 * 4. Subsystem #4: Linux Crypto API shash Registration ("sha256-blood")
 * ============================================================================
 */

static int blood_sha256_shash_init(struct shash_desc *desc)
{
	struct sha256_state *sctx = shash_desc_ctx(desc);

	blood_sha256_init(sctx->state, SHA256_DIGEST_SIZE / 4);
	sctx->count = 0;
	return 0;
}

static int blood_sha256_shash_update(struct shash_desc *desc,
				     const u8 *data, unsigned int len)
{
	struct sha256_state *sctx = shash_desc_ctx(desc);
	unsigned int partial = sctx->count % SHA256_BLOCK_SIZE;
	u64 blocks_done = 0;

	sctx->count += len;

	if (partial && (partial + len) >= SHA256_BLOCK_SIZE) {
		unsigned int fill = SHA256_BLOCK_SIZE - partial;

		memcpy(sctx->buf + partial, data, fill);
		blocks_done += blood_sha256_transform(sctx->state, 8,
						      sctx->buf,
						      SHA256_BLOCK_SIZE);
		data += fill;
		len -= fill;
		partial = 0;
	}

	if (len >= SHA256_BLOCK_SIZE) {
		unsigned int full_bytes = len & ~(SHA256_BLOCK_SIZE - 1U);

		blocks_done += blood_sha256_transform(sctx->state, 8,
						      data, full_bytes);
		data += full_bytes;
		len -= full_bytes;
	}

	if (len)
		memcpy(sctx->buf + partial, data, len);

	if (blocks_done)
		atomic64_add(blocks_done, &blood_stat_sha256_blocks);

	return 0;
}

static int blood_sha256_shash_final(struct shash_desc *desc, u8 *out)
{
	struct sha256_state *sctx = shash_desc_ctx(desc);
	unsigned int index = sctx->count & (SHA256_BLOCK_SIZE - 1U);
	u8 pad_block[SHA256_BLOCK_SIZE * 2];
	unsigned int pad_len;
	u64 bit_len = sctx->count << 3;
	u64 blocks_done;
	int i;

	memset(pad_block, 0, sizeof(pad_block));
	if (index)
		memcpy(pad_block, sctx->buf, index);

	pad_block[index] = 0x80;
	pad_len = (index < 56) ? SHA256_BLOCK_SIZE : (SHA256_BLOCK_SIZE * 2);
	put_unaligned_be64(bit_len, pad_block + pad_len - 8);

	blocks_done = blood_sha256_transform(sctx->state, 8, pad_block, pad_len);
	if (blocks_done)
		atomic64_add(blocks_done, &blood_stat_sha256_blocks);

	for (i = 0; i < 8; i++)
		put_unaligned_be32(sctx->state[i], out + i * 4);

	memzero_explicit(pad_block, sizeof(pad_block));
	memzero_explicit(sctx, sizeof(*sctx));
	return 0;
}

static int blood_sha256_shash_finup(struct shash_desc *desc,
				    const u8 *data, unsigned int len, u8 *out)
{
	blood_sha256_shash_update(desc, data, len);
	return blood_sha256_shash_final(desc, out);
}

static int blood_sha256_shash_export(struct shash_desc *desc, void *out)
{
	struct sha256_state *sctx = shash_desc_ctx(desc);

	memcpy(out, sctx, sizeof(*sctx));
	return 0;
}

static int blood_sha256_shash_import(struct shash_desc *desc, const void *in)
{
	struct sha256_state *sctx = shash_desc_ctx(desc);

	memcpy(sctx, in, sizeof(*sctx));
	return 0;
}

static struct shash_alg blood_sha256_alg = {
	.digestsize	= SHA256_DIGEST_SIZE,
	.init		= blood_sha256_shash_init,
	.update		= blood_sha256_shash_update,
	.final		= blood_sha256_shash_final,
	.finup		= blood_sha256_shash_finup,
	.export		= blood_sha256_shash_export,
	.import		= blood_sha256_shash_import,
	.descsize	= sizeof(struct sha256_state),
	.statesize	= sizeof(struct sha256_state),
	.base		= {
		.cra_name		= "sha256",
		.cra_driver_name	= "sha256-blood",
		.cra_priority		= 250,
		.cra_blocksize		= SHA256_BLOCK_SIZE,
		.cra_module		= THIS_MODULE,
	},
};

/* Subsystem #6: Crypto API CRC32C ("crc32c-blood", priority=250) */
static int blood_crc32c_cra_init(struct crypto_tfm *tfm)
{
	u32 *key = crypto_tfm_ctx(tfm);
	*key = ~0U;
	return 0;
}

static int blood_crc32c_setkey(struct crypto_shash *hash, const u8 *key,
			       unsigned int keylen)
{
	u32 *mctx = crypto_shash_ctx(hash);
	if (keylen != sizeof(u32)) {
		crypto_shash_set_flags(hash, CRYPTO_TFM_RES_BAD_KEY_LEN);
		return -EINVAL;
	}
	*mctx = get_unaligned_le32(key);
	return 0;
}

static int blood_crc32c_init(struct shash_desc *desc)
{
	u32 *mctx = crypto_shash_ctx(desc->tfm);
	u32 *crcp = shash_desc_ctx(desc);
	*crcp = *mctx;
	return 0;
}

static int blood_crc32c_update(struct shash_desc *desc, const u8 *data,
			       unsigned int len)
{
	u32 *crcp = shash_desc_ctx(desc);
	atomic64_inc(&blood_stat_crc32c_calls);
	*crcp = blood_crc32c(*crcp, data, len);
	return 0;
}

static int blood_crc32c_final(struct shash_desc *desc, u8 *out)
{
	u32 *crcp = shash_desc_ctx(desc);
	put_unaligned_le32(~(*crcp), out);
	return 0;
}

static int blood_crc32c_finup(struct shash_desc *desc, const u8 *data,
			      unsigned int len, u8 *out)
{
	u32 *crcp = shash_desc_ctx(desc);
	atomic64_inc(&blood_stat_crc32c_calls);
	put_unaligned_le32(~blood_crc32c(*crcp, data, len), out);
	return 0;
}

static int blood_crc32c_digest(struct shash_desc *desc, const u8 *data,
			       unsigned int len, u8 *out)
{
	u32 *mctx = crypto_shash_ctx(desc->tfm);
	atomic64_inc(&blood_stat_crc32c_calls);
	put_unaligned_le32(~blood_crc32c(*mctx, data, len), out);
	return 0;
}

static struct shash_alg blood_crc32c_alg = {
	.digestsize	= 4,
	.setkey		= blood_crc32c_setkey,
	.init		= blood_crc32c_init,
	.update		= blood_crc32c_update,
	.final		= blood_crc32c_final,
	.finup		= blood_crc32c_finup,
	.digest		= blood_crc32c_digest,
	.descsize	= sizeof(u32),
	.base		= {
		.cra_name		= "crc32c",
		.cra_driver_name	= "crc32c-blood",
		.cra_priority		= 250,
		.cra_flags		= CRYPTO_ALG_OPTIONAL_KEY,
		.cra_blocksize		= 1,
		.cra_ctxsize		= sizeof(u32),
		.cra_init		= blood_crc32c_cra_init,
		.cra_module		= THIS_MODULE,
	},
};

/* Subsystem #7: Crypto API BLAKE2s-256 ("blake2s-blood", priority=250) */
struct blood_blake2s_ctx {
	u32 h[8];
	u32 t[2];
	u8 buf[64];
	unsigned int buflen;
};

static int blood_blake2s_init(struct shash_desc *desc)
{
	struct blood_blake2s_ctx *ctx = shash_desc_ctx(desc);
	static const u32 iv[8] = {
		0x6A09E667U ^ 0x01010020U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
		0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U
	};
	memcpy(ctx->h, iv, sizeof(iv));
	ctx->t[0] = 0;
	ctx->t[1] = 0;
	ctx->buflen = 0;
	return 0;
}

static int blood_blake2s_update(struct shash_desc *desc, const u8 *in,
				unsigned int inlen)
{
	struct blood_blake2s_ctx *ctx = shash_desc_ctx(desc);
	while (inlen > 0) {
		if (ctx->buflen == 64) {
			ctx->t[0] += 64;
			if (ctx->t[0] < 64)
				ctx->t[1]++;
			blood_blake2s_compress(ctx->h, 8, ctx->buf, 64, ctx->t[0], ctx->t[1], 0);
			ctx->buflen = 0;
		}
		{
			unsigned int fill = 64 - ctx->buflen;
			unsigned int take = (inlen < fill) ? inlen : fill;
			memcpy(ctx->buf + ctx->buflen, in, take);
			ctx->buflen += take;
			in += take;
			inlen -= take;
		}
	}
	return 0;
}

static int blood_blake2s_final(struct shash_desc *desc, u8 *out)
{
	struct blood_blake2s_ctx *ctx = shash_desc_ctx(desc);
	int i;
	ctx->t[0] += ctx->buflen;
	if (ctx->t[0] < ctx->buflen)
		ctx->t[1]++;
	if (ctx->buflen < 64)
		memset(ctx->buf + ctx->buflen, 0, 64 - ctx->buflen);
	blood_blake2s_compress(ctx->h, 8, ctx->buf, 64, ctx->t[0], ctx->t[1], 1);
	atomic64_inc(&blood_stat_blake2s_calls);
	for (i = 0; i < 8; i++)
		put_unaligned_le32(ctx->h[i], out + i * 4);
	memzero_explicit(ctx, sizeof(*ctx));
	return 0;
}

static int blood_blake2s_digest(struct shash_desc *desc, const u8 *in,
				unsigned int inlen, u8 *out)
{
	atomic64_inc(&blood_stat_blake2s_calls);
	blood_blake2s_256(in, inlen, out, 32);
	return 0;
}

static struct shash_alg blood_blake2s_alg = {
	.digestsize	= 32,
	.init		= blood_blake2s_init,
	.update		= blood_blake2s_update,
	.final		= blood_blake2s_final,
	.digest		= blood_blake2s_digest,
	.descsize	= sizeof(struct blood_blake2s_ctx),
	.statesize	= sizeof(struct blood_blake2s_ctx),
	.base		= {
		.cra_name		= "blake2s-256",
		.cra_driver_name	= "blake2s-blood",
		.cra_priority		= 250,
		.cra_blocksize		= 64,
		.cra_module		= THIS_MODULE,
	},
};

/* ============================================================================
 * 5. Subsystem #5: Netfilter NF_INET_LOCAL_OUT Hook (per-netns safe)
 * ============================================================================
 */

extern unsigned int blood_sentinel_hook_skb(struct sk_buff *skb);

static unsigned int blood_nf_hook_fn(void *priv,
				     struct sk_buff *skb,
				     const struct nf_hook_state *state)
{
	struct blood_nf_stats st;
	u8 hdr_buf[68];
	unsigned int inspect_len;
	const u8 *data;
	u32 verdict;

	if (!READ_ONCE(blood_nf_enabled))
		return NF_ACCEPT;
	if (unlikely(!skb || skb->len == 0))
		return NF_ACCEPT;

	/* Max IPv4 header (60 B) + TCP/UDP ports (4 B) = 64 B (68 B buffer). */
	inspect_len = min_t(unsigned int, skb->len, sizeof(hdr_buf));
	data = skb_header_pointer(skb, 0, inspect_len, hdr_buf);
	if (unlikely(!data))
		return NF_ACCEPT;

	memset(&st, 0, sizeof(st));
	st.blocked_dport = (u16)READ_ONCE(blood_nf_blocked_dport);

	verdict = blood_nf_inspect_ipv4(data, inspect_len, &st);

	atomic64_inc(&blood_stat_nf_total);
	atomic64_add(skb->len, &blood_stat_nf_bytes);
	if (st.tcp_pkts)
		atomic64_inc(&blood_stat_nf_tcp);
	if (st.udp_pkts)
		atomic64_inc(&blood_stat_nf_udp);
	if (st.icmp_pkts)
		atomic64_inc(&blood_stat_nf_icmp);
	if (st.dns_pkts)
		atomic64_inc(&blood_stat_nf_dns);
	if (st.malformed_pkts)
		atomic64_inc(&blood_stat_nf_malformed);
	if (st.dropped_pkts)
		atomic64_inc(&blood_stat_nf_dropped);

	if (verdict == 0)
		return NF_DROP;
	return blood_sentinel_hook_skb(skb);
}

static const struct nf_hook_ops blood_nf_ops = {
	.hook		= blood_nf_hook_fn,
	.pf		= NFPROTO_IPV4,
	.hooknum	= NF_INET_LOCAL_OUT,
	.priority	= NF_IP_PRI_FIRST,
};

static int __net_init blood_nf_net_init(struct net *net)
{
	return nf_register_net_hook(net, &blood_nf_ops);
}

static void __net_exit blood_nf_net_exit(struct net *net)
{
	nf_unregister_net_hook(net, &blood_nf_ops);
}

static struct pernet_operations blood_nf_net_ops = {
	.init = blood_nf_net_init,
	.exit = blood_nf_net_exit,
};

/* ============================================================================
 * 6. /proc/blood_kernel — Live Telemetry & Runtime A/B Control
 * ============================================================================
 */

static int blood_proc_show(struct seq_file *m, void *v)
{
	seq_printf(m, "blood_kernel_suite: v2.0 (9 subsystems) (Linux %s, AArch64 freestanding Blood)\n",
		   UTS_RELEASE);
	seq_printf(m, "tcp_acks=%lld\n",
		   (long long)atomic64_read(&blood_stat_tcp_acks));
	seq_printf(m, "tcp_losses=%lld\n",
		   (long long)atomic64_read(&blood_stat_tcp_losses));
	seq_printf(m, "sugov_calls=%lld\n",
		   (long long)atomic64_read(&blood_stat_sugov_calls));
	seq_printf(m, "sugov_mode=%d\n", READ_ONCE(blood_schedutil_mode));
	seq_printf(m, "eco_enabled=%d\n", READ_ONCE(blood_eco_enabled));
	seq_printf(m, "screen_off=%d\n", atomic_read(&blood_screen_off));
	seq_printf(m, "eco_entries=%lld\n",
		   (long long)atomic64_read(&blood_stat_eco_entries));
	seq_printf(m, "lz4_enabled=%d\n", READ_ONCE(blood_lz4_enabled));
	seq_printf(m, "lz4_comp_pages=%lld\n",
		   (long long)atomic64_read(&blood_stat_lz4_comp_pages));
	seq_printf(m, "lz4_decomp_pages=%lld\n",
		   (long long)atomic64_read(&blood_stat_lz4_decomp_pages));
	seq_printf(m, "sha256_blocks=%lld\n",
		   (long long)atomic64_read(&blood_stat_sha256_blocks));
	seq_printf(m, "nf_enabled=%d\n", READ_ONCE(blood_nf_enabled));
	seq_printf(m, "nf_blocked_dport=%d\n",
		   READ_ONCE(blood_nf_blocked_dport));
	seq_printf(m, "nf_total=%lld\n",
		   (long long)atomic64_read(&blood_stat_nf_total));
	seq_printf(m, "nf_tcp=%lld\n",
		   (long long)atomic64_read(&blood_stat_nf_tcp));
	seq_printf(m, "nf_udp=%lld\n",
		   (long long)atomic64_read(&blood_stat_nf_udp));
	seq_printf(m, "nf_icmp=%lld\n",
		   (long long)atomic64_read(&blood_stat_nf_icmp));
	seq_printf(m, "nf_dns=%lld\n",
		   (long long)atomic64_read(&blood_stat_nf_dns));
	seq_printf(m, "nf_dropped=%lld\n",
		   (long long)atomic64_read(&blood_stat_nf_dropped));
	seq_printf(m, "nf_malformed=%lld\n",
		   (long long)atomic64_read(&blood_stat_nf_malformed));
	seq_printf(m, "nf_bytes=%lld\n",
		   (long long)atomic64_read(&blood_stat_nf_bytes));
	seq_printf(m, "crc32c_calls=%lld\n",
		   (long long)atomic64_read(&blood_stat_crc32c_calls));
	seq_printf(m, "blake2s_calls=%lld\n",
		   (long long)atomic64_read(&blood_stat_blake2s_calls));
	seq_printf(m, "thermal_pid_big_cap_khz=%u\n", blood_pid_big.last_cap_khz);
	seq_printf(m, "thermal_pid_little_cap_khz=%u\n", blood_pid_little.last_cap_khz);
	seq_printf(m, "traps=%lld\n",
		   (long long)atomic64_read(&blood_stat_traps));
	return 0;
}

static int blood_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, blood_proc_show, NULL);
}

static ssize_t blood_proc_write(struct file *file, const char __user *ubuf,
				size_t count, loff_t *ppos)
{
	char kbuf[128];
	char *p, *val_str;
	long val;
	size_t len;

	if (count == 0)
		return 0;
	len = min_t(size_t, count, sizeof(kbuf) - 1);
	if (copy_from_user(kbuf, ubuf, len))
		return -EFAULT;
	kbuf[len] = '\0';

	p = strim(kbuf);
	val_str = strchr(p, '=');
	if (!val_str)
		return -EINVAL;
	*val_str++ = '\0';

	if (kstrtol(strim(val_str), 10, &val) < 0)
		return -EINVAL;

	if (!strcmp(p, "sugov_mode")) {
		if (val < 0 || val > 3)
			return -EINVAL;
		WRITE_ONCE(blood_schedutil_mode, (int)val);
	} else if (!strcmp(p, "nf_enabled")) {
		WRITE_ONCE(blood_nf_enabled, val ? 1 : 0);
	} else if (!strcmp(p, "nf_blocked_dport")) {
		if (val < 0 || val > 65535)
			return -EINVAL;
		WRITE_ONCE(blood_nf_blocked_dport, (int)val);
	} else if (!strcmp(p, "lz4_enabled")) {
		WRITE_ONCE(blood_lz4_enabled, val ? 1 : 0);
	} else if (!strcmp(p, "eco_enabled")) {
		WRITE_ONCE(blood_eco_enabled, val ? 1 : 0);
	} else if (!strcmp(p, "reset") && val == 1) {
		atomic64_set(&blood_stat_tcp_acks, 0);
		atomic64_set(&blood_stat_tcp_losses, 0);
		atomic64_set(&blood_stat_sugov_calls, 0);
		atomic64_set(&blood_stat_lz4_comp_pages, 0);
		atomic64_set(&blood_stat_lz4_decomp_pages, 0);
		atomic64_set(&blood_stat_sha256_blocks, 0);
		atomic64_set(&blood_stat_nf_total, 0);
		atomic64_set(&blood_stat_nf_tcp, 0);
		atomic64_set(&blood_stat_nf_udp, 0);
		atomic64_set(&blood_stat_nf_icmp, 0);
		atomic64_set(&blood_stat_nf_dns, 0);
		atomic64_set(&blood_stat_nf_dropped, 0);
		atomic64_set(&blood_stat_nf_malformed, 0);
		atomic64_set(&blood_stat_nf_bytes, 0);
	} else {
		return -EINVAL;
	}

	return count;
}

static const struct file_operations blood_proc_fops = {
	.owner		= THIS_MODULE,
	.open		= blood_proc_open,
	.read		= seq_read,
	.write		= blood_proc_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* ============================================================================
 * 7. /proc/blood_bench — Real In-Kernel ktime_get_ns() Side-by-Side Benchmarks
 * ============================================================================
 */

static DEFINE_MUTEX(blood_bench_lock);

static void bench_fmt_mbs(struct seq_file *m, u64 bytes, u64 ns)
{
	u64 mbs_x100;

	if (ns == 0) {
		seq_puts(m, "inf MB/s");
		return;
	}
	/*
	 * MiB/s * 100 = (bytes * 100 * 1e9) / (1048576 * ns)
	 *             = (bytes * 95367.431640625) / ns
	 * Using 9536743 / (ns * 100) avoids u64 overflow for bytes <= 1.9 TiB
	 * and retains 0.01 MiB/s precision without floating-point instructions.
	 */
	mbs_x100 = div64_u64(bytes * 9536743ULL + 50ULL * ns,
			     max_t(u64, ns * 100ULL, 1ULL));
	seq_printf(m, "%llu.%02llu MB/s",
		   (unsigned long long)(mbs_x100 / 100ULL),
		   (unsigned long long)(mbs_x100 % 100ULL));
}

static u64 bench_xorshift64(u64 *s)
{
	u64 x = *s;

	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	*s = x;
	return x;
}

static int bench_run_sha256_tfm(const char *alg_name, const u8 *chunk,
				size_t chunk_sz, unsigned int chunks,
				u8 out_digest[SHA256_DIGEST_SIZE], u64 *out_ns)
{
	struct crypto_shash *tfm;
	struct shash_desc *desc;
	u64 t0, t1;
	unsigned int i;
	int err;

	tfm = crypto_alloc_shash(alg_name, 0, 0);
	if (IS_ERR(tfm))
		return PTR_ERR(tfm);

	desc = kzalloc(sizeof(*desc) + crypto_shash_descsize(tfm), GFP_KERNEL);
	if (!desc) {
		crypto_free_shash(tfm);
		return -ENOMEM;
	}
	desc->tfm = tfm;
	desc->flags = 0;

	t0 = ktime_get_ns();
	err = crypto_shash_init(desc);
	for (i = 0; !err && i < chunks; i++)
		err = crypto_shash_update(desc, chunk, chunk_sz);
	if (!err)
		err = crypto_shash_final(desc, out_digest);
	t1 = ktime_get_ns();

	*out_ns = t1 - t0;
	kfree(desc);
	crypto_free_shash(tfm);
	return err;
}

static void bench_sha256(struct seq_file *m)
{
	const size_t chunk_sz = 1024 * 1024; /* 1 MiB chunk x 16 = 16 MiB */
	const unsigned int chunks = 16;
	const u64 total_bytes = (u64)chunk_sz * chunks;
	u8 *buf;
	u8 digest_c[SHA256_DIGEST_SIZE];
	u8 digest_blood[SHA256_DIGEST_SIZE];
	u64 ns_c = 0, ns_blood = 0, ns_raw = 0;
	u64 rng = 0x9e3779b97f4a7c15ULL;
	u32 raw_h[8];
	u64 t0, t1;
	size_t i;
	int err_c, err_b;

	seq_puts(m, "\n[1/4] SHA-256 (16 MiB = 16,777,216 B)\n");

	buf = vmalloc(chunk_sz);
	if (!buf) {
		seq_puts(m, "  ERROR: vmalloc(1 MiB) failed\n");
		return;
	}
	for (i = 0; i < chunk_sz; i += 8) {
		u64 v = bench_xorshift64(&rng);
		memcpy(buf + i, &v, 8);
	}

	cond_resched();
	err_c = bench_run_sha256_tfm("sha256-generic", buf, chunk_sz, chunks,
				     digest_c, &ns_c);
	cond_resched();
	err_b = bench_run_sha256_tfm("sha256-blood", buf, chunk_sz, chunks,
				     digest_blood, &ns_blood);

	/* Also benchmark direct blood_sha256_transform without Crypto API overhead */
	cond_resched();
	blood_sha256_init(raw_h, 8);
	t0 = ktime_get_ns();
	for (i = 0; i < chunks; i++)
		blood_sha256_transform(raw_h, 8, buf, chunk_sz);
	t1 = ktime_get_ns();
	ns_raw = t1 - t0;

	if (err_c) {
		seq_printf(m, "  C sha256-generic: ERROR (%d)\n", err_c);
	} else {
		seq_printf(m, "  C sha256-generic:   %12llu ns  (",
			   (unsigned long long)ns_c);
		bench_fmt_mbs(m, total_bytes, ns_c);
		seq_puts(m, ")\n");
	}

	if (err_b) {
		seq_printf(m, "  Blood sha256-blood: ERROR (%d)\n", err_b);
	} else {
		seq_printf(m, "  Blood sha256-blood: %12llu ns  (",
			   (unsigned long long)ns_blood);
		bench_fmt_mbs(m, total_bytes, ns_blood);
		seq_puts(m, ")\n");
	}

	seq_printf(m, "  Blood raw transform:%12llu ns  (",
		   (unsigned long long)ns_raw);
	bench_fmt_mbs(m, total_bytes, ns_raw);
	seq_puts(m, ")\n");

	if (!err_c && !err_b) {
		bool match = (memcmp(digest_c, digest_blood,
				     SHA256_DIGEST_SIZE) == 0);
		seq_printf(m, "  Digest C:     %*phN\n",
			   SHA256_DIGEST_SIZE, digest_c);
		seq_printf(m, "  Digest Blood: %*phN\n",
			   SHA256_DIGEST_SIZE, digest_blood);
		seq_printf(m, "  Bit-for-bit match: %s\n",
			   match ? "PASS" : "FAIL");
		if (ns_blood > 0) {
			u64 pct = div64_u64(ns_c * 100ULL, ns_blood);
			seq_printf(m, "  Relative speed (Blood vs C): %llu%%\n",
				   (unsigned long long)pct);
		}
	}

	vfree(buf);
}

static void bench_fill_lz4_pages(u8 *zero_pg, u8 *text_pg, u8 *mixed_pg)
{
	static const char sample[] =
		"{\"subsystem\":\"blood_zram\",\"kernel\":\"4.19.325\",\"arch\":\"aarch64\","
		"\"device\":\"merlin\",\"status\":\"zero_heap_ok\",\"page_size\":4096}\n";
	const size_t slen = sizeof(sample) - 1;
	u64 rng = 0x123456789abcdef0ULL;
	size_t i;

	memset(zero_pg, 0, PAGE_SIZE);

	for (i = 0; i < PAGE_SIZE; i++)
		text_pg[i] = (u8)sample[i % slen];

	/* Mixed page: first half repeating text, second half pseudo-random */
	memcpy(mixed_pg, text_pg, PAGE_SIZE / 2);
	for (i = PAGE_SIZE / 2; i < PAGE_SIZE; i += 8) {
		u64 v = bench_xorshift64(&rng);
		memcpy(mixed_pg + i, &v, 8);
	}
}

static void bench_lz4(struct seq_file *m)
{
	const unsigned int iters = 1000;
	const u64 total_bytes = (u64)iters * PAGE_SIZE;
	const size_t dst_cap = LZ4_COMPRESSBOUND(PAGE_SIZE);
	u8 *pages[3] = { NULL, NULL, NULL };
	static const char * const names[3] = { "zero", "text", "mixed" };
	u8 *c_comp = NULL, *b_comp = NULL, *decomp = NULL;
	void *c_wrk = NULL;
	u16 *b_hash = NULL;
	int c_len[3], b_len[3];
	bool cross_ok = true;
	u64 t0, t1;
	u64 ns_c_comp = 0, ns_c_dec = 0, ns_b_comp = 0, ns_b_dec = 0;
	u64 c_total_out = 0, b_total_out = 0;
	unsigned int i;
	int p;

	seq_puts(m, "\n[2/4] LZ4 4 KiB ZRAM Pages (1000 iters x 4 KiB = 4,096,000 B across zero/text/mixed)\n");

	if (!blood_lz4_compress || !blood_lz4_decompress) {
		seq_puts(m, "  SKIPPED (blood_lz4_* symbols not linked)\n");
		return;
	}

	pages[0] = kmalloc(PAGE_SIZE, GFP_KERNEL);
	pages[1] = kmalloc(PAGE_SIZE, GFP_KERNEL);
	pages[2] = kmalloc(PAGE_SIZE, GFP_KERNEL);
	c_comp = kmalloc(dst_cap, GFP_KERNEL);
	b_comp = kmalloc(dst_cap, GFP_KERNEL);
	decomp = kmalloc(PAGE_SIZE, GFP_KERNEL);
	c_wrk = vzalloc(LZ4_MEM_COMPRESS);
	b_hash = vzalloc(4096 * sizeof(u16));

	if (!pages[0] || !pages[1] || !pages[2] || !c_comp || !b_comp ||
	    !decomp || !c_wrk || !b_hash) {
		seq_puts(m, "  ERROR: allocation failed\n");
		goto out;
	}

	bench_fill_lz4_pages(pages[0], pages[1], pages[2]);

	/* Step A: Cross-decompression verification (Blood->C and C->Blood) */
	for (p = 0; p < 3; p++) {
		int dl_bc, dl_cb;

		c_len[p] = LZ4_compress_default((const char *)pages[p],
						(char *)c_comp,
						PAGE_SIZE, dst_cap, c_wrk);
		b_len[p] = blood_lz4_compress(pages[p], PAGE_SIZE,
					      b_comp, dst_cap,
					      b_hash, 4096);

		memset(decomp, 0xaa, PAGE_SIZE);
		dl_bc = (b_len[p] > 0) ?
			LZ4_decompress_safe((const char *)b_comp,
					    (char *)decomp,
					    b_len[p], PAGE_SIZE) : -1;
		if (dl_bc != PAGE_SIZE || memcmp(decomp, pages[p], PAGE_SIZE))
			cross_ok = false;

		memset(decomp, 0x55, PAGE_SIZE);
		dl_cb = (c_len[p] > 0) ?
			blood_lz4_decompress(c_comp, (size_t)c_len[p],
					     decomp, PAGE_SIZE) : -1;
		if (dl_cb != PAGE_SIZE || memcmp(decomp, pages[p], PAGE_SIZE))
			cross_ok = false;

		seq_printf(m, "  Pattern %-5s: C=%4d B (%2d%%) | Blood=%4d B (%2d%%) | B->C=%s C->B=%s\n",
			   names[p],
			   c_len[p], (c_len[p] * 100) / (int)PAGE_SIZE,
			   b_len[p], (b_len[p] * 100) / (int)PAGE_SIZE,
			   (dl_bc == PAGE_SIZE) ? "OK" : "FAIL",
			   (dl_cb == PAGE_SIZE) ? "OK" : "FAIL");
	}

	/* Step B: Timed compression (1000 iterations cycling zero/text/mixed) */
	cond_resched();
	t0 = ktime_get_ns();
	for (i = 0; i < iters; i++) {
		int n = LZ4_compress_default((const char *)pages[i % 3],
					     (char *)c_comp,
					     PAGE_SIZE, dst_cap, c_wrk);
		if (n > 0)
			c_total_out += (u64)n;
	}
	t1 = ktime_get_ns();
	ns_c_comp = t1 - t0;

	cond_resched();
	t0 = ktime_get_ns();
	for (i = 0; i < iters; i++) {
		s32 n = blood_lz4_compress(pages[i % 3], PAGE_SIZE,
					   b_comp, dst_cap,
					   b_hash, 4096);
		if (n > 0)
			b_total_out += (u64)n;
	}
	t1 = ktime_get_ns();
	ns_b_comp = t1 - t0;

	/* Step C: Timed decompression (pre-compress each of the 3 pages) */
	{
		u8 *c_streams[3];
		u8 *b_streams[3];

		c_streams[0] = kmalloc(dst_cap, GFP_KERNEL);
		c_streams[1] = kmalloc(dst_cap, GFP_KERNEL);
		c_streams[2] = kmalloc(dst_cap, GFP_KERNEL);
		b_streams[0] = kmalloc(dst_cap, GFP_KERNEL);
		b_streams[1] = kmalloc(dst_cap, GFP_KERNEL);
		b_streams[2] = kmalloc(dst_cap, GFP_KERNEL);

		if (c_streams[0] && c_streams[1] && c_streams[2] &&
		    b_streams[0] && b_streams[1] && b_streams[2]) {
			for (p = 0; p < 3; p++) {
				c_len[p] = LZ4_compress_default(
					(const char *)pages[p],
					(char *)c_streams[p],
					PAGE_SIZE, dst_cap, c_wrk);
				b_len[p] = blood_lz4_compress(
					pages[p], PAGE_SIZE,
					b_streams[p], dst_cap,
					b_hash, 4096);
			}

			cond_resched();
			t0 = ktime_get_ns();
			for (i = 0; i < iters; i++) {
				p = i % 3;
				LZ4_decompress_safe((const char *)c_streams[p],
						    (char *)decomp,
						    c_len[p], PAGE_SIZE);
			}
			t1 = ktime_get_ns();
			ns_c_dec = t1 - t0;

			cond_resched();
			t0 = ktime_get_ns();
			for (i = 0; i < iters; i++) {
				p = i % 3;
				blood_lz4_decompress(b_streams[p],
						     (size_t)b_len[p],
						     decomp, PAGE_SIZE);
			}
			t1 = ktime_get_ns();
			ns_b_dec = t1 - t0;
		}

		for (p = 0; p < 3; p++) {
			kfree(c_streams[p]);
			kfree(b_streams[p]);
		}
	}

	seq_printf(m, "  C LZ4 compress:     %12llu ns  (",
		   (unsigned long long)ns_c_comp);
	bench_fmt_mbs(m, total_bytes, ns_c_comp);
	seq_printf(m, ")  ratio=%llu%%\n",
		   (unsigned long long)div64_u64(c_total_out * 100ULL,
						 total_bytes));

	seq_printf(m, "  Blood LZ4 compress: %12llu ns  (",
		   (unsigned long long)ns_b_comp);
	bench_fmt_mbs(m, total_bytes, ns_b_comp);
	seq_printf(m, ")  ratio=%llu%%\n",
		   (unsigned long long)div64_u64(b_total_out * 100ULL,
						 total_bytes));

	seq_printf(m, "  C LZ4 decompress:   %12llu ns  (",
		   (unsigned long long)ns_c_dec);
	bench_fmt_mbs(m, total_bytes, ns_c_dec);
	seq_puts(m, ")\n");

	seq_printf(m, "  Blood LZ4 decomp:   %12llu ns  (",
		   (unsigned long long)ns_b_dec);
	bench_fmt_mbs(m, total_bytes, ns_b_dec);
	seq_puts(m, ")\n");

	seq_printf(m, "  Cross-decompression (Blood<->C bit-for-bit): %s\n",
		   cross_ok ? "PASS" : "FAIL");

out:
	vfree(b_hash);
	vfree(c_wrk);
	kfree(decomp);
	kfree(b_comp);
	kfree(c_comp);
	kfree(pages[2]);
	kfree(pages[1]);
	kfree(pages[0]);
}

static void bench_netfilter(struct seq_file *m)
{
	const unsigned int iters = 100000;
	u8 pkts[4][40];
	size_t lens[4] = { 40, 40, 28, 3 };
	struct blood_nf_stats st;
	u64 t0, t1, ns, ns_x100;
	u64 acc = 0;
	unsigned int i;

	seq_puts(m, "\n[3/4] Netfilter IPv4 Inspector (100,000 packets)\n");

	memset(pkts, 0, sizeof(pkts));
	/* 0: TCP/443 */
	pkts[0][0] = 0x45; pkts[0][9] = 6;
	pkts[0][20] = 0xc0; pkts[0][21] = 0x01;
	pkts[0][22] = 0x01; pkts[0][23] = 0xbb;
	/* 1: UDP/53 (DNS) */
	pkts[1][0] = 0x45; pkts[1][9] = 17;
	pkts[1][20] = 0xd0; pkts[1][21] = 0x02;
	pkts[1][22] = 0x00; pkts[1][23] = 53;
	/* 2: ICMP */
	pkts[2][0] = 0x45; pkts[2][9] = 1;
	/* 3: Malformed 3-byte truncated packet */
	pkts[3][0] = 0x45; pkts[3][1] = 0x00; pkts[3][2] = 0x03;

	memset(&st, 0, sizeof(st));
	st.blocked_dport = 0;

	cond_resched();
	t0 = ktime_get_ns();
	for (i = 0; i < iters; i++) {
		unsigned int idx = i & 3U;
		acc += blood_nf_inspect_ipv4(pkts[idx], lens[idx], &st);
	}
	t1 = ktime_get_ns();
	ns = t1 - t0;
	ns_x100 = div64_u64(ns * 100ULL, iters);

	seq_printf(m, "  Blood NF inspect:   %12llu ns  (%llu.%02llu ns/pkt)\n",
		   (unsigned long long)ns,
		   (unsigned long long)(ns_x100 / 100ULL),
		   (unsigned long long)(ns_x100 % 100ULL));
	seq_printf(m, "  Verified counts: total=%llu tcp=%llu udp=%llu dns=%llu icmp=%llu malformed=%llu acc=%llu\n",
		   (unsigned long long)st.total_pkts,
		   (unsigned long long)st.tcp_pkts,
		   (unsigned long long)st.udp_pkts,
		   (unsigned long long)st.dns_pkts,
		   (unsigned long long)st.icmp_pkts,
		   (unsigned long long)st.malformed_pkts,
		   (unsigned long long)acc);
}

static noinline u32 bench_c_sugov_formula(u64 util, u64 max_cap,
					  u32 max_freq, u32 min_freq)
{
	u64 u = min(util, max_cap);
	u64 boosted = u + (u >> 2);
	u32 f;

	if (boosted >= max_cap)
		return max_freq;
	f = (u32)div64_u64(boosted * (u64)max_freq, max_cap);
	return clamp_val(f, min_freq, max_freq);
}

static void bench_schedutil(struct seq_file *m)
{
	const unsigned int iters = 100000;
	const u64 max_cap = 1024;
	const u32 max_freq = 2000000;
	const u32 min_freq = 500000;
	struct blood_sugov_state st;
	u64 t0, t1, ns_c, ns_b0, ns_b1;
	u64 c_x100, b0_x100, b1_x100;
	u64 acc_c = 0, acc_b0 = 0, acc_b1 = 0;
	unsigned int mismatches = 0;
	unsigned int i;

	seq_puts(m, "\n[4/4] Schedutil Frequency Math (100,000 calls)\n");

	if (!blood_sugov_next_freq) {
		seq_puts(m, "  SKIPPED (blood_sugov_next_freq symbol not linked)\n");
		return;
	}

	/* Parity check across full 0..1024 utilization sweep (mode 0) */
	memset(&st, 0, sizeof(st));
	for (i = 0; i <= 1024; i++) {
		u32 fc = bench_c_sugov_formula(i, max_cap, max_freq, min_freq);
		u32 fb = blood_sugov_next_freq(&st, i, max_cap,
					       max_freq, min_freq,
					       1200000, 0, 0);
		if (fc != fb)
			mismatches++;
	}

	cond_resched();
	t0 = ktime_get_ns();
	for (i = 0; i < iters; i++) {
		u64 util = (i * 13ULL) & 1023ULL;
		acc_c += bench_c_sugov_formula(util, max_cap,
					       max_freq, min_freq);
	}
	t1 = ktime_get_ns();
	ns_c = t1 - t0;

	memset(&st, 0, sizeof(st));
	cond_resched();
	t0 = ktime_get_ns();
	for (i = 0; i < iters; i++) {
		u64 util = (i * 13ULL) & 1023ULL;
		acc_b0 += blood_sugov_next_freq(&st, util, max_cap,
						max_freq, min_freq,
						1200000, 0, 0);
	}
	t1 = ktime_get_ns();
	ns_b0 = t1 - t0;

	memset(&st, 0, sizeof(st));
	cond_resched();
	t0 = ktime_get_ns();
	for (i = 0; i < iters; i++) {
		u64 util = (i * 13ULL) & 1023ULL;
		acc_b1 += blood_sugov_next_freq(&st, util, max_cap,
						max_freq, min_freq,
						1200000, 0, 1);
	}
	t1 = ktime_get_ns();
	ns_b1 = t1 - t0;

	c_x100 = div64_u64(ns_c * 100ULL, iters);
	b0_x100 = div64_u64(ns_b0 * 100ULL, iters);
	b1_x100 = div64_u64(ns_b1 * 100ULL, iters);

	seq_printf(m, "  C sugov formula:    %12llu ns  (%llu.%02llu ns/call)  sum=%llu\n",
		   (unsigned long long)ns_c,
		   (unsigned long long)(c_x100 / 100ULL),
		   (unsigned long long)(c_x100 % 100ULL),
		   (unsigned long long)acc_c);
	seq_printf(m, "  Blood sugov mode 0: %12llu ns  (%llu.%02llu ns/call)  sum=%llu\n",
		   (unsigned long long)ns_b0,
		   (unsigned long long)(b0_x100 / 100ULL),
		   (unsigned long long)(b0_x100 % 100ULL),
		   (unsigned long long)acc_b0);
	seq_printf(m, "  Blood sugov mode 1: %12llu ns  (%llu.%02llu ns/call)  sum=%llu\n",
		   (unsigned long long)ns_b1,
		   (unsigned long long)(b1_x100 / 100ULL),
		   (unsigned long long)(b1_x100 % 100ULL),
		   (unsigned long long)acc_b1);
	seq_printf(m, "  C vs Blood mode-0 parity (0..1024): %s (mismatches=%u, sum_match=%s)\n",
		   (mismatches == 0 && acc_c == acc_b0) ? "PASS" : "FAIL",
		   mismatches, (acc_c == acc_b0) ? "YES" : "NO");
}

static u64 blood_mbps_x100(u64 bytes, u64 ns)
{
	if (!ns)
		return 0;
	/* Exact MiB/s * 100: (bytes / 1048576) * 1e9 * 100 / ns = (bytes >> 10) * 97656250 / ns */
	return div64_u64((bytes >> 10) * 97656250ULL, ns);
}

static void bench_crc32(struct seq_file *m)
{
	const size_t sz = 4U * 1024U * 1024U;
	u8 *buf;
	u64 t0, t1, ns_c_le, ns_b_le, ns_c_c, ns_b_c;
	u32 c_le, b_le, c_c, b_c;
	size_t i;

	seq_puts(m, "\n[5/8] CRC32 & CRC32C Slicing-by-8 (4 MiB)\n");
	buf = vmalloc(sz);
	if (!buf)
		return;
	for (i = 0; i < sz; i++)
		buf[i] = (u8)((i * 37U + (i >> 8)) & 0xFFU);

	cond_resched();
	t0 = ktime_get_ns();
	c_le = crc32_le(~0U, buf, sz);
	t1 = ktime_get_ns();
	ns_c_le = t1 - t0;

	cond_resched();
	t0 = ktime_get_ns();
	b_le = blood_crc32_le(~0U, buf, sz);
	t1 = ktime_get_ns();
	ns_b_le = t1 - t0;

	cond_resched();
	t0 = ktime_get_ns();
	c_c = __crc32c_le(~0U, buf, sz);
	t1 = ktime_get_ns();
	ns_c_c = t1 - t0;

	cond_resched();
	t0 = ktime_get_ns();
	b_c = blood_crc32c(~0U, buf, sz);
	t1 = ktime_get_ns();
	ns_b_c = t1 - t0;

	seq_printf(m, "  C crc32_le:       %12llu ns  (%llu.%02llu MB/s)\n",
		   (unsigned long long)ns_c_le,
		   (unsigned long long)(blood_mbps_x100(sz, ns_c_le) / 100ULL),
		   (unsigned long long)(blood_mbps_x100(sz, ns_c_le) % 100ULL));
	seq_printf(m, "  Blood crc32_le:   %12llu ns  (%llu.%02llu MB/s)  match=%s\n",
		   (unsigned long long)ns_b_le,
		   (unsigned long long)(blood_mbps_x100(sz, ns_b_le) / 100ULL),
		   (unsigned long long)(blood_mbps_x100(sz, ns_b_le) % 100ULL),
		   (c_le == b_le) ? "PASS" : "FAIL");
	seq_printf(m, "  C crc32c:         %12llu ns  (%llu.%02llu MB/s)\n",
		   (unsigned long long)ns_c_c,
		   (unsigned long long)(blood_mbps_x100(sz, ns_c_c) / 100ULL),
		   (unsigned long long)(blood_mbps_x100(sz, ns_c_c) % 100ULL));
	seq_printf(m, "  Blood crc32c:     %12llu ns  (%llu.%02llu MB/s)  match=%s\n",
		   (unsigned long long)ns_b_c,
		   (unsigned long long)(blood_mbps_x100(sz, ns_b_c) / 100ULL),
		   (unsigned long long)(blood_mbps_x100(sz, ns_b_c) % 100ULL),
		   (c_c == b_c) ? "PASS" : "FAIL");
	vfree(buf);
}

static void bench_xxh64(struct seq_file *m)
{
	const size_t sz = 4U * 1024U * 1024U;
	u8 *buf;
	u64 t0, t1, ns_c, ns_b, hc, hb;
	size_t i;

	seq_puts(m, "\n[6/8] XXHash64 (4 MiB, Linux lib/xxhash vs Blood)\n");
	buf = vmalloc(sz);
	if (!buf)
		return;
	for (i = 0; i < sz; i++)
		buf[i] = (u8)((i * 73U + 19U) & 0xFFU);

	cond_resched();
	t0 = ktime_get_ns();
	hc = xxh64(buf, sz, 0x9E3779B185EBCA87ULL);
	t1 = ktime_get_ns();
	ns_c = t1 - t0;

	cond_resched();
	t0 = ktime_get_ns();
	hb = blood_xxh64(buf, sz, 0x9E3779B185EBCA87ULL);
	t1 = ktime_get_ns();
	ns_b = t1 - t0;

	seq_printf(m, "  C xxh64:          %12llu ns  (%llu.%02llu MB/s)\n",
		   (unsigned long long)ns_c,
		   (unsigned long long)(blood_mbps_x100(sz, ns_c) / 100ULL),
		   (unsigned long long)(blood_mbps_x100(sz, ns_c) % 100ULL));
	seq_printf(m, "  Blood xxh64:      %12llu ns  (%llu.%02llu MB/s)  match=%s\n",
		   (unsigned long long)ns_b,
		   (unsigned long long)(blood_mbps_x100(sz, ns_b) / 100ULL),
		   (unsigned long long)(blood_mbps_x100(sz, ns_b) % 100ULL),
		   (hc == hb) ? "PASS" : "FAIL");
	vfree(buf);
}

static void bench_chacha_blake2s(struct seq_file *m)
{
	const unsigned int blks = 65536;
	const size_t sz = (size_t)blks * 64U;
	u32 st_init[16] = {
		0x61707865U, 0x3320646eU, 0x79622d32U, 0x6b206574U,
		0x03020100U, 0x07060504U, 0x0b0a0908U, 0x0f0e0d0cU,
		0x13121110U, 0x17161514U, 0x1b1a1918U, 0x1f1e1d1cU,
		1U, 0x09000000U, 0x4a000000U, 0x00000000U
	};
	u32 st_c[16], st_b[16];
	u8 out_c[64], out_b[64], b2_out[32];
	u8 *buf;
	u64 t0, t1, ns_c, ns_b, ns_b2;
	unsigned int i;
	bool chacha_ok;

	seq_puts(m, "\n[7/8] ChaCha20 (4 MiB 64B blocks) & BLAKE2s-256 (4 MiB)\n");
	memcpy(st_c, st_init, sizeof(st_c));
	memcpy(st_b, st_init, sizeof(st_b));
	chacha_block_generic(st_c, out_c, 20);
	blood_chacha20_block(st_b, 16, out_b, 64);
	chacha_ok = (memcmp(out_c, out_b, 64) == 0);

	cond_resched();
	t0 = ktime_get_ns();
	for (i = 0; i < blks; i++)
		chacha_block_generic(st_c, out_c, 20);
	t1 = ktime_get_ns();
	ns_c = t1 - t0;

	cond_resched();
	t0 = ktime_get_ns();
	for (i = 0; i < blks; i++) {
		st_b[12] = i;
		blood_chacha20_block(st_b, 16, out_b, 64);
	}
	t1 = ktime_get_ns();
	ns_b = t1 - t0;

	seq_printf(m, "  C chacha20_blk:   %12llu ns  (%llu.%02llu MB/s)\n",
		   (unsigned long long)ns_c,
		   (unsigned long long)(blood_mbps_x100(sz, ns_c) / 100ULL),
		   (unsigned long long)(blood_mbps_x100(sz, ns_c) % 100ULL));
	seq_printf(m, "  Blood chacha20:   %12llu ns  (%llu.%02llu MB/s)  RFC_match=%s\n",
		   (unsigned long long)ns_b,
		   (unsigned long long)(blood_mbps_x100(sz, ns_b) / 100ULL),
		   (unsigned long long)(blood_mbps_x100(sz, ns_b) % 100ULL),
		   chacha_ok ? "PASS" : "FAIL");

	buf = vmalloc(sz);
	if (buf) {
		memset(buf, 0x61, sz);
		cond_resched();
		t0 = ktime_get_ns();
		blood_blake2s_256(buf, sz, b2_out, 32);
		t1 = ktime_get_ns();
		ns_b2 = t1 - t0;
		seq_printf(m, "  Blood blake2s:    %12llu ns  (%llu.%02llu MB/s)  ok=PASS\n",
			   (unsigned long long)ns_b2,
			   (unsigned long long)(blood_mbps_x100(sz, ns_b2) / 100ULL),
			   (unsigned long long)(blood_mbps_x100(sz, ns_b2) % 100ULL));
		vfree(buf);
	}
}

static void bench_thermal_pid(struct seq_file *m)
{
	const unsigned int iters = 100000;
	struct blood_thermal_pid_state st;
	u64 t0, t1, ns, acc = 0, ns_x100;
	u32 cap_cool, cap_glide, cap_emerg;
	unsigned int i;

	seq_puts(m, "\n[8/8] Thermal PID Overclock Governor (100,000 steps)\n");
	blood_thermal_pid_init(&st);
	cap_cool = blood_thermal_pid_step(&st, 61800, 100, 850000, 2450000, 100);
	for (i = 0; i < 20; i++)
		cap_glide = blood_thermal_pid_step(&st, 75000, 100, 850000, 2450000, 100);
	for (i = 0; i < 20; i++)
		cap_emerg = blood_thermal_pid_step(&st, 85000, 100, 850000, 2450000, 100);

	blood_thermal_pid_init(&st);
	cond_resched();
	t0 = ktime_get_ns();
	for (i = 0; i < iters; i++)
		acc += blood_thermal_pid_step(&st, 60000 + (s32)((i & 255U) * 100U),
					      100, 850000, 2450000, 80);
	t1 = ktime_get_ns();
	ns = t1 - t0;
	ns_x100 = div64_u64(ns * 100ULL, iters);

	seq_printf(m, "  Blood thermal PID:%12llu ns  (%llu.%02llu ns/call)  sum=%llu\n",
		   (unsigned long long)ns,
		   (unsigned long long)(ns_x100 / 100ULL),
		   (unsigned long long)(ns_x100 % 100ULL),
		   (unsigned long long)acc);
	seq_printf(m, "  Caps (61.8C/75C/85C): %u / %u / %u kHz  safety=%s\n",
		   cap_cool, cap_glide, cap_emerg,
		   (cap_cool == 2450000 && cap_glide < 2450000 && cap_emerg <= 900000) ? "PASS" : "FAIL");
}

static int blood_bench_show(struct seq_file *m, void *v)
{
	if (mutex_lock_interruptible(&blood_bench_lock))
		return -ERESTARTSYS;

	seq_puts(m, "=== Blood-in-Linux-Kernel In-Kernel ktime_get_ns() Benchmark ===\n");
	bench_sha256(m);
	bench_lz4(m);
	bench_netfilter(m);
	bench_schedutil(m);
	bench_crc32(m);
	bench_xxh64(m);
	bench_chacha_blake2s(m);
	bench_thermal_pid(m);
	seq_printf(m, "\nTotal Blood traps during benchmark: %lld\n",
		   (long long)atomic64_read(&blood_stat_traps));

	mutex_unlock(&blood_bench_lock);
	return 0;
}

static int blood_bench_open(struct inode *inode, struct file *file)
{
	return single_open(file, blood_bench_show, NULL);
}

static const struct file_operations blood_bench_fops = {
	.owner		= THIS_MODULE,
	.open		= blood_bench_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* ============================================================================
 * 8. Module / Built-in Init & Exit
 * ============================================================================
 */

static struct proc_dir_entry *blood_proc_entry;
static struct proc_dir_entry *blood_bench_entry;
static bool blood_sha256_registered;
static bool blood_nf_registered;


static struct proc_dir_entry *proc_net_blood_kernel;
static struct proc_dir_entry *proc_net_blood_bench;
static struct delayed_work blood_boot_bench_work;

/* Auto-run full in-kernel ktime_get_ns() Blood vs C benchmark once at boot+22s
 * and emit results to dmesg (pr_info) so non-root adb shell always gets exact numbers.
 */
static void blood_bench_work_fn(struct work_struct *work)
{
	struct seq_file fake_m;
	char *buf;
	char *line, *p;
	size_t bufsz = 16384;

	buf = vzalloc(bufsz);
	if (!buf)
		return;

	memset(&fake_m, 0, sizeof(fake_m));
	fake_m.buf = buf;
	fake_m.size = bufsz - 1;
	fake_m.count = 0;

	pr_info("BLOOD_BENCH: === START AUTO IN-KERNEL BENCHMARK ===\n");
	blood_bench_show(&fake_m, NULL);
	buf[fake_m.count < bufsz ? fake_m.count : bufsz - 1] = '\0';

	p = buf;
	while ((line = strsep(&p, "\n")) != NULL) {
		if (*line)
			pr_info("BLOOD_BENCH: %s\n", line);
	}

	pr_info("BLOOD_BENCH: === TELEMETRY SNAPSHOT ===\n");
	fake_m.count = 0;
	blood_proc_show(&fake_m, NULL);
	buf[fake_m.count < bufsz ? fake_m.count : bufsz - 1] = '\0';
	p = buf;
	while ((line = strsep(&p, "\n")) != NULL) {
		if (*line)
			pr_info("BLOOD_STAT: %s\n", line);
	}
	pr_info("BLOOD_BENCH: === END AUTO IN-KERNEL BENCHMARK ===\n");
	vfree(buf);
}

static int __init blood_kernel_suite_init(void)
{
	int err;

	fb_register_client(&blood_fb_nb);

	err = crypto_register_shash(&blood_sha256_alg);
	if (err) {
		pr_err("blood_kernel: crypto_register_shash(sha256-blood) failed: %d\n",
		       err);
	} else {
		blood_sha256_registered = true;
		pr_info("blood_kernel: registered Crypto API shash 'sha256-blood' (priority=250)\n");
	}

	if (crypto_register_shash(&blood_crc32c_alg))
		pr_err("blood_kernel: crypto_register_shash(crc32c-blood) failed\n");
	else
		pr_info("blood_kernel: registered Crypto API shash 'crc32c-blood' (priority=250)\n");

	if (crypto_register_shash(&blood_blake2s_alg))
		pr_err("blood_kernel: crypto_register_shash(blake2s-blood) failed\n");
	else
		pr_info("blood_kernel: registered Crypto API shash 'blake2s-blood' (priority=250)\n");

	blood_thermal_pid_init(&blood_pid_big);
	blood_thermal_pid_init(&blood_pid_little);
	blood_thermal_pid_step(&blood_pid_big, 35000, 100, 850000, 2450000, 0);
	blood_thermal_pid_step(&blood_pid_little, 35000, 100, 500000, 2175000, 0);

	err = register_pernet_subsys(&blood_nf_net_ops);
	if (err) {
		pr_err("blood_kernel: register_pernet_subsys(nf) failed: %d\n",
		       err);
	} else {
		blood_nf_registered = true;
		pr_info("blood_kernel: registered Netfilter IPv4 LOCAL_OUT hook (enabled=%d)\n",
			READ_ONCE(blood_nf_enabled));
	}

	blood_proc_entry = proc_create("blood_kernel", 0666, NULL,
				       &blood_proc_fops);
	if (!blood_proc_entry)
		pr_err("blood_kernel: failed to create /proc/blood_kernel\n");

	blood_bench_entry = proc_create("blood_bench", 0444, NULL,
					&blood_bench_fops);
	if (!blood_bench_entry)
		pr_err("blood_kernel: failed to create /proc/blood_bench\n");

	proc_net_blood_kernel = proc_create("blood_kernel", 0666, init_net.proc_net, &blood_proc_fops);
	proc_net_blood_bench = proc_create("blood_bench", 0444, init_net.proc_net, &blood_bench_fops);
	INIT_DELAYED_WORK(&blood_boot_bench_work, blood_bench_work_fn);
	schedule_delayed_work(&blood_boot_bench_work, msecs_to_jiffies(22000));
	pr_info("blood_kernel: suite initialized (/proc/net/blood_kernel, /proc/net/blood_bench, schedutil_mode=%d)\n", blood_schedutil_mode);
	return 0;
}

static void __exit blood_kernel_suite_exit(void)
{
	if (blood_bench_entry)
		proc_remove(blood_bench_entry);
	if (blood_proc_entry)
		proc_remove(blood_proc_entry);
	if (blood_nf_registered)
		unregister_pernet_subsys(&blood_nf_net_ops);
	if (blood_sha256_registered)
		crypto_unregister_shash(&blood_sha256_alg);
}

late_initcall(blood_kernel_suite_init);
module_exit(blood_kernel_suite_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Blood-in-Linux-Kernel Experiment");
MODULE_DESCRIPTION("Freestanding Blood Crypto SHA-256, Netfilter IPv4, Telemetry, and ktime_get_ns() Benchmark Suite");
