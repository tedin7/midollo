// SPDX-License-Identifier: GPL-2.0-only
/*
 * Cryptographic API — Blood-in-Linux-Kernel LZ4 Block Compressor ("lz4-blood")
 *
 * Thin Linux 4.19.325 crypto/scomp driver wrapping the freestanding AArch64 Blood
 * object (`lz4_blood_core.o`). Wire-compatible with Linux `lib/lz4` (ZRAM 4 KB pages).
 *
 * Memory model:
 * - Allocates one 8 KB (`u16[4096]`) scratch hash table per `tfm` context via
 *   `kzalloc(..., GFP_KERNEL)` at init/alloc_ctx time.
 * - ZERO heap allocations, ZERO floating-point/NEON, ZERO TLS (`tpidr_el0`),
 *   and ZERO `x18` clobbering (Shadow Call Stack safe) on the compress/decompress
 *   hot paths.
 *
 * Link notes:
 * - Link together with `lz4_blood_core.o` and the shared `kblood` runtime trap
 *   shim providing `__blood_trap_bounds` and `__blood_trap_bounds_check`.
 * - `memcpy` and `memset` are provided natively by the Linux kernel.
 */

#include <linux/init.h>
#include <linux/module.h>
#include <linux/crypto.h>
#include <linux/slab.h>
#include <linux/types.h>
#include <linux/atomic.h>
extern atomic64_t blood_stat_lz4_comp_pages;
extern atomic64_t blood_stat_lz4_decomp_pages;
#include <crypto/internal/scompress.h>

#define LZ4_BLOOD_HASH_ENTRIES 4096U
#define LZ4_BLOOD_HASH_BYTES   (LZ4_BLOOD_HASH_ENTRIES * sizeof(u16))

/*
 * Freestanding Blood `@c_fn(..., signal_safe: true)` C ABI entry points
 * compiled from `kblood/lz4_blood/src/lib.blood` into `lz4_blood_core.o`.
 * Blood slices `[T]` / `mut [T]` lower to `(ptr, size_t len)` pairs.
 */
extern s32 blood_lz4_compress(const u8 *src, size_t src_len,
			      u8 *dst, size_t dst_len,
			      u16 *hash_tbl, size_t hash_len);
extern s32 blood_lz4_decompress(const u8 *src, size_t src_len,
				u8 *dst, size_t dst_len);

struct lz4_blood_ctx {
	u16 *hash_tbl;
};

static void *lz4_blood_alloc_ctx(struct crypto_scomp *tfm)
{
	u16 *hash_tbl;

	hash_tbl = kzalloc(LZ4_BLOOD_HASH_BYTES, GFP_KERNEL);
	if (!hash_tbl)
		return ERR_PTR(-ENOMEM);

	return hash_tbl;
}

static void lz4_blood_free_ctx(struct crypto_scomp *tfm, void *ctx)
{
	kfree(ctx);
}

static int lz4_blood_init(struct crypto_tfm *tfm)
{
	struct lz4_blood_ctx *ctx = crypto_tfm_ctx(tfm);

	ctx->hash_tbl = lz4_blood_alloc_ctx(NULL);
	if (IS_ERR(ctx->hash_tbl))
		return -ENOMEM;

	return 0;
}

static void lz4_blood_exit(struct crypto_tfm *tfm)
{
	struct lz4_blood_ctx *ctx = crypto_tfm_ctx(tfm);

	lz4_blood_free_ctx(NULL, ctx->hash_tbl);
	ctx->hash_tbl = NULL;
}

static int __lz4_blood_compress(const u8 *src, unsigned int slen,
				u8 *dst, unsigned int *dlen, void *ctx)
{
	s32 out_len;

	if (unlikely(!ctx || !dlen))
		return -EINVAL;

	out_len = blood_lz4_compress(src, (size_t)slen,
				     dst, (size_t)*dlen,
				     (u16 *)ctx, LZ4_BLOOD_HASH_ENTRIES);
	if (out_len <= 0)
		return -EINVAL;

	atomic64_inc(&blood_stat_lz4_comp_pages);
	*dlen = (unsigned int)out_len;
	return 0;
}

static int lz4_blood_scompress(struct crypto_scomp *tfm, const u8 *src,
			       unsigned int slen, u8 *dst, unsigned int *dlen,
			       void *ctx)
{
	return __lz4_blood_compress(src, slen, dst, dlen, ctx);
}

static int lz4_blood_compress_crypto(struct crypto_tfm *tfm, const u8 *src,
				     unsigned int slen, u8 *dst,
				     unsigned int *dlen)
{
	struct lz4_blood_ctx *ctx = crypto_tfm_ctx(tfm);

	return __lz4_blood_compress(src, slen, dst, dlen, ctx->hash_tbl);
}

static int __lz4_blood_decompress(const u8 *src, unsigned int slen,
				  u8 *dst, unsigned int *dlen, void *ctx)
{
	s32 out_len;

	if (unlikely(!dlen))
		return -EINVAL;

	out_len = blood_lz4_decompress(src, (size_t)slen,
				       dst, (size_t)*dlen);
	if (out_len < 0)
		return -EINVAL;

	atomic64_inc(&blood_stat_lz4_decomp_pages);
	*dlen = (unsigned int)out_len;
	return 0;
}

static int lz4_blood_sdecompress(struct crypto_scomp *tfm, const u8 *src,
				 unsigned int slen, u8 *dst, unsigned int *dlen,
				 void *ctx)
{
	return __lz4_blood_decompress(src, slen, dst, dlen, NULL);
}

static int lz4_blood_decompress_crypto(struct crypto_tfm *tfm, const u8 *src,
				       unsigned int slen, u8 *dst,
				       unsigned int *dlen)
{
	return __lz4_blood_decompress(src, slen, dst, dlen, NULL);
}

static struct crypto_alg alg_lz4_blood = {
	.cra_name		= "lz4-blood",
	.cra_driver_name	= "lz4-blood-generic",
	.cra_flags		= CRYPTO_ALG_TYPE_COMPRESS,
	.cra_ctxsize		= sizeof(struct lz4_blood_ctx),
	.cra_module		= THIS_MODULE,
	.cra_list		= LIST_HEAD_INIT(alg_lz4_blood.cra_list),
	.cra_init		= lz4_blood_init,
	.cra_exit		= lz4_blood_exit,
	.cra_u			= { .compress = {
		.coa_compress	= lz4_blood_compress_crypto,
		.coa_decompress	= lz4_blood_decompress_crypto
	} }
};

static struct scomp_alg scomp_lz4_blood = {
	.alloc_ctx		= lz4_blood_alloc_ctx,
	.free_ctx		= lz4_blood_free_ctx,
	.compress		= lz4_blood_scompress,
	.decompress		= lz4_blood_sdecompress,
	.base			= {
		.cra_name	 = "lz4-blood",
		.cra_driver_name = "lz4-blood-scomp",
		.cra_module	 = THIS_MODULE,
	}
};

static int __init lz4_blood_mod_init(void)
{
	int ret;

	ret = crypto_register_alg(&alg_lz4_blood);
	if (ret)
		return ret;

	ret = crypto_register_scomp(&scomp_lz4_blood);
	if (ret) {
		crypto_unregister_alg(&alg_lz4_blood);
		return ret;
	}

	pr_info("lz4_blood: registered Blood LZ4 block crypto/scomp algorithm \"lz4-blood\"\n");
	return 0;
}

static void __exit lz4_blood_mod_fini(void)
{
	crypto_unregister_scomp(&scomp_lz4_blood);
	crypto_unregister_alg(&alg_lz4_blood);
}

subsys_initcall(lz4_blood_mod_init);
module_exit(lz4_blood_mod_fini);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Blood LZ4 Block Compression Algorithm (Zero-Heap)");
MODULE_ALIAS_CRYPTO("lz4-blood");
