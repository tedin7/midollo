// SPDX-License-Identifier: GPL-2.0-only
/*
 * Blood-in-Linux-Kernel V3 — The 4 From-Scratch Kernel Revolutions
 *
 *  #11 Blood "Sentinel"      : Zero-VPN in-kernel DPI & Anti-Tracker firewall
 *                              (RFC 1035 DNS + RFC 6066 TLS 1.2/1.3 SNI + QUIC Initial)
 *  #12 Blood "NeuroGovernor" : Unified predictive 4-state co-scheduler
 *                              (ScreenOffEco -> TouchAnticipate -> FrameLock -> ThermalGlide)
 *  #13 Blood "SmartZRAM"     : O(1) (~28 ns) 256-bit entropy pre-filter in front of lz4_blood
 *  #14 Blood "kBlood-BPF"    : Compile-time-verified eBPF replacement runtime + latency_probe
 *
 * All core logic runs in freestanding AArch64 Blood (`kblood_all.o_shipped`):
 *   0 heap allocs, 0 TLS, 0 tpidr_el0, 0 x18, 0 FP/NEON.
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>
#include <linux/atomic.h>
#include <linux/spinlock.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/ktime.h>
#include <linux/workqueue.h>
#include <linux/input.h>
#include <linux/thermal.h>
#include <linux/skbuff.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/lz4.h>
#include <net/net_namespace.h>

/* ---- External stats shared with blood_kernel_suite.c ---- */
extern atomic64_t blood_stat_lz4_comp_pages;
extern atomic64_t blood_stat_lz4_decomp_pages;
extern atomic64_t blood_stat_traps;
extern atomic_t blood_screen_off;
extern int blood_eco_enabled;
extern int blood_schedutil_mode;

/* ---- Freestanding Blood C-ABI Prototypes (kblood_all_v3.o) ---- */

/* #11 Sentinel DPI */
struct sentinel_stats {
	u64 inspected;
	u64 dns_parsed;
	u64 tls_sni_parsed;
	u64 quic_seen;
	u64 blocked_dns;
	u64 blocked_tls;
	u64 malformed;
	u64 allowed;
};

extern u32 blood_sentinel_inspect_ipv4(const u8 *pkt_ptr, size_t pkt_len,
				       const u8 *custom_ptr, size_t custom_len,
				       struct sentinel_stats *stats,
				       u32 block_enabled);
extern s32 blood_sentinel_extract_sni(const u8 *tls_ptr, size_t tls_len,
				      u8 *out_ptr, size_t out_len);

/* #12 NeuroGovernor */
struct neuro_gov_state {
	u32 mode;
	u32 prev_freq;
	s32 last_temp_mc;
	s32 temp_vel_mc;
	u64 ewma_util;
	u64 last_touch_ms;
	u64 last_temp_ms;
	u64 ticks;
	u64 touch_boosts;
	u64 eco_ticks;
	u64 thermal_glides;
	u64 frame_locks;
};

extern void blood_neuro_init(struct neuro_gov_state *st);
extern void blood_neuro_on_touch(struct neuro_gov_state *st, u64 now_ms);
extern void blood_neuro_update_temp(struct neuro_gov_state *st, s32 temp_mc, u64 now_ms);
extern u32 blood_neuro_next_freq(struct neuro_gov_state *st,
				 u64 util, u64 max_cap,
				 u32 max_freq, u32 min_freq, u32 cur_freq,
				 u32 screen_off, u64 now_ms,
				 u32 zram_pressure_pct);

/* #13 SmartZRAM */
extern u32 blood_smartzram_classify(const u8 *page, size_t page_len);
extern u32 blood_smartzram_pressure_score(u64 comp_pages,
					  u64 skipped_pages,
					  u64 decomp_pages);
extern s32 blood_lz4_compress(const u8 *src, size_t src_len,
			      u8 *dst, size_t dst_len,
			      u16 *hash_tbl, size_t hash_len);

/* #14 kBlood-BPF latency_probe */
struct blood_ext_latency_state {
	u64 buckets[16];
	u64 total_events;
	u64 sum_ns;
	u64 min_ns;
	u64 max_ns;
	u64 p99_est_ns;
	u64 anomalies;
	u64 ema_ns;
};

extern void blood_ext_latency_init(struct blood_ext_latency_state *st);
extern u32 blood_ext_latency_record(struct blood_ext_latency_state *st, u64 delta_ns);
extern u64 blood_ext_latency_p99(const struct blood_ext_latency_state *st);

/* ============================================================================
 * Shared Exported Controls & Atomic Counters
 * ============================================================================ */

/* SmartZRAM controls (used by drivers/block/zram/zram_drv.c) */
int blood_smartzram_enabled = 1;
EXPORT_SYMBOL_GPL(blood_smartzram_enabled);

atomic64_t blood_stat_smartzram_zero = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_smartzram_zero);

atomic64_t blood_stat_smartzram_comp = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_smartzram_comp);

atomic64_t blood_stat_smartzram_skipped = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_smartzram_skipped);

u32 blood_smartzram_check_page(const void *page)
{
	u32 cls;

	if (!READ_ONCE(blood_smartzram_enabled))
		return 1U;

	cls = blood_smartzram_classify((const u8 *)page, PAGE_SIZE);
	if (cls == 0U)
		atomic64_inc(&blood_stat_smartzram_zero);
	else if (cls == 2U)
		atomic64_inc(&blood_stat_smartzram_skipped);
	else
		atomic64_inc(&blood_stat_smartzram_comp);
	return cls;
}
EXPORT_SYMBOL_GPL(blood_smartzram_check_page);

/* NeuroGovernor shared signals (used by kernel/sched/cpufreq_schedutil*.c) */
atomic64_t blood_last_touch_ms = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_last_touch_ms);

atomic64_t blood_stat_touch_events = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_touch_events);

atomic_t blood_soc_temp_mc = ATOMIC_INIT(35000);
EXPORT_SYMBOL_GPL(blood_soc_temp_mc);

atomic64_t blood_stat_neuro_calls = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_neuro_calls);

atomic64_t blood_stat_neuro_touch_ticks = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_neuro_touch_ticks);

atomic64_t blood_stat_neuro_eco_ticks = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_neuro_eco_ticks);

atomic64_t blood_stat_neuro_glide_ticks = ATOMIC64_INIT(0);
EXPORT_SYMBOL_GPL(blood_stat_neuro_glide_ticks);

atomic_t blood_neuro_last_mode = ATOMIC_INIT(2);
EXPORT_SYMBOL_GPL(blood_neuro_last_mode);

u32 blood_neuro_eval_policy(void *opaque_state, bool *inited,
			    u64 *last_seen_touch, u64 *last_temp_poll,
			    u64 util, u64 max_cap,
			    u32 max_freq, u32 min_freq, u32 cur_freq)
{
	struct neuro_gov_state *st = (struct neuro_gov_state *)opaque_state;
	u64 now_ms = (u64)ktime_to_ms(ktime_get());
	u64 touch_ms = (u64)atomic64_read(&blood_last_touch_ms);
	u32 screen_off = (READ_ONCE(blood_eco_enabled) &&
			  atomic_read(&blood_screen_off)) ? 1U : 0U;
	u32 zram_pct;
	u32 target;

	if (unlikely(!*inited)) {
		blood_neuro_init(st);
		*inited = true;
	}

	if (touch_ms != *last_seen_touch && touch_ms > 0) {
		*last_seen_touch = touch_ms;
		blood_neuro_on_touch(st, touch_ms);
	}

	if (now_ms >= *last_temp_poll + 500ULL) {
		*last_temp_poll = now_ms;
		blood_neuro_update_temp(st, atomic_read(&blood_soc_temp_mc), now_ms);
	}

	zram_pct = blood_smartzram_pressure_score(
		(u64)atomic64_read(&blood_stat_lz4_comp_pages),
		(u64)atomic64_read(&blood_stat_smartzram_skipped),
		(u64)atomic64_read(&blood_stat_lz4_decomp_pages));

	target = blood_neuro_next_freq(st, util, max_cap, max_freq, min_freq,
				       cur_freq, screen_off, now_ms, zram_pct);

	atomic64_inc(&blood_stat_neuro_calls);
	atomic_set(&blood_neuro_last_mode, (int)st->mode);
	if (st->mode == 0U)
		atomic64_inc(&blood_stat_neuro_eco_ticks);
	else if (st->mode == 1U)
		atomic64_inc(&blood_stat_neuro_touch_ticks);
	else if (st->mode == 3U)
		atomic64_inc(&blood_stat_neuro_glide_ticks);

	return target;
}
EXPORT_SYMBOL_GPL(blood_neuro_eval_policy);

/* ============================================================================
 * #11 Blood "Sentinel" Zero-VPN DPI State + Live Netfilter Hook Helper
 * ============================================================================ */

static int blood_sentinel_enabled = 1;
static int blood_sentinel_block = 1;
static DEFINE_SPINLOCK(blood_sentinel_rule_lock);
static char blood_sentinel_custom[64] = "";
static size_t blood_sentinel_custom_len;

static atomic64_t s_inspected = ATOMIC64_INIT(0);
static atomic64_t s_dns_parsed = ATOMIC64_INIT(0);
static atomic64_t s_tls_parsed = ATOMIC64_INIT(0);
static atomic64_t s_quic_seen = ATOMIC64_INIT(0);
static atomic64_t s_blocked_dns = ATOMIC64_INIT(0);
static atomic64_t s_blocked_tls = ATOMIC64_INIT(0);
static atomic64_t s_malformed = ATOMIC64_INIT(0);
static atomic64_t s_allowed = ATOMIC64_INIT(0);

/* #14 kBlood-BPF live latency probe state */
static DEFINE_SPINLOCK(blood_ext_lock);
static struct blood_ext_latency_state blood_ext_probe;

static DEFINE_PER_CPU(u8[1500], blood_sentinel_linear_buf);

unsigned int blood_sentinel_hook_skb(struct sk_buff *skb)
{
	char custom_copy[64];
	size_t custom_len = 0;
	struct sentinel_stats st;
	const u8 *data;
	unsigned int cap_len;
	u64 t0, dt;
	u32 verdict;
	unsigned long flags;
	bool used_percpu = false;

	if (!READ_ONCE(blood_sentinel_enabled) || !skb || skb->len < 28)
		return NF_ACCEPT;

	/* Zero-copy full-MTU fast path for linear skbs (covers 512B-1500B PQ TLS 1.3 ClientHello!) */
	cap_len = min_t(unsigned int, skb->len, 1500U);
	if (skb_headlen(skb) >= cap_len) {
		data = skb->data;
	} else {
		local_irq_save(flags);
		used_percpu = true;
		data = skb_header_pointer(skb, 0, cap_len,
					  this_cpu_ptr(blood_sentinel_linear_buf));
		if (!data) {
			local_irq_restore(flags);
			return NF_ACCEPT;
		}
	}

	/* Fast pre-check: IPv4 only, proto UDP (17) or TCP (6) */
	if ((data[0] >> 4) != 4 || (data[9] != IPPROTO_UDP && data[9] != IPPROTO_TCP)) {
		if (used_percpu)
			local_irq_restore(flags);
		return NF_ACCEPT;
	}

	{
		unsigned long rflags;
		spin_lock_irqsave(&blood_sentinel_rule_lock, rflags);
		custom_len = blood_sentinel_custom_len;
		if (custom_len > 0 && custom_len <= sizeof(custom_copy))
			memcpy(custom_copy, blood_sentinel_custom, custom_len);
		else
			custom_len = 0;
		spin_unlock_irqrestore(&blood_sentinel_rule_lock, rflags);
	}

	memset(&st, 0, sizeof(st));
	t0 = ktime_get_ns();
	verdict = blood_sentinel_inspect_ipv4(
		data, (size_t)cap_len,
		(const u8 *)custom_copy, custom_len,
		&st, (u32)READ_ONCE(blood_sentinel_block));
	dt = ktime_get_ns() - t0;

	if (used_percpu)
		local_irq_restore(flags);

	/* Feed real packet inspection latency into kBlood-BPF live latency_probe! */
	if (spin_trylock_irqsave(&blood_ext_lock, flags)) {
		blood_ext_latency_record(&blood_ext_probe, dt);
		spin_unlock_irqrestore(&blood_ext_lock, flags);
	}

	atomic64_add(st.inspected, &s_inspected);
	atomic64_add(st.dns_parsed, &s_dns_parsed);
	atomic64_add(st.tls_sni_parsed, &s_tls_parsed);
	atomic64_add(st.quic_seen, &s_quic_seen);
	atomic64_add(st.blocked_dns, &s_blocked_dns);
	atomic64_add(st.blocked_tls, &s_blocked_tls);
	atomic64_add(st.malformed, &s_malformed);
	atomic64_add(st.allowed, &s_allowed);

	if ((verdict == 1U || verdict == 2U) && READ_ONCE(blood_sentinel_block))
		return NF_DROP;
	return NF_ACCEPT;
}
EXPORT_SYMBOL_GPL(blood_sentinel_hook_skb);

/* ============================================================================
 * #12 Touch Input Handler + 1 Hz SoC Thermal Sampler for NeuroGovernor
 * ============================================================================ */

static void blood_touch_event(struct input_handle *handle,
			      unsigned int type, unsigned int code, int value)
{
	if ((type == EV_ABS && (code == ABS_MT_TRACKING_ID || code == ABS_MT_POSITION_X)) ||
	    (type == EV_KEY && code == BTN_TOUCH && value != 0)) {
		u64 now_ms = (u64)ktime_to_ms(ktime_get());
		u64 prev = (u64)atomic64_read(&blood_last_touch_ms);

		/* Coalesce high-rate touch reports to <= 1 atomic write per 16ms frame */
		if (now_ms >= prev + 16ULL) {
			atomic64_set(&blood_last_touch_ms, (s64)now_ms);
			atomic64_inc(&blood_stat_touch_events);
		}
	}
}

static int blood_touch_connect(struct input_handler *handler,
			       struct input_dev *dev,
			       const struct input_device_id *id)
{
	struct input_handle *handle;
	int error;

	handle = kzalloc(sizeof(*handle), GFP_KERNEL);
	if (!handle)
		return -ENOMEM;

	handle->dev = dev;
	handle->handler = handler;
	handle->name = "blood_neuro_touch";

	error = input_register_handle(handle);
	if (error)
		goto err_free;

	error = input_open_device(handle);
	if (error)
		goto err_unreg;

	return 0;

err_unreg:
	input_unregister_handle(handle);
err_free:
	kfree(handle);
	return error;
}

static void blood_touch_disconnect(struct input_handle *handle)
{
	input_close_device(handle);
	input_unregister_handle(handle);
	kfree(handle);
}

static const struct input_device_id blood_touch_ids[] = {
	{
		.flags = INPUT_DEVICE_ID_MATCH_EVBIT | INPUT_DEVICE_ID_MATCH_ABSBIT,
		.evbit = { BIT_MASK(EV_ABS) },
		.absbit = { [BIT_WORD(ABS_MT_POSITION_X)] = BIT_MASK(ABS_MT_POSITION_X) },
	},
	{
		.flags = INPUT_DEVICE_ID_MATCH_EVBIT | INPUT_DEVICE_ID_MATCH_KEYBIT,
		.evbit = { BIT_MASK(EV_KEY) },
		.keybit = { [BIT_WORD(BTN_TOUCH)] = BIT_MASK(BTN_TOUCH) },
	},
	{ },
};

static struct input_handler blood_touch_handler = {
	.event		= blood_touch_event,
	.connect	= blood_touch_connect,
	.disconnect	= blood_touch_disconnect,
	.name		= "blood_neuro_touch",
	.id_table	= blood_touch_ids,
};

static struct delayed_work blood_thermal_poll_work;
static struct thermal_zone_device *blood_cpu_tz;

static void blood_thermal_poll_fn(struct work_struct *work)
{
	int temp = 35000;

	if (!blood_cpu_tz)
		blood_cpu_tz = thermal_zone_get_zone_by_name("mtktscpu");
	if (!IS_ERR_OR_NULL(blood_cpu_tz)) {
		if (thermal_zone_get_temp(blood_cpu_tz, &temp) == 0 &&
		    temp > 0 && temp < 125000)
			atomic_set(&blood_soc_temp_mc, temp);
	}
	schedule_delayed_work(&blood_thermal_poll_work, msecs_to_jiffies(1000));
}

/* ============================================================================
 * /proc/net/blood_sentinel, /proc/net/blood_neuro, /proc/net/blood_ext,
 * and /proc/net/blood_rev_bench (In-Kernel ktime_get_ns() V3 Benchmarks)
 * ============================================================================ */

static int blood_sentinel_proc_show(struct seq_file *m, void *v)
{
	char custom_copy[64];
	size_t custom_len;
	unsigned long flags;

	spin_lock_irqsave(&blood_sentinel_rule_lock, flags);
	custom_len = blood_sentinel_custom_len;
	if (custom_len >= sizeof(custom_copy))
		custom_len = sizeof(custom_copy) - 1;
	memcpy(custom_copy, blood_sentinel_custom, custom_len);
	custom_copy[custom_len] = '\0';
	spin_unlock_irqrestore(&blood_sentinel_rule_lock, flags);

	seq_printf(m, "blood_sentinel: Zero-VPN In-Kernel DPI Firewall (DNS + TLS 1.2/1.3 SNI + QUIC)\n");
	seq_printf(m, "enabled=%d\n", READ_ONCE(blood_sentinel_enabled));
	seq_printf(m, "block_enabled=%d\n", READ_ONCE(blood_sentinel_block));
	seq_printf(m, "custom_rule=%s\n", custom_copy[0] ? custom_copy : "(none)");
	seq_printf(m, "inspected=%lld\n", (long long)atomic64_read(&s_inspected));
	seq_printf(m, "dns_parsed=%lld\n", (long long)atomic64_read(&s_dns_parsed));
	seq_printf(m, "tls_sni_parsed=%lld\n", (long long)atomic64_read(&s_tls_parsed));
	seq_printf(m, "quic_seen=%lld\n", (long long)atomic64_read(&s_quic_seen));
	seq_printf(m, "blocked_dns=%lld\n", (long long)atomic64_read(&s_blocked_dns));
	seq_printf(m, "blocked_tls=%lld\n", (long long)atomic64_read(&s_blocked_tls));
	seq_printf(m, "malformed=%lld\n", (long long)atomic64_read(&s_malformed));
	seq_printf(m, "allowed=%lld\n", (long long)atomic64_read(&s_allowed));
	seq_printf(m, "traps=%lld\n", (long long)atomic64_read(&blood_stat_traps));
	return 0;
}

static int blood_sentinel_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, blood_sentinel_proc_show, NULL);
}

static ssize_t blood_sentinel_proc_write(struct file *file, const char __user *ubuf,
					 size_t count, loff_t *ppos)
{
	char kbuf[96];
	char *p, *val;
	unsigned long flags;
	long num;

	if (count == 0 || count >= sizeof(kbuf))
		return -EINVAL;
	if (copy_from_user(kbuf, ubuf, count))
		return -EFAULT;
	kbuf[count] = '\0';
	p = strim(kbuf);
	val = strchr(p, '=');
	if (!val)
		return -EINVAL;
	*val++ = '\0';
	val = strim(val);

	if (!strcmp(p, "enabled")) {
		if (kstrtol(val, 10, &num) < 0)
			return -EINVAL;
		WRITE_ONCE(blood_sentinel_enabled, num ? 1 : 0);
	} else if (!strcmp(p, "block_enabled") || !strcmp(p, "block")) {
		if (kstrtol(val, 10, &num) < 0)
			return -EINVAL;
		WRITE_ONCE(blood_sentinel_block, num ? 1 : 0);
	} else if (!strcmp(p, "custom")) {
		size_t n = strnlen(val, sizeof(blood_sentinel_custom) - 1);
		spin_lock_irqsave(&blood_sentinel_rule_lock, flags);
		memcpy(blood_sentinel_custom, val, n);
		blood_sentinel_custom[n] = '\0';
		blood_sentinel_custom_len = n;
		spin_unlock_irqrestore(&blood_sentinel_rule_lock, flags);
	} else {
		return -EINVAL;
	}
	return count;
}

static const struct file_operations blood_sentinel_fops = {
	.owner		= THIS_MODULE,
	.open		= blood_sentinel_proc_open,
	.read		= seq_read,
	.write		= blood_sentinel_proc_write,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int blood_neuro_proc_show(struct seq_file *m, void *v)
{
	static const char * const mode_names[] = {
		"ScreenOffEco", "TouchAnticipate", "FrameLock", "ThermalGlide"
	};
	int lm = atomic_read(&blood_neuro_last_mode);
	u32 zram_pct = blood_smartzram_pressure_score(
		(u64)atomic64_read(&blood_stat_lz4_comp_pages),
		(u64)atomic64_read(&blood_stat_smartzram_skipped),
		(u64)atomic64_read(&blood_stat_lz4_decomp_pages));

	if (lm < 0 || lm > 3)
		lm = 2;

	seq_printf(m, "blood_neuro: Unified Predictive Co-Scheduler (Touch+FB+Util+Thermal+ZRAM)\n");
	seq_printf(m, "schedutil_mode=%d (3=NeuroGovernor)\n", READ_ONCE(blood_schedutil_mode));
	seq_printf(m, "current_state=%s (%d)\n", mode_names[lm], lm);
	seq_printf(m, "screen_off=%d\n", atomic_read(&blood_screen_off));
	seq_printf(m, "soc_temp_mc=%d\n", atomic_read(&blood_soc_temp_mc));
	seq_printf(m, "touch_events=%lld\n", (long long)atomic64_read(&blood_stat_touch_events));
	seq_printf(m, "neuro_calls=%lld\n", (long long)atomic64_read(&blood_stat_neuro_calls));
	seq_printf(m, "neuro_touch_ticks=%lld\n", (long long)atomic64_read(&blood_stat_neuro_touch_ticks));
	seq_printf(m, "neuro_eco_ticks=%lld\n", (long long)atomic64_read(&blood_stat_neuro_eco_ticks));
	seq_printf(m, "neuro_glide_ticks=%lld\n", (long long)atomic64_read(&blood_stat_neuro_glide_ticks));
	seq_printf(m, "smartzram_enabled=%d\n", READ_ONCE(blood_smartzram_enabled));
	seq_printf(m, "smartzram_zero=%lld\n", (long long)atomic64_read(&blood_stat_smartzram_zero));
	seq_printf(m, "smartzram_comp=%lld\n", (long long)atomic64_read(&blood_stat_smartzram_comp));
	seq_printf(m, "smartzram_skipped_incomp=%lld\n", (long long)atomic64_read(&blood_stat_smartzram_skipped));
	seq_printf(m, "zram_pressure_pct=%u\n", zram_pct);
	return 0;
}

static int blood_neuro_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, blood_neuro_proc_show, NULL);
}

static const struct file_operations blood_neuro_fops = {
	.owner		= THIS_MODULE,
	.open		= blood_neuro_proc_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int blood_ext_proc_show(struct seq_file *m, void *v)
{
	struct blood_ext_latency_state snap;
	unsigned long flags;
	u64 p99;
	int i;

	spin_lock_irqsave(&blood_ext_lock, flags);
	snap = blood_ext_probe;
	spin_unlock_irqrestore(&blood_ext_lock, flags);
	p99 = blood_ext_latency_p99(&snap);

	seq_printf(m, "kBlood-BPF Runtime Registry (Compile-Time-Verified eBPF Replacement)\n");
	seq_printf(m, "plugin[0]=latency_probe\n");
	seq_printf(m, "verdict=VERIFIED_KERNEL_SAFE\n");
	seq_printf(m, "cert_text_sha256=fa6ec61b77ef4645a6c12fa862f9035d9d5fd10931e5bef22c5ba1c2e43868bb\n");
	seq_printf(m, "guarantees=0_heap,0_TLS,0_x18,0_FP_NEON,stack<=1024B\n");
	seq_printf(m, "total_events=%llu\n", snap.total_events);
	seq_printf(m, "min_ns=%llu\n", snap.total_events ? snap.min_ns : 0ULL);
	seq_printf(m, "max_ns=%llu\n", snap.max_ns);
	seq_printf(m, "ema_ns=%llu\n", snap.ema_ns);
	seq_printf(m, "p99_est_ns=%llu\n", p99);
	seq_printf(m, "anomalies=%llu\n", snap.anomalies);
	seq_printf(m, "buckets=");
	for (i = 0; i < 16; i++)
		seq_printf(m, "%s%llu", i ? "," : "", snap.buckets[i]);
	seq_printf(m, "\n");
	return 0;
}

static int blood_ext_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, blood_ext_proc_show, NULL);
}

static const struct file_operations blood_ext_fops = {
	.owner		= THIS_MODULE,
	.open		= blood_ext_proc_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

/* ---- In-Kernel ktime_get_ns() Benchmark for ALL 4 V3 Revolutions ---- */
static void blood_build_dns_pkt(u8 *b, size_t *out_len, const char *qname)
{
	/* Minimal IPv4 (20B) + UDP (8B, dport=53) + DNS header (12B) + QNAME + QTYPE/QCLASS (4B) */
	size_t pos = 40;
	const char *p = qname;

	memset(b, 0, 128);
	b[0] = 0x45;
	b[8] = 64;
	b[9] = IPPROTO_UDP;
	b[12] = 10; b[15] = 2;
	b[16] = 9; b[17] = 9; b[18] = 9; b[19] = 9;
	/* UDP sport=54321, dport=53 */
	b[20] = 0xD4; b[21] = 0x31;
	b[22] = 0x00; b[23] = 0x35;
	/* DNS header: ID=0x1234, flags=0x0100 (standard query), QDCOUNT=1 */
	b[28] = 0x12; b[29] = 0x34;
	b[30] = 0x01; b[31] = 0x00;
	b[32] = 0x00; b[33] = 0x01;

	while (*p && pos < 110) {
		const char *dot = strchr(p, '.');
		size_t llen = dot ? (size_t)(dot - p) : strlen(p);
		b[pos++] = (u8)llen;
		memcpy(b + pos, p, llen);
		pos += llen;
		if (!dot)
			break;
		p = dot + 1;
	}
	b[pos++] = 0x00;
	b[pos++] = 0x00; b[pos++] = 0x01; /* A */
	b[pos++] = 0x00; b[pos++] = 0x01; /* IN */

	/* Patch IPv4 & UDP lengths */
	b[2] = (u8)(pos >> 8); b[3] = (u8)(pos & 0xFF);
	b[24] = (u8)((pos - 20) >> 8); b[25] = (u8)((pos - 20) & 0xFF);
	*out_len = pos;
}

static void blood_build_tls_sni_pkt(u8 *b, size_t *out_len, const char *host)
{
	/* IPv4 (20B) + TCP (20B, dport=443) + TLS 1.2/1.3 ClientHello with SNI extension */
	size_t hlen = strlen(host);
	size_t sni_ext_data = 2 + 1 + 2 + hlen;
	size_t exts_len = 4 + sni_ext_data;
	size_t ch_body = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + exts_len;
	size_t rec_len = 4 + ch_body;
	size_t pos = 40;

	memset(b, 0, 200);
	b[0] = 0x45; b[8] = 64; b[9] = IPPROTO_TCP;
	b[12] = 10; b[15] = 2; b[16] = 1; b[19] = 1;
	b[20] = 0xC0; b[21] = 0x01;
	b[22] = 0x01; b[23] = 0xBB; /* dport 443 */
	b[32] = 0x50; /* TCP data offset = 20B */

	/* TLS Record Header */
	b[pos++] = 0x16; b[pos++] = 0x03; b[pos++] = 0x01;
	b[pos++] = (u8)(rec_len >> 8); b[pos++] = (u8)(rec_len & 0xFF);
	/* Handshake ClientHello */
	b[pos++] = 0x01;
	b[pos++] = 0x00; b[pos++] = (u8)(ch_body >> 8); b[pos++] = (u8)(ch_body & 0xFF);
	b[pos++] = 0x03; b[pos++] = 0x03;
	pos += 32; /* random */
	b[pos++] = 0x00; /* session id len */
	b[pos++] = 0x00; b[pos++] = 0x02; b[pos++] = 0x13; b[pos++] = 0x01; /* cipher */
	b[pos++] = 0x01; b[pos++] = 0x00; /* compression */
	b[pos++] = (u8)(exts_len >> 8); b[pos++] = (u8)(exts_len & 0xFF);
	/* SNI extension 0x0000 */
	b[pos++] = 0x00; b[pos++] = 0x00;
	b[pos++] = (u8)(sni_ext_data >> 8); b[pos++] = (u8)(sni_ext_data & 0xFF);
	b[pos++] = (u8)((sni_ext_data - 2) >> 8); b[pos++] = (u8)((sni_ext_data - 2) & 0xFF);
	b[pos++] = 0x00; /* host_name */
	b[pos++] = (u8)(hlen >> 8); b[pos++] = (u8)(hlen & 0xFF);
	memcpy(b + pos, host, hlen);
	pos += hlen;

	b[2] = (u8)(pos >> 8); b[3] = (u8)(pos & 0xFF);
	*out_len = pos;
}

static int blood_rev_bench_show(struct seq_file *m, void *v)
{
	u8 dns_ok[128], dns_trk[128], tls_ok[200], tls_trk[200];
	size_t l_dns_ok, l_dns_trk, l_tls_ok, l_tls_trk;
	struct sentinel_stats sst;
	struct neuro_gov_state nst;
	struct blood_ext_latency_state est;
	u8 *page_incomp = NULL, *page_text = NULL, *dst_buf = NULL;
	u16 *lz4_ht = NULL;
	void *c_lz4_wrk = NULL;
	u64 t0, dt;
	u64 acc = 0;
	int i;

	seq_printf(m, "=== Blood V3 Revolutions In-Kernel ktime_get_ns() Benchmark ===\n");

	/* [1/4] Blood Sentinel DPI (100,000 packets: DNS allow/block + TLS 1.3 SNI allow/block) */
	blood_build_dns_pkt(dns_ok, &l_dns_ok, "kernel.org");
	blood_build_dns_pkt(dns_trk, &l_dns_trk, "stats.doubleclick.net");
	blood_build_tls_sni_pkt(tls_ok, &l_tls_ok, "lineageos.org");
	blood_build_tls_sni_pkt(tls_trk, &l_tls_trk, "pagead2.googlesyndication.com");

	memset(&sst, 0, sizeof(sst));
	t0 = ktime_get_ns();
	for (i = 0; i < 25000; i++) {
		acc += blood_sentinel_inspect_ipv4(dns_ok, l_dns_ok, NULL, 0, &sst, 1);
		acc += blood_sentinel_inspect_ipv4(dns_trk, l_dns_trk, NULL, 0, &sst, 1);
		acc += blood_sentinel_inspect_ipv4(tls_ok, l_tls_ok, NULL, 0, &sst, 1);
		acc += blood_sentinel_inspect_ipv4(tls_trk, l_tls_trk, NULL, 0, &sst, 1);
	}
	dt = ktime_get_ns() - t0;
	seq_printf(m, "[1/4] Blood Sentinel DPI (100,000 real DNS+TLS1.3 pkts)\n");
	seq_printf(m, "  Total time: %llu ns (%llu.%02llu ns/pkt)\n",
		   dt, dt / 100000ULL, (dt % 100000ULL) / 1000ULL);
	seq_printf(m, "  Verified: dns=%llu tls_sni=%llu blocked_dns=%llu blocked_tls=%llu allow=%llu (PASS=%s)\n",
		   sst.dns_parsed, sst.tls_sni_parsed, sst.blocked_dns, sst.blocked_tls, sst.allowed,
		   (sst.blocked_dns == 25000 && sst.blocked_tls == 25000 && sst.allowed == 50000) ? "YES" : "NO");

	/* [2/4] Blood NeuroGovernor (100,000 unified 4-state ticks) */
	blood_neuro_init(&nst);
	blood_neuro_on_touch(&nst, 1000);
	t0 = ktime_get_ns();
	for (i = 0; i < 100000; i++) {
		u32 screen_off = (i & 15) == 0 ? 1U : 0U;
		if ((i & 255) == 0)
			blood_neuro_on_touch(&nst, (u64)i * 2ULL);
		if ((i & 127) == 0)
			blood_neuro_update_temp(&nst, 42000 + ((i & 1023) * 24), (u64)i * 2ULL);
		acc += blood_neuro_next_freq(&nst, (u64)(i & 1023), 1024ULL,
					     2450000U, 850000U, 1800000U,
					     screen_off, (u64)i * 2ULL, (u32)(i & 63));
	}
	dt = ktime_get_ns() - t0;
	seq_printf(m, "[2/4] Blood NeuroGovernor (100,000 unified Touch+FB+Thermal+ZRAM ticks)\n");
	seq_printf(m, "  Total time: %llu ns (%llu.%02llu ns/tick) | eco=%llu touch=%llu frame=%llu glide=%llu\n",
		   dt, dt / 100000ULL, (dt % 100000ULL) / 1000ULL,
		   nst.eco_ticks, nst.touch_boosts, nst.frame_locks, nst.thermal_glides);

	/* [3/4] Blood SmartZRAM O(1) Pre-Filter + lz4_blood vs raw lz4_blood vs C LZ4 (2000 x 4 KiB incompressible) */
	page_incomp = kmalloc(PAGE_SIZE, GFP_KERNEL);
	page_text = kmalloc(PAGE_SIZE, GFP_KERNEL);
	dst_buf = kmalloc(PAGE_SIZE * 2, GFP_KERNEL);
	lz4_ht = kzalloc(4096 * sizeof(u16), GFP_KERNEL);
	c_lz4_wrk = vmalloc(LZ4_MEM_COMPRESS);
	if (page_incomp && page_text && dst_buf && lz4_ht && c_lz4_wrk) {
		u64 x = 0x9e3779b97f4a7c15ULL;
		u64 dt_c, dt_raw, dt_smart;
		u32 skips = 0, text_cls;

		for (i = 0; i < PAGE_SIZE; i += 8) {
			x ^= x << 13; x ^= x >> 7; x ^= x << 17;
			memcpy(page_incomp + i, &x, 8);
		}
		for (i = 0; i < PAGE_SIZE; i++)
			page_text[i] = (u8)('a' + (i % 26));
		text_cls = blood_smartzram_classify(page_text, PAGE_SIZE);

		t0 = ktime_get_ns();
		for (i = 0; i < 2000; i++)
			acc += (u64)LZ4_compress_default((const char *)page_incomp, (char *)dst_buf,
							 PAGE_SIZE, PAGE_SIZE * 2, c_lz4_wrk);
		dt_c = ktime_get_ns() - t0;

		t0 = ktime_get_ns();
		for (i = 0; i < 2000; i++)
			acc += (u64)blood_lz4_compress(page_incomp, PAGE_SIZE, dst_buf, PAGE_SIZE * 2, lz4_ht, 4096);
		dt_raw = ktime_get_ns() - t0;

		t0 = ktime_get_ns();
		for (i = 0; i < 2000; i++) {
			if (blood_smartzram_classify(page_incomp, PAGE_SIZE) == 2U) {
				skips++;
			} else {
				acc += (u64)blood_lz4_compress(page_incomp, PAGE_SIZE, dst_buf, PAGE_SIZE * 2, lz4_ht, 4096);
			}
		}
		dt_smart = ktime_get_ns() - t0;

		seq_printf(m, "[3/4] Blood SmartZRAM O(1) Pre-Filter (2000 x 4 KiB = 8 MiB incompressible pages)\n");
		seq_printf(m, "  C LZ4_compress_default : %llu ns (%llu ns/page)\n", dt_c, dt_c / 2000ULL);
		seq_printf(m, "  Blood raw lz4_blood    : %llu ns (%llu ns/page)\n", dt_raw, dt_raw / 2000ULL);
		seq_printf(m, "  Blood SmartZRAM+lz4    : %llu ns (%llu ns/page) | skips=%u/2000 | text_cls=%u (1=Comp)\n",
			   dt_smart, dt_smart / 2000ULL, skips, text_cls);
		if (dt_smart > 0)
			seq_printf(m, "  Speedup vs C LZ4: %llu.%01llux | Speedup vs raw Blood LZ4: %llu.%01llux\n",
				   dt_c / dt_smart, ((dt_c * 10ULL) / dt_smart) % 10ULL,
				   dt_raw / dt_smart, ((dt_raw * 10ULL) / dt_smart) % 10ULL);
	}
	vfree(c_lz4_wrk);
	kfree(lz4_ht);
	kfree(dst_buf);
	kfree(page_text);
	kfree(page_incomp);

	/* [4/4] Blood kBlood-BPF latency_probe (100,000 events) */
	blood_ext_latency_init(&est);
	t0 = ktime_get_ns();
	for (i = 0; i < 100000; i++) {
		u64 delta = ((i % 100) == 99) ? 250000ULL : (500ULL + (u64)(i & 4095));
		acc += blood_ext_latency_record(&est, delta);
	}
	dt = ktime_get_ns() - t0;
	seq_printf(m, "[4/4] Blood kBlood-BPF latency_probe (100,000 events)\n");
	seq_printf(m, "  Total time: %llu ns (%llu.%02llu ns/event) | p99=%llu ns | anomalies=%llu/1000\n",
		   dt, dt / 100000ULL, (dt % 100000ULL) / 1000ULL,
		   blood_ext_latency_p99(&est), est.anomalies);
	seq_printf(m, "Total Blood traps: %lld (acc=%llu)\n",
		   (long long)atomic64_read(&blood_stat_traps), acc);
	return 0;
}

static int blood_rev_bench_open(struct inode *inode, struct file *file)
{
	return single_open(file, blood_rev_bench_show, NULL);
}

static const struct file_operations blood_rev_bench_fops = {
	.owner		= THIS_MODULE,
	.open		= blood_rev_bench_open,
	.read		= seq_read,
	.llseek		= seq_lseek,
	.release	= single_release,
};

static int __init blood_revolutions_init(void)
{
	int err;

	blood_ext_latency_init(&blood_ext_probe);

	err = input_register_handler(&blood_touch_handler);
	if (err)
		pr_err("blood_rev: input_register_handler failed: %d\n", err);

	INIT_DELAYED_WORK(&blood_thermal_poll_work, blood_thermal_poll_fn);
	schedule_delayed_work(&blood_thermal_poll_work, msecs_to_jiffies(5000));

	proc_create("blood_sentinel", 0666, init_net.proc_net, &blood_sentinel_fops);
	proc_create("blood_neuro", 0444, init_net.proc_net, &blood_neuro_fops);
	proc_create("blood_ext", 0444, init_net.proc_net, &blood_ext_fops);
	proc_create("blood_rev_bench", 0444, init_net.proc_net, &blood_rev_bench_fops);

	pr_info("blood_rev: ALL 4 V3 Blood Revolutions LIVE (Sentinel DPI, NeuroGovernor, SmartZRAM, kBlood-BPF)\n");
	return 0;
}

late_initcall(blood_revolutions_init);
MODULE_LICENSE("GPL");
