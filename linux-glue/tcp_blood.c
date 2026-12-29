// SPDX-License-Identifier: GPL-2.0-only
/*
 * BloodCC — Linux 4.19.325 TCP Congestion Control Wrapper (net/ipv4/tcp_blood.c)
 *
 * Bridges Linux's `struct tcp_congestion_ops` callbacks to the freestanding
 * AArch64 Blood state machine compiled in `tcp_blood_core.o`.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/atomic.h>
#include <linux/bug.h>
#include <net/tcp.h>

/*
 * Exact C ABI mirror of Blood's `@repr(C) @derive(Copy) pub struct TcpBloodState`.
 * Layout: 14 x u32 = 56 bytes, 4-byte aligned, zero implicit padding.
 * Fits strictly within Linux 4.19's `u64 icsk_ca_priv[8]` (64 bytes).
 */
struct tcp_blood_state {
	u32 phase;
	u32 min_rtt_us;
	u32 srtt_us;
	u32 curr_rtt_us;
	u32 last_ack;
	u32 round_acked;
	u32 sample_cnt;
	u32 cwnd_cnt;
	u32 last_max_cwnd;
	u32 prior_cwnd;
	u32 epoch_rounds;
	u32 bdp_est;
	u32 rtt_inflate_streak;
	u32 loss_count;
};

/* Global telemetry counters exported to /proc/blood_kernel */
extern atomic64_t blood_stat_tcp_acks;
extern atomic64_t blood_stat_tcp_losses;

/* Freestanding Blood state-machine entrypoints from tcp_blood_core.o */
extern void blood_tcp_init(struct tcp_blood_state *st);
extern void blood_tcp_pkts_acked(struct tcp_blood_state *st,
				 u32 pkts_acked, s32 rtt_us);
extern u32 blood_tcp_cong_avoid(struct tcp_blood_state *st,
				u32 ack, u32 acked, u32 snd_cwnd,
				u32 ssthresh, u32 in_flight,
				u32 is_cwnd_limited);
extern u32 blood_tcp_ssthresh(struct tcp_blood_state *st, u32 snd_cwnd);
extern u32 blood_tcp_undo_cwnd(const struct tcp_blood_state *st, u32 snd_cwnd);

static void tcp_blood_init(struct sock *sk)
{
	struct tcp_blood_state *ca = inet_csk_ca(sk);

	blood_tcp_init(ca);
}

static void tcp_blood_pkts_acked(struct sock *sk,
				 const struct ack_sample *sample)
{
	struct tcp_blood_state *ca = inet_csk_ca(sk);

	if (unlikely(!sample))
		return;

	blood_tcp_pkts_acked(ca, sample->pkts_acked, sample->rtt_us);
}

static void tcp_blood_cong_avoid(struct sock *sk, u32 ack, u32 acked)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct tcp_blood_state *ca = inet_csk_ca(sk);
	u32 in_flight = tcp_packets_in_flight(tp);
	u32 is_limited = tcp_is_cwnd_limited(sk) ? 1U : 0U;
	u32 new_cwnd;

	atomic64_inc(&blood_stat_tcp_acks);

	new_cwnd = blood_tcp_cong_avoid(ca, ack, acked,
					tp->snd_cwnd, tp->snd_ssthresh,
					in_flight, is_limited);
	tp->snd_cwnd = min(new_cwnd, tp->snd_cwnd_clamp);
}

static u32 tcp_blood_ssthresh(struct sock *sk)
{
	const struct tcp_sock *tp = tcp_sk(sk);
	struct tcp_blood_state *ca = inet_csk_ca(sk);

	atomic64_inc(&blood_stat_tcp_losses);

	return blood_tcp_ssthresh(ca, tp->snd_cwnd);
}

static u32 tcp_blood_undo_cwnd(struct sock *sk)
{
	const struct tcp_sock *tp = tcp_sk(sk);
	const struct tcp_blood_state *ca = inet_csk_ca(sk);

	return blood_tcp_undo_cwnd(ca, tp->snd_cwnd);
}

static struct tcp_congestion_ops tcp_blood_ops __read_mostly = {
	.init		= tcp_blood_init,
	.ssthresh	= tcp_blood_ssthresh,
	.cong_avoid	= tcp_blood_cong_avoid,
	.undo_cwnd	= tcp_blood_undo_cwnd,
	.pkts_acked	= tcp_blood_pkts_acked,
	.owner		= THIS_MODULE,
	.flags		= TCP_CONG_NON_RESTRICTED,
	.name		= "blood",
};

static int __init tcp_blood_register(void)
{
	BUILD_BUG_ON(sizeof(struct tcp_blood_state) > ICSK_CA_PRIV_SIZE);
	BUILD_BUG_ON(sizeof(struct tcp_blood_state) != 56);
	return tcp_register_congestion_control(&tcp_blood_ops);
}

static void __exit tcp_blood_unregister(void)
{
	tcp_unregister_congestion_control(&tcp_blood_ops);
}

static int __init tcp_blood_set_default(void)
{
	int err = tcp_set_default_congestion_control(&init_net, "blood");
	if (err)
		pr_err("tcp_blood: failed to set default TCP CC: %d\n", err);
	else
		pr_info("tcp_blood: BloodCC set as default TCP congestion control\n");
	return 0;
}
late_initcall_sync(tcp_blood_set_default);

module_init(tcp_blood_register);
module_exit(tcp_blood_unregister);

MODULE_AUTHOR("Blood-in-Linux-Kernel Project");
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("BloodCC Hybrid TCP Congestion Control (Blood)");
