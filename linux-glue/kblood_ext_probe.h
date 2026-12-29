#ifndef KBLOOD_EXT_PROBE_H
#define KBLOOD_EXT_PROBE_H

#ifdef __KERNEL__
#include <linux/types.h>
typedef u64 kblood_u64_t;
typedef u32 kblood_u32_t;
#else
#include <stdint.h>
typedef uint64_t kblood_u64_t;
typedef uint32_t kblood_u32_t;
#endif

/*
 * Exact C ABI layout of Blood `@repr(C) struct LatencyProbeState`
 * (184 bytes, 8-byte aligned, zero implicit padding).
 *
 * Log2 bucket boundaries (nanoseconds):
 *   buckets[0]  : [0, 1024) ns
 *   buckets[k]  : [1 << (k + 9), 1 << (k + 10)) ns  for k = 1..14
 *   buckets[15] : [16777216, +inf) ns               (>= 16.78 ms)
 */
struct blood_ext_latency_state {
    kblood_u64_t buckets[16];
    kblood_u64_t total_events;
    kblood_u64_t sum_ns;
    kblood_u64_t min_ns;
    kblood_u64_t max_ns;
    kblood_u64_t p99_est_ns;
    kblood_u64_t anomalies;
    kblood_u64_t ema_ns;
};

void blood_ext_latency_init(struct blood_ext_latency_state *st);
kblood_u32_t blood_ext_latency_record(struct blood_ext_latency_state *st, kblood_u64_t delta_ns);
kblood_u64_t blood_ext_latency_p99(const struct blood_ext_latency_state *st);

#endif /* KBLOOD_EXT_PROBE_H */
