/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _NET_TCP_BBR3_H
#define _NET_TCP_BBR3_H
#define TCP_CONG_WANTS_CE_EVENTS 0x4
#define TCP_CONG_BBR3_EXT 0x8
#define TCP_ECN_LOW 16
#define CA_EVENT_TLP_RECOVERY ((enum tcp_ca_event)6)
#define TCPCB_IN_FLIGHT_BITS 20
#define TCPCB_IN_FLIGHT_MAX ((1U << TCPCB_IN_FLIGHT_BITS)-1)
struct rate_sample_bbr3 {
    struct rate_sample base;
    u32 prior_lost,tx_in_flight;
    s32 lost;
    bool is_acking_tlp_retrans_seq,is_ece;
};
struct tcp_congestion_ops_bbr3 {
    struct tcp_congestion_ops base;
    u32 (*tso_segs)(struct sock *,unsigned int);
    void (*skb_marked_lost)(struct sock *,const struct sk_buff *);
};
static inline bool tcp_ca_bbr3(const struct sock *sk)
{ return inet_csk(sk)->icsk_ca_ops->flags & TCP_CONG_BBR3_EXT; }
static inline const struct tcp_congestion_ops_bbr3 *tcp_bbr3_ops(const struct sock *sk)
{ return container_of(inet_csk(sk)->icsk_ca_ops,struct tcp_congestion_ops_bbr3,base); }
static inline struct rate_sample_bbr3 *tcp_bbr3_rs(struct rate_sample *rs)
{ return container_of(rs,struct rate_sample_bbr3,base); }
/* The skb control block stays byte-for-byte unchanged. Only opted-in BBR3
 * packets pack a 32-bit timestamp and metadata into each old 64-bit stamp.
 * Legacy congestion modules keep their original 64-bit timestamps. */
static inline u32 tcp_bbr3_skb_in_flight(const struct sk_buff *skb)
{ return TCP_SKB_CB(skb)->tx.first_tx_mstamp >> 32; }
static inline u32 tcp_bbr3_skb_lost(const struct sk_buff *skb)
{ return TCP_SKB_CB(skb)->tx.delivered_mstamp >> 32; }
static inline void tcp_bbr3_skb_set_in_flight(struct sk_buff *skb,u32 value)
{
    TCP_SKB_CB(skb)->tx.first_tx_mstamp =
        (u32)TCP_SKB_CB(skb)->tx.first_tx_mstamp | ((u64)min(value,TCPCB_IN_FLIGHT_MAX)<<32);
}
static inline bool tcp_ca_wants_ce_events(const struct sock *sk)
{ return inet_csk(sk)->icsk_ca_ops->flags & (TCP_CONG_NEEDS_ECN|TCP_CONG_WANTS_CE_EVENTS); }
static inline u32 tcp_stamp32_us_delta(u32 t1,u32 t0)
{ return max_t(s32,t1-t0,0); }
static inline void tcp_set_ecn_low_from_dst(struct sock *sk,const struct dst_entry *dst)
{ if(dst_feature(dst,RTAX_FEATURE_ECN_LOW)) tcp_sk(sk)->ecn_flags |= TCP_ECN_LOW; }
void tcp_set_tx_in_flight(struct sock *sk,struct sk_buff *skb);
#endif
