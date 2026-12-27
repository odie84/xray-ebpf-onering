//go:build ignore
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#ifndef SOL_SOCKET
#define SOL_SOCKET 1
#endif
#ifndef SO_MARK
#define SO_MARK 36
#endif
#ifndef BPF_F_CURRENT_NETNS
#define BPF_F_CURRENT_NETNS (-1L)
#endif
#ifndef BPF_SK_LOOKUP_F_REPLACE
#define BPF_SK_LOOKUP_F_REPLACE (1U << 0)
#endif

char LICENSE[] SEC("license") = "GPL";

struct config {
    __u16 tproxy_port;
    __u16 dns_port;
    __u32 bypass_mark;
    __u32 tproxy_mark;
    __u32 lo_ifindex;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u8);
} bypass_pid_map SEC(".maps");

static __always_inline int is_private_ipv4(__u32 ip_be) {
    __u32 ip = bpf_ntohl(ip_be);
    if ((ip & 0xFF000000) == 0x0A000000) return 1; // 10.0.0.0/8
    if ((ip & 0xFFF00000) == 0xAC100000) return 1; // 172.16.0.0/12
    if ((ip & 0xFFFF0000) == 0xC0A80000) return 1; // 192.168.0.0/16
    if ((ip & 0xFF000000) == 0x7F000000) return 1; // 127.0.0.0/8
    if ((ip & 0xFFFF0000) == 0xA9FE0000) return 1; // 169.254.0.0/16
    if ((ip & 0xF0000000) == 0xE0000000) return 1; // 224.0.0.0/4+
    if (ip == 0xFFFFFFFF) return 1;
    return 0;
}

static __always_inline int is_fakeip_ipv4(__u32 ip_be) {
    __u32 ip = bpf_ntohl(ip_be);
    return (ip & 0xFFFE0000) == 0xC6120000; // 198.18.0.0/15
}

static __always_inline int do_sk_assign(struct __sk_buff *skb, struct iphdr *iph, void *data_end, struct config *cfg) {
    if (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP) {
        return TC_ACT_OK;
    }

    void *l4 = (void *)iph + (iph->ihl * 4);
    __u16 sport = 0, dport = 0;

    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcph = l4;
        if ((void *)(tcph + 1) > data_end) return TC_ACT_OK;
        sport = tcph->source;
        dport = tcph->dest;
    } else {
        struct udphdr *udph = l4;
        if ((void *)(udph + 1) > data_end) return TC_ACT_OK;
        if (udph->dest == bpf_htons(443)) return TC_ACT_SHOT;
        sport = udph->source;
        dport = udph->dest;
    }

    int is_fake = is_fakeip_ipv4(iph->daddr);
    if (!is_fake && is_private_ipv4(iph->daddr)) {
        if (dport != bpf_htons(53)) return TC_ACT_OK;
    }

    __u16 target_port = (dport == bpf_htons(53)) ? cfg->dns_port : cfg->tproxy_port;

    if (iph->protocol == IPPROTO_TCP) {
        // 1. Cari established socket TCP IPv4
        struct bpf_sock_tuple tuple4 = {};
        tuple4.ipv4.saddr = iph->saddr;
        tuple4.ipv4.sport = sport;
        tuple4.ipv4.daddr = iph->daddr;
        tuple4.ipv4.dport = dport;

        struct bpf_sock *sk_est = bpf_sk_lookup_tcp(skb, &tuple4, sizeof(tuple4.ipv4), BPF_F_CURRENT_NETNS, 0);
        if (sk_est) {
            bpf_sk_assign(skb, sk_est, BPF_SK_LOOKUP_F_REPLACE);
            bpf_sk_release(sk_est);
            return TC_ACT_OK;
        }

        // 2. Cari listener Xray dual-stack IPv6 (:::target_port) via IPv4-mapped address
        struct bpf_sock_tuple tuple6 = {};
        tuple6.ipv6.saddr[2] = bpf_htonl(0x0000FFFF);
        tuple6.ipv6.saddr[3] = iph->saddr;
        tuple6.ipv6.sport = sport;
        tuple6.ipv6.dport = bpf_htons(target_port);

        struct bpf_sock *sk_lis = bpf_sk_lookup_tcp(skb, &tuple6, sizeof(tuple6.ipv6), BPF_F_CURRENT_NETNS, 0);
        if (sk_lis) {
            bpf_sk_assign(skb, sk_lis, BPF_SK_LOOKUP_F_REPLACE);
            bpf_sk_release(sk_lis);
        } else {
            // Fallback ke IPv4 wildcard 0.0.0.0:target_port jika tidak dual-stack
            tuple4.ipv4.daddr = 0;
            tuple4.ipv4.dport = bpf_htons(target_port);
            sk_lis = bpf_sk_lookup_tcp(skb, &tuple4, sizeof(tuple4.ipv4), BPF_F_CURRENT_NETNS, 0);
            if (sk_lis) {
                bpf_sk_assign(skb, sk_lis, BPF_SK_LOOKUP_F_REPLACE);
                bpf_sk_release(sk_lis);
            }
        }
        return TC_ACT_OK;
    } else {
        // UDP: cari listener Xray dual-stack IPv6 (:::target_port)
        struct bpf_sock_tuple tuple6 = {};
        tuple6.ipv6.saddr[2] = bpf_htonl(0x0000FFFF);
        tuple6.ipv6.saddr[3] = iph->saddr;
        tuple6.ipv6.sport = sport;
        tuple6.ipv6.dport = bpf_htons(target_port);

        struct bpf_sock *sk_udp = bpf_sk_lookup_udp(skb, &tuple6, sizeof(tuple6.ipv6), BPF_F_CURRENT_NETNS, 0);
        if (sk_udp) {
            bpf_sk_assign(skb, sk_udp, BPF_SK_LOOKUP_F_REPLACE);
            bpf_sk_release(sk_udp);
        } else {
            struct bpf_sock_tuple tuple4 = {};
            tuple4.ipv4.saddr = iph->saddr;
            tuple4.ipv4.sport = sport;
            tuple4.ipv4.daddr = 0;
            tuple4.ipv4.dport = bpf_htons(target_port);
            sk_udp = bpf_sk_lookup_udp(skb, &tuple4, sizeof(tuple4.ipv4), BPF_F_CURRENT_NETNS, 0);
            if (sk_udp) {
                bpf_sk_assign(skb, sk_udp, BPF_SK_LOOKUP_F_REPLACE);
                bpf_sk_release(sk_udp);
            }
        }
        return TC_ACT_OK;
    }
}

SEC("tc")
int tcx_lan_ingress(struct __sk_buff *skb) {
    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return TC_ACT_OK;

    if (eth->h_proto == bpf_htons(ETH_P_IPV6)) return TC_ACT_SHOT;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) return TC_ACT_OK;
    if (iph->ihl < 5) return TC_ACT_OK;

    __u32 idx = 0;
    struct config *cfg = bpf_map_lookup_elem(&cfg_map, &idx);
    if (!cfg) return TC_ACT_OK;

    if (skb->mark == cfg->bypass_mark) return TC_ACT_OK;

    return do_sk_assign(skb, iph, data_end, cfg);
}

SEC("tc")
int tcx_lo_ingress(struct __sk_buff *skb) {
    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;

    __u32 idx = 0;
    struct config *cfg = bpf_map_lookup_elem(&cfg_map, &idx);
    if (!cfg) return TC_ACT_OK;

    if (skb->mark != cfg->tproxy_mark) return TC_ACT_OK;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return TC_ACT_OK;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) return TC_ACT_OK;
    if (iph->ihl < 5) return TC_ACT_OK;

    return do_sk_assign(skb, iph, data_end, cfg);
}

SEC("cgroup/connect4")
int cg_connect4(struct bpf_sock_addr *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (bpf_map_lookup_elem(&bypass_pid_map, &pid)) return 1;
    if (ctx->protocol != IPPROTO_TCP) return 1;

    __u32 idx = 0;
    struct config *cfg = bpf_map_lookup_elem(&cfg_map, &idx);
    if (!cfg) return 1;

    struct bpf_sock *sk = ctx->sk;
    if (sk && sk->mark == cfg->bypass_mark) return 1;

    if (!is_fakeip_ipv4(ctx->user_ip4) && is_private_ipv4(ctx->user_ip4)) {
        if (ctx->user_port != bpf_htons(53)) return 1;
    }

    __u32 mark = cfg->tproxy_mark;
    bpf_setsockopt(ctx, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    return 1;
}

SEC("cgroup/sendmsg4")
int cg_sendmsg4(struct bpf_sock_addr *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (bpf_map_lookup_elem(&bypass_pid_map, &pid)) return 1;
    if (ctx->protocol != IPPROTO_UDP) return 1;

    __u32 idx = 0;
    struct config *cfg = bpf_map_lookup_elem(&cfg_map, &idx);
    if (!cfg) return 1;

    struct bpf_sock *sk = ctx->sk;
    if (sk && sk->mark == cfg->bypass_mark) return 1;

    if (!is_fakeip_ipv4(ctx->user_ip4) && is_private_ipv4(ctx->user_ip4)) {
        if (ctx->user_port != bpf_htons(53)) return 1;
    }

    __u32 mark = cfg->tproxy_mark;
    bpf_setsockopt(ctx, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    return 1;
}
