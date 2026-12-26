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

char LICENSE[] SEC("license") = "GPL";

struct config {
    __u16 tproxy_port;
    __u16 dns_port;
    __u32 bypass_mark;
    __u32 tproxy_mark;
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
    if ((ip & 0xFF000000) == 0x0A000000) return 1;
    if ((ip & 0xFFF00000) == 0xAC100000) return 1;
    if ((ip & 0xFFFF0000) == 0xC0A80000) return 1;
    if ((ip & 0xFF000000) == 0x7F000000) return 1;
    if ((ip & 0xFFFF0000) == 0xA9FE0000) return 1;
    if ((ip & 0xF0000000) == 0xE0000000) return 1;
    if (ip == 0xFFFFFFFF) return 1;
    return 0;
}

static __always_inline int is_fakeip_ipv4(__u32 ip_be) {
    __u32 ip = bpf_ntohl(ip_be);
    return (ip & 0xFFFE0000) == 0xC6120000;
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

    int is_fake = is_fakeip_ipv4(iph->daddr);
    if (!is_fake && is_private_ipv4(iph->daddr)) {
        if (iph->protocol == IPPROTO_UDP || iph->protocol == IPPROTO_TCP) {
            void *l4 = (void *)iph + (iph->ihl * 4);
            if (iph->protocol == IPPROTO_UDP) {
                struct udphdr *udph = l4;
                if ((void *)(udph + 1) > data_end) return TC_ACT_OK;
                if (udph->dest != bpf_htons(53)) return TC_ACT_OK;
            } else {
                struct tcphdr *tcph = l4;
                if ((void *)(tcph + 1) > data_end) return TC_ACT_OK;
                if (tcph->dest != bpf_htons(53)) return TC_ACT_OK;
            }
        } else {
            return TC_ACT_OK;
        }
    }

    if (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP) {
        return TC_ACT_OK;
    }

    struct bpf_sock_tuple tuple = {};
    __u16 target_port = cfg->tproxy_port;

    void *l4 = (void *)iph + (iph->ihl * 4);
        if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcph = l4;
        if ((void *)(tcph + 1) > data_end) return TC_ACT_OK;
        if (tcph->dest == bpf_htons(53) && cfg->dns_port > 0) {
            target_port = cfg->dns_port;
        }
        tuple.ipv4.saddr = iph->saddr;
        tuple.ipv4.daddr = 0;
        tuple.ipv4.sport = tcph->source;
        tuple.ipv4.dport = bpf_htons(target_port);

        struct bpf_sock *sk = bpf_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        if (!sk) {
            tuple.ipv4.daddr = bpf_htonl(0x7f000001);
            sk = bpf_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        }
        if (!sk) {
            struct bpf_sock_tuple tuple6 = {};
            tuple6.ipv6.saddr[2] = bpf_htonl(0x0000ffff);
            tuple6.ipv6.saddr[3] = iph->saddr;
            tuple6.ipv6.sport = tcph->source;
            tuple6.ipv6.dport = bpf_htons(target_port);
            sk = bpf_skc_lookup_tcp(skb, &tuple6, sizeof(tuple6.ipv6), BPF_F_CURRENT_NETNS, 0);
        }
        if (sk) {
            if (sk->state != BPF_TCP_LISTEN) {
                bpf_sk_release(sk);
                return TC_ACT_OK;
            }
            bpf_skb_change_type(skb, PACKET_HOST);
            skb->mark = cfg->tproxy_mark;
            long ret = bpf_sk_assign(skb, sk, 0);
            bpf_sk_release(sk);
            if (ret == 0) return TC_ACT_OK;
        }
    } else if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udph = l4;
        if ((void *)(udph + 1) > data_end) return TC_ACT_OK;
        if (udph->dest == bpf_htons(443)) return TC_ACT_SHOT;

        if (udph->dest == bpf_htons(53) && cfg->dns_port > 0) {
            target_port = cfg->dns_port;
        }
        tuple.ipv4.saddr = iph->saddr;
        tuple.ipv4.daddr = 0;
        tuple.ipv4.sport = udph->source;
        tuple.ipv4.dport = bpf_htons(target_port);

        struct bpf_sock *sk = bpf_sk_lookup_udp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        if (!sk) {
            tuple.ipv4.daddr = bpf_htonl(0x7f000001);
            sk = bpf_sk_lookup_udp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        }
        if (!sk) {
            struct bpf_sock_tuple tuple6 = {};
            tuple6.ipv6.saddr[2] = bpf_htonl(0x0000ffff);
            tuple6.ipv6.saddr[3] = iph->saddr;
            tuple6.ipv6.sport = udph->source;
            tuple6.ipv6.dport = bpf_htons(target_port);
            sk = bpf_sk_lookup_udp(skb, &tuple6, sizeof(tuple6.ipv6), BPF_F_CURRENT_NETNS, 0);
        }
        if (sk) {
            bpf_skb_change_type(skb, PACKET_HOST);
            skb->mark = cfg->tproxy_mark;
            long ret = bpf_sk_assign(skb, sk, 0);
            bpf_sk_release(sk);
            if (ret == 0) return TC_ACT_OK;
        }
    }
    return TC_ACT_OK;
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
