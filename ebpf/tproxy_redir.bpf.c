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
        // Blokir QUIC UDP 443 agar klien fallback ke TCP TLS
        if (udph->dest == bpf_htons(443)) return TC_ACT_SHOT;
        sport = udph->source;
        dport = udph->dest;
    }

    int is_fake = is_fakeip_ipv4(iph->daddr);
    if (!is_fake && is_private_ipv4(iph->daddr)) {
        if (dport != bpf_htons(53)) return TC_ACT_OK;
    }

    __u16 target_port = (dport == bpf_htons(53)) ? cfg->dns_port : cfg->tproxy_port;

    struct bpf_sock *sk = NULL;
    struct bpf_sock_tuple tuple = {};
    tuple.ipv4.saddr = iph->saddr;
    tuple.ipv4.sport = sport;

    if (iph->protocol == IPPROTO_TCP) {
        // 1. Cari dulu established socket yang sudah di-accept Xray (memakai IP & Port tujuan asli)
        tuple.ipv4.daddr = iph->daddr;
        tuple.ipv4.dport = dport;
        sk = bpf_sk_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);

        // 2. Jika belum ada (paket SYN pertama), arahkan ke listener Xray di 127.0.0.1:target_port
        if (!sk) {
            tuple.ipv4.daddr = bpf_htonl(0x7F000001);
            tuple.ipv4.dport = bpf_htons(target_port);
            sk = bpf_sk_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        }
    } else {
        tuple.ipv4.daddr = bpf_htonl(0x7F000001);
        tuple.ipv4.dport = bpf_htons(target_port);
        sk = bpf_sk_lookup_udp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
    }

    if (sk) {
        long ret = bpf_sk_assign(skb, sk, 0);
        bpf_sk_release(sk);
        if (ret == 0) {
            skb->mark = cfg->tproxy_mark;
            if (skb->ifindex != cfg->lo_ifindex && cfg->lo_ifindex > 0) {
                void *d = (void *)(long)skb->data;
                void *de = (void *)(long)skb->data_end;
                struct ethhdr *e = d;
                if ((void *)(e + 1) <= de) {
                    __builtin_memset(e->h_dest, 0, ETH_ALEN);
                }
                return bpf_redirect(cfg->lo_ifindex, BPF_F_INGRESS);
            }
            return TC_ACT_OK;
        }
    }
    return TC_ACT_OK;
}

// Hook untuk interface LAN (br-lan) - memiliki Ethernet header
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

// Hook untuk interface Loopback (lo) - menangani paket lokal dari cg_connect4 / cg_sendmsg4
SEC("tc")
int tcx_lo_ingress(struct __sk_buff *skb) {
    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;

    __u32 idx = 0;
    struct config *cfg = bpf_map_lookup_elem(&cfg_map, &idx);
    if (!cfg) return TC_ACT_OK;

    // Hanya proses paket lokal yang sudah ditandai tproxy_mark oleh cg_connect4 / cg_sendmsg4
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
