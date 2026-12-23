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

char LICENSE[] SEC("license") = "GPL";

struct config {
    __u16 tproxy_port;
    __u16 redir_port;
    __u16 dns_port;
    __u16 pad;
    __u32 bypass_mark;
    __u32 tproxy_mark;
};

struct orig_dst {
    __u32 ip;
    __u16 port;
    __u16 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
} cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} port_seq_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, __u16);
    __type(value, struct orig_dst);
} orig_dst_map SEC(".maps");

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

// 1. TCX Ingress di br-lan -> Tangkap TCP & UDP klien LAN ke Xray TProxy (0.0.0.0:9898) & DNS (0.0.0.0:1053)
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

// 2. Cgroup connect4 -> Alokasi port sumber unik secara atomik + simpan tujuan asli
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

    if (ctx->user_port == bpf_htons(53) && cfg->dns_port > 0) {
        ctx->user_ip4 = bpf_htonl(0x7F000001);
        ctx->user_port = bpf_htons(cfg->dns_port);
        return 1;
    }

    __u16 bound_port = 0;
    if (sk && sk->src_port != 0) {
        bound_port = (__u16)sk->src_port;
    } else {
        __u32 *seq_ptr = bpf_map_lookup_elem(&port_seq_map, &idx);
        if (seq_ptr) {
            __u32 seq = __sync_fetch_and_add(seq_ptr, 1);
            __u16 cand = (__u16)(40000 + (seq % 20000));
            struct sockaddr_in bind_addr = {};
            bind_addr.sin_family = 2; // AF_INET
            bind_addr.sin_addr.s_addr = bpf_htonl(0x7F000001);
            bind_addr.sin_port = bpf_htons(cand);
            if (bpf_bind(ctx, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) == 0) {
                bound_port = cand;
            }
        }
    }

    if (bound_port != 0) {
        struct orig_dst dst = {
            .ip = ctx->user_ip4,
            .port = ctx->user_port,
        };
        bpf_map_update_elem(&orig_dst_map, &bound_port, &dst, BPF_ANY);
    }

    ctx->user_ip4 = bpf_htonl(0x7F000001);
    ctx->user_port = bpf_htons(cfg->redir_port);
    return 1;
}

// 3. Cgroup sendmsg4 -> Tangkap DNS UDP lokal router ke port 1053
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

    if (ctx->user_port == bpf_htons(53) && cfg->dns_port > 0) {
        ctx->user_ip4 = bpf_htonl(0x7F000001);
        ctx->user_port = bpf_htons(cfg->dns_port);
    }
    return 1;
}
