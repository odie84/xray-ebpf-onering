//go:build ignore
#include <linux/bpf.h>
#include <linux/if_ether.h>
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
    __u32 lo_ifindex;
    __u32 lan_ip;
};

struct nat_key {
    __u32 client_ip;
    __u16 client_port;
    __u8  proto;
    __u8  pad;
};

struct nat_val {
    __u32 orig_dst_ip;
    __u16 orig_dst_port;
    __u16 proxy_port;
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

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct nat_key);
    __type(value, struct nat_val);
} nat_map SEC(".maps");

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

// 1. INGRESS di br-lan: Ubah tujuan paket (DNAT) ke lan_ip:proxy_port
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
    if (iph->ihl != 5) return TC_ACT_OK;

    // Simpan semua field header ke variabel lokal SEBELUM memodifikasi packet!
    __u8 proto = iph->protocol;
    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return TC_ACT_OK;

    __u32 idx = 0;
    struct config *cfg = bpf_map_lookup_elem(&cfg_map, &idx);
    if (!cfg || cfg->lan_ip == 0) return TC_ACT_OK;
    if (skb->mark == cfg->bypass_mark) return TC_ACT_OK;

    __u32 old_saddr = iph->saddr;
    __u32 old_daddr = iph->daddr;
    __u16 sport = 0, dport = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcph = (void *)(iph + 1);
        if ((void *)(tcph + 1) > data_end) return TC_ACT_OK;
        sport = tcph->source;
        dport = tcph->dest;
    } else {
        struct udphdr *udph = (void *)(iph + 1);
        if ((void *)(udph + 1) > data_end) return TC_ACT_OK;
        if (udph->dest == bpf_htons(443)) return TC_ACT_SHOT; // Blokir QUIC
        sport = udph->source;
        dport = udph->dest;
    }

    int is_fake = is_fakeip_ipv4(old_daddr);
    if (!is_fake && is_private_ipv4(old_daddr)) {
        if (dport != bpf_htons(53)) return TC_ACT_OK;
    }

    __u16 target_port_be = (dport == bpf_htons(53)) ? bpf_htons(cfg->dns_port) : bpf_htons(cfg->tproxy_port);
    __u32 new_daddr = cfg->lan_ip;
    __u16 old_dport = dport;

    struct nat_key key = {
        .client_ip = old_saddr,
        .client_port = sport,
        .proto = proto,
        .pad = 0,
    };
    struct nat_val val = {
        .orig_dst_ip = old_daddr,
        .orig_dst_port = old_dport,
        .proxy_port = target_port_be,
    };
    bpf_map_update_elem(&nat_map, &key, &val, BPF_ANY);

    // Update IPv4 daddr + L3 checksum
    __u32 l3_csum_off = sizeof(struct ethhdr) + offsetof(struct iphdr, check);
    __u32 daddr_off   = sizeof(struct ethhdr) + offsetof(struct iphdr, daddr);
    bpf_l3_csum_replace(skb, l3_csum_off, old_daddr, new_daddr, sizeof(new_daddr));
    bpf_skb_store_bytes(skb, daddr_off, &new_daddr, sizeof(new_daddr), 0);

    // Gunakan variabel lokal `proto` (bukan `iph->protocol` yang sudah invalid!)
    if (proto == IPPROTO_TCP) {
        __u32 l4_csum_off = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct tcphdr, check);
        __u32 dport_off   = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct tcphdr, dest);
        bpf_l4_csum_replace(skb, l4_csum_off, old_daddr, new_daddr, sizeof(new_daddr));
        bpf_l4_csum_replace(skb, l4_csum_off, old_dport, target_port_be, sizeof(target_port_be));
        bpf_skb_store_bytes(skb, dport_off, &target_port_be, sizeof(target_port_be), 0);
    } else {
        __u32 l4_csum_off = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct udphdr, check);
        __u32 dport_off   = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct udphdr, dest);
        bpf_l4_csum_replace(skb, l4_csum_off, old_daddr, new_daddr, sizeof(new_daddr));
        bpf_l4_csum_replace(skb, l4_csum_off, old_dport, target_port_be, sizeof(target_port_be));
        bpf_skb_store_bytes(skb, dport_off, &target_port_be, sizeof(target_port_be), 0);
    }
    return TC_ACT_OK;
}

// 2. EGRESS di br-lan: Kembalikan alamat sumber paket balasan dari Xray ke orig_dst_ip:orig_dst_port
SEC("tc")
int tcx_lan_egress(struct __sk_buff *skb) {
    void *data_end = (void *)(long)skb->data_end;
    void *data = (void *)(long)skb->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return TC_ACT_OK;
    if (eth->h_proto != bpf_htons(ETH_P_IP)) return TC_ACT_OK;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) return TC_ACT_OK;
    if (iph->ihl != 5) return TC_ACT_OK;

    __u8 proto = iph->protocol;
    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return TC_ACT_OK;

    __u32 idx = 0;
    struct config *cfg = bpf_map_lookup_elem(&cfg_map, &idx);
    if (!cfg || iph->saddr != cfg->lan_ip) return TC_ACT_OK;

    __u32 old_saddr = iph->saddr;
    __u32 client_ip = iph->daddr;
    __u16 sport = 0, dport = 0;

    if (proto == IPPROTO_TCP) {
        __u32 l4_csum_off = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct tcphdr, check);
        __u32 sport_off   = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct tcphdr, source);
        bpf_l4_csum_replace(skb, l4_csum_off, old_saddr, new_saddr, BPF_F_PSEUDO_HDR | sizeof(new_saddr));
        bpf_l4_csum_replace(skb, l4_csum_off, old_sport, new_sport, sizeof(new_sport));
        bpf_skb_store_bytes(skb, sport_off, &new_sport, sizeof(new_sport), 0);
    } else {
        __u32 l4_csum_off = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct udphdr, check);
        __u32 sport_off   = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct udphdr, source);
        bpf_l4_csum_replace(skb, l4_csum_off, old_saddr, new_saddr, BPF_F_PSEUDO_HDR | sizeof(new_saddr));
        bpf_l4_csum_replace(skb, l4_csum_off, old_sport, new_sport, sizeof(new_sport));
        bpf_skb_store_bytes(skb, sport_off, &new_sport, sizeof(new_sport), 0);
    }

    if (sport != bpf_htons(cfg->tproxy_port) && sport != bpf_htons(cfg->dns_port)) {
        return TC_ACT_OK;
    }

    struct nat_key key = {
        .client_ip = client_ip,
        .client_port = dport,
        .proto = proto,
        .pad = 0,
    };
    struct nat_val *val = bpf_map_lookup_elem(&nat_map, &key);
    if (!val) return TC_ACT_OK;

    __u32 new_saddr = val->orig_dst_ip;
    __u16 old_sport = sport;
    __u16 new_sport = val->orig_dst_port;

    __u32 l3_csum_off = sizeof(struct ethhdr) + offsetof(struct iphdr, check);
    __u32 saddr_off   = sizeof(struct ethhdr) + offsetof(struct iphdr, saddr);
    bpf_l3_csum_replace(skb, l3_csum_off, old_saddr, new_saddr, sizeof(new_saddr));
    bpf_skb_store_bytes(skb, saddr_off, &new_saddr, sizeof(new_saddr), 0);

    // Gunakan variabel lokal `proto` (bukan `iph->protocol` yang sudah invalid!)
    if (proto == IPPROTO_TCP) {
        __u32 l4_csum_off = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct tcphdr, check);
        __u32 sport_off   = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct tcphdr, source);
        bpf_l4_csum_replace(skb, l4_csum_off, old_saddr, new_saddr, BPF_F_PSEUDO_HDR | sizeof(new_saddr));
        bpf_skb_store_bytes(skb, sport_off, &new_sport, sizeof(new_sport), 0);
    } else {
        __u32 l4_csum_off = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct udphdr, check);
        __u32 sport_off   = sizeof(struct ethhdr) + sizeof(struct iphdr) + offsetof(struct udphdr, source);
        bpf_l4_csum_replace(skb, l4_csum_off, old_saddr, new_saddr, BPF_F_PSEUDO_HDR | sizeof(new_saddr));
        bpf_skb_store_bytes(skb, sport_off, &new_sport, sizeof(new_sport), 0);
    }
    return TC_ACT_OK;
}

// 3. CGROUP CONNECT4: Belokkan koneksi keluar lokal router langsung ke lan_ip:tproxy_port
SEC("cgroup/connect4")
int cg_connect4(struct bpf_sock_addr *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (bpf_map_lookup_elem(&bypass_pid_map, &pid)) return 1;
    if (ctx->protocol != IPPROTO_TCP) return 1;

    __u32 idx = 0;
    struct config *cfg = bpf_map_lookup_elem(&cfg_map, &idx);
    if (!cfg || cfg->lan_ip == 0) return 1;

    struct bpf_sock *sk = ctx->sk;
    if (sk && sk->mark == cfg->bypass_mark) return 1;

    if (!is_fakeip_ipv4(ctx->user_ip4) && is_private_ipv4(ctx->user_ip4)) {
        if (ctx->user_port != bpf_htons(53)) return 1;
    }

    __u16 target_port = (ctx->user_port == bpf_htons(53)) ? cfg->dns_port : cfg->tproxy_port;
    ctx->user_ip4 = cfg->lan_ip;
    ctx->user_port = bpf_htons(target_port);
    return 1;
}

// 4. CGROUP SENDMSG4: Belokkan paket UDP lokal router langsung ke lan_ip:tproxy_port/dns_port
SEC("cgroup/sendmsg4")
int cg_sendmsg4(struct bpf_sock_addr *ctx) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (bpf_map_lookup_elem(&bypass_pid_map, &pid)) return 1;
    if (ctx->protocol != IPPROTO_UDP) return 1;

    __u32 idx = 0;
    struct config *cfg = bpf_map_lookup_elem(&cfg_map, &idx);
    if (!cfg || cfg->lan_ip == 0) return 1;

    struct bpf_sock *sk = ctx->sk;
    if (sk && sk->mark == cfg->bypass_mark) return 1;

    if (is_private_ipv4(ctx->user_ip4) || ctx->user_port == bpf_htons(53)) {
        return 1;
    }

    __u16 target_port = (ctx->user_port == bpf_htons(53)) ? cfg->dns_port : cfg->tproxy_port;
    ctx->user_ip4 = cfg->lan_ip;
    ctx->user_port = bpf_htons(target_port);
    return 1;
}
