/*
 * wireguard-net-relay.c — 极简单端口 WireGuard L4 UDP 盲中继（零密钥、零解密、零动态分配）
 *
 * 定位：中转机只按 WireGuard 明文帧头 index 单播转发密文帧，
 *       不持有密钥、无虚拟 IP、无法解密或访问对端内网服务。
 *
 * 机制：
 *   - 严格校验 WireGuard 4 种帧格式（Type 1=148B, 2=92B, 3=64B, 4>=32B 且 16B 倍数，保留位全 0）
 *   - 单源 IP 与全局令牌桶限速（Type 1 与 Type 2/3 分桶，已验证端点豁免全局桶）；未验证源绝不驱逐已验证端点/挂起项/会话
 *   - Type 1 转发给已验证端点及少量最新未验证候选；Type 2 匹配 pending 原子建立会话并单播回发
 *   - Type 3 单播转发给匹配的 pending（单次）或已确认会话
 *   - Type 4 走 O(1) 单播快路径，未确认非预验证会话限额防反射，支持 NAT 端口漫游，双向收到数据后将两端升级为 verified
 *   - 平时黑洞隐身（非法包零回包）；自管道唤醒 poll，SIGTERM/SIGINT 毫秒级退出，SIGUSR1 按需输出统计快照
 *
 * 编译：cc -O2 -Wall -Wextra -Werror -std=c99 -o wireguard-net-relay relay/wireguard-net-relay.c
 * 运行：wireguard-net-relay [-p 13345]
 */

#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_PORT            13345
#define MAX_PACKET_SIZE         2048
#define MAX_POLL_BATCH          64

#define MAX_PEERS               16
#define MAX_PEERS_PER_IP        4
#define MAX_PENDING             32
#define MAX_SESSIONS            32
#define MAX_SESSIONS_PER_IP     16
#define MAX_RATE_BUCKETS        32
#define MAX_UNVERIFIED_FANOUT   4
#define MAX_UNCONFIRMED_DATA    8

#define PEER_UNVERIFIED_TTL_MS  30000LL
#define PEER_VERIFIED_TTL_MS    300000LL
#define PEER_TOUCH_INTERVAL_MS  1000LL
#define PENDING_TTL_MS          15000LL
#define SESSION_INIT_TTL_MS     15000LL
#define SESSION_TTL_MS          300000LL

/* 握手令牌桶（毫令牌，1000 = 1 包） */
#define IP_T1_RATE_PER_SEC      3
#define IP_T1_BURST_PKTS        6
#define IP_T2_RATE_PER_SEC      6
#define IP_T2_BURST_PKTS        12
#define GLOBAL_RATE_PER_SEC     16
#define GLOBAL_BURST_PKTS       24

typedef struct {
    uint32_t ip;
    uint16_t port;
} endpoint_t;

typedef struct {
    int        used;
    int        verified;
    endpoint_t ep;
    int64_t    last_seen_ms;
} peer_entry_t;

typedef struct {
    int        used;
    int        verified;
    uint8_t    cookie_sent;
    uint32_t   sender_idx;
    endpoint_t src;
    int64_t    ts_ms;
} pending_entry_t;

enum {
    SESS_INIT = 0,
    SESS_SEEN_INIT = 1,
    SESS_CONFIRMED = 2,
};

typedef struct {
    int        used;
    uint8_t    state;            /* SESS_INIT -> SESS_SEEN_INIT -> SESS_CONFIRMED */
    uint8_t    pre_verified;     /* Type 2 时两端均已验证（无缝 rekey 免限额且防未验证覆盖） */
    uint8_t    unconfirmed_pkts; /* 未预验证/漫游握手确认前 Initiator->Responder 限额计数 */
    uint8_t    roam_unconfirmed[2]; /* 同 IP NAT 换端口后等待对端反向回包确认再刷新 verified */
    uint32_t   idx[2];           /* idx[0]=initiator_idx, idx[1]=responder_idx */
    endpoint_t ep[2];            /* ep[0]=initiator, ep[1]=responder */
    int64_t    last_seen_ms;
    int64_t    peer_touch_ms[2];
} session_t;

typedef struct {
    int     slot;
    int     rank;
    int64_t ts_ms;
} victim_t;

typedef struct {
    int      used;
    uint32_t ip;
    int64_t  tokens_milli;
    int64_t  last_ms;
} rate_bucket_t;

typedef struct {
    int           ip_rate;
    int           ip_burst;
    rate_bucket_t ip[MAX_RATE_BUCKETS];
    rate_bucket_t global;
} rate_limiter_t;

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_dump_stats = 0;
static int g_sigpipe[2] = { -1, -1 };

static struct {
    uint64_t rx_valid;
    uint64_t drop_fmt;
    uint64_t drop_rate;
    uint64_t drop_roam;
    uint64_t drop_other;
    uint64_t fwd_t1;
    uint64_t fwd_t2;
    uint64_t fwd_t3;
    uint64_t fwd_t4;
} g_stats;

static peer_entry_t    g_peers[MAX_PEERS];
static pending_entry_t g_pending[MAX_PENDING];
static session_t       g_sessions[MAX_SESSIONS];
static rate_limiter_t  g_t1_limiter = { IP_T1_RATE_PER_SEC, IP_T1_BURST_PKTS, {{0}}, {0} };
static rate_limiter_t  g_t2_limiter = { IP_T2_RATE_PER_SEC, IP_T2_BURST_PKTS, {{0}}, {0} };

static void on_signal(int sig) {
    int saved = errno;
    if (sig == SIGUSR1) {
        g_dump_stats = 1;
    } else {
        g_stop = 1;
    }
    if (g_sigpipe[1] >= 0) {
        uint8_t b = 1;
        if (write(g_sigpipe[1], &b, 1) < 0) {
            /* best effort */
        }
    }
    errno = saved;
}

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
        | ((uint32_t)p[1] << 8)
        | ((uint32_t)p[2] << 16)
        | ((uint32_t)p[3] << 24);
}

static int ep_eq(endpoint_t a, endpoint_t b) {
    return a.ip == b.ip && a.port == b.port;
}

static int pair_has_ip(const endpoint_t ep[2], uint32_t ip) {
    return ep[0].ip == ip || ep[1].ip == ip;
}

static void send_pkt(int fd, const uint8_t *buf, size_t len, endpoint_t dst) {
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = dst.ip;
    sa.sin_port = dst.port;
    (void)sendto(fd, buf, len, 0, (const struct sockaddr *)&sa, sizeof(sa));
}

static int peer_alive(const peer_entry_t *p, int64_t now) {
    int64_t ttl = p->verified ? PEER_VERIFIED_TTL_MS : PEER_UNVERIFIED_TTL_MS;
    return p->used && (now - p->last_seen_ms) <= ttl;
}

static int session_alive(const session_t *s, int64_t now) {
    int64_t ttl = (s->state == SESS_CONFIRMED) ? SESSION_TTL_MS : SESSION_INIT_TTL_MS;
    return s->used && (now - s->last_seen_ms) <= ttl;
}

static int session_protected(const session_t *s) {
    return s->state == SESS_CONFIRMED || s->pre_verified;
}

static void update_victim(victim_t *v, int slot, int rank, int64_t ts_ms) {
    if (v->slot < 0 || rank < v->rank || (rank == v->rank && ts_ms < v->ts_ms)) {
        v->slot = slot;
        v->rank = rank;
        v->ts_ms = ts_ms;
    }
}

static int is_verified_peer(endpoint_t ep, int64_t now) {
    for (int i = 0; i < MAX_PEERS; i++) {
        if (peer_alive(&g_peers[i], now) && g_peers[i].verified && ep_eq(g_peers[i].ep, ep)) {
            return 1;
        }
    }
    return 0;
}

static int take_token(rate_bucket_t *b, int64_t now, int rate_per_sec, int burst_pkts) {
    int64_t cap = (int64_t)burst_pkts * 1000LL;
    if (!b->used) {
        b->used = 1;
        b->tokens_milli = cap;
        b->last_ms = now;
    } else if (now > b->last_ms) {
        int64_t dt = now - b->last_ms;
        if (dt > 60000LL) dt = 60000LL;
        b->tokens_milli += dt * (int64_t)rate_per_sec;
        if (b->tokens_milli > cap) b->tokens_milli = cap;
        b->last_ms = now;
    }
    if (b->tokens_milli < 1000LL) return 0;
    b->tokens_milli -= 1000LL;
    return 1;
}

static int allow_handshake(rate_limiter_t *lim, endpoint_t src, int64_t now, int *verified_out) {
    int slot = -1;
    int oldest = 0;
    for (int i = 0; i < MAX_RATE_BUCKETS; i++) {
        if (lim->ip[i].used && lim->ip[i].ip == src.ip) {
            slot = i;
            break;
        }
        if (!lim->ip[i].used && slot < 0) {
            slot = i;
        } else if (lim->ip[i].used && lim->ip[i].last_ms < lim->ip[oldest].last_ms) {
            oldest = i;
        }
    }
    if (slot < 0) {
        slot = oldest;
        lim->ip[slot].used = 0;
    }
    if (!lim->ip[slot].used) {
        lim->ip[slot].ip = src.ip;
    }
    if (!take_token(&lim->ip[slot], now, lim->ip_rate, lim->ip_burst)) {
        return 0;
    }
    int verified = is_verified_peer(src, now);
    if (verified_out) *verified_out = verified;
    if (!verified && !take_token(&lim->global, now, GLOBAL_RATE_PER_SEC, GLOBAL_BURST_PKTS)) {
        return 0;
    }
    return 1;
}

static void touch_peer(endpoint_t ep, int verified, int64_t now) {
    int free_slot = -1;
    int same_ip_count = 0;
    victim_t ip_victim = { -1, 0, 0 };
    victim_t any_victim = { -1, 0, 0 };

    for (int i = 0; i < MAX_PEERS; i++) {
        if (g_peers[i].used && !peer_alive(&g_peers[i], now)) {
            g_peers[i].used = 0;
        }
        if (g_peers[i].used && ep_eq(g_peers[i].ep, ep)) {
            if (verified) g_peers[i].verified = 1;
            g_peers[i].last_seen_ms = now;
            return;
        }
        if (!g_peers[i].used) {
            if (free_slot < 0) free_slot = i;
            continue;
        }
        int same_ip = (g_peers[i].ep.ip == ep.ip);
        if (same_ip) same_ip_count++;
        /* 未验证源绝不驱逐已验证端点 */
        if (g_peers[i].verified && !verified) continue;
        if (same_ip) {
            update_victim(&ip_victim, i, g_peers[i].verified, g_peers[i].last_seen_ms);
        }
        update_victim(&any_victim, i, g_peers[i].verified, g_peers[i].last_seen_ms);
    }

    int slot = (same_ip_count >= MAX_PEERS_PER_IP) ? ip_victim.slot
             : (free_slot >= 0)                    ? free_slot
                                                   : any_victim.slot;
    if (slot < 0) return;

    g_peers[slot].used = 1;
    g_peers[slot].verified = verified ? 1 : 0;
    g_peers[slot].ep = ep;
    g_peers[slot].last_seen_ms = now;
}

static void record_pending(uint32_t sender_idx, endpoint_t src, int verified, int64_t now) {
    int free_slot = -1;
    victim_t victim = { -1, 0, 0 };

    for (int i = 0; i < MAX_PENDING; i++) {
        if (g_pending[i].used && (now - g_pending[i].ts_ms) > PENDING_TTL_MS) {
            g_pending[i].used = 0;
        }
        if (g_pending[i].used && g_pending[i].sender_idx == sender_idx && ep_eq(g_pending[i].src, src)) {
            if (verified) g_pending[i].verified = 1;
            g_pending[i].cookie_sent = 0;
            g_pending[i].ts_ms = now;
            return;
        }
        if (!g_pending[i].used) {
            if (free_slot < 0) free_slot = i;
            continue;
        }
        if (g_pending[i].verified && !verified) continue;
        update_victim(&victim, i, g_pending[i].verified, g_pending[i].ts_ms);
    }

    int slot = (free_slot >= 0) ? free_slot : victim.slot;
    if (slot < 0) return;

    g_pending[slot].used = 1;
    g_pending[slot].verified = verified ? 1 : 0;
    g_pending[slot].cookie_sent = 0;
    g_pending[slot].sender_idx = sender_idx;
    g_pending[slot].src = src;
    g_pending[slot].ts_ms = now;
}

static pending_entry_t *find_pending(uint32_t recv_idx, endpoint_t exclude, int64_t now) {
    pending_entry_t *best = NULL;
    for (int i = 0; i < MAX_PENDING; i++) {
        if (!g_pending[i].used) continue;
        if ((now - g_pending[i].ts_ms) > PENDING_TTL_MS) {
            g_pending[i].used = 0;
            continue;
        }
        if (g_pending[i].sender_idx == recv_idx && !ep_eq(g_pending[i].src, exclude)) {
            if (!best || g_pending[i].ts_ms > best->ts_ms) {
                best = &g_pending[i];
            }
        }
    }
    return best;
}

static session_t *find_session(uint32_t recv_idx, int64_t now, int *side_out) {
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!g_sessions[i].used) continue;
        if (!session_alive(&g_sessions[i], now)) {
            g_sessions[i].used = 0;
            continue;
        }
        if (g_sessions[i].idx[0] == recv_idx) {
            if (side_out) *side_out = 0;
            return &g_sessions[i];
        }
        if (g_sessions[i].idx[1] == recv_idx) {
            if (side_out) *side_out = 1;
            return &g_sessions[i];
        }
    }
    return NULL;
}

static int pick_session_ip_victim(
    uint32_t ip,
    uint32_t prefer_ip,
    int allow_protected,
    int skip_slot,
    const uint8_t *conflict
) {
    victim_t best = { -1, 0, 0 };
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (i == skip_slot || conflict[i] || !g_sessions[i].used || !pair_has_ip(g_sessions[i].ep, ip)) {
            continue;
        }
        int prot = session_protected(&g_sessions[i]);
        if (prot && !allow_protected) continue;
        int shared = (prefer_ip != 0 && pair_has_ip(g_sessions[i].ep, prefer_ip));
        int rank = (prot ? 2 : 0) + (shared ? 0 : 1);
        update_victim(&best, i, rank, g_sessions[i].last_seen_ms);
    }
    return best.slot;
}

static int upsert_session(
    uint32_t idx0,
    endpoint_t ep0,
    uint32_t idx1,
    endpoint_t ep1,
    int both_verified,
    int64_t now
) {
    uint8_t conflict[MAX_SESSIONS];
    memset(conflict, 0, sizeof(conflict));
    int free_slot = -1;
    int count_ip0 = 0;
    int count_ip1 = 0;
    victim_t any_victim = { -1, 0, 0 };

    /* 原子校验：先检查全部索引碰撞与受保护会话，确认可写入后再统一修改表项 */
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (g_sessions[i].used && !session_alive(&g_sessions[i], now)) {
            g_sessions[i].used = 0;
        }
        if (!g_sessions[i].used) {
            if (free_slot < 0) free_slot = i;
            continue;
        }
        if (g_sessions[i].idx[0] == idx0 || g_sessions[i].idx[0] == idx1
            || g_sessions[i].idx[1] == idx0 || g_sessions[i].idx[1] == idx1) {
            if (session_protected(&g_sessions[i]) && !both_verified) return 0;
            conflict[i] = 1;
            if (free_slot < 0) free_slot = i;
            continue;
        }
        if (pair_has_ip(g_sessions[i].ep, ep0.ip)) count_ip0++;
        if (ep1.ip != ep0.ip && pair_has_ip(g_sessions[i].ep, ep1.ip)) count_ip1++;
        int prot = session_protected(&g_sessions[i]);
        if (prot && !both_verified) continue;
        update_victim(&any_victim, i, prot, g_sessions[i].last_seen_ms);
    }

    int need0 = (count_ip0 >= MAX_SESSIONS_PER_IP);
    int need1 = (ep1.ip != ep0.ip && count_ip1 >= MAX_SESSIONS_PER_IP);
    int victim0 = -1;
    int victim1 = -1;
    if (need0) {
        victim0 = pick_session_ip_victim(ep0.ip, need1 ? ep1.ip : 0, both_verified, -1, conflict);
        if (victim0 < 0) return 0;
    }
    if (need1 && !(victim0 >= 0 && pair_has_ip(g_sessions[victim0].ep, ep1.ip))) {
        victim1 = pick_session_ip_victim(ep1.ip, 0, both_verified, victim0, conflict);
        if (victim1 < 0) return 0;
    }

    int slot = (victim0 >= 0)   ? victim0
             : (victim1 >= 0)   ? victim1
             : (free_slot >= 0) ? free_slot
                                : any_victim.slot;
    if (slot < 0) return 0;

    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (conflict[i]) g_sessions[i].used = 0;
    }
    if (victim1 >= 0 && victim1 != slot) {
        g_sessions[victim1].used = 0;
    }

    g_sessions[slot].used = 1;
    g_sessions[slot].state = SESS_INIT;
    g_sessions[slot].pre_verified = both_verified ? 1 : 0;
    g_sessions[slot].unconfirmed_pkts = 0;
    g_sessions[slot].roam_unconfirmed[0] = 0;
    g_sessions[slot].roam_unconfirmed[1] = 0;
    g_sessions[slot].idx[0] = idx0;
    g_sessions[slot].idx[1] = idx1;
    g_sessions[slot].ep[0] = ep0;
    g_sessions[slot].ep[1] = ep1;
    g_sessions[slot].last_seen_ms = now;
    g_sessions[slot].peer_touch_ms[0] = now;
    g_sessions[slot].peer_touch_ms[1] = now;
    return 1;
}

static void dump_stats(int64_t now) {
    int peers = 0, peers_v = 0, pend = 0, sess = 0, sess_c = 0;
    for (int i = 0; i < MAX_PEERS; i++) {
        if (peer_alive(&g_peers[i], now)) {
            peers++;
            if (g_peers[i].verified) peers_v++;
        }
    }
    for (int i = 0; i < MAX_PENDING; i++) {
        if (g_pending[i].used && (now - g_pending[i].ts_ms) <= PENDING_TTL_MS) {
            pend++;
        }
    }
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (session_alive(&g_sessions[i], now)) {
            sess++;
            if (g_sessions[i].state == SESS_CONFIRMED) sess_c++;
        }
    }
    uint64_t fwd_total = g_stats.fwd_t1 + g_stats.fwd_t2 + g_stats.fwd_t3 + g_stats.fwd_t4;
    fprintf(stderr,
            "wireguard-net-relay: stats peers=%d(verified=%d) pending=%d sessions=%d(confirmed=%d) "
            "rx=%llu fwd=%llu(t1=%llu,t2=%llu,t3=%llu,t4=%llu) drop_fmt=%llu drop_rate=%llu drop_roam=%llu drop_other=%llu\n",
            peers, peers_v, pend, sess, sess_c,
            (unsigned long long)g_stats.rx_valid,
            (unsigned long long)fwd_total,
            (unsigned long long)g_stats.fwd_t1,
            (unsigned long long)g_stats.fwd_t2,
            (unsigned long long)g_stats.fwd_t3,
            (unsigned long long)g_stats.fwd_t4,
            (unsigned long long)g_stats.drop_fmt,
            (unsigned long long)g_stats.drop_rate,
            (unsigned long long)g_stats.drop_roam,
            (unsigned long long)g_stats.drop_other);
    fflush(stderr);
}

static int is_valid_wg_frame(const uint8_t *buf, size_t len) {
    if (len < 32 || buf[1] != 0 || buf[2] != 0 || buf[3] != 0) return 0;
    switch (buf[0]) {
        case 1: return len == 148;
        case 2: return len == 92;
        case 3: return len == 64;
        case 4: return (len & 15U) == 0;
        default: return 0;
    }
}

static void handle_packet(int fd, const uint8_t *buf, size_t len, endpoint_t src, int64_t now) {
    g_stats.rx_valid++;
    uint8_t type = buf[0];

    if (type == 1) {
        int verified = 0;
        if (!allow_handshake(&g_t1_limiter, src, now, &verified)) goto drop_rate;

        record_pending(read_le32(buf + 4), src, verified, now);
        touch_peer(src, 0, now);

        /* 优先转发给全部已验证端点，同时统计活跃已验证端点总数 */
        int sent = 0;
        int verified_peers = 0;
        for (int i = 0; i < MAX_PEERS; i++) {
            if (peer_alive(&g_peers[i], now) && g_peers[i].verified) {
                verified_peers++;
                if (!ep_eq(g_peers[i].ep, src)) {
                    send_pkt(fd, buf, len, g_peers[i].ep);
                    g_stats.fwd_t1++;
                    sent++;
                }
            }
        }
        /* 仅冷启动阶段（活跃已验证端点不足 2 个）向最新未验证候选扇出，稳态禁止向未验证源泄露 sender_idx */
        if (verified_peers < 2) {
            uint8_t picked[MAX_PEERS];
            memset(picked, 0, sizeof(picked));
            for (int k = 0; k < MAX_UNVERIFIED_FANOUT; k++) {
                int best = -1;
                for (int i = 0; i < MAX_PEERS; i++) {
                    if (picked[i] || !peer_alive(&g_peers[i], now) || g_peers[i].verified || ep_eq(g_peers[i].ep, src)) {
                        continue;
                    }
                    if (best < 0 || g_peers[i].last_seen_ms > g_peers[best].last_seen_ms) {
                        best = i;
                    }
                }
                if (best < 0) break;
                picked[best] = 1;
                send_pkt(fd, buf, len, g_peers[best].ep);
                g_stats.fwd_t1++;
                sent++;
            }
        }
        if (sent == 0) goto drop_other;
        return;
    }

    if (type == 2) {
        int verified = 0;
        if (!allow_handshake(&g_t2_limiter, src, now, &verified)) goto drop_rate;

        uint32_t sender_idx = read_le32(buf + 4);
        uint32_t recv_idx   = read_le32(buf + 8);
        if (sender_idx == recv_idx) goto drop_other;

        pending_entry_t *p = find_pending(recv_idx, src, now);
        if (!p) goto drop_other;

        endpoint_t initiator = p->src;
        int both_verified = verified && is_verified_peer(initiator, now);
        if (!upsert_session(recv_idx, initiator, sender_idx, src, both_verified, now)) goto drop_other;
        /* 禁止未验证源消费并销毁已验证发起方的 pending 槽位 */
        if (!p->verified || verified) {
            p->used = 0;
        }
        touch_peer(initiator, 0, now);
        touch_peer(src, 0, now);
        send_pkt(fd, buf, len, initiator);
        g_stats.fwd_t2++;
        return;
    }

    if (type == 3) {
        if (!allow_handshake(&g_t2_limiter, src, now, NULL)) goto drop_rate;

        uint32_t recv_idx = read_le32(buf + 4);
        pending_entry_t *p = find_pending(recv_idx, src, now);
        if (p) {
            if (p->cookie_sent) goto drop_other;
            p->cookie_sent = 1;
            send_pkt(fd, buf, len, p->src);
            g_stats.fwd_t3++;
            return;
        }
        int side = 0;
        session_t *s = find_session(recv_idx, now, &side);
        if (s && s->state == SESS_CONFIRMED && !ep_eq(s->ep[side], src)) {
            send_pkt(fd, buf, len, s->ep[side]);
            g_stats.fwd_t3++;
            return;
        }
        goto drop_other;
    }

    /* Type 4: Transport Data */
    int side = 0;
    session_t *s = find_session(read_le32(buf + 4), now, &side);
    if (!s || ep_eq(s->ep[side], src)) goto drop_other;

    int other = side ^ 1;
    int refresh_ttl = 1;
    if (s->state != SESS_CONFIRMED) {
        if (side == 0) {
            if (s->state != SESS_SEEN_INIT || !ep_eq(s->ep[1], src)) goto drop_other;
            s->state = SESS_CONFIRMED;
            touch_peer(s->ep[0], 1, now);
            touch_peer(s->ep[1], 1, now);
            s->peer_touch_ms[0] = now;
            s->peer_touch_ms[1] = now;
        } else {
            int roamed = !ep_eq(s->ep[0], src);
            if (roamed || !s->pre_verified) {
                if (s->unconfirmed_pkts >= MAX_UNCONFIRMED_DATA) goto drop_other;
                s->unconfirmed_pkts++;
            }
            if (roamed) {
                s->pre_verified = 0;
                s->ep[0] = src;
            }
            s->state = SESS_SEEN_INIT;
        }
    } else {
        int roamed = !ep_eq(s->ep[other], src);
        if (roamed) {
            /* 已确认会话仅允许同 IP NAT 端口刷新，拒绝未知异 IP 单包劫持/提权；未收到回包确认前不续期 TTL */
            if (src.ip != s->ep[other].ip) {
                g_stats.drop_roam++;
                return;
            }
            s->ep[other] = src;
            s->roam_unconfirmed[other] = 1;
            refresh_ttl = 0;
        } else {
            /* 收到已确认方向（other -> side）流量，若目标侧此前曾发生同 IP 漫游，此时可视作反向回包已验证 */
            if (s->roam_unconfirmed[side]) {
                s->roam_unconfirmed[side] = 0;
                touch_peer(s->ep[side], 1, now);
                s->peer_touch_ms[side] = now;
            }
            if (!s->roam_unconfirmed[other] && (now - s->peer_touch_ms[other]) >= PEER_TOUCH_INTERVAL_MS) {
                touch_peer(src, 1, now);
                s->peer_touch_ms[other] = now;
            }
        }
    }

    if (refresh_ttl) {
        s->last_seen_ms = now;
    }
    send_pkt(fd, buf, len, s->ep[side]);
    g_stats.fwd_t4++;
    return;

drop_rate:
    g_stats.drop_rate++;
    return;

drop_other:
    g_stats.drop_other++;
}

static int parse_port(const char *s, uint16_t *out) {
    if (!s || s[0] < '1' || s[0] > '9') return 0;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v < 1 || v > 65535) return 0;
    *out = (uint16_t)v;
    return 1;
}

int main(int argc, char **argv) {
    uint16_t port = DEFAULT_PORT;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            if (!parse_port(argv[++i], &port)) {
                fprintf(stderr, "wireguard-net-relay: invalid port '%s'\n", argv[i]);
                return 2;
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            fprintf(stderr, "Usage: wireguard-net-relay [-p port]\n");
            return 0;
        } else {
            fprintf(stderr, "wireguard-net-relay: unknown argument '%s'\n", argv[i]);
            return 2;
        }
    }

    if (pipe(g_sigpipe) < 0) {
        perror("wireguard-net-relay: pipe");
        return 1;
    }
    for (int i = 0; i < 2; i++) {
        int fl = fcntl(g_sigpipe[i], F_GETFL, 0);
        if (fl >= 0) (void)fcntl(g_sigpipe[i], F_SETFL, fl | O_NONBLOCK);
        int fdfl = fcntl(g_sigpipe[i], F_GETFD, 0);
        if (fdfl >= 0) (void)fcntl(g_sigpipe[i], F_SETFD, fdfl | FD_CLOEXEC);
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa, NULL);

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("wireguard-net-relay: socket");
        close(g_sigpipe[0]);
        close(g_sigpipe[1]);
        return 1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    int buf_sz = 2 * 1024 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("wireguard-net-relay: bind");
        close(fd);
        close(g_sigpipe[0]);
        close(g_sigpipe[1]);
        return 1;
    }

    fprintf(stderr, "wireguard-net-relay: listening on 0.0.0.0:%u/udp\n", (unsigned)port);
    fflush(stderr);

    uint8_t buf[MAX_PACKET_SIZE + 1];
    struct pollfd pfds[2] = {
        { .fd = fd,           .events = POLLIN },
        { .fd = g_sigpipe[0], .events = POLLIN },
    };

    while (!g_stop) {
        int pr = poll(pfds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            perror("wireguard-net-relay: poll");
            break;
        }
        if (pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) break;
        if (pfds[1].revents & POLLIN) {
            uint8_t drain[32];
            for (;;) {
                ssize_t r = read(g_sigpipe[0], drain, sizeof(drain));
                if (r > 0) continue;
                if (r < 0 && errno == EINTR) continue;
                break;
            }
            if (g_stop) break;
            if (g_dump_stats) {
                g_dump_stats = 0;
                dump_stats(now_ms());
            }
        }
        if (pfds[0].revents & POLLNVAL) break;
        if (pfds[0].revents & (POLLERR | POLLHUP)) {
            int so_err = 0;
            socklen_t err_len = sizeof(so_err);
            (void)getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len);
        }
        if (!(pfds[0].revents & POLLIN)) continue;

        int have_now = 0;
        int64_t now = 0;
        for (int batch = 0; batch < MAX_POLL_BATCH && !g_stop; batch++) {
            struct sockaddr_in from;
            socklen_t fromlen = sizeof(from);
            ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fromlen);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n < 32 || n > MAX_PACKET_SIZE
                || fromlen < (socklen_t)sizeof(from) || from.sin_family != AF_INET || from.sin_port == 0
                || !is_valid_wg_frame(buf, (size_t)n)) {
                g_stats.drop_fmt++;
                continue;
            }

            if (!have_now) {
                now = now_ms();
                have_now = 1;
            }
            endpoint_t src = { .ip = from.sin_addr.s_addr, .port = from.sin_port };
            handle_packet(fd, buf, (size_t)n, src, now);
        }
    }

    close(fd);
    close(g_sigpipe[0]);
    close(g_sigpipe[1]);
    return 0;
}
