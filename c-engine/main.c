#define _DEFAULT_SOURCE 1

#include "rules.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define RECV_BUFFER 65536
#define POLL_TIMEOUT_MS 200
#define MAX_IPV6_EXT 8

struct pkt_info {
    int family;
    uint8_t src[16];
    uint8_t dst[16];
    uint16_t sport;
    uint16_t dport;
    uint8_t proto;
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ruleset *g_rules = NULL;
static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;

static void now_rfc3339(char *buf, size_t len) {
    struct timespec ts;
    struct tm tm;
    clock_gettime(CLOCK_REALTIME, &ts);
    gmtime_r(&ts.tv_sec, &tm);
    strftime(buf, len, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

static void json_escape(const char *in, char *out, size_t outlen) {
    size_t j = 0;
    if (outlen == 0) {
        return;
    }
    for (size_t i = 0; in[i] != '\0'; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            if (j + 2 >= outlen) {
                break;
            }
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c < 0x20) {
            if (j + 6 >= outlen) {
                break;
            }
            snprintf(out + j, outlen - j, "\\u%04x", c);
            j += 6;
        } else {
            if (j + 1 >= outlen) {
                break;
            }
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

static const char *proto_name(uint8_t proto) {
    switch (proto) {
    case IPPROTO_TCP:
        return "tcp";
    case IPPROTO_UDP:
        return "udp";
    case IPPROTO_ICMP:
    case IPPROTO_ICMPV6:
        return "icmp";
    default:
        return "other";
    }
}

static void format_addr(int family, const uint8_t *addr, char *buf,
                        size_t len) {
    if (inet_ntop(family, addr, buf, (socklen_t)len) == NULL) {
        snprintf(buf, len, "?");
    }
}

static void parse_transport(const uint8_t *data, size_t len,
                            struct pkt_info *out) {
    if (len < 4) {
        return;
    }
    if (out->proto == IPPROTO_TCP || out->proto == IPPROTO_UDP) {
        out->sport = (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
        out->dport = (uint16_t)(((uint16_t)data[2] << 8) | data[3]);
    }
}

static bool parse_ipv4(const uint8_t *data, size_t len, struct pkt_info *out) {
    const struct iphdr *ip;
    size_t ihl;
    uint16_t frag;
    if (len < sizeof(struct iphdr)) {
        return false;
    }
    ip = (const struct iphdr *)data;
    if (ip->version != 4) {
        return false;
    }
    ihl = (size_t)ip->ihl * 4;
    if (ihl < sizeof(struct iphdr) || ihl > len) {
        return false;
    }
    out->family = AF_INET;
    memcpy(out->src, &ip->saddr, 4);
    memcpy(out->dst, &ip->daddr, 4);
    out->proto = ip->protocol;
    out->sport = 0;
    out->dport = 0;
    frag = ntohs(ip->frag_off);
    if ((frag & 0x1fff) == 0) {
        parse_transport(data + ihl, len - ihl, out);
    }
    return true;
}

static bool parse_ipv6(const uint8_t *data, size_t len, struct pkt_info *out) {
    const struct ip6_hdr *ip6;
    uint8_t nexthdr;
    size_t offset;
    int hops = 0;
    if (len < sizeof(struct ip6_hdr)) {
        return false;
    }
    ip6 = (const struct ip6_hdr *)data;
    if (((ntohl(ip6->ip6_flow) >> 28) & 0xf) != 6) {
        return false;
    }
    out->family = AF_INET6;
    memcpy(out->src, &ip6->ip6_src, 16);
    memcpy(out->dst, &ip6->ip6_dst, 16);
    out->sport = 0;
    out->dport = 0;
    nexthdr = ip6->ip6_nxt;
    offset = sizeof(struct ip6_hdr);
    while (hops++ < MAX_IPV6_EXT) {
        const uint8_t *ext;
        uint8_t next;
        size_t extlen;
        if (nexthdr != IPPROTO_HOPOPTS && nexthdr != IPPROTO_ROUTING &&
            nexthdr != IPPROTO_DSTOPTS && nexthdr != IPPROTO_FRAGMENT) {
            break;
        }
        if (offset + 2 > len) {
            out->proto = nexthdr;
            return true;
        }
        ext = data + offset;
        next = ext[0];
        if (nexthdr == IPPROTO_FRAGMENT) {
            uint16_t frag;
            if (offset + 8 > len) {
                out->proto = nexthdr;
                return true;
            }
            frag = (uint16_t)(((uint16_t)ext[2] << 8) | ext[3]);
            if ((frag & 0xfff8) != 0) {
                out->proto = next;
                return true;
            }
            extlen = 8;
        } else {
            extlen = ((size_t)ext[1] + 1) * 8;
        }
        if (extlen == 0 || offset + extlen > len) {
            out->proto = nexthdr;
            return true;
        }
        offset += extlen;
        nexthdr = next;
    }
    out->proto = nexthdr;
    parse_transport(data + offset, len - offset, out);
    return true;
}

static void format_verdict(char *buf, size_t buflen, const struct pkt_info *info,
                           long rule) {
    char ts[32];
    char src[INET6_ADDRSTRLEN];
    char dst[INET6_ADDRSTRLEN];
    char rulebuf[64];
    const char *verdict = (rule >= 0) ? "DROP" : "ACCEPT";
    now_rfc3339(ts, sizeof(ts));
    format_addr(info->family, info->src, src, sizeof(src));
    format_addr(info->family, info->dst, dst, sizeof(dst));
    if (rule >= 0) {
        snprintf(rulebuf, sizeof(rulebuf), "inline_drop[%ld]", rule);
    } else {
        snprintf(rulebuf, sizeof(rulebuf), "none");
    }
    snprintf(buf, buflen,
             "{\"ts\":\"%s\",\"verdict\":\"%s\",\"src\":\"%s\",\"dst\":\"%s\","
             "\"sport\":%u,\"dport\":%u,\"proto\":\"%s\",\"rule\":\"%s\"}",
             ts, verdict, src, dst, (unsigned)info->sport,
             (unsigned)info->dport, proto_name(info->proto), rulebuf);
}

static int emit_verdict(struct nfq_q_handle *qh, uint32_t id,
                        struct pkt_info *info, long rule) {
    char line[512];
    uint32_t nf_verdict = (rule >= 0) ? NF_DROP : NF_ACCEPT;
    format_verdict(line, sizeof(line), info, rule);
    printf("%s\n", line);
    fflush(stdout);
    return nfq_set_verdict(qh, id, nf_verdict, 0, NULL);
}

static int cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
              struct nfq_data *nfa, void *data) {
    struct nfqnl_msg_packet_hdr *ph;
    unsigned char *payload = NULL;
    struct pkt_info info;
    uint32_t id;
    int len;
    long rule = -1;
    bool ok = false;

    (void)nfmsg;
    (void)data;

    ph = nfq_get_msg_packet_hdr(nfa);
    if (ph == NULL) {
        return 0;
    }
    id = ntohl(ph->packet_id);
    len = nfq_get_payload(nfa, &payload);
    memset(&info, 0, sizeof(info));
    if (len > 0 && payload != NULL) {
        if ((payload[0] >> 4) == 4) {
            ok = parse_ipv4(payload, (size_t)len, &info);
        } else if ((payload[0] >> 4) == 6) {
            ok = parse_ipv6(payload, (size_t)len, &info);
        }
    }
    if (!ok) {
        nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
        return 0;
    }

    pthread_mutex_lock(&g_lock);
    if (g_rules != NULL &&
        !(g_rules->nfqueue_present && !g_rules->nfqueue_enabled)) {
        rule = rules_match(g_rules, info.family, info.src, info.sport,
                           info.dport, info.proto);
    }
    pthread_mutex_unlock(&g_lock);

    emit_verdict(qh, id, &info, rule);
    return 0;
}

static void on_signal(int sig) {
    if (sig == SIGHUP) {
        g_reload = 1;
    } else {
        g_stop = 1;
    }
}

static void install_signals(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
}

static void log_reload_error(const char *reason) {
    char escaped[512];
    json_escape(reason, escaped, sizeof(escaped));
    printf("{\"event\":\"reload\",\"status\":\"error\",\"reason\":\"%s\"}\n",
           escaped);
    fflush(stdout);
}

static struct ruleset *load_rules_or_empty(void) {
    char err[256];
    struct ruleset *rs = rules_load(RAVELIN_RULES_FILE, err, sizeof(err));
    if (rs != NULL) {
        return rs;
    }
    log_reload_error(err);
    rs = calloc(1, sizeof(*rs));
    if (rs == NULL) {
        fprintf(stderr, "ravelin-engine: out of memory\n");
    }
    return rs;
}

static void do_reload(void) {
    char err[256];
    struct ruleset *fresh = rules_load(RAVELIN_RULES_FILE, err, sizeof(err));
    struct ruleset *old;
    if (fresh == NULL) {
        log_reload_error(err);
        return;
    }
    pthread_mutex_lock(&g_lock);
    old = g_rules;
    g_rules = fresh;
    pthread_mutex_unlock(&g_lock);
    rules_free(old);
    printf("{\"event\":\"reload\",\"status\":\"ok\",\"rules\":%zu}\n",
           fresh->inline_drop_count);
    fflush(stdout);
}

static int open_queue(struct nfq_handle **out_h, struct nfq_q_handle **out_qh) {
    struct nfq_handle *h;
    struct nfq_q_handle *qh;

    h = nfq_open();
    if (h == NULL) {
        fprintf(stderr, "ravelin-engine: nfq_open: %s\n", strerror(errno));
        return -1;
    }
    nfq_unbind_pf(h, AF_INET);
    if (nfq_bind_pf(h, AF_INET) < 0) {
        fprintf(stderr, "ravelin-engine: nfq_bind_pf(AF_INET): %s\n",
                strerror(errno));
        nfq_close(h);
        return -1;
    }
    nfq_unbind_pf(h, AF_INET6);
    if (nfq_bind_pf(h, AF_INET6) < 0) {
        fprintf(stderr, "ravelin-engine: warning: nfq_bind_pf(AF_INET6): %s\n",
                strerror(errno));
    }
    qh = nfq_create_queue(h, RAVELIN_QUEUE_NUM, &cb, NULL);
    if (qh == NULL) {
        fprintf(stderr, "ravelin-engine: nfq_create_queue(%d): %s\n",
                RAVELIN_QUEUE_NUM, strerror(errno));
        nfq_close(h);
        return -1;
    }
    if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
        fprintf(stderr, "ravelin-engine: nfq_set_mode: %s\n", strerror(errno));
        nfq_destroy_queue(qh);
        nfq_close(h);
        return -1;
    }
    nfq_set_queue_maxlen(qh, 4096);
    *out_h = h;
    *out_qh = qh;
    return 0;
}

int main(void) {
    struct nfq_handle *h = NULL;
    struct nfq_q_handle *qh = NULL;
    unsigned char buf[RECV_BUFFER];
    int status = 0;

    install_signals();

    if (open_queue(&h, &qh) != 0) {
        return 1;
    }

    printf("{\"event\":\"engine_start\",\"queue\":%d,\"rules_file\":\"%s\"}\n",
           RAVELIN_QUEUE_NUM, RAVELIN_RULES_FILE);
    fflush(stdout);

    g_rules = load_rules_or_empty();

    while (!g_stop) {
        struct pollfd pfd;
        int rc;
        ssize_t n;

        if (g_reload) {
            g_reload = 0;
            do_reload();
        }

        pfd.fd = nfq_fd(h);
        pfd.events = POLLIN;
        pfd.revents = 0;
        rc = poll(&pfd, 1, POLL_TIMEOUT_MS);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            fprintf(stderr, "ravelin-engine: poll: %s\n", strerror(errno));
            status = 1;
            break;
        }
        if (rc == 0) {
            continue;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            fprintf(stderr, "ravelin-engine: queue fd closed\n");
            status = 1;
            break;
        }
        if (!(pfd.revents & POLLIN)) {
            continue;
        }
        n = recv(pfd.fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            fprintf(stderr, "ravelin-engine: recv: %s\n", strerror(errno));
            status = 1;
            break;
        }
        if (n == 0) {
            continue;
        }
        nfq_handle_packet(h, (char *)buf, (int)n);
    }

    if (g_reload) {
        g_reload = 0;
        do_reload();
    }

    nfq_destroy_queue(qh);
    nfq_close(h);
    rules_free(g_rules);
    return status;
}
