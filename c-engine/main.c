#define _DEFAULT_SOURCE 1

#include "rules.h"

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <linux/netfilter.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define RECV_BUFFER 65536
#define POLL_TIMEOUT_MS 200
#define RAVELIN_VERSION "2.0.0"

struct engine_config {
    const char *rules_path;
    const char *alerts_path;
    const char *stats_path;
    int queue_num;
    int max_queue_len;
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static struct ruleset *g_rules = NULL;
static struct engine_config g_config;
static FILE *g_alerts = NULL;
static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;
static uint64_t g_packets_inspected = 0;
static uint64_t g_alerts_emitted = 0;
static uint64_t g_packets_dropped = 0;
static bool g_stats_dirty = false;
static time_t g_last_stats_flush = 0;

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
            if (j + 2 >= outlen) break;
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c < 0x20) {
            if (j + 6 >= outlen) break;
            snprintf(out + j, outlen - j, "\\u%04x", c);
            j += 6;
        } else {
            if (j + 1 >= outlen) break;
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
    case IPPROTO_GRE:
        return "gre";
    default:
        return "other";
    }
}

static const char *action_name(enum rule_action action) {
    switch (action) {
    case ACTION_DROP:
        return "drop";
    case ACTION_BLOCK:
        return "block";
    case ACTION_HONEYPOT_TAG:
        return "honeypot-tag";
    default:
        return "alert";
    }
}

static void format_addr(int family, const uint8_t *addr, char *buf,
                        size_t len) {
    if (inet_ntop(family, addr, buf, (socklen_t)len) == NULL) {
        snprintf(buf, len, "?");
    }
}

static void emit_alert(const struct rule *rule,
                       const struct packet_info *pkt, int drop) {
    char ts[32];
    char src[INET6_ADDRSTRLEN];
    char dst[INET6_ADDRSTRLEN];
    char msg[2 * RAVELIN_MAX_MSG + 1];
    char tag[2 * RAVELIN_MAX_TAG + 1];
    FILE *out = g_alerts != NULL ? g_alerts : stdout;
    now_rfc3339(ts, sizeof(ts));
    format_addr(pkt->family, pkt->src, src, sizeof(src));
    format_addr(pkt->family, pkt->dst, dst, sizeof(dst));
    json_escape(rule->msg, msg, sizeof(msg));
    json_escape(rule->tag, tag, sizeof(tag));
    fprintf(out,
            "{\"ts\":\"%s\",\"event\":\"alert\",\"sid\":%u,\"rev\":%u,"
            "\"action\":\"%s\",\"msg\":\"%s\",\"proto\":\"%s\","
            "\"src\":\"%s\",\"dst\":\"%s\",\"sport\":%u,\"dport\":%u,"
            "\"verdict\":\"%s\",\"tag\":\"%s\",\"block\":%s,"
            "\"ttl_seconds\":%u,\"honeypot_tag\":\"%s\"}\n",
            ts, rule->sid, rule->rev, action_name(rule->action), msg,
            proto_name(pkt->proto), src, dst, (unsigned)pkt->sport,
            (unsigned)pkt->dport, drop ? "DROP" : "ACCEPT", tag,
            rule->action == ACTION_BLOCK ? "true" : "false",
            rule->ttl_seconds,
            rule->action == ACTION_HONEYPOT_TAG ? tag : "");
    fflush(out);
}

struct alert_ctx {
    int drop;
};

static int on_rule_event(const struct rule *rule,
                         const struct packet_info *pkt, void *ctx) {
    struct alert_ctx *alert = ctx;
    int drop = rule->action == ACTION_DROP || rule->action == ACTION_BLOCK;
    emit_alert(rule, pkt, drop);
    g_alerts_emitted++;
    if (drop) {
        alert->drop = 1;
    }
    return drop;
}

static void flush_stats(bool force) {
    char tmp[4096];
    int written;
    FILE *fp;
    time_t now;
    if (g_config.stats_path == NULL) {
        return;
    }
    now = time(NULL);
    if (!force && (!g_stats_dirty || now == g_last_stats_flush)) {
        return;
    }
    written = snprintf(tmp, sizeof(tmp), "%s.tmp", g_config.stats_path);
    if (written < 0 || (size_t)written >= sizeof(tmp)) {
        return;
    }
    fp = fopen(tmp, "w");
    if (fp == NULL) {
        return;
    }
    fprintf(fp,
            "{\"packets_inspected\":%llu,\"alerts_emitted\":%llu,"
            "\"packets_dropped\":%llu}\n",
            (unsigned long long)g_packets_inspected,
            (unsigned long long)g_alerts_emitted,
            (unsigned long long)g_packets_dropped);
    if (fclose(fp) != 0) {
        unlink(tmp);
        return;
    }
    if (rename(tmp, g_config.stats_path) != 0) {
        unlink(tmp);
        return;
    }
    g_stats_dirty = false;
    g_last_stats_flush = now;
}

static int cb(struct nfq_q_handle *qh, struct nfgenmsg *nfmsg,
              struct nfq_data *nfa, void *data) {
    struct nfqnl_msg_packet_hdr *ph;
    unsigned char *payload = NULL;
    struct packet_info info;
    struct alert_ctx alert = {0};
    uint32_t id;
    int len;
    bool ok = false;
    (void)nfmsg;
    (void)data;

    ph = nfq_get_msg_packet_hdr(nfa);
    if (ph == NULL) {
        return 0;
    }
    id = ntohl(ph->packet_id);
    len = nfq_get_payload(nfa, &payload);
    if (len > 0 && payload != NULL) {
        ok = packet_parse(payload, (size_t)len, &info);
    } else {
        memset(&info, 0, sizeof(info));
    }
    if (!ok) {
        nfq_set_verdict(qh, id, NF_ACCEPT, 0, NULL);
        return 0;
    }

    int drop = 0;
    pthread_mutex_lock(&g_lock);
    g_packets_inspected++;
    g_stats_dirty = true;
    if (g_rules != NULL) {
        drop = rules_evaluate(g_rules, &info, time(NULL), on_rule_event, &alert);
    }
    if (drop || alert.drop) {
        g_packets_dropped++;
    }
    pthread_mutex_unlock(&g_lock);

    nfq_set_verdict(qh, id, (drop || alert.drop) ? NF_DROP : NF_ACCEPT, 0, NULL);
    return 0;
}

static void on_signal(int sig) {
    int saved_errno = errno;
    if (sig == SIGHUP) {
        g_reload = 1;
    } else {
        g_stop = 1;
    }
    errno = saved_errno;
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

static void log_event(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    printf("\n");
    fflush(stdout);
}

static void log_reload_error(const char *reason) {
    char escaped[512];
    json_escape(reason, escaped, sizeof(escaped));
    log_event("{\"event\":\"reload\",\"status\":\"error\",\"reason\":\"%s\"}",
              escaped);
}

static struct ruleset *load_rules_or_empty(void) {
    char err[256];
    struct ruleset *rs = rules_load(g_config.rules_path, err, sizeof(err));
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
    struct ruleset *fresh = rules_load(g_config.rules_path, err, sizeof(err));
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
    log_event("{\"event\":\"reload\",\"status\":\"ok\",\"rules\":%zu}",
              fresh->rule_count);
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
    qh = nfq_create_queue(h, (uint16_t)g_config.queue_num, &cb, NULL);
    if (qh == NULL) {
        fprintf(stderr, "ravelin-engine: nfq_create_queue(%d): %s\n",
                g_config.queue_num, strerror(errno));
        nfq_close(h);
        return -1;
    }
    if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
        fprintf(stderr, "ravelin-engine: nfq_set_mode: %s\n", strerror(errno));
        nfq_destroy_queue(qh);
        nfq_close(h);
        return -1;
    }
    nfq_set_queue_maxlen(qh, (uint32_t)g_config.max_queue_len);
    *out_h = h;
    *out_qh = qh;
    return 0;
}

static void usage(const char *argv0) {
    fprintf(stderr,
            "usage: %s [--queue N] [--rules PATH] [--alerts PATH] "
            "[--stats PATH] [--max-queue-len N] [--features] [--version]\n",
            argv0);
}

static int parse_int_arg(const char *arg, int min_val, int max_val,
                         const char *name, int *out) {
    char *end = NULL;
    long val;
    if (arg == NULL || arg[0] == '\0') {
        fprintf(stderr, "ravelin-engine: %s must not be empty\n", name);
        return -1;
    }
    errno = 0;
    val = strtol(arg, &end, 10);
    if (errno != 0 || end == arg || *end != '\0' ||
        val < min_val || val > max_val) {
        fprintf(stderr, "ravelin-engine: %s out of range (%d..%d): %s\n",
                name, min_val, max_val, arg);
        return -1;
    }
    *out = (int)val;
    return 0;
}

static int parse_args(int argc, char **argv) {
    static const struct option options[] = {
        {"queue", required_argument, NULL, 'q'},
        {"rules", required_argument, NULL, 'r'},
        {"alerts", required_argument, NULL, 'a'},
        {"stats", required_argument, NULL, 's'},
        {"max-queue-len", required_argument, NULL, 'm'},
        {"features", no_argument, NULL, 'F'},
        {"version", no_argument, NULL, 'V'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "q:r:a:s:m:FVh", options, NULL)) != -1) {
        switch (opt) {
        case 'q':
            if (parse_int_arg(optarg, 0, 65535, "queue",
                              &g_config.queue_num) != 0) {
                return -1;
            }
            break;
        case 'r':
            if (optarg[0] == '\0') {
                fprintf(stderr, "ravelin-engine: rules path must not be empty\n");
                return -1;
            }
            g_config.rules_path = optarg;
            break;
        case 'a':
            if (optarg[0] == '\0') {
                fprintf(stderr, "ravelin-engine: alerts path must not be empty\n");
                return -1;
            }
            g_config.alerts_path = optarg;
            break;
        case 's':
            if (optarg[0] == '\0') {
                fprintf(stderr, "ravelin-engine: stats path must not be empty\n");
                return -1;
            }
            g_config.stats_path = optarg;
            break;
        case 'm':
            if (parse_int_arg(optarg, 1, 1000000, "max-queue-len",
                              &g_config.max_queue_len) != 0) {
                return -1;
            }
            break;
        case 'F':
            printf("{\"pcre2\":%s}\n",
                   rules_pcre2_enabled() ? "true" : "false");
            return 1;
        case 'V':
            printf("%s\n", RAVELIN_VERSION);
            return 1;
        case 'h':
            usage(argv[0]);
            return 1;
        default:
            usage(argv[0]);
            return -1;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    struct nfq_handle *h = NULL;
    struct nfq_q_handle *qh = NULL;
    unsigned char buf[RECV_BUFFER];
    int status = 0;
    int parsed;

    g_config.rules_path = RAVELIN_RULES_FILE;
    g_config.alerts_path = RAVELIN_ALERTS_FILE;
    g_config.stats_path = NULL;
    g_config.queue_num = RAVELIN_QUEUE_NUM;
    g_config.max_queue_len = 4096;

    parsed = parse_args(argc, argv);
    if (parsed != 0) {
        return parsed > 0 ? 0 : 2;
    }

    if (strcmp(g_config.alerts_path, "-") == 0) {
        g_alerts = stdout;
    } else {
        g_alerts = fopen(g_config.alerts_path, "a");
        if (g_alerts == NULL) {
            fprintf(stderr, "ravelin-engine: cannot open alerts %s: %s\n",
                    g_config.alerts_path, strerror(errno));
            g_alerts = stdout;
        }
    }
    if (g_alerts != NULL) {
        setvbuf(g_alerts, NULL, _IOLBF, 0);
    }

    install_signals();
    if (open_queue(&h, &qh) != 0) {
        if (g_alerts != NULL && g_alerts != stdout) {
            fclose(g_alerts);
        }
        return 1;
    }

    {
        char rules_esc[1024];
        char alerts_esc[1024];
        json_escape(g_config.rules_path, rules_esc, sizeof(rules_esc));
        json_escape(g_config.alerts_path, alerts_esc, sizeof(alerts_esc));
        log_event("{\"event\":\"engine_start\",\"queue\":%d,"
                  "\"rules_file\":\"%s\",\"alerts_file\":\"%s\"}",
                  g_config.queue_num, rules_esc, alerts_esc);
    }

    g_rules = load_rules_or_empty();
    flush_stats(true);

    while (!g_stop) {
        struct pollfd pfd;
        int rc;
        ssize_t n;
        if (g_reload) {
            g_reload = 0;
            do_reload();
        }
        flush_stats(false);
        pfd.fd = nfq_fd(h);
        pfd.events = POLLIN;
        pfd.revents = 0;
        rc = poll(&pfd, 1, POLL_TIMEOUT_MS);
        if (rc < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "ravelin-engine: poll: %s\n", strerror(errno));
            status = 1;
            break;
        }
        if (rc == 0) continue;
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            fprintf(stderr, "ravelin-engine: queue fd closed\n");
            status = 1;
            break;
        }
        if (!(pfd.revents & POLLIN)) continue;
        n = recv(pfd.fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            fprintf(stderr, "ravelin-engine: recv: %s\n", strerror(errno));
            status = 1;
            break;
        }
        if (n == 0) continue;
        nfq_handle_packet(h, (char *)buf, (int)n);
    }

    flush_stats(true);
    nfq_destroy_queue(qh);
    nfq_close(h);
    rules_free(g_rules);
    if (g_alerts != NULL && g_alerts != stdout) {
        fclose(g_alerts);
    }
    return status;
}
