#define _DEFAULT_SOURCE 1

#include "rules.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <linux/netfilter.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define RECV_BUFFER 65536
#define POLL_TIMEOUT_MS 200
#define RAVELIN_VERSION "2.0.0"
#define DEFAULT_MAX_ALERTS_BYTES (50ULL * 1024ULL * 1024ULL)

struct engine_config {
    const char *rules_path;
    const char *alerts_path;
    const char *stats_path;
    int queue_num;
    int max_queue_len;
    uint64_t max_alerts_bytes;
};

static _Atomic(struct ruleset *) g_rules = NULL;
static struct engine_config g_config;
static FILE *g_alerts = NULL;
static uint64_t g_alerts_bytes = 0;
static int g_sig_pipe[2] = {-1, -1};
static atomic_int g_stop = 0;
static atomic_int g_reload = 0;
static uint64_t g_packets_inspected = 0;
static uint64_t g_alerts_emitted = 0;
static uint64_t g_packets_dropped = 0;
static uint64_t g_queue_overruns = 0;
static uint64_t g_reload_count = 0;
static uint64_t g_reload_errors = 0;
static size_t g_rules_loaded = 0;
static bool g_last_reload_ok = true;
static time_t g_last_reload_ts = 0;
static char g_last_reload_error[256] = "";
static bool g_stats_dirty = false;
static time_t g_last_stats_flush = 0;
static time_t g_last_overrun_log = 0;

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

static void rotate_alerts_if_needed(void) {
    char rotated[4096];
    int written;
    FILE *reopened;
    if (g_alerts == NULL || g_alerts == stdout || g_config.alerts_path == NULL) {
        return;
    }
    if (g_config.max_alerts_bytes == 0 ||
        g_alerts_bytes < g_config.max_alerts_bytes) {
        return;
    }
    written = snprintf(rotated, sizeof(rotated), "%s.1", g_config.alerts_path);
    if (written < 0 || (size_t)written >= sizeof(rotated)) {
        return;
    }
    fclose(g_alerts);
    g_alerts = NULL;
    if (rename(g_config.alerts_path, rotated) != 0) {
        g_alerts = fopen(g_config.alerts_path, "a");
        if (g_alerts != NULL) {
            setvbuf(g_alerts, NULL, _IOLBF, 0);
        }
        return;
    }
    reopened = fopen(g_config.alerts_path, "a");
    if (reopened != NULL) {
        g_alerts = reopened;
        setvbuf(g_alerts, NULL, _IOLBF, 0);
        g_alerts_bytes = 0;
    } else {
        g_alerts = stdout;
    }
}

static void emit_alert(const struct rule *rule,
                       const struct packet_info *pkt, int drop) {
    char ts[32];
    char src[INET6_ADDRSTRLEN];
    char dst[INET6_ADDRSTRLEN];
    char msg[2 * RAVELIN_MAX_MSG + 1];
    char tag[2 * RAVELIN_MAX_TAG + 1];
    FILE *out;
    int n;
    rotate_alerts_if_needed();
    out = g_alerts != NULL ? g_alerts : stdout;
    now_rfc3339(ts, sizeof(ts));
    format_addr(pkt->family, pkt->src, src, sizeof(src));
    format_addr(pkt->family, pkt->dst, dst, sizeof(dst));
    json_escape(rule->msg, msg, sizeof(msg));
    json_escape(rule->tag, tag, sizeof(tag));
    n = fprintf(out,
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
    if (n > 0 && out != stdout) {
        g_alerts_bytes += (uint64_t)n;
    }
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
    char err_esc[512];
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
    json_escape(g_last_reload_error, err_esc, sizeof(err_esc));
    fprintf(fp,
            "{\"packets_inspected\":%llu,\"alerts_emitted\":%llu,"
            "\"packets_dropped\":%llu,\"queue_overruns\":%llu,"
            "\"rules_loaded\":%zu,\"reload_count\":%llu,"
            "\"reload_errors\":%llu,\"last_reload_ok\":%s,"
            "\"last_reload_ts\":%lld,\"last_reload_error\":\"%s\"}\n",
            (unsigned long long)g_packets_inspected,
            (unsigned long long)g_alerts_emitted,
            (unsigned long long)g_packets_dropped,
            (unsigned long long)g_queue_overruns,
            g_rules_loaded,
            (unsigned long long)g_reload_count,
            (unsigned long long)g_reload_errors,
            g_last_reload_ok ? "true" : "false",
            (long long)g_last_reload_ts,
            err_esc);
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
    struct ruleset *rs;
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
    g_packets_inspected++;
    g_stats_dirty = true;
    rs = atomic_load_explicit(&g_rules, memory_order_acquire);
    if (rs != NULL) {
        drop = rules_evaluate(rs, &info, time(NULL), on_rule_event, &alert);
    }
    if (drop || alert.drop) {
        g_packets_dropped++;
    }

    nfq_set_verdict(qh, id, (drop || alert.drop) ? NF_DROP : NF_ACCEPT, 0, NULL);
    return 0;
}

static void on_signal(int sig) {
    int saved_errno = errno;
    char wake = (sig == SIGHUP) ? 'R' : 'S';
    if (sig == SIGHUP) {
        atomic_store_explicit(&g_reload, 1, memory_order_release);
    } else {
        atomic_store_explicit(&g_stop, 1, memory_order_release);
    }
    if (g_sig_pipe[1] >= 0) {
        ssize_t written = write(g_sig_pipe[1], &wake, 1);
        (void)written;
    }
    errno = saved_errno;
}

static int init_signal_pipe(void) {
    if (pipe(g_sig_pipe) != 0) {
        return -1;
    }
    for (int i = 0; i < 2; i++) {
        int flags = fcntl(g_sig_pipe[i], F_GETFL, 0);
        if (flags >= 0) {
            fcntl(g_sig_pipe[i], F_SETFL, flags | O_NONBLOCK);
        }
        fcntl(g_sig_pipe[i], F_SETFD, FD_CLOEXEC);
    }
    return 0;
}

static void drain_signal_pipe(void) {
    char tmp[64];
    if (g_sig_pipe[0] < 0) {
        return;
    }
    while (read(g_sig_pipe[0], tmp, sizeof(tmp)) > 0) {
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
        g_rules_loaded = rs->rule_count;
        g_last_reload_ok = true;
        g_last_reload_ts = time(NULL);
        g_last_reload_error[0] = '\0';
        return rs;
    }
    g_reload_errors++;
    g_last_reload_ok = false;
    g_last_reload_ts = time(NULL);
    snprintf(g_last_reload_error, sizeof(g_last_reload_error), "%s", err);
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
        g_reload_errors++;
        g_last_reload_ok = false;
        g_last_reload_ts = time(NULL);
        snprintf(g_last_reload_error, sizeof(g_last_reload_error), "%s", err);
        g_stats_dirty = true;
        flush_stats(true);
        log_reload_error(err);
        return;
    }
    old = atomic_exchange_explicit(&g_rules, fresh, memory_order_acq_rel);
    rules_free(old);
    g_rules_loaded = fresh->rule_count;
    g_reload_count++;
    g_last_reload_ok = true;
    g_last_reload_ts = time(NULL);
    g_last_reload_error[0] = '\0';
    g_stats_dirty = true;
    flush_stats(true);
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
            "[--stats PATH] [--max-queue-len N] [--max-alerts-bytes N] "
            "[--features] [--version]\n",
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

static int parse_u64_arg(const char *arg, uint64_t min_val, uint64_t max_val,
                         const char *name, uint64_t *out) {
    char *end = NULL;
    unsigned long long val;
    if (arg == NULL || arg[0] == '\0' || arg[0] == '-') {
        fprintf(stderr, "ravelin-engine: %s must be a non-negative integer\n", name);
        return -1;
    }
    errno = 0;
    val = strtoull(arg, &end, 10);
    if (errno != 0 || end == arg || *end != '\0' ||
        val < min_val || val > max_val) {
        fprintf(stderr, "ravelin-engine: %s out of range (%llu..%llu): %s\n",
                name, (unsigned long long)min_val,
                (unsigned long long)max_val, arg);
        return -1;
    }
    *out = (uint64_t)val;
    return 0;
}

static int parse_args(int argc, char **argv) {
    static const struct option options[] = {
        {"queue", required_argument, NULL, 'q'},
        {"rules", required_argument, NULL, 'r'},
        {"alerts", required_argument, NULL, 'a'},
        {"stats", required_argument, NULL, 's'},
        {"max-queue-len", required_argument, NULL, 'm'},
        {"max-alerts-bytes", required_argument, NULL, 'B'},
        {"features", no_argument, NULL, 'F'},
        {"version", no_argument, NULL, 'V'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0},
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "q:r:a:s:m:B:FVh", options, NULL)) != -1) {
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
        case 'B':
            if (parse_u64_arg(optarg, 1024ULL, 10000000000ULL,
                              "max-alerts-bytes",
                              &g_config.max_alerts_bytes) != 0) {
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
    g_config.max_alerts_bytes = DEFAULT_MAX_ALERTS_BYTES;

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
        } else {
            struct stat st;
            if (fstat(fileno(g_alerts), &st) == 0 && st.st_size > 0) {
                g_alerts_bytes = (uint64_t)st.st_size;
            }
        }
    }
    if (g_alerts != NULL) {
        setvbuf(g_alerts, NULL, _IOLBF, 0);
    }

    if (init_signal_pipe() != 0) {
        fprintf(stderr, "ravelin-engine: pipe: %s\n", strerror(errno));
        if (g_alerts != NULL && g_alerts != stdout) {
            fclose(g_alerts);
        }
        return 1;
    }
    install_signals();
    if (open_queue(&h, &qh) != 0) {
        close(g_sig_pipe[0]);
        close(g_sig_pipe[1]);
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

    atomic_store_explicit(&g_rules, load_rules_or_empty(), memory_order_release);
    flush_stats(true);

    while (!atomic_load_explicit(&g_stop, memory_order_acquire)) {
        struct pollfd pfds[2];
        int rc;
        ssize_t n;
        if (atomic_exchange_explicit(&g_reload, 0, memory_order_acq_rel)) {
            do_reload();
        }
        flush_stats(false);
        pfds[0].fd = nfq_fd(h);
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = g_sig_pipe[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        rc = poll(pfds, 2, POLL_TIMEOUT_MS);
        if (rc < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "ravelin-engine: poll: %s\n", strerror(errno));
            status = 1;
            break;
        }
        if (rc == 0) continue;
        if (pfds[1].revents & POLLIN) {
            drain_signal_pipe();
            if (atomic_load_explicit(&g_stop, memory_order_acquire)) {
                break;
            }
            if (atomic_exchange_explicit(&g_reload, 0, memory_order_acq_rel)) {
                do_reload();
            }
        }
        if (pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            fprintf(stderr, "ravelin-engine: queue fd closed\n");
            status = 1;
            break;
        }
        if (!(pfds[0].revents & POLLIN)) continue;
        n = recv(pfds[0].fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            if (errno == ENOBUFS) {
                time_t now = time(NULL);
                g_queue_overruns++;
                g_stats_dirty = true;
                if (now - g_last_overrun_log >= 5) {
                    g_last_overrun_log = now;
                    fprintf(stderr,
                            "ravelin-engine: netlink queue overrun (ENOBUFS), "
                            "total=%llu\n",
                            (unsigned long long)g_queue_overruns);
                }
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
    rules_free(atomic_exchange_explicit(&g_rules, NULL, memory_order_acq_rel));
    close(g_sig_pipe[0]);
    close(g_sig_pipe[1]);
    if (g_alerts != NULL && g_alerts != stdout) {
        fclose(g_alerts);
    }
    return status;
}
