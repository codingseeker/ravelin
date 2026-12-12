#define _DEFAULT_SOURCE 1

#include "rules.h"

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct test_ctx {
    uint32_t sids[16];
    enum rule_action actions[16];
    size_t count;
};

static int record_cb(const struct rule *rule, const struct packet_info *pkt,
                     void *ctx) {
    struct test_ctx *tctx = ctx;
    (void)pkt;
    assert(tctx->count < 16);
    tctx->sids[tctx->count] = rule->sid;
    tctx->actions[tctx->count] = rule->action;
    tctx->count++;
    return (rule->action == ACTION_DROP || rule->action == ACTION_BLOCK) ? 1 : 0;
}

static char *write_temp_rules(const char *json_text) {
    static char path[] = "/tmp/ravelin-c-test-XXXXXX";
    char *copy = strdup(path);
    int fd;
    size_t len = strlen(json_text);
    assert(copy != NULL);
    fd = mkstemp(copy);
    assert(fd >= 0);
    assert(write(fd, json_text, len) == (ssize_t)len);
    close(fd);
    return copy;
}

static void make_ipv4_pkt(struct packet_info *pkt, const char *src,
                          const char *dst, uint8_t proto, uint16_t sport,
                          uint16_t dport, const uint8_t *payload,
                          size_t payload_len) {
    memset(pkt, 0, sizeof(*pkt));
    pkt->family = AF_INET;
    assert(inet_pton(AF_INET, src, pkt->src) == 1);
    assert(inet_pton(AF_INET, dst, pkt->dst) == 1);
    pkt->proto = proto;
    pkt->sport = sport;
    pkt->dport = dport;
    pkt->payload = payload;
    pkt->payload_len = payload_len;
}

static void make_ipv6_pkt(struct packet_info *pkt, const char *src,
                          const char *dst, uint8_t proto, uint16_t sport,
                          uint16_t dport, const uint8_t *payload,
                          size_t payload_len) {
    memset(pkt, 0, sizeof(*pkt));
    pkt->family = AF_INET6;
    assert(inet_pton(AF_INET6, src, pkt->src) == 1);
    assert(inet_pton(AF_INET6, dst, pkt->dst) == 1);
    pkt->proto = proto;
    pkt->sport = sport;
    pkt->dport = dport;
    pkt->payload = payload;
    pkt->payload_len = payload_len;
}

static void test_load_and_match_ipv4_payload_and_ports(void) {
    const char *json_text =
        "{"
        "\"schema_version\":2,"
        "\"rules\":["
        "  {\"sid\":1001,\"rev\":1,\"action\":\"alert\",\"msg\":\"SSH decoy\","
        "   \"proto\":\"tcp\",\"src\":[\"203.0.113.0/24\"],\"dst\":[],"
        "   \"sport\":[[1024,65535]],\"dport\":[[2222,2222]],"
        "   \"payload\":{\"hex\":\"5353482d\",\"nocase\":true,\"offset\":0,\"depth\":16},"
        "   \"ttl_seconds\":600,\"tag\":\"ssh-decoy\"},"
        "  {\"sid\":1002,\"rev\":1,\"action\":\"block\",\"msg\":\"Telnet\","
        "   \"proto\":\"tcp\",\"src\":[],\"dst\":[],"
        "   \"sport\":[],\"dport\":[[23,23]],\"ttl_seconds\":300}"
        "]"
        "}";
    char *path = write_temp_rules(json_text);
    char err[256];
    struct ruleset *rs = rules_load(path, err, sizeof(err));
    struct packet_info pkt;
    struct test_ctx ctx;
    int drop;
    const uint8_t ssh_banner[] = "ssh-2.0-test";

    assert(rs != NULL);
    assert(rs->rule_count == 2);

    make_ipv4_pkt(&pkt, "203.0.113.7", "192.0.2.10", IPPROTO_TCP, 50000, 2222,
                  ssh_banner, sizeof(ssh_banner) - 1);
    memset(&ctx, 0, sizeof(ctx));
    drop = rules_evaluate(rs, &pkt, 1000, record_cb, &ctx);
    assert(drop == 0);
    assert(ctx.count == 1);
    assert(ctx.sids[0] == 1001);

    make_ipv4_pkt(&pkt, "203.0.113.7", "192.0.2.10", IPPROTO_TCP, 500, 2222,
                  ssh_banner, sizeof(ssh_banner) - 1);
    memset(&ctx, 0, sizeof(ctx));
    drop = rules_evaluate(rs, &pkt, 1000, record_cb, &ctx);
    assert(drop == 0);
    assert(ctx.count == 0);

    make_ipv4_pkt(&pkt, "198.51.100.9", "192.0.2.10", IPPROTO_TCP, 44444, 23,
                  NULL, 0);
    memset(&ctx, 0, sizeof(ctx));
    drop = rules_evaluate(rs, &pkt, 1000, record_cb, &ctx);
    assert(drop == 1);
    assert(ctx.count == 1);
    assert(ctx.sids[0] == 1002);

    rules_free(rs);
    unlink(path);
    free(path);
}

static void test_ipv6_cidr_and_icmp(void) {
    const char *json_text =
        "{"
        "\"schema_version\":2,"
        "\"rules\":["
        "  {\"sid\":2001,\"rev\":1,\"action\":\"drop\",\"msg\":\"v6 icmp\","
        "   \"proto\":\"icmp\",\"src\":[\"2001:db8::/32\"],\"dst\":[]}"
        "]"
        "}";
    char *path = write_temp_rules(json_text);
    char err[256];
    struct ruleset *rs = rules_load(path, err, sizeof(err));
    struct packet_info pkt;
    struct test_ctx ctx;
    int drop;

    assert(rs != NULL);
    make_ipv6_pkt(&pkt, "2001:db8::42", "2001:db8::1", IPPROTO_ICMPV6, 0, 0,
                  NULL, 0);
    memset(&ctx, 0, sizeof(ctx));
    drop = rules_evaluate(rs, &pkt, 1000, record_cb, &ctx);
    assert(drop == 1);
    assert(ctx.count == 1);
    assert(ctx.sids[0] == 2001);

    make_ipv6_pkt(&pkt, "2001:db9::42", "2001:db8::1", IPPROTO_ICMPV6, 0, 0,
                  NULL, 0);
    memset(&ctx, 0, sizeof(ctx));
    drop = rules_evaluate(rs, &pkt, 1000, record_cb, &ctx);
    assert(drop == 0);
    assert(ctx.count == 0);

    rules_free(rs);
    unlink(path);
    free(path);
}

static void test_threshold_limit_and_window_reset(void) {
    const char *json_text =
        "{"
        "\"schema_version\":2,"
        "\"rules\":["
        "  {\"sid\":3001,\"rev\":1,\"action\":\"block\",\"msg\":\"scan\","
        "   \"proto\":\"tcp\",\"dport\":[[22,22]],"
        "   \"threshold\":{\"track\":\"by_src\",\"count\":3,\"seconds\":10}}"
        "]"
        "}";
    char *path = write_temp_rules(json_text);
    char err[256];
    struct ruleset *rs = rules_load(path, err, sizeof(err));
    struct packet_info pkt;
    struct test_ctx ctx;

    assert(rs != NULL);
    make_ipv4_pkt(&pkt, "203.0.113.55", "192.0.2.10", IPPROTO_TCP, 12345, 22,
                  NULL, 0);

    memset(&ctx, 0, sizeof(ctx));
    assert(rules_evaluate(rs, &pkt, 100, record_cb, &ctx) == 0);
    assert(ctx.count == 0);
    assert(rules_evaluate(rs, &pkt, 101, record_cb, &ctx) == 0);
    assert(ctx.count == 0);

    /* Third hit crosses threshold: emit alert and drop */
    assert(rules_evaluate(rs, &pkt, 102, record_cb, &ctx) == 1);
    assert(ctx.count == 1);

    /* Fourth hit in same window still drops without re-emitting alert */
    memset(&ctx, 0, sizeof(ctx));
    assert(rules_evaluate(rs, &pkt, 103, record_cb, &ctx) == 1);
    assert(ctx.count == 0);

    /* After window expires, counter resets */
    assert(rules_evaluate(rs, &pkt, 115, record_cb, &ctx) == 0);
    assert(ctx.count == 0);

    rules_free(rs);
    unlink(path);
    free(path);
}

static void test_rejects_duplicate_sids_and_invalid_json(void) {
    char err[256];
    char *dup_path = write_temp_rules(
        "{\"rules\":[{\"sid\":1,\"action\":\"alert\"},"
        "{\"sid\":1,\"action\":\"drop\"}]}");
    assert(rules_load(dup_path, err, sizeof(err)) == NULL);
    assert(strstr(err, "duplicate sid") != NULL);
    unlink(dup_path);
    free(dup_path);

    char *bad_rev = write_temp_rules(
        "{\"rules\":[{\"sid\":1,\"rev\":0,\"action\":\"alert\"}]}");
    assert(rules_load(bad_rev, err, sizeof(err)) == NULL);
    unlink(bad_rev);
    free(bad_rev);
}

static void test_packet_bounds_and_fragment_safety(void) {
    struct packet_info pkt;

    assert(!packet_parse(NULL, 0, &pkt));
    uint8_t tiny[10] = {0x45};
    assert(!packet_parse(tiny, sizeof(tiny), &pkt));

    /* IPv4 with ihl < 5 (0x43) and tot_len < ihl */
    uint8_t bad_ihl[20] = {0x43, 0, 0, 20};
    assert(!packet_parse(bad_ihl, sizeof(bad_ihl), &pkt));

    uint8_t bad_tot[20] = {0x45, 0, 0, 12};
    assert(!packet_parse(bad_tot, sizeof(bad_tot), &pkt));

    /* Valid IPv4 + UDP with Ethernet trailing padding must clamp payload */
    uint8_t udp_padded[40] = {
        0x45, 0x00, 0x00, 32, 0, 0, 0, 0, 64, IPPROTO_UDP, 0, 0,
        192, 0, 2, 1, 192, 0, 2, 2,
        0x12, 0x34, 0x00, 0x35, 0x00, 12, 0, 0,
        'A', 'B', 'C', 'D',
        'P', 'A', 'D', 'D', 'I', 'N', 'G', '!'
    };
    assert(packet_parse(udp_padded, sizeof(udp_padded), &pkt));
    assert(pkt.family == AF_INET);
    assert(pkt.sport == 0x1234 && pkt.dport == 53);
    assert(pkt.payload_len == 4);
    assert(memcmp(pkt.payload, "ABCD", 4) == 0);

    /* IPv4 non-initial fragment must not parse transport */
    uint8_t ipv4_frag[28] = {
        0x45, 0x00, 0x00, 28, 0, 0, 0x00, 0x01, 64, IPPROTO_TCP, 0, 0,
        192, 0, 2, 1, 192, 0, 2, 2,
        0x00, 0x50, 0x00, 0x16, 0, 0, 0, 0
    };
    assert(packet_parse(ipv4_frag, sizeof(ipv4_frag), &pkt));
    assert(pkt.sport == 0 && pkt.dport == 0 && pkt.payload == NULL);

    /* IPv4 + TCP with truncated header / invalid doff */
    uint8_t tcp_bad_doff[40] = {
        0x45, 0x00, 0x00, 40, 0, 0, 0, 0, 64, IPPROTO_TCP, 0, 0,
        192, 0, 2, 1, 192, 0, 2, 2,
        0x11, 0x22, 0x00, 0x16, 0, 0, 0, 0, 0, 0, 0, 0, 0x30, 0, 0, 0, 0, 0, 0, 0
    };
    assert(packet_parse(tcp_bad_doff, sizeof(tcp_bad_doff), &pkt));
    assert(pkt.sport == 0 && pkt.dport == 0 && pkt.payload == NULL);

    /* IPv4 + UDP with udp_len < 8 */
    uint8_t udp_bad_len[28] = {
        0x45, 0x00, 0x00, 28, 0, 0, 0, 0, 64, IPPROTO_UDP, 0, 0,
        192, 0, 2, 1, 192, 0, 2, 2,
        0x11, 0x22, 0x00, 0x35, 0x00, 0x04, 0, 0
    };
    assert(packet_parse(udp_bad_len, sizeof(udp_bad_len), &pkt));
    assert(pkt.sport == 0 && pkt.dport == 0 && pkt.payload == NULL);

    /* IPv6 Hop-by-Hop + Fragment (non-initial) must not parse transport */
    uint8_t ipv6_frag[56] = {
        0x60, 0, 0, 0, 0, 16, IPPROTO_HOPOPTS, 64,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        IPPROTO_FRAGMENT, 0, 0, 0, 0, 0, 0, 0,
        IPPROTO_TCP, 0, 0x00, 0x08, 0, 0, 0, 1
    };
    assert(packet_parse(ipv6_frag, sizeof(ipv6_frag), &pkt));
    assert(pkt.family == AF_INET6);
    assert(pkt.proto == IPPROTO_TCP);
    assert(pkt.sport == 0 && pkt.dport == 0 && pkt.payload == NULL);

    /* IPv6 truncated extension header must not crash or overread */
    uint8_t ipv6_trunc_ext[43] = {
        0x60, 0, 0, 0, 0, 3, IPPROTO_DSTOPTS, 64,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        IPPROTO_TCP, 2, 0
    };
    assert(packet_parse(ipv6_trunc_ext, sizeof(ipv6_trunc_ext), &pkt));
    assert(pkt.proto == IPPROTO_DSTOPTS && pkt.payload == NULL);
}

static void test_multi_content_distance_within_and_backtracking(void) {
    /* "AB" then "YY" with distance:0, within:4; tests backtracking */
    const char *json_text =
        "{"
        "\"schema_version\":2,"
        "\"rules\":["
        "  {\"sid\":4001,\"rev\":1,\"action\":\"drop\",\"msg\":\"multi\","
        "   \"proto\":\"tcp\",\"dport\":[[80,80]],"
        "   \"contents\":["
        "     {\"hex\":\"4142\",\"nocase\":false,\"offset\":0,\"depth\":0},"
        "     {\"hex\":\"5959\",\"nocase\":true,\"distance\":0,\"within\":4}"
        "   ]}"
        "]"
        "}";
    char *path = write_temp_rules(json_text);
    char err[256];
    struct ruleset *rs = rules_load(path, err, sizeof(err));
    struct packet_info pkt;
    struct test_ctx ctx;

    assert(rs != NULL);

    /* First "AB" followed by "_XX_" fails within:4, second "AB" followed by "_yy" matches */
    const uint8_t match_buf[] = "AB_XX_AB_yy";
    make_ipv4_pkt(&pkt, "203.0.113.5", "192.0.2.10", IPPROTO_TCP, 1111, 80,
                  match_buf, sizeof(match_buf) - 1);
    memset(&ctx, 0, sizeof(ctx));
    assert(rules_evaluate(rs, &pkt, 1000, record_cb, &ctx) == 1);
    assert(ctx.count == 1 && ctx.sids[0] == 4001);

    /* "YY" too far after "AB" (> within:4) */
    const uint8_t miss_buf[] = "AB_XXXXX_YY";
    make_ipv4_pkt(&pkt, "203.0.113.5", "192.0.2.10", IPPROTO_TCP, 1111, 80,
                  miss_buf, sizeof(miss_buf) - 1);
    memset(&ctx, 0, sizeof(ctx));
    assert(rules_evaluate(rs, &pkt, 1000, record_cb, &ctx) == 0);
    assert(ctx.count == 0);

    rules_free(rs);
    unlink(path);
    free(path);

    /* Reject distance on first content clause and mixing payload+contents */
    char *bad_rel = write_temp_rules(
        "{\"rules\":[{\"sid\":4002,\"action\":\"alert\","
        "\"contents\":[{\"hex\":\"4142\",\"distance\":1}]}]}");
    assert(rules_load(bad_rel, err, sizeof(err)) == NULL);
    unlink(bad_rel);
    free(bad_rel);

    char *bad_both = write_temp_rules(
        "{\"rules\":[{\"sid\":4003,\"action\":\"alert\","
        "\"payload\":{\"hex\":\"41\"},\"contents\":[{\"hex\":\"42\"}]}]}");
    assert(rules_load(bad_both, err, sizeof(err)) == NULL);
    unlink(bad_both);
    free(bad_both);

    /* Verify PCRE behavior matches build configuration */
    char *pcre_path = write_temp_rules(
        "{\"rules\":[{\"sid\":4004,\"action\":\"drop\","
        "\"pcre\":{\"pattern\":\"^GET /admin\",\"nocase\":true}}]}");
    struct ruleset *pcre_rs = rules_load(pcre_path, err, sizeof(err));
    if (rules_pcre2_enabled()) {
        assert(pcre_rs != NULL);
        const uint8_t http[] = "get /admin HTTP/1.1";
        make_ipv4_pkt(&pkt, "203.0.113.5", "192.0.2.10", IPPROTO_TCP, 1111, 80,
                      http, sizeof(http) - 1);
        memset(&ctx, 0, sizeof(ctx));
        assert(rules_evaluate(pcre_rs, &pkt, 1000, record_cb, &ctx) == 1);
        rules_free(pcre_rs);
    } else {
        assert(pcre_rs == NULL);
        assert(strstr(err, "PCRE2") != NULL);
    }
    unlink(pcre_path);
    free(pcre_path);
}

int main(void) {
    test_load_and_match_ipv4_payload_and_ports();
    test_ipv6_cidr_and_icmp();
    test_threshold_limit_and_window_reset();
    test_rejects_duplicate_sids_and_invalid_json();
    test_packet_bounds_and_fragment_safety();
    test_multi_content_distance_within_and_backtracking();
    printf("c-engine rules_test: all tests passed\n");
    return 0;
}
