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

int main(void) {
    test_load_and_match_ipv4_payload_and_ports();
    test_ipv6_cidr_and_icmp();
    test_threshold_limit_and_window_reset();
    test_rejects_duplicate_sids_and_invalid_json();
    printf("c-engine rules_test: all tests passed\n");
    return 0;
}
