#define _DEFAULT_SOURCE 1

#include "rules.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static struct ruleset *g_fuzz_rs = NULL;

static const char FUZZ_RULES_JSON[] =
    "{"
    "\"schema_version\":2,"
    "\"rules\":["
    "  {\"sid\":1001,\"rev\":1,\"action\":\"alert\",\"msg\":\"ssh\","
    "   \"proto\":\"tcp\",\"src\":[\"203.0.113.0/24\"],\"dst\":[],"
    "   \"sport\":[[1024,65535]],\"dport\":[[22,22],[2222,2222]],"
    "   \"payload\":{\"hex\":\"5353482d\",\"nocase\":true,\"offset\":0,\"depth\":64},"
    "   \"threshold\":{\"track\":\"by_src\",\"count\":5,\"seconds\":60}},"
    "  {\"sid\":1002,\"rev\":1,\"action\":\"drop\",\"msg\":\"multi\","
    "   \"proto\":\"tcp\",\"dport\":[[80,80]],"
    "   \"contents\":["
    "     {\"hex\":\"47455420\",\"nocase\":false,\"offset\":0,\"depth\":16},"
    "     {\"hex\":\"61646d696e\",\"nocase\":true,\"distance\":0,\"within\":32}"
    "   ]},"
    "  {\"sid\":1003,\"rev\":1,\"action\":\"block\",\"msg\":\"v6udp\","
    "   \"proto\":\"udp\",\"src\":[\"2001:db8::/32\"],\"dport\":[[53,53]],"
    "   \"threshold\":{\"track\":\"by_dst\",\"count\":3,\"seconds\":30}},"
    "  {\"sid\":1004,\"rev\":1,\"action\":\"honeypot-tag\",\"msg\":\"icmp\","
    "   \"proto\":\"icmp\",\"tag\":\"icmp-probe\"}"
    "]"
    "}";

static int fuzz_cb(const struct rule *rule, const struct packet_info *pkt,
                   void *ctx) {
    (void)pkt;
    (void)ctx;
    return (rule->action == ACTION_DROP || rule->action == ACTION_BLOCK) ? 1 : 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    char err[256];
    (void)argc;
    (void)argv;
    g_fuzz_rs = rules_load_mem(FUZZ_RULES_JSON, sizeof(FUZZ_RULES_JSON) - 1,
                               err, sizeof(err));
    if (g_fuzz_rs == NULL) {
        abort();
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct packet_info pkt;
    if (data == NULL || size == 0) {
        return 0;
    }
    if (data[0] == '{') {
        char err[256];
        struct ruleset *rs = rules_load_mem((const char *)data, size, err, sizeof(err));
        if (rs != NULL) {
            memset(&pkt, 0, sizeof(pkt));
            pkt.family = 2; /* AF_INET */
            pkt.proto = 6;  /* IPPROTO_TCP */
            pkt.dport = 80;
            pkt.payload = data;
            pkt.payload_len = size;
            rules_evaluate(rs, &pkt, 1000, fuzz_cb, NULL);
            rules_free(rs);
        }
        return 0;
    }
    if (packet_parse(data, size, &pkt) && g_fuzz_rs != NULL) {
        rules_evaluate(g_fuzz_rs, &pkt, 1000 + (time_t)(size & 0x3f), fuzz_cb, NULL);
    }
    return 0;
}
