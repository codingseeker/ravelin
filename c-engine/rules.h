#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define RAVELIN_RULES_FILE "/run/ravelin/rules.json"
#define RAVELIN_QUEUE_NUM 100

struct inline_drop_rule {
    int family;
    uint8_t src[16];
    uint8_t prefix_len;
    uint16_t dst_port;
    uint8_t proto;
};

struct ruleset {
    bool nfqueue_present;
    bool nfqueue_enabled;
    struct inline_drop_rule *inline_drop;
    size_t inline_drop_count;
};

struct ruleset *rules_load(const char *path, char *err, size_t errlen);
void rules_free(struct ruleset *rs);
long rules_match(const struct ruleset *rs, int family, const uint8_t *src,
                 uint16_t sport, uint16_t dport, uint8_t proto);
