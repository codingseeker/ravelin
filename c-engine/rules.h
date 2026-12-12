#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define RAVELIN_RULES_FILE "/run/ravelin/rules.json"
#define RAVELIN_ALERTS_FILE "/var/log/ravelin/alerts.jsonl"
#define RAVELIN_QUEUE_NUM 100
#define RAVELIN_MAX_MSG 512
#define RAVELIN_MAX_TAG 128
#define RAVELIN_MAX_CONTENTS 16
#define RAVELIN_MAX_PCRE 1024
#define RAVELIN_THRESHOLD_SLOTS 8192

enum rule_action {
    ACTION_ALERT = 0,
    ACTION_DROP = 1,
    ACTION_BLOCK = 2,
    ACTION_HONEYPOT_TAG = 3,
};

enum threshold_track {
    TRACK_NONE = 0,
    TRACK_BY_SRC = 1,
    TRACK_BY_DST = 2,
};

struct cidr {
    int family;
    uint8_t addr[16];
    uint8_t prefix_len;
};

struct port_range {
    uint16_t low;
    uint16_t high;
};

struct payload_pattern {
    uint8_t *bytes;
    size_t len;
    bool nocase;
    size_t offset;
    size_t depth;
    bool has_distance;
    int32_t distance;
    bool has_within;
    size_t within;
    bool present;
};

struct pcre_pattern {
    bool present;
    char *pattern;
    bool nocase;
    bool dotall;
    bool multiline;
#ifdef RAVELIN_ENABLE_PCRE2
    void *code;
#endif
};

struct threshold {
    enum threshold_track track;
    uint32_t count;
    uint32_t seconds;
    bool present;
};

struct rule {
    uint32_t sid;
    uint32_t rev;
    enum rule_action action;
    char msg[RAVELIN_MAX_MSG + 1];
    char tag[RAVELIN_MAX_TAG + 1];
    int proto;
    struct cidr *src;
    size_t src_count;
    struct cidr *dst;
    size_t dst_count;
    struct port_range *sport;
    size_t sport_count;
    struct port_range *dport;
    size_t dport_count;
    struct payload_pattern *contents;
    size_t content_count;
    struct pcre_pattern pcre;
    struct threshold threshold;
    uint32_t ttl_seconds;
};

struct packet_info {
    int family;
    uint8_t src[16];
    uint8_t dst[16];
    uint16_t sport;
    uint16_t dport;
    uint8_t proto;
    const uint8_t *payload;
    size_t payload_len;
};

struct threshold_entry {
    bool used;
    uint32_t sid;
    int family;
    uint8_t addr[16];
    time_t window_start;
    uint32_t count;
    bool fired;
};

struct ruleset {
    struct rule *rules;
    size_t rule_count;
    struct threshold_entry *thresholds;
    size_t threshold_count;
};

bool packet_parse(const uint8_t *data, size_t len, struct packet_info *out);
bool rules_pcre2_enabled(void);

struct ruleset *rules_load(const char *path, char *err, size_t errlen);
struct ruleset *rules_load_mem(const char *js, size_t len,
                               char *err, size_t errlen);
void rules_free(struct ruleset *rs);

typedef int (*rules_event_cb)(const struct rule *rule,
                              const struct packet_info *pkt, void *ctx);

int rules_evaluate(struct ruleset *rs, const struct packet_info *pkt,
                   time_t now, rules_event_cb cb, void *ctx);
