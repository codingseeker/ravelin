#define _DEFAULT_SOURCE 1

#include "rules.h"
#include "jsmn.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_RULES_FILE (8 * 1024 * 1024)
#define INITIAL_TOKENS 256
#define MAX_TOKENS (1024 * 1024)

struct jdoc {
    const char *js;
    const jsmntok_t *tokens;
    int count;
};

static bool tok_eq(const char *js, const jsmntok_t *tok, const char *s) {
    size_t len = (size_t)(tok->end - tok->start);
    size_t want = strlen(s);
    return tok->type == JSMN_STRING && len == want &&
           memcmp(js + tok->start, s, len) == 0;
}

static int tok_skip(const struct jdoc *doc, int idx) {
    int total = 1;
    int remaining;
    if (idx < 0 || idx >= doc->count) {
        return 0;
    }
    if (doc->tokens[idx].type == JSMN_ARRAY) {
        remaining = doc->tokens[idx].size;
        while (remaining > 0) {
            int child = idx + total;
            int skip;
            if (child >= doc->count) {
                break;
            }
            skip = tok_skip(doc, child);
            if (skip <= 0) {
                break;
            }
            total += skip;
            remaining--;
        }
        return total;
    }
    if (doc->tokens[idx].type == JSMN_OBJECT) {
        remaining = doc->tokens[idx].size;
        while (remaining > 0) {
            int key_idx = idx + total;
            int val_idx;
            int skip;
            if (key_idx >= doc->count) {
                break;
            }
            val_idx = key_idx + 1;
            if (val_idx >= doc->count) {
                break;
            }
            skip = tok_skip(doc, val_idx);
            if (skip <= 0) {
                break;
            }
            total += 1 + skip;
            remaining--;
        }
        return total;
    }
    return total;
}

static int obj_get(const struct jdoc *doc, int obj_idx, const char *key) {
    int idx;
    int remaining;
    if (obj_idx < 0 || obj_idx >= doc->count) {
        return -1;
    }
    if (doc->tokens[obj_idx].type != JSMN_OBJECT) {
        return -1;
    }
    idx = obj_idx + 1;
    remaining = doc->tokens[obj_idx].size;
    while (remaining > 0 && idx + 1 < doc->count) {
        int key_idx = idx;
        int val_idx = idx + 1;
        int skip;
        if (tok_eq(doc->js, &doc->tokens[key_idx], key)) {
            return val_idx;
        }
        skip = tok_skip(doc, val_idx);
        if (skip <= 0) {
            break;
        }
        idx = val_idx + skip;
        remaining--;
    }
    return -1;
}

static bool tok_is_bool(const char *js, const jsmntok_t *tok, bool *out) {
    size_t len;
    if (tok->type != JSMN_PRIMITIVE) {
        return false;
    }
    len = (size_t)(tok->end - tok->start);
    if (len == 4 && memcmp(js + tok->start, "true", 4) == 0) {
        *out = true;
        return true;
    }
    if (len == 5 && memcmp(js + tok->start, "false", 5) == 0) {
        *out = false;
        return true;
    }
    return false;
}

static bool tok_is_null(const char *js, const jsmntok_t *tok) {
    size_t len = (size_t)(tok->end - tok->start);
    return tok->type == JSMN_PRIMITIVE && len == 4 &&
           memcmp(js + tok->start, "null", 4) == 0;
}

static bool tok_to_u32(const char *js, const jsmntok_t *tok, uint32_t *out) {
    char buf[24];
    size_t len;
    char *end = NULL;
    unsigned long long value;
    if (tok->type != JSMN_PRIMITIVE) {
        return false;
    }
    len = (size_t)(tok->end - tok->start);
    if (len == 0 || len >= sizeof(buf)) {
        return false;
    }
    memcpy(buf, js + tok->start, len);
    buf[len] = '\0';
    if (buf[0] < '0' || buf[0] > '9') {
        return false;
    }
    errno = 0;
    value = strtoull(buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0' || value > UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)value;
    return true;
}

static bool tok_to_port(const char *js, const jsmntok_t *tok, uint16_t *out) {
    uint32_t value;
    if (!tok_to_u32(js, tok, &value) || value > 65535) {
        return false;
    }
    *out = (uint16_t)value;
    return true;
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static bool append_utf8(char *out, size_t outlen, size_t *pos, unsigned cp) {
    if (cp <= 0x7f) {
        if (*pos + 1 >= outlen) return false;
        out[(*pos)++] = (char)cp;
    } else if (cp <= 0x7ff) {
        if (*pos + 2 >= outlen) return false;
        out[(*pos)++] = (char)(0xc0 | (cp >> 6));
        out[(*pos)++] = (char)(0x80 | (cp & 0x3f));
    } else {
        if (*pos + 3 >= outlen) return false;
        out[(*pos)++] = (char)(0xe0 | (cp >> 12));
        out[(*pos)++] = (char)(0x80 | ((cp >> 6) & 0x3f));
        out[(*pos)++] = (char)(0x80 | (cp & 0x3f));
    }
    return true;
}

static bool tok_to_json_string(const char *js, const jsmntok_t *tok, char *out,
                               size_t outlen) {
    size_t len;
    size_t pos = 0;
    size_t i;
    if (tok->type != JSMN_STRING || outlen == 0) {
        return false;
    }
    len = (size_t)(tok->end - tok->start);
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)js[tok->start + (int)i];
        if (c != '\\') {
            if (pos + 1 >= outlen) return false;
            out[pos++] = (char)c;
            continue;
        }
        if (++i >= len) return false;
        c = (unsigned char)js[tok->start + (int)i];
        switch (c) {
        case '"': case '\\': case '/':
            if (pos + 1 >= outlen) return false;
            out[pos++] = (char)c;
            break;
        case 'b':
            if (pos + 1 >= outlen) return false;
            out[pos++] = '\b';
            break;
        case 'f':
            if (pos + 1 >= outlen) return false;
            out[pos++] = '\f';
            break;
        case 'n':
            if (pos + 1 >= outlen) return false;
            out[pos++] = '\n';
            break;
        case 'r':
            if (pos + 1 >= outlen) return false;
            out[pos++] = '\r';
            break;
        case 't':
            if (pos + 1 >= outlen) return false;
            out[pos++] = '\t';
            break;
        case 'u': {
            unsigned cp = 0;
            int k;
            if (i + 4 >= len) return false;
            for (k = 1; k <= 4; k++) {
                int digit = hex_digit(js[tok->start + (int)(i + (size_t)k)]);
                if (digit < 0) return false;
                cp = (cp << 4) | (unsigned)digit;
            }
            i += 4;
            if (!append_utf8(out, outlen, &pos, cp)) return false;
            break;
        }
        default:
            return false;
        }
    }
    out[pos] = '\0';
    return true;
}

static int parse_cidr(const char *text, int *family, uint8_t *addr,
                      uint8_t *prefix_len) {
    char buf[64];
    char *slash;
    char *end = NULL;
    long prefix = -1;
    size_t len = strlen(text);
    if (len == 0 || len >= sizeof(buf)) {
        return -1;
    }
    memcpy(buf, text, len + 1);
    slash = strchr(buf, '/');
    if (slash != NULL) {
        *slash = '\0';
        prefix = strtol(slash + 1, &end, 10);
        if (end == slash + 1 || *end != '\0' || prefix < 0) {
            return -1;
        }
    }
    if (inet_pton(AF_INET, buf, addr) == 1) {
        if (prefix < 0) prefix = 32;
        if (prefix > 32) return -1;
        *family = AF_INET;
        *prefix_len = (uint8_t)prefix;
        return 0;
    }
    if (inet_pton(AF_INET6, buf, addr) == 1) {
        if (prefix < 0) prefix = 128;
        if (prefix > 128) return -1;
        *family = AF_INET6;
        *prefix_len = (uint8_t)prefix;
        return 0;
    }
    return -1;
}

static int parse_cidr_tok(const char *js, const jsmntok_t *tok, int *family,
                          uint8_t *addr, uint8_t *prefix_len) {
    char buf[64];
    size_t len;
    if (tok->type != JSMN_STRING) {
        return -1;
    }
    len = (size_t)(tok->end - tok->start);
    if (len == 0 || len >= sizeof(buf)) {
        return -1;
    }
    memcpy(buf, js + tok->start, len);
    buf[len] = '\0';
    return parse_cidr(buf, family, addr, prefix_len);
}

static bool parse_proto(const char *js, const jsmntok_t *tok, int *proto) {
    if (tok->type != JSMN_STRING) {
        return false;
    }
    if (tok_eq(js, tok, "any")) {
        *proto = -1;
        return true;
    }
    if (tok_eq(js, tok, "tcp")) {
        *proto = IPPROTO_TCP;
        return true;
    }
    if (tok_eq(js, tok, "udp")) {
        *proto = IPPROTO_UDP;
        return true;
    }
    if (tok_eq(js, tok, "icmp")) {
        *proto = -2;
        return true;
    }
    return false;
}

static int parse_action(const char *js, const jsmntok_t *tok,
                        enum rule_action *action) {
    if (tok->type != JSMN_STRING) {
        return -1;
    }
    if (tok_eq(js, tok, "alert")) {
        *action = ACTION_ALERT;
        return 0;
    }
    if (tok_eq(js, tok, "drop")) {
        *action = ACTION_DROP;
        return 0;
    }
    if (tok_eq(js, tok, "block")) {
        *action = ACTION_BLOCK;
        return 0;
    }
    if (tok_eq(js, tok, "honeypot-tag")) {
        *action = ACTION_HONEYPOT_TAG;
        return 0;
    }
    return -1;
}

static char *read_file(const char *path, size_t *out_len, char *err,
                       size_t errlen) {
    FILE *file;
    long size;
    char *buf;
    size_t got;
    file = fopen(path, "rb");
    if (file == NULL) {
        snprintf(err, errlen, "cannot open %s: %s", path, strerror(errno));
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        snprintf(err, errlen, "cannot seek %s: %s", path, strerror(errno));
        fclose(file);
        return NULL;
    }
    size = ftell(file);
    if (size < 0) {
        snprintf(err, errlen, "cannot tell %s: %s", path, strerror(errno));
        fclose(file);
        return NULL;
    }
    if ((unsigned long)size > MAX_RULES_FILE) {
        snprintf(err, errlen, "rules file too large: %s", path);
        fclose(file);
        return NULL;
    }
    if (fseek(file, 0, SEEK_SET) != 0) {
        snprintf(err, errlen, "cannot rewind %s: %s", path, strerror(errno));
        fclose(file);
        return NULL;
    }
    buf = malloc((size_t)size + 1);
    if (buf == NULL) {
        snprintf(err, errlen, "out of memory reading %s", path);
        fclose(file);
        return NULL;
    }
    got = fread(buf, 1, (size_t)size, file);
    if (got != (size_t)size) {
        snprintf(err, errlen, "cannot read %s: %s", path, strerror(errno));
        free(buf);
        fclose(file);
        return NULL;
    }
    buf[got] = '\0';
    fclose(file);
    *out_len = got;
    return buf;
}

static jsmntok_t *parse_tokens(const char *js, size_t len, int *out_count,
                               char *err, size_t errlen) {
    size_t cap = INITIAL_TOKENS;
    jsmntok_t *tokens = NULL;
    for (;;) {
        jsmntok_t *grown = realloc(tokens, cap * sizeof(*tokens));
        jsmn_parser parser;
        int result;
        if (grown == NULL) {
            free(tokens);
            snprintf(err, errlen, "out of memory parsing rules");
            return NULL;
        }
        tokens = grown;
        jsmn_init(&parser);
        result = jsmn_parse(&parser, js, len, tokens, (unsigned int)cap);
        if (result == JSMN_ERROR_NOMEM) {
            if (cap >= MAX_TOKENS) {
                free(tokens);
                snprintf(err, errlen, "rules file has too many tokens");
                return NULL;
            }
            cap *= 2;
            continue;
        }
        if (result < 0) {
            free(tokens);
            snprintf(err, errlen, "invalid JSON: %d", result);
            return NULL;
        }
        if (result == 0 || tokens[0].type != JSMN_OBJECT) {
            free(tokens);
            snprintf(err, errlen, "rules JSON root must be an object");
            return NULL;
        }
        *out_count = result;
        return tokens;
    }
}

static void free_rule_fields(struct rule *rule) {
    free(rule->src);
    free(rule->dst);
    free(rule->sport);
    free(rule->dport);
    free(rule->payload.bytes);
    rule->src = NULL;
    rule->dst = NULL;
    rule->sport = NULL;
    rule->dport = NULL;
    rule->payload.bytes = NULL;
    rule->payload.present = false;
}

static int parse_cidr_array(const struct jdoc *doc, int arr_idx,
                            struct cidr **out, size_t *out_count,
                            char *err, size_t errlen) {
    size_t count;
    int idx;
    struct cidr *items;
    *out = NULL;
    *out_count = 0;
    if (arr_idx < 0) {
        return 0;
    }
    if (doc->tokens[arr_idx].type != JSMN_ARRAY) {
        snprintf(err, errlen, "address list must be an array");
        return -1;
    }
    count = (size_t)doc->tokens[arr_idx].size;
    if (count == 0) {
        return 0;
    }
    items = calloc(count, sizeof(*items));
    if (items == NULL) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    idx = arr_idx + 1;
    for (size_t i = 0; i < count; i++) {
        if (idx < 0 || idx >= doc->count ||
            parse_cidr_tok(doc->js, &doc->tokens[idx], &items[i].family,
                           items[i].addr, &items[i].prefix_len) != 0) {
            snprintf(err, errlen, "invalid CIDR in address list");
            free(items);
            return -1;
        }
        idx += tok_skip(doc, idx);
    }
    *out = items;
    *out_count = count;
    return 0;
}

static int parse_port_ranges(const struct jdoc *doc, int arr_idx,
                             struct port_range **out, size_t *out_count,
                             char *err, size_t errlen) {
    size_t count;
    int idx;
    struct port_range *items;
    *out = NULL;
    *out_count = 0;
    if (arr_idx < 0) {
        return 0;
    }
    if (doc->tokens[arr_idx].type != JSMN_ARRAY) {
        snprintf(err, errlen, "port list must be an array");
        return -1;
    }
    count = (size_t)doc->tokens[arr_idx].size;
    if (count == 0) {
        return 0;
    }
    items = calloc(count, sizeof(*items));
    if (items == NULL) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    idx = arr_idx + 1;
    for (size_t i = 0; i < count; i++) {
        int low_idx;
        int high_idx;
        if (idx < 0 || idx >= doc->count ||
            doc->tokens[idx].type != JSMN_ARRAY ||
            doc->tokens[idx].size != 2) {
            snprintf(err, errlen, "port range must be [low, high]");
            free(items);
            return -1;
        }
        low_idx = idx + 1;
        high_idx = low_idx + 1;
        if (!tok_to_port(doc->js, &doc->tokens[low_idx], &items[i].low) ||
            !tok_to_port(doc->js, &doc->tokens[high_idx], &items[i].high) ||
            items[i].low > items[i].high) {
            snprintf(err, errlen, "invalid port range");
            free(items);
            return -1;
        }
        idx += tok_skip(doc, idx);
    }
    *out = items;
    *out_count = count;
    return 0;
}

static int parse_payload(const struct jdoc *doc, int rule_idx,
                         struct payload_pattern *out, char *err,
                         size_t errlen) {
    int payload_idx;
    int hex_idx;
    char hex[2 * 4096 + 1];
    size_t hex_len;
    size_t bytes_len;
    uint32_t value;
    int offset_idx;
    int depth_idx;
    int nocase_idx;
    bool nocase = false;
    memset(out, 0, sizeof(*out));
    payload_idx = obj_get(doc, rule_idx, "payload");
    if (payload_idx < 0 || tok_is_null(doc->js, &doc->tokens[payload_idx])) {
        return 0;
    }
    if (doc->tokens[payload_idx].type != JSMN_OBJECT) {
        snprintf(err, errlen, "payload must be an object");
        return -1;
    }
    hex_idx = obj_get(doc, payload_idx, "hex");
    if (hex_idx < 0 ||
        !tok_to_json_string(doc->js, &doc->tokens[hex_idx], hex, sizeof(hex))) {
        snprintf(err, errlen, "payload.hex must be a string");
        return -1;
    }
    hex_len = strlen(hex);
    if (hex_len == 0 || hex_len % 2 != 0) {
        snprintf(err, errlen, "payload.hex must have even length");
        return -1;
    }
    bytes_len = hex_len / 2;
    if (bytes_len > 4096) {
        snprintf(err, errlen, "payload pattern is too long");
        return -1;
    }
    out->bytes = malloc(bytes_len);
    if (out->bytes == NULL) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < bytes_len; i++) {
        int high = hex_digit(hex[i * 2]);
        int low = hex_digit(hex[i * 2 + 1]);
        if (high < 0 || low < 0) {
            snprintf(err, errlen, "payload.hex is invalid");
            free(out->bytes);
            out->bytes = NULL;
            return -1;
        }
        out->bytes[i] = (uint8_t)((high << 4) | low);
    }
    out->len = bytes_len;
    nocase_idx = obj_get(doc, payload_idx, "nocase");
    if (nocase_idx >= 0 &&
        !tok_is_bool(doc->js, &doc->tokens[nocase_idx], &nocase)) {
        snprintf(err, errlen, "payload.nocase must be a boolean");
        free(out->bytes);
        out->bytes = NULL;
        return -1;
    }
    out->nocase = nocase;
    offset_idx = obj_get(doc, payload_idx, "offset");
    if (offset_idx >= 0) {
        if (!tok_to_u32(doc->js, &doc->tokens[offset_idx], &value) ||
            value > 65535) {
            snprintf(err, errlen, "payload.offset is invalid");
            free(out->bytes);
            out->bytes = NULL;
            return -1;
        }
        out->offset = value;
    }
    depth_idx = obj_get(doc, payload_idx, "depth");
    if (depth_idx >= 0) {
        if (!tok_to_u32(doc->js, &doc->tokens[depth_idx], &value) ||
            value > 65535) {
            snprintf(err, errlen, "payload.depth is invalid");
            free(out->bytes);
            out->bytes = NULL;
            return -1;
        }
        out->depth = value;
    }
    out->present = true;
    return 0;
}

static int parse_threshold(const struct jdoc *doc, int rule_idx,
                           struct threshold *out, char *err, size_t errlen) {
    int threshold_idx;
    int track_idx;
    int count_idx;
    int seconds_idx;
    uint32_t count;
    uint32_t seconds;
    char track[16];
    memset(out, 0, sizeof(*out));
    threshold_idx = obj_get(doc, rule_idx, "threshold");
    if (threshold_idx < 0 ||
        tok_is_null(doc->js, &doc->tokens[threshold_idx])) {
        return 0;
    }
    if (doc->tokens[threshold_idx].type != JSMN_OBJECT) {
        snprintf(err, errlen, "threshold must be an object");
        return -1;
    }
    track_idx = obj_get(doc, threshold_idx, "track");
    count_idx = obj_get(doc, threshold_idx, "count");
    seconds_idx = obj_get(doc, threshold_idx, "seconds");
    if (track_idx < 0 || count_idx < 0 || seconds_idx < 0 ||
        !tok_to_json_string(doc->js, &doc->tokens[track_idx], track,
                            sizeof(track))) {
        snprintf(err, errlen, "threshold requires track, count, seconds");
        return -1;
    }
    if (strcmp(track, "by_src") == 0) {
        out->track = TRACK_BY_SRC;
    } else if (strcmp(track, "by_dst") == 0) {
        out->track = TRACK_BY_DST;
    } else {
        snprintf(err, errlen, "threshold.track must be by_src or by_dst");
        return -1;
    }
    if (!tok_to_u32(doc->js, &doc->tokens[count_idx], &count) || count == 0 ||
        !tok_to_u32(doc->js, &doc->tokens[seconds_idx], &seconds) ||
        seconds == 0) {
        snprintf(err, errlen, "threshold count and seconds must be positive");
        return -1;
    }
    out->count = count;
    out->seconds = seconds;
    out->present = true;
    return 0;
}

static int parse_rule(const struct jdoc *doc, int rule_idx, struct rule *rule,
                      char *err, size_t errlen) {
    int sid_idx;
    int rev_idx;
    int action_idx;
    int msg_idx;
    int tag_idx;
    int proto_idx;
    int ttl_idx;
    uint32_t value;
    memset(rule, 0, sizeof(*rule));
    rule->rev = 1;
    rule->ttl_seconds = 3600;
    rule->proto = -1;
    if (doc->tokens[rule_idx].type != JSMN_OBJECT) {
        snprintf(err, errlen, "rule must be an object");
        return -1;
    }
    sid_idx = obj_get(doc, rule_idx, "sid");
    action_idx = obj_get(doc, rule_idx, "action");
    if (sid_idx < 0 || !tok_to_u32(doc->js, &doc->tokens[sid_idx],
                                   &rule->sid) || rule->sid == 0) {
        snprintf(err, errlen, "rule.sid must be a positive integer");
        return -1;
    }
    if (action_idx < 0 ||
        parse_action(doc->js, &doc->tokens[action_idx], &rule->action) != 0) {
        snprintf(err, errlen, "rule.action is invalid");
        return -1;
    }
    rev_idx = obj_get(doc, rule_idx, "rev");
    if (rev_idx >= 0 &&
        (!tok_to_u32(doc->js, &doc->tokens[rev_idx], &rule->rev) ||
         rule->rev == 0)) {
        snprintf(err, errlen, "rule.rev is invalid");
        return -1;
    }
    msg_idx = obj_get(doc, rule_idx, "msg");
    if (msg_idx >= 0 &&
        !tok_to_json_string(doc->js, &doc->tokens[msg_idx], rule->msg,
                            sizeof(rule->msg))) {
        snprintf(err, errlen, "rule.msg is invalid");
        return -1;
    }
    tag_idx = obj_get(doc, rule_idx, "tag");
    if (tag_idx >= 0 &&
        !tok_to_json_string(doc->js, &doc->tokens[tag_idx], rule->tag,
                            sizeof(rule->tag))) {
        snprintf(err, errlen, "rule.tag is invalid");
        return -1;
    }
    proto_idx = obj_get(doc, rule_idx, "proto");
    if (proto_idx >= 0 &&
        !parse_proto(doc->js, &doc->tokens[proto_idx], &rule->proto)) {
        snprintf(err, errlen, "rule.proto is invalid");
        return -1;
    }
    ttl_idx = obj_get(doc, rule_idx, "ttl_seconds");
    if (ttl_idx >= 0) {
        if (!tok_to_u32(doc->js, &doc->tokens[ttl_idx], &value) || value == 0) {
            snprintf(err, errlen, "rule.ttl_seconds is invalid");
            return -1;
        }
        rule->ttl_seconds = value;
    }
    if (parse_cidr_array(doc, obj_get(doc, rule_idx, "src"), &rule->src,
                         &rule->src_count, err, errlen) != 0 ||
        parse_cidr_array(doc, obj_get(doc, rule_idx, "dst"), &rule->dst,
                         &rule->dst_count, err, errlen) != 0 ||
        parse_port_ranges(doc, obj_get(doc, rule_idx, "sport"), &rule->sport,
                          &rule->sport_count, err, errlen) != 0 ||
        parse_port_ranges(doc, obj_get(doc, rule_idx, "dport"), &rule->dport,
                          &rule->dport_count, err, errlen) != 0 ||
        parse_payload(doc, rule_idx, &rule->payload, err, errlen) != 0 ||
        parse_threshold(doc, rule_idx, &rule->threshold, err, errlen) != 0) {
        free_rule_fields(rule);
        return -1;
    }
    return 0;
}

struct ruleset *rules_load(const char *path, char *err, size_t errlen) {
    char dummy[256];
    size_t len = 0;
    char *js = NULL;
    jsmntok_t *tokens = NULL;
    struct ruleset *rs = NULL;
    struct jdoc doc;
    int count = 0;
    int rules_idx;
    size_t rule_count;
    int idx;
    if (err == NULL || errlen == 0) {
        err = dummy;
        errlen = sizeof(dummy);
    }
    err[0] = '\0';
    js = read_file(path, &len, err, errlen);
    if (js == NULL) {
        return NULL;
    }
    tokens = parse_tokens(js, len, &count, err, errlen);
    if (tokens == NULL) {
        free(js);
        return NULL;
    }
    doc.js = js;
    doc.tokens = tokens;
    doc.count = count;
    rs = calloc(1, sizeof(*rs));
    if (rs == NULL) {
        snprintf(err, errlen, "out of memory");
        free(tokens);
        free(js);
        return NULL;
    }
    rs->threshold_count = RAVELIN_THRESHOLD_SLOTS;
    rs->thresholds = calloc(rs->threshold_count, sizeof(*rs->thresholds));
    if (rs->thresholds == NULL) {
        snprintf(err, errlen, "out of memory");
        goto fail;
    }
    rules_idx = obj_get(&doc, 0, "rules");
    if (rules_idx < 0 || tokens[rules_idx].type != JSMN_ARRAY) {
        snprintf(err, errlen, "rules must be an array");
        goto fail;
    }
    rule_count = (size_t)tokens[rules_idx].size;
    if (rule_count > 0) {
        rs->rules = calloc(rule_count, sizeof(*rs->rules));
        if (rs->rules == NULL) {
            snprintf(err, errlen, "out of memory");
            goto fail;
        }
    }
    rs->rule_count = rule_count;
    idx = rules_idx + 1;
    for (size_t i = 0; i < rule_count; i++) {
        if (idx < 0 || idx >= count) {
            snprintf(err, errlen, "rules[%zu] is missing", i);
            goto fail;
        }
        if (parse_rule(&doc, idx, &rs->rules[i], err, errlen) != 0) {
            char detail[256];
            snprintf(detail, sizeof(detail), "%s", err);
            snprintf(err, errlen, "rules[%zu]: %s", i, detail);
            goto fail;
        }
        for (size_t j = 0; j < i; j++) {
            if (rs->rules[j].sid == rs->rules[i].sid) {
                snprintf(err, errlen, "rules[%zu]: duplicate sid %u",
                         i, rs->rules[i].sid);
                goto fail;
            }
        }
        idx += tok_skip(&doc, idx);
    }
    free(tokens);
    free(js);
    return rs;
fail:
    rules_free(rs);
    free(tokens);
    free(js);
    return NULL;
}

void rules_free(struct ruleset *rs) {
    if (rs == NULL) {
        return;
    }
    for (size_t i = 0; i < rs->rule_count; i++) {
        free_rule_fields(&rs->rules[i]);
    }
    free(rs->rules);
    free(rs->thresholds);
    free(rs);
}

static bool prefix_match(const uint8_t *addr, const uint8_t *net,
                         uint8_t prefix_len, int family) {
    size_t max = (family == AF_INET6) ? 16 : 4;
    size_t full = prefix_len / 8;
    size_t rem = prefix_len % 8;
    if (full > max || (full == max && rem != 0)) {
        return false;
    }
    if (full > 0 && memcmp(addr, net, full) != 0) {
        return false;
    }
    if (rem != 0) {
        uint8_t mask = (uint8_t)(0xff << (8 - rem));
        if ((addr[full] & mask) != (net[full] & mask)) {
            return false;
        }
    }
    return true;
}

static bool cidr_list_match(const struct cidr *items, size_t count,
                            int family, const uint8_t *addr) {
    if (count == 0) {
        return true;
    }
    for (size_t i = 0; i < count; i++) {
        if (items[i].family == family &&
            prefix_match(addr, items[i].addr, items[i].prefix_len, family)) {
            return true;
        }
    }
    return false;
}

static bool port_list_match(const struct port_range *items, size_t count,
                            uint16_t port) {
    if (count == 0) {
        return true;
    }
    for (size_t i = 0; i < count; i++) {
        if (port >= items[i].low && port <= items[i].high) {
            return true;
        }
    }
    return false;
}

static bool byte_equal(uint8_t left, uint8_t right, bool nocase) {
    if (left == right) {
        return true;
    }
    if (!nocase) {
        return false;
    }
    return tolower((int)left) == tolower((int)right);
}

static bool payload_match(const struct payload_pattern *pattern,
                          const struct packet_info *pkt) {
    size_t start;
    size_t end;
    if (!pattern->present) {
        return true;
    }
    if (pkt->payload == NULL || pattern->offset > pkt->payload_len) {
        return false;
    }
    start = pattern->offset;
    end = pkt->payload_len;
    if (pattern->depth > 0 && start + pattern->depth < end) {
        end = start + pattern->depth;
    }
    if (pattern->len > end - start) {
        return false;
    }
    for (size_t i = start; i + pattern->len <= end; i++) {
        bool equal = true;
        for (size_t k = 0; k < pattern->len; k++) {
            if (!byte_equal(pkt->payload[i + k], pattern->bytes[k],
                            pattern->nocase)) {
                equal = false;
                break;
            }
        }
        if (equal) {
            return true;
        }
    }
    return false;
}

static bool rule_matches(const struct rule *rule,
                         const struct packet_info *pkt) {
    if (rule->proto == -2) {
        if (pkt->proto != IPPROTO_ICMP && pkt->proto != IPPROTO_ICMPV6) {
            return false;
        }
    } else if (rule->proto >= 0 && rule->proto != pkt->proto) {
        return false;
    }
    if (!cidr_list_match(rule->src, rule->src_count, pkt->family, pkt->src) ||
        !cidr_list_match(rule->dst, rule->dst_count, pkt->family, pkt->dst)) {
        return false;
    }
    if (!port_list_match(rule->sport, rule->sport_count, pkt->sport) ||
        !port_list_match(rule->dport, rule->dport_count, pkt->dport)) {
        return false;
    }
    return payload_match(&rule->payload, pkt);
}

static uint32_t threshold_hash(uint32_t sid, int family, const uint8_t *addr) {
    uint32_t hash = 2166136261u;
    hash ^= sid;
    hash *= 16777619u;
    hash ^= (uint32_t)family;
    hash *= 16777619u;
    for (size_t i = 0; i < 16; i++) {
        hash ^= addr[i];
        hash *= 16777619u;
    }
    return hash;
}

static bool threshold_allows(struct ruleset *rs, const struct rule *rule,
                             const struct packet_info *pkt, time_t now,
                             bool *emit) {
    const uint8_t *addr;
    uint32_t slot;
    size_t slots;
    bool drop_action = rule->action == ACTION_DROP ||
                       rule->action == ACTION_BLOCK;
    *emit = true;
    if (!rule->threshold.present || rs->threshold_count == 0) {
        return true;
    }
    addr = (rule->threshold.track == TRACK_BY_SRC) ? pkt->src : pkt->dst;
    slots = rs->threshold_count;
    slot = threshold_hash(rule->sid, pkt->family, addr) % (uint32_t)slots;
    size_t expired_slot = slots;
    for (size_t probes = 0; probes < slots; probes++) {
        struct threshold_entry *entry = &rs->thresholds[slot];
        if (!entry->used) {
            entry->used = true;
            entry->sid = rule->sid;
            entry->family = pkt->family;
            memcpy(entry->addr, addr, 16);
            entry->window_start = now;
            entry->count = 1;
            entry->fired = rule->threshold.count <= 1;
            *emit = entry->fired;
            return entry->fired;
        }
        if (entry->sid == rule->sid && entry->family == pkt->family &&
            memcmp(entry->addr, addr, 16) == 0) {
            if (now < entry->window_start ||
                now - entry->window_start >= (time_t)rule->threshold.seconds) {
                entry->window_start = now;
                entry->count = 0;
                entry->fired = false;
            }
            entry->count++;
            if (!entry->fired && entry->count >= rule->threshold.count) {
                entry->fired = true;
                *emit = true;
                return true;
            }
            *emit = false;
            return entry->fired && drop_action;
        }
        if (expired_slot == slots &&
            (now < entry->window_start ||
             now - entry->window_start >= (time_t)rule->threshold.seconds)) {
            expired_slot = slot;
        }
        slot = (slot + 1) % (uint32_t)slots;
    }
    slot = (expired_slot < slots)
               ? (uint32_t)expired_slot
               : threshold_hash(rule->sid, pkt->family, addr) % (uint32_t)slots;
    rs->thresholds[slot].used = true;
    rs->thresholds[slot].sid = rule->sid;
    rs->thresholds[slot].family = pkt->family;
    memcpy(rs->thresholds[slot].addr, addr, 16);
    rs->thresholds[slot].window_start = now;
    rs->thresholds[slot].count = 1;
    rs->thresholds[slot].fired = rule->threshold.count <= 1;
    *emit = rs->thresholds[slot].fired;
    return rs->thresholds[slot].fired;
}

int rules_evaluate(struct ruleset *rs, const struct packet_info *pkt,
                   time_t now, rules_event_cb cb, void *ctx) {
    int drop = 0;
    if (rs == NULL) {
        return 0;
    }
    for (size_t i = 0; i < rs->rule_count; i++) {
        const struct rule *rule = &rs->rules[i];
        bool emit = true;
        if (!rule_matches(rule, pkt)) {
            continue;
        }
        if (!threshold_allows(rs, rule, pkt, now, &emit)) {
            continue;
        }
        if (emit) {
            if (cb != NULL && cb(rule, pkt, ctx) != 0) {
                drop = 1;
            }
            continue;
        }
        if (rule->action == ACTION_DROP || rule->action == ACTION_BLOCK) {
            drop = 1;
        }
    }
    return drop;
}
