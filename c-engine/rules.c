#define _DEFAULT_SOURCE 1

#include "rules.h"
#include "jsmn.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef RAVELIN_ENABLE_PCRE2
#define PCRE2_CODE_UNIT_WIDTH 8
#include <pcre2.h>
#endif

#define MAX_RULES_FILE (8 * 1024 * 1024)
#define INITIAL_TOKENS 256
#define MAX_TOKENS (1024 * 1024)
#define MAX_IPV6_EXT 8

bool rules_pcre2_enabled(void) {
#ifdef RAVELIN_ENABLE_PCRE2
    return true;
#else
    return false;
#endif
}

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

static bool tok_to_i32(const char *js, const jsmntok_t *tok, int32_t *out) {
    char buf[24];
    size_t len;
    char *end = NULL;
    long long value;
    if (tok->type != JSMN_PRIMITIVE) {
        return false;
    }
    len = (size_t)(tok->end - tok->start);
    if (len == 0 || len >= sizeof(buf)) {
        return false;
    }
    memcpy(buf, js + tok->start, len);
    buf[len] = '\0';
    if (buf[0] != '-' && (buf[0] < '0' || buf[0] > '9')) {
        return false;
    }
    errno = 0;
    value = strtoll(buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0' ||
        value < INT32_MIN || value > INT32_MAX) {
        return false;
    }
    *out = (int32_t)value;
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
    if (rule->contents != NULL) {
        for (size_t i = 0; i < rule->content_count; i++) {
            free(rule->contents[i].bytes);
        }
        free(rule->contents);
    }
    free(rule->pcre.pattern);
#ifdef RAVELIN_ENABLE_PCRE2
    if (rule->pcre.code != NULL) {
        pcre2_code_free((pcre2_code *)rule->pcre.code);
        rule->pcre.code = NULL;
    }
#endif
    rule->src = NULL;
    rule->dst = NULL;
    rule->sport = NULL;
    rule->dport = NULL;
    rule->contents = NULL;
    rule->content_count = 0;
    rule->pcre.pattern = NULL;
    rule->pcre.present = false;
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

static int parse_content_obj(const struct jdoc *doc, int obj_idx,
                             bool allow_relative, struct payload_pattern *out,
                             char *err, size_t errlen) {
    int hex_idx;
    char hex[2 * 4096 + 1];
    size_t hex_len;
    size_t bytes_len;
    uint32_t value;
    int32_t signed_value;
    int offset_idx;
    int depth_idx;
    int distance_idx;
    int within_idx;
    int nocase_idx;
    bool nocase = false;
    bool has_abs = false;
    bool has_rel = false;
    memset(out, 0, sizeof(*out));
    if (doc->tokens[obj_idx].type != JSMN_OBJECT) {
        snprintf(err, errlen, "content clause must be an object");
        return -1;
    }
    hex_idx = obj_get(doc, obj_idx, "hex");
    if (hex_idx < 0 ||
        !tok_to_json_string(doc->js, &doc->tokens[hex_idx], hex, sizeof(hex))) {
        snprintf(err, errlen, "content.hex must be a string");
        return -1;
    }
    hex_len = strlen(hex);
    if (hex_len == 0 || hex_len % 2 != 0) {
        snprintf(err, errlen, "content.hex must have even length");
        return -1;
    }
    bytes_len = hex_len / 2;
    if (bytes_len > 4096) {
        snprintf(err, errlen, "content pattern is too long");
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
            snprintf(err, errlen, "content.hex is invalid");
            goto fail;
        }
        out->bytes[i] = (uint8_t)((high << 4) | low);
    }
    out->len = bytes_len;
    nocase_idx = obj_get(doc, obj_idx, "nocase");
    if (nocase_idx >= 0 &&
        !tok_is_bool(doc->js, &doc->tokens[nocase_idx], &nocase)) {
        snprintf(err, errlen, "content.nocase must be a boolean");
        goto fail;
    }
    out->nocase = nocase;
    offset_idx = obj_get(doc, obj_idx, "offset");
    if (offset_idx >= 0 && !tok_is_null(doc->js, &doc->tokens[offset_idx])) {
        if (!tok_to_u32(doc->js, &doc->tokens[offset_idx], &value) ||
            value > 65535) {
            snprintf(err, errlen, "content.offset is invalid");
            goto fail;
        }
        out->offset = value;
        if (value > 0) {
            has_abs = true;
        }
    }
    depth_idx = obj_get(doc, obj_idx, "depth");
    if (depth_idx >= 0 && !tok_is_null(doc->js, &doc->tokens[depth_idx])) {
        if (!tok_to_u32(doc->js, &doc->tokens[depth_idx], &value) ||
            value > 65535) {
            snprintf(err, errlen, "content.depth is invalid");
            goto fail;
        }
        if (value > 0 && value < out->len) {
            snprintf(err, errlen, "content.depth must be >= pattern length");
            goto fail;
        }
        out->depth = value;
        if (value > 0) {
            has_abs = true;
        }
    }
    distance_idx = obj_get(doc, obj_idx, "distance");
    if (distance_idx >= 0 && !tok_is_null(doc->js, &doc->tokens[distance_idx])) {
        if (!allow_relative) {
            snprintf(err, errlen, "content.distance requires a prior content clause");
            goto fail;
        }
        if (!tok_to_i32(doc->js, &doc->tokens[distance_idx], &signed_value) ||
            signed_value < -65535 || signed_value > 65535) {
            snprintf(err, errlen, "content.distance is invalid");
            goto fail;
        }
        out->has_distance = true;
        out->distance = signed_value;
        has_rel = true;
    }
    within_idx = obj_get(doc, obj_idx, "within");
    if (within_idx >= 0 && !tok_is_null(doc->js, &doc->tokens[within_idx])) {
        if (!allow_relative) {
            snprintf(err, errlen, "content.within requires a prior content clause");
            goto fail;
        }
        if (!tok_to_u32(doc->js, &doc->tokens[within_idx], &value) ||
            value == 0 || value > 65535 || value < out->len) {
            snprintf(err, errlen, "content.within is invalid");
            goto fail;
        }
        out->has_within = true;
        out->within = value;
        has_rel = true;
    }
    if (has_abs && has_rel) {
        snprintf(err, errlen,
                 "content cannot mix offset/depth with distance/within");
        goto fail;
    }
    out->present = true;
    return 0;
fail:
    free(out->bytes);
    out->bytes = NULL;
    return -1;
}

static int parse_contents(const struct jdoc *doc, int rule_idx,
                          struct payload_pattern **out, size_t *out_count,
                          char *err, size_t errlen) {
    int contents_idx;
    int payload_idx;
    bool has_contents;
    bool has_payload;
    *out = NULL;
    *out_count = 0;

    contents_idx = obj_get(doc, rule_idx, "contents");
    payload_idx = obj_get(doc, rule_idx, "payload");
    has_contents = contents_idx >= 0 &&
                   !tok_is_null(doc->js, &doc->tokens[contents_idx]);
    has_payload = payload_idx >= 0 &&
                  !tok_is_null(doc->js, &doc->tokens[payload_idx]);

    if (has_contents && has_payload) {
        snprintf(err, errlen, "rule cannot define both payload and contents");
        return -1;
    }

    if (has_contents) {
        size_t count;
        int idx;
        struct payload_pattern *items;
        if (doc->tokens[contents_idx].type != JSMN_ARRAY) {
            snprintf(err, errlen, "contents must be an array");
            return -1;
        }
        count = (size_t)doc->tokens[contents_idx].size;
        if (count == 0) {
            return 0;
        }
        if (count > RAVELIN_MAX_CONTENTS) {
            snprintf(err, errlen, "too many content clauses");
            return -1;
        }
        items = calloc(count, sizeof(*items));
        if (items == NULL) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        idx = contents_idx + 1;
        for (size_t i = 0; i < count; i++) {
            if (idx < 0 || idx >= doc->count ||
                parse_content_obj(doc, idx, i > 0, &items[i], err, errlen) != 0) {
                for (size_t j = 0; j < count; j++) {
                    free(items[j].bytes);
                }
                free(items);
                return -1;
            }
            idx += tok_skip(doc, idx);
        }
        *out = items;
        *out_count = count;
        return 0;
    }

    if (has_payload) {
        struct payload_pattern *single = calloc(1, sizeof(*single));
        if (single == NULL) {
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        if (parse_content_obj(doc, payload_idx, false, single, err, errlen) != 0) {
            free(single);
            return -1;
        }
        *out = single;
        *out_count = 1;
    }
    return 0;
}

static int parse_pcre(const struct jdoc *doc, int rule_idx,
                      struct pcre_pattern *out, char *err, size_t errlen) {
    int pcre_idx;
    int pat_idx;
    int flag_idx;
    char buf[RAVELIN_MAX_PCRE + 1];
    memset(out, 0, sizeof(*out));
    pcre_idx = obj_get(doc, rule_idx, "pcre");
    if (pcre_idx < 0 || tok_is_null(doc->js, &doc->tokens[pcre_idx])) {
        return 0;
    }
#ifndef RAVELIN_ENABLE_PCRE2
    (void)pat_idx;
    (void)flag_idx;
    (void)buf;
    snprintf(err, errlen, "pcre matching is disabled (built without PCRE2)");
    return -1;
#else
    if (doc->tokens[pcre_idx].type != JSMN_OBJECT) {
        snprintf(err, errlen, "pcre must be an object");
        return -1;
    }
    pat_idx = obj_get(doc, pcre_idx, "pattern");
    if (pat_idx < 0 ||
        !tok_to_json_string(doc->js, &doc->tokens[pat_idx], buf, sizeof(buf)) ||
        buf[0] == '\0') {
        snprintf(err, errlen, "pcre.pattern must be a non-empty string");
        return -1;
    }
    flag_idx = obj_get(doc, pcre_idx, "nocase");
    if (flag_idx >= 0 &&
        !tok_is_bool(doc->js, &doc->tokens[flag_idx], &out->nocase)) {
        snprintf(err, errlen, "pcre.nocase must be a boolean");
        return -1;
    }
    flag_idx = obj_get(doc, pcre_idx, "dotall");
    if (flag_idx >= 0 &&
        !tok_is_bool(doc->js, &doc->tokens[flag_idx], &out->dotall)) {
        snprintf(err, errlen, "pcre.dotall must be a boolean");
        return -1;
    }
    flag_idx = obj_get(doc, pcre_idx, "multiline");
    if (flag_idx >= 0 &&
        !tok_is_bool(doc->js, &doc->tokens[flag_idx], &out->multiline)) {
        snprintf(err, errlen, "pcre.multiline must be a boolean");
        return -1;
    }
    out->pattern = strdup(buf);
    if (out->pattern == NULL) {
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    {
        uint32_t opts = PCRE2_UTF;
        int errcode = 0;
        PCRE2_SIZE erroff = 0;
        pcre2_code *re;
        if (out->nocase) opts |= PCRE2_CASELESS;
        if (out->dotall) opts |= PCRE2_DOTALL;
        if (out->multiline) opts |= PCRE2_MULTILINE;
        re = pcre2_compile((PCRE2_SPTR)out->pattern, PCRE2_ZERO_TERMINATED,
                           opts, &errcode, &erroff, NULL);
        if (re == NULL) {
            PCRE2_UCHAR msg[128];
            pcre2_get_error_message(errcode, msg, sizeof(msg));
            snprintf(err, errlen, "pcre compile error at %zu: %s",
                     (size_t)erroff, (const char *)msg);
            free(out->pattern);
            out->pattern = NULL;
            return -1;
        }
        out->code = re;
    }
    out->present = true;
    return 0;
#endif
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
        parse_contents(doc, rule_idx, &rule->contents, &rule->content_count,
                       err, errlen) != 0 ||
        parse_pcre(doc, rule_idx, &rule->pcre, err, errlen) != 0 ||
        parse_threshold(doc, rule_idx, &rule->threshold, err, errlen) != 0) {
        free_rule_fields(rule);
        return -1;
    }
    return 0;
}

struct ruleset *rules_load_mem(const char *js, size_t len,
                               char *err, size_t errlen) {
    char dummy[256];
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
    if (js == NULL) {
        snprintf(err, errlen, "rules buffer is NULL");
        return NULL;
    }
    if (len > MAX_RULES_FILE) {
        snprintf(err, errlen, "rules buffer too large");
        return NULL;
    }
    tokens = parse_tokens(js, len, &count, err, errlen);
    if (tokens == NULL) {
        return NULL;
    }
    doc.js = js;
    doc.tokens = tokens;
    doc.count = count;
    rs = calloc(1, sizeof(*rs));
    if (rs == NULL) {
        snprintf(err, errlen, "out of memory");
        free(tokens);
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
    return rs;
fail:
    rules_free(rs);
    free(tokens);
    return NULL;
}

struct ruleset *rules_load(const char *path, char *err, size_t errlen) {
    char dummy[256];
    size_t len = 0;
    char *js = NULL;
    struct ruleset *rs = NULL;
    if (err == NULL || errlen == 0) {
        err = dummy;
        errlen = sizeof(dummy);
    }
    err[0] = '\0';
    js = read_file(path, &len, err, errlen);
    if (js == NULL) {
        return NULL;
    }
    rs = rules_load_mem(js, len, err, errlen);
    free(js);
    return rs;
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

static bool match_contents_rec(const struct payload_pattern *contents,
                               size_t count, size_t idx, size_t prev_end,
                               const struct packet_info *pkt) {
    const struct payload_pattern *c;
    size_t start;
    size_t end;
    if (idx >= count) {
        return true;
    }
    c = &contents[idx];
    if (!c->present) {
        return match_contents_rec(contents, count, idx + 1, prev_end, pkt);
    }
    if (pkt->payload == NULL) {
        return false;
    }
    if (idx > 0 && (c->has_distance || c->has_within)) {
        long long rel = (long long)prev_end +
                        (c->has_distance ? (long long)c->distance : 0LL);
        if (rel < 0 || (size_t)rel > pkt->payload_len) {
            return false;
        }
        start = (size_t)rel;
        end = pkt->payload_len;
        if (c->has_within && c->within > 0 && c->within < end - start) {
            end = start + c->within;
        }
    } else {
        if (c->offset > pkt->payload_len) {
            return false;
        }
        start = c->offset;
        end = pkt->payload_len;
        if (c->depth > 0 && c->depth < end - start) {
            end = start + c->depth;
        }
    }
    if (c->len == 0 || c->len > end - start) {
        return false;
    }
    for (size_t i = start; i <= end - c->len; i++) {
        bool equal = true;
        for (size_t k = 0; k < c->len; k++) {
            if (!byte_equal(pkt->payload[i + k], c->bytes[k], c->nocase)) {
                equal = false;
                break;
            }
        }
        if (equal) {
            if (idx + 1 == count) {
                return true;
            }
            if (match_contents_rec(contents, count, idx + 1, i + c->len, pkt)) {
                return true;
            }
            if (!contents[idx + 1].has_distance && !contents[idx + 1].has_within) {
                return false;
            }
        }
    }
    return false;
}

static bool pcre_match(const struct pcre_pattern *pcre,
                       const struct packet_info *pkt) {
    if (!pcre->present) {
        return true;
    }
#ifndef RAVELIN_ENABLE_PCRE2
    (void)pkt;
    return false;
#else
    if (pcre->code == NULL || pkt->payload == NULL || pkt->payload_len == 0) {
        return false;
    }
    pcre2_match_data *mdata =
        pcre2_match_data_create_from_pattern((const pcre2_code *)pcre->code,
                                             NULL);
    if (mdata == NULL) {
        return false;
    }
    int rc = pcre2_match((const pcre2_code *)pcre->code,
                         (PCRE2_SPTR)pkt->payload, (PCRE2_SIZE)pkt->payload_len,
                         0, 0, mdata, NULL);
    pcre2_match_data_free(mdata);
    return rc >= 0;
#endif
}

static void parse_transport(const uint8_t *data, size_t len,
                            struct packet_info *out) {
    out->payload = NULL;
    out->payload_len = 0;
    if (out->proto == IPPROTO_TCP) {
        size_t header_len;
        if (len < 20) {
            return;
        }
        header_len = (size_t)(data[12] >> 4) * 4;
        if (header_len < 20 || header_len > len) {
            return;
        }
        out->sport = (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
        out->dport = (uint16_t)(((uint16_t)data[2] << 8) | data[3]);
        if (header_len < len) {
            out->payload = data + header_len;
            out->payload_len = len - header_len;
        }
        return;
    }
    if (out->proto == IPPROTO_UDP) {
        size_t udp_len;
        size_t avail;
        if (len < 8) {
            return;
        }
        udp_len = (size_t)(((uint16_t)data[4] << 8) | data[5]);
        if (udp_len < 8) {
            return;
        }
        out->sport = (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
        out->dport = (uint16_t)(((uint16_t)data[2] << 8) | data[3]);
        avail = (udp_len < len) ? udp_len : len;
        if (avail > 8) {
            out->payload = data + 8;
            out->payload_len = avail - 8;
        }
        return;
    }
    if (out->proto == IPPROTO_ICMP || out->proto == IPPROTO_ICMPV6) {
        out->sport = 0;
        out->dport = 0;
        if (len < 8) {
            return;
        }
        if (len > 8) {
            out->payload = data + 8;
            out->payload_len = len - 8;
        }
        return;
    }
    if (len > 0) {
        out->payload = data;
        out->payload_len = len;
    }
}

static bool parse_ipv4(const uint8_t *data, size_t len,
                       struct packet_info *out) {
    size_t ihl;
    size_t tot_len;
    size_t effective_len;
    uint16_t frag;
    if (len < 20) {
        return false;
    }
    if ((data[0] >> 4) != 4) {
        return false;
    }
    ihl = (size_t)(data[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > len) {
        return false;
    }
    tot_len = (size_t)(((uint16_t)data[2] << 8) | data[3]);
    if (tot_len < ihl) {
        return false;
    }
    effective_len = (tot_len < len) ? tot_len : len;
    if (ihl > effective_len) {
        return false;
    }
    out->family = AF_INET;
    memcpy(out->src, data + 12, 4);
    memcpy(out->dst, data + 16, 4);
    out->proto = data[9];
    out->sport = 0;
    out->dport = 0;
    frag = (uint16_t)(((uint16_t)data[6] << 8) | data[7]);
    if ((frag & 0x1fff) == 0 && ihl < effective_len) {
        parse_transport(data + ihl, effective_len - ihl, out);
    }
    return true;
}

static bool is_ipv6_ext(uint8_t proto) {
    return proto == IPPROTO_HOPOPTS || proto == IPPROTO_ROUTING ||
           proto == IPPROTO_DSTOPTS || proto == IPPROTO_FRAGMENT ||
           proto == IPPROTO_AH;
}

static bool parse_ipv6(const uint8_t *data, size_t len,
                       struct packet_info *out) {
    uint8_t nexthdr;
    size_t plen;
    size_t effective_len;
    size_t offset;
    int hops = 0;
    if (len < 40) {
        return false;
    }
    if ((data[0] >> 4) != 6) {
        return false;
    }
    plen = (size_t)(((uint16_t)data[4] << 8) | data[5]);
    effective_len = len;
    nexthdr = data[6];
    if ((plen > 0 || nexthdr != IPPROTO_HOPOPTS) &&
        40 + plen < effective_len) {
        effective_len = 40 + plen;
    }
    out->family = AF_INET6;
    memcpy(out->src, data + 8, 16);
    memcpy(out->dst, data + 24, 16);
    out->sport = 0;
    out->dport = 0;
    offset = 40;
    while (hops++ < MAX_IPV6_EXT) {
        const uint8_t *ext;
        uint8_t next;
        size_t extlen;
        if (!is_ipv6_ext(nexthdr)) {
            break;
        }
        if (effective_len - offset < 2) {
            out->proto = nexthdr;
            return true;
        }
        ext = data + offset;
        next = ext[0];
        if (nexthdr == IPPROTO_FRAGMENT) {
            uint16_t frag;
            if (effective_len - offset < 8) {
                out->proto = nexthdr;
                return true;
            }
            frag = (uint16_t)(((uint16_t)ext[2] << 8) | ext[3]);
            if ((frag & 0xfff8) != 0) {
                out->proto = next;
                return true;
            }
            extlen = 8;
        } else if (nexthdr == IPPROTO_AH) {
            if (effective_len - offset < 8) {
                out->proto = nexthdr;
                return true;
            }
            extlen = ((size_t)ext[1] + 2) * 4;
        } else {
            extlen = ((size_t)ext[1] + 1) * 8;
        }
        if (extlen < 8 || extlen > effective_len - offset) {
            out->proto = nexthdr;
            return true;
        }
        offset += extlen;
        nexthdr = next;
    }
    out->proto = nexthdr;
    if (is_ipv6_ext(nexthdr) || nexthdr == IPPROTO_NONE) {
        return true;
    }
    if (offset < effective_len) {
        parse_transport(data + offset, effective_len - offset, out);
    }
    return true;
}

bool packet_parse(const uint8_t *data, size_t len, struct packet_info *out) {
    if (data == NULL || len == 0 || out == NULL) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if ((data[0] >> 4) == 4) {
        return parse_ipv4(data, len, out);
    }
    if ((data[0] >> 4) == 6) {
        return parse_ipv6(data, len, out);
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
    if (rule->content_count > 0 &&
        !match_contents_rec(rule->contents, rule->content_count, 0, 0, pkt)) {
        return false;
    }
    return pcre_match(&rule->pcre, pkt);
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
