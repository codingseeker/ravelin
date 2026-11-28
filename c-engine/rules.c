#define _DEFAULT_SOURCE 1

#include "rules.h"
#include "jsmn.h"

#include <arpa/inet.h>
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

static bool tok_to_port(const char *js, const jsmntok_t *tok, uint16_t *out) {
    char buf[16];
    size_t len;
    char *end = NULL;
    unsigned long value;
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
    value = strtoul(buf, &end, 10);
    if (errno != 0 || end == buf || *end != '\0' || value > 65535) {
        return false;
    }
    *out = (uint16_t)value;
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
        if (prefix < 0) {
            prefix = 32;
        }
        if (prefix > 32) {
            return -1;
        }
        *family = AF_INET;
        *prefix_len = (uint8_t)prefix;
        return 0;
    }
    if (inet_pton(AF_INET6, buf, addr) == 1) {
        if (prefix < 0) {
            prefix = 128;
        }
        if (prefix > 128) {
            return -1;
        }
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

static bool parse_proto(const char *js, const jsmntok_t *tok, int family,
                        uint8_t *proto) {
    if (tok->type != JSMN_STRING) {
        return false;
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
        *proto = (family == AF_INET6) ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
        return true;
    }
    return false;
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

struct ruleset *rules_load(const char *path, char *err, size_t errlen) {
    char dummy[256];
    size_t len = 0;
    char *js = NULL;
    jsmntok_t *tokens = NULL;
    struct ruleset *rs = NULL;
    struct jdoc doc;
    int count = 0;
    int nfq_idx;
    int drop_idx;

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

    nfq_idx = obj_get(&doc, 0, "nfqueue");
    if (nfq_idx >= 0) {
        int enabled_idx;
        if (tokens[nfq_idx].type != JSMN_OBJECT) {
            snprintf(err, errlen, "nfqueue must be an object");
            goto fail;
        }
        rs->nfqueue_present = true;
        enabled_idx = obj_get(&doc, nfq_idx, "enabled");
        if (enabled_idx >= 0 &&
            !tok_is_bool(js, &tokens[enabled_idx], &rs->nfqueue_enabled)) {
            snprintf(err, errlen, "nfqueue.enabled must be a boolean");
            goto fail;
        }
    }

    drop_idx = obj_get(&doc, 0, "inline_drop");
    if (drop_idx >= 0) {
        size_t rule_count;
        int idx;
        if (tokens[drop_idx].type != JSMN_ARRAY) {
            snprintf(err, errlen, "inline_drop must be an array");
            goto fail;
        }
        rule_count = (size_t)tokens[drop_idx].size;
        if (rule_count > 0) {
            rs->inline_drop = calloc(rule_count, sizeof(*rs->inline_drop));
            if (rs->inline_drop == NULL) {
                snprintf(err, errlen, "out of memory");
                goto fail;
            }
            rs->inline_drop_count = rule_count;
        }
        idx = drop_idx + 1;
        for (size_t i = 0; i < rule_count; i++) {
            struct inline_drop_rule *rule = &rs->inline_drop[i];
            int src_idx;
            int port_idx;
            int proto_idx;
            if (idx < 0 || idx >= count || tokens[idx].type != JSMN_OBJECT) {
                snprintf(err, errlen, "inline_drop[%zu] must be an object", i);
                goto fail;
            }
            src_idx = obj_get(&doc, idx, "src_cidr");
            port_idx = obj_get(&doc, idx, "dst_port");
            proto_idx = obj_get(&doc, idx, "proto");
            if (src_idx < 0 || port_idx < 0 || proto_idx < 0) {
                snprintf(err, errlen,
                         "inline_drop[%zu] missing required field", i);
                goto fail;
            }
            if (parse_cidr_tok(js, &tokens[src_idx], &rule->family, rule->src,
                               &rule->prefix_len) != 0) {
                snprintf(err, errlen, "inline_drop[%zu].src_cidr invalid", i);
                goto fail;
            }
            if (!tok_to_port(js, &tokens[port_idx], &rule->dst_port)) {
                snprintf(err, errlen, "inline_drop[%zu].dst_port invalid", i);
                goto fail;
            }
            if (!parse_proto(js, &tokens[proto_idx], rule->family,
                             &rule->proto)) {
                snprintf(err, errlen, "inline_drop[%zu].proto invalid", i);
                goto fail;
            }
            idx += tok_skip(&doc, idx);
        }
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
    free(rs->inline_drop);
    free(rs);
}

long rules_match(const struct ruleset *rs, int family, const uint8_t *src,
                 uint16_t sport, uint16_t dport, uint8_t proto) {
    (void)sport;
    if (rs == NULL) {
        return -1;
    }
    for (size_t i = 0; i < rs->inline_drop_count; i++) {
        const struct inline_drop_rule *rule = &rs->inline_drop[i];
        if (rule->family != family) {
            continue;
        }
        if (rule->dst_port != dport) {
            continue;
        }
        if (rule->proto != proto) {
            continue;
        }
        if (!prefix_match(src, rule->src, rule->prefix_len, family)) {
            continue;
        }
        return (long)i;
    }
    return -1;
}
