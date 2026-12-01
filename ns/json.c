/*
 * TrustECU gateway -- strict flat JSON reader/writer.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "json.h"

#include <stdio.h>
#include <string.h>

static int is_whitespace(char c)
{
    return (c == ' ') || (c == '\t') || (c == '\r') || (c == '\n');
}

static int is_digit(char c)
{
    return (c >= '0') && (c <= '9');
}

int json_parse_flat(const char *buf, size_t len, json_pair_t *pairs,
                    size_t max_pairs, size_t *pair_count)
{
    size_t index = 0;
    size_t count = 0;

    while (index < len && is_whitespace(buf[index])) {
        index++;
    }
    if (index >= len || buf[index] != '{') {
        return -1;
    }
    index++;

    while (index < len && is_whitespace(buf[index])) {
        index++;
    }
    if (index < len && buf[index] == '}') {
        index++;
    } else {
        for (;;) {
            size_t key_start;
            size_t key_len;
            size_t value_start;
            size_t value_len;
            int is_number = 0;

            while (index < len && is_whitespace(buf[index])) {
                index++;
            }
            if (index >= len || buf[index] != '"') {
                return -1;
            }
            index++;
            key_start = index;
            while (index < len && buf[index] != '"') {
                if (buf[index] == '\\' || (unsigned char)buf[index] < 0x20) {
                    return -1;
                }
                index++;
            }
            if (index >= len) {
                return -1;
            }
            key_len = index - key_start;
            if (key_len == 0 || key_len > 32) {
                return -1;
            }
            index++;

            while (index < len && is_whitespace(buf[index])) {
                index++;
            }
            if (index >= len || buf[index] != ':') {
                return -1;
            }
            index++;
            while (index < len && is_whitespace(buf[index])) {
                index++;
            }

            if (index < len && buf[index] == '"') {
                index++;
                value_start = index;
                while (index < len && buf[index] != '"') {
                    if (buf[index] == '\\' ||
                        (unsigned char)buf[index] < 0x20) {
                        return -1;
                    }
                    index++;
                }
                if (index >= len) {
                    return -1;
                }
                value_len = index - value_start;
                index++;
            } else if (index < len && is_digit(buf[index])) {
                value_start = index;
                while (index < len && is_digit(buf[index])) {
                    index++;
                }
                value_len = index - value_start;
                is_number = 1;
            } else {
                return -1;
            }

            if (count >= max_pairs) {
                return -1;
            }
            pairs[count].key = buf + key_start;
            pairs[count].key_len = key_len;
            pairs[count].value = buf + value_start;
            pairs[count].value_len = value_len;
            pairs[count].is_number = is_number;
            count++;

            while (index < len && is_whitespace(buf[index])) {
                index++;
            }
            if (index < len && buf[index] == ',') {
                index++;
                continue;
            }
            if (index < len && buf[index] == '}') {
                index++;
                break;
            }
            return -1;
        }
    }

    while (index < len && is_whitespace(buf[index])) {
        index++;
    }
    if (index != len) {
        return -1;
    }
    *pair_count = count;
    return 0;
}

int json_find(const json_pair_t *pairs, size_t pair_count, const char *key,
              const json_pair_t **out)
{
    size_t key_len = strlen(key);
    size_t index;

    for (index = 0; index < pair_count; index++) {
        if (pairs[index].key_len == key_len &&
            memcmp(pairs[index].key, key, key_len) == 0) {
            *out = &pairs[index];
            return 0;
        }
    }
    return -1;
}

int json_u32(const json_pair_t *pair, uint32_t *out)
{
    uint32_t value = 0;
    size_t index;

    if (pair == NULL || !pair->is_number ||
        pair->value_len == 0 || pair->value_len > 10) {
        return -1;
    }
    for (index = 0; index < pair->value_len; index++) {
        uint32_t digit = (uint32_t)(pair->value[index] - '0');
        if (value > (0xFFFFFFFFu - digit) / 10u) {
            return -1;
        }
        value = value * 10u + digit;
    }
    *out = value;
    return 0;
}

int json_emit_result(char *out, size_t out_size, const char *id,
                     const char *status, const char *reason,
                     const char *data_hex)
{
    int written;

    written = snprintf(out, out_size,
                       "{\"v\":1,\"id\":\"%s\",\"type\":\"result\","
                       "\"status\":\"%s\",\"reason\":\"%s\",\"data\":\"%s\"}",
                       id, status, reason, data_hex != NULL ? data_hex : "");
    if (written < 0 || (size_t)written >= out_size) {
        return -1;
    }
    return written;
}
