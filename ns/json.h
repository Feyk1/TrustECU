/*
 * TrustECU gateway -- strict flat JSON reader/writer.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * The device contract is a flat object of string and unsigned-number fields.
 * This parser intentionally rejects nesting, arrays, escapes and every other
 * JSON feature so the untrusted host input surface stays small.
 */

#ifndef NS_JSON_H
#define NS_JSON_H

#include <stddef.h>
#include <stdint.h>

#define JSON_MAX_PAIRS 12

typedef struct {
    const char *key;
    size_t key_len;
    const char *value;
    size_t value_len;
    int is_number;
} json_pair_t;

/* Parse a flat JSON object. Returns 0 on success, -1 on any syntax error. */
int json_parse_flat(const char *buf, size_t len, json_pair_t *pairs,
                    size_t max_pairs, size_t *pair_count);

/* Find a key. Returns 0 when found. */
int json_find(const json_pair_t *pairs, size_t pair_count, const char *key,
              const json_pair_t **out);

/* Decode an unsigned 32-bit decimal number. Returns 0 on success. */
int json_u32(const json_pair_t *pair, uint32_t *out);

/* Write a result object without the trailing newline. Returns length or -1. */
int json_emit_result(char *out, size_t out_size, const char *id,
                     const char *status, const char *reason,
                     const char *data_hex);

#endif /* NS_JSON_H */
