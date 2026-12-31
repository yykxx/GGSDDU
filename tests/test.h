#ifndef TEST_H
#define TEST_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ke/defs.h"

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #expr); \
        return 1; \
    } \
} while (0)
#define OK(expr) CHECK((expr) == KE_STAT_OK)
#define RUN(fn) do { \
    int result = fn(); \
    printf("[%s] %s / %s\n", result ? "FAIL" : "PASS", __FILE__, #fn); \
    failed += result; \
} while (0)

static inline void *fail_alloc(size_t size)
{
    (void)size;
    return NULL;
}

static inline ke_stat_t compare_ints(void *a, void *b)
{
    int x = *(int *)a, y = *(int *)b;
    return x == y ? KE_STAT_EQUAL : x < y ? KE_STAT_SMALLER : KE_STAT_BIGGER;
}
/* Advance a five-key order lexicographically. */
static inline int next_order(char order[5])
{
    int i = 3;
    while (i >= 0 && order[i] >= order[i + 1])
        --i;
    if (i < 0)
        return 0;
    int j = 4;
    while (order[j] <= order[i])
        --j;
    char tmp = order[i];
    order[i] = order[j];
    order[j] = tmp;
    for (++i, j = 4; i < j; ++i, --j) {
        tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
    }
    return 1;
}

/* Generate repeatable insert/search/delete histories for the three trees.
 * Empty-tree lookups are tested separately. */
static inline int mixed_histories(int (*run)(const char *))
{
    for (unsigned seed = 1; seed <= 256; ++seed) {
        unsigned state = seed, present = 0;
        char steps[513];
        for (int i = 0; i < 512; ++i) {
            state = (state * 1664525u + 1013904223u) & 0xffffffffu;
            unsigned key = state >> 29;
            unsigned mask = 1u << key;
            if (!present || (!(present & mask) && (state & 0x10000u))) {
                steps[i] = 'A' + key;
                present |= mask;
            } else if (state & 0x20000u) {
                steps[i] = '0' + key;
                present &= ~mask;
            } else {
                steps[i] = 'a' + key;
            }
        }
        steps[512] = 0;
        if (run(steps)) {
            fprintf(stderr, "Failed seed %u: %s\n", seed, steps);
            return 1;
        }
    }
    return 0;
}
#endif
