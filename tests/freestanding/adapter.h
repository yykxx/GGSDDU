#ifndef KE_TEST_ADAPTER_H
#define KE_TEST_ADAPTER_H

/* GCC freestanding headers only. Production ports supply their own primitives. */
#include <stddef.h>
#include <stdint.h>

#define KE_ASSERT(expr) ((expr) ? (void)0 : __builtin_trap())
#define KE_MEMCPY ke_test_copy
#define KE_MEMSET ke_test_fill

static inline void *ke_test_copy(void *dst, const void *src, size_t count)
{
    unsigned char *out = dst;
    const unsigned char *in = src;
    while (count--)
        *out++ = *in++;
    return dst;
}

static inline void *ke_test_fill(void *dst, int value, size_t count)
{
    unsigned char *out = dst;
    while (count--)
        *out++ = (unsigned char)value;
    return dst;
}
#endif
