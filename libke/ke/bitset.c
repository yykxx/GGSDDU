/* Copyright (C) 2012 Xingxing Ke
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHORS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include "ke/bitset.h"

#ifndef KE_FREESTANDING
static void *ke_bitset_default_alloc(size_t size)
{
    return calloc(1, size);
}
#endif

ke_stat_t ke_bitset_init(struct ke_bitset *bitset, size_t init_size,
                         void *(*mallocator)(size_t), void (*mfree)(void *))
{
    char *buf;

#ifdef KE_STRICT_CHECK
    if (!bitset)
        return (KE_STAT_INVALID_ARGS);
#endif
#ifndef KE_FREESTANDING
    if (!mallocator && !mfree) {
        mallocator = ke_bitset_default_alloc;
        mfree = free;
    }
#endif
    if (!init_size || !mallocator || !mfree)
        return (KE_STAT_INVALID_ARGS);

    buf = (char *)mallocator(init_size);
    if (!buf)
        return (KE_STAT_MEMALLOC_ERROR);

    bitset->used = bitset->nbits = 0;
    bitset->size = init_size;
    bitset->grow_percent = KE_BS_DEF_GROW_PERCENT;
    bitset->malloc = mallocator;
    bitset->mfree = mfree;
    bitset->buf = buf;
    return (KE_STAT_OK);
}

/* destroy a bitset object
 * @bitset [in] -- the one to close
 * return value check with KE_STAT_SUCCESS or KE_STAT_FAILED
 */
ke_stat_t ke_bitset_close(struct ke_bitset *bitset)
{
#ifdef KE_STRICT_CHECK
    if (!bitset || !bitset->mfree)
        return (KE_STAT_INVALID_ARGS);
#endif
    
    bitset->mfree(bitset->buf);
    KE_MEMSET(bitset, 0, sizeof(struct ke_bitset));
    return (KE_STAT_OK);
}

/* test the nth bit 
 * @bitset [in] -- target bitset
 * @nbit [in] -- target bit [1...n]
 * return value check with KE_BIT_IS_UNSET or KE_BIT_IS_SET
 */
ke_stat_t ke_bitset_test(struct ke_bitset *bitset, size_t nbit)
{
    size_t mod, n;

#ifdef KE_STRICT_CHECK
    if (!bitset)
        return (KE_STAT_INVALID_ARGS);
#endif

    if (nbit == 0)
        return (KE_STAT_INVALID_ARGS);

    n = (nbit - 1) / KE_BYTE_WIDE;
    if (n >= bitset->used)
        return (KE_STAT_UNSET);

    /* Preserve the original layout: every eighth bit uses offset zero. */
    mod = nbit % KE_BYTE_WIDE;

    if (bitset->buf[n] & (1 << mod))
        return (KE_STAT_SET);

    return (KE_STAT_UNSET);
}

/* Round fractional bytes down. If spare capacity would overflow, use
 * the exact request. The caller guarantees 0 < size < required. */
static size_t ke_bitset_capacity(size_t size, size_t required, uint32_t percent)
{
    uint32_t whole = percent / 100;
    uint32_t rem = percent % 100;
    size_t extra = (size / 100) * rem + (size % 100) * rem / 100;
    size_t capacity;

    if (extra > (size_t)-1 - size)
        return required;
    capacity = size + extra;
    if (whole > ((size_t)-1 - capacity) / size)
        return required;
    capacity += size * whole;
    return capacity < required ? required : capacity;
}

/* set the nth bit
 * @bitset [in_out] -- target bitset, pointer to bitset handle, 
 * this handle may be changed when the bit buffer is too small
 * @nbit [in] -- target bit [1...n]
 * return value check with KE_STAT_SUCCESS or KE_STAT_FAILED
 */
ke_stat_t ke_bitset_set(struct ke_bitset *bitset, size_t nbit)
{
    size_t mod, n;

#ifdef KE_STRICT_CHECK
    if (!bitset)
        return (KE_STAT_INVALID_ARGS);
#endif

    if (nbit == 0)
        return (KE_STAT_INVALID_ARGS);

    n = (nbit - 1) / KE_BYTE_WIDE;
    if (n >= bitset->size) {
        /* realloc memory */
        char *newbuf;
        size_t sn = ke_bitset_capacity(bitset->size, n + 1,
                                       bitset->grow_percent);

        newbuf = (char *)bitset->malloc(sn);
        if (!newbuf)
            return (KE_STAT_MEMALLOC_ERROR);

        KE_MEMCPY(newbuf, bitset->buf, bitset->used);

        bitset->mfree(bitset->buf);
        bitset->buf = newbuf;
        bitset->size = sn;
    }

    if (bitset->nbits < nbit)
        bitset->nbits = nbit;

    /* Preserve the original layout: every eighth bit uses offset zero. */
    mod = nbit % KE_BYTE_WIDE;

    if (n + 1 > bitset->used)
        bitset->used = n + 1;
    
    bitset->buf[n] = bitset->buf[n] | (1 << mod);
    return (KE_STAT_OK);
}

/* clear the nth bit
 * @bitset [in] -- target bitset
 * @nbit [in] -- target bit [1...n]
 * return value check with KE_STAT_SUCCESS or KE_STAT_FAILED
 */
ke_stat_t ke_bitset_clear(struct ke_bitset *bitset, size_t nbit)
{
    size_t mod, n;

#ifdef KE_STRICT_CHECK
    if (!bitset)
        return (KE_STAT_INVALID_ARGS);
#endif

    if (nbit == 0)
        return (KE_STAT_INVALID_ARGS);

    n = (nbit - 1) / KE_BYTE_WIDE;
    if (n >= bitset->size)
        return (KE_STAT_OUTBOUND);

    /* Preserve the original layout: every eighth bit uses offset zero. */
    mod = nbit % KE_BYTE_WIDE;

    bitset->buf[n] &= (~(1 << mod));
    return (KE_STAT_OK);
}
