#include "test.h"
#include "ke/bitset.h"

static void *zero_alloc(size_t size)
{
    return calloc(1, size);
}

static int basic(void)
{
    struct ke_bitset bits;
    CHECK(ke_bitset_init(&bits, 1, fail_alloc, free) == KE_STAT_MEMALLOC_ERROR);
    OK(ke_bitset_init(&bits, 1, zero_alloc, free));
    CHECK(ke_bitset_set(&bits, 0) == KE_STAT_INVALID_ARGS);
    OK(ke_bitset_set(&bits, 7));
    OK(ke_bitset_set(&bits, 8));
    OK(ke_bitset_set(&bits, 129));
    CHECK(ke_bitset_test(&bits, 129) == KE_STAT_SET);
    CHECK(ke_bitset_test(&bits, 8) == KE_STAT_SET);
    OK(ke_bitset_clear(&bits, 8));
    CHECK(ke_bitset_test(&bits, 8) == KE_STAT_UNSET);
    CHECK(ke_bitset_test(&bits, 7) == KE_STAT_SET);
    OK(ke_bitset_close(&bits));
    return 0;
}

static int alternating_bits(void)
{
    struct ke_bitset bits;
    OK(ke_bitset_init(&bits, 1, zero_alloc, free));
    for (size_t i = 1; i <= 257; ++i)
        OK(ke_bitset_set(&bits, i));
    for (size_t i = 2; i <= 257; i += 2) {
        OK(ke_bitset_clear(&bits, i));
        OK(ke_bitset_clear(&bits, i));
    }
    for (size_t i = 1; i <= 257; ++i)
        CHECK(ke_bitset_test(&bits, i) == (i % 2 ? KE_STAT_SET : KE_STAT_UNSET));
    OK(ke_bitset_close(&bits));
    return 0;
}

static int growth_failure(void)
{
    struct ke_bitset bits;
    OK(ke_bitset_init(&bits, 2, zero_alloc, free));
    CHECK(ke_bitset_test(&bits, 0) == KE_STAT_INVALID_ARGS);
    CHECK(ke_bitset_clear(&bits, 0) == KE_STAT_INVALID_ARGS);
    CHECK(ke_bitset_clear(&bits, 1024) == KE_STAT_OUTBOUND);
    OK(ke_bitset_set(&bits, 1));
    bits.malloc = fail_alloc;
    CHECK(ke_bitset_set(&bits, 1024) == KE_STAT_MEMALLOC_ERROR);
    CHECK(ke_bitset_test(&bits, 1) == KE_STAT_SET);
    bits.malloc = zero_alloc;
    OK(ke_bitset_set(&bits, 1024));
    CHECK(ke_bitset_test(&bits, 1024) == KE_STAT_SET);
    OK(ke_bitset_close(&bits));
    return 0;
}

static int check_growth(void *(*alloc)(size_t), void (*release)(void *))
{
    struct ke_bitset bits;
    OK(ke_bitset_init(&bits, 2, alloc, release));
    OK(ke_bitset_set(&bits, 1));
    CHECK(ke_bitset_test(&bits, 2) == KE_STAT_UNSET);
    OK(ke_bitset_set(&bits, 129));
    CHECK(ke_bitset_test(&bits, 1) == KE_STAT_SET);
    for (size_t i = 2; i < 129; ++i)
        CHECK(ke_bitset_test(&bits, i) == KE_STAT_UNSET);
    CHECK(ke_bitset_test(&bits, 129) == KE_STAT_SET);
    OK(ke_bitset_close(&bits));
    return 0;
}

static int allocations, releases;

static void *tracked_alloc(size_t size)
{
    ++allocations;
    return zero_alloc(size);
}

static void tracked_free(void *ptr)
{
    ++releases;
    free(ptr);
}

static int allocator_contract(void)
{
    struct ke_bitset bits;
    CHECK(ke_bitset_init(&bits, 2, NULL, free) == KE_STAT_INVALID_ARGS);
    CHECK(ke_bitset_init(&bits, 2, zero_alloc, NULL) == KE_STAT_INVALID_ARGS);
    CHECK(check_growth(NULL, NULL) == 0);
    allocations = releases = 0;
    CHECK(check_growth(tracked_alloc, tracked_free) == 0);
    CHECK(allocations == 2 && releases == allocations);
    return 0;
}

int main(void)
{
    int failed = 0;
    RUN(basic);
    RUN(alternating_bits);
    RUN(growth_failure);
    if (getenv("KE_AUDIT")) {
        RUN(allocator_contract);
    }
    return failed != 0;
}
