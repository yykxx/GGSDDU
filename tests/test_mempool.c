#include "test.h"
#include "ke/mempool.h"

static int basic(void)
{
    struct ke_mempool pool;
    ke_mempool_init(&pool, 64, malloc, free);
    unsigned char *first = ke_mempool_alloc(&pool, 32);
    CHECK(first);
    memset(first, 42, 32);
    unsigned char *second = ke_mempool_calloc(&pool, 8, 16);
    CHECK(second);
    for (int i = 0; i < 128; ++i)
        CHECK(second[i] == 0);
    CHECK(first[0] == 42 && first[31] == 42);
    ke_mempool_destroy(&pool);
    return 0;
}

static int multiple_blocks(void)
{
    struct ke_mempool pool;
    unsigned char *blocks[40];
    ke_mempool_init(&pool, 64, malloc, free);
    for (int i = 0; i < 40; ++i) {
        blocks[i] = ke_mempool_alloc(&pool, i + 1);
        CHECK(blocks[i]);
        memset(blocks[i], i + 1, i + 1);
    }
    for (int i = 0; i < 40; ++i)
        for (int j = 0; j <= i; ++j)
            CHECK(blocks[i][j] == i + 1);
    ke_mempool_destroy(&pool);
    return 0;
}

static int allocation_failure(void)
{
    struct ke_mempool pool;
    ke_mempool_init(&pool, 64, fail_alloc, free);
    CHECK(!ke_mempool_alloc(&pool, 8));
    CHECK(!ke_mempool_calloc(&pool, 2, 8));
    ke_mempool_destroy(&pool);
    return 0;
}

int main(void)
{
    int failed = 0;
    RUN(basic);
    RUN(multiple_blocks);
    RUN(allocation_failure);
    return failed != 0;
}
