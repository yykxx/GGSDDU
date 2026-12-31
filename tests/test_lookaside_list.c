#include "test.h"
#include "ke/lookaside_list.h"

static int basic(void)
{
    struct ke_lookaside_list pool;
    ke_lookaside_list_init(&pool, 2, 32, 123, malloc, free);
    void *p = ke_lookaside_list_alloc(&pool);
    CHECK(p);
    memset(p, 42, 32);
    CHECK(ke_lookaside_list_ref(p) == 2);
    CHECK(ke_lookaside_list_free(&pool, p) == 1);
    CHECK(ke_lookaside_list_free_objects(&pool) == 0);
    CHECK(ke_lookaside_list_free(&pool, p) == 0);
    CHECK(ke_lookaside_list_free_objects(&pool) == 1);
    unsigned char *q = ke_lookaside_list_calloc(&pool);
    CHECK(q == p && q[0] == 0 && q[31] == 0);
    ke_lookaside_list_free(&pool, q);
    ke_lookaside_list_destroy(&pool);
    return 0;
}

static int independent_references(void)
{
    struct ke_lookaside_list pool;
    ke_lookaside_list_init(&pool, 4, 32, 42, malloc, free);
    void *a = ke_lookaside_list_alloc(&pool);
    void *b = ke_lookaside_list_alloc(&pool);
    CHECK(a && b && a != b);
    CHECK(ke_lookaside_list_ref(a) == 2);
    CHECK(ke_lookaside_list_free(&pool, b) == 0);
    CHECK(ke_lookaside_list_free(&pool, a) == 1);
    CHECK(ke_lookaside_list_alloc(&pool) == b);
    CHECK(ke_lookaside_list_free(&pool, a) == 0);
    CHECK(ke_lookaside_list_free(&pool, b) == 0);
    CHECK(ke_lookaside_list_free_objects(&pool) == 2);
    ke_lookaside_list_destroy(&pool);
    CHECK(!ke_lookaside_list_free_objects(&pool));
    return 0;
}

static int allocation_failure(void)
{
    struct ke_lookaside_list pool;
    ke_lookaside_list_init(&pool, 4, 32, 42, fail_alloc, free);
    CHECK(!ke_lookaside_list_alloc(&pool));
    CHECK(!ke_lookaside_list_calloc(&pool));
    CHECK(!ke_lookaside_list_free_objects(&pool));
    ke_lookaside_list_destroy(&pool);
    return 0;
}

static int trim_one(void)
{
    struct ke_lookaside_list pool;
    void *objects[4];
    ke_lookaside_list_init(&pool, 8, 32, 42, malloc, free);
    for (int i = 0; i < 4; ++i) {
        objects[i] = ke_lookaside_list_alloc(&pool);
        CHECK(objects[i]);
    }
    for (int i = 0; i < 4; ++i) {
        ke_lookaside_list_free(&pool, objects[i]);
    }
    CHECK(ke_lookaside_list_free_objects(&pool) == 4);
    int removed = ke_lookaside_list_remove(&pool, 1);
    int left = ke_lookaside_list_free_objects(&pool);
    ke_lookaside_list_destroy(&pool);
    fprintf(stderr, "trim_one: removed=%d, left=%d\n", removed, left);
    CHECK(removed == 1 && left == 3);
    return 0;
}

static int cache_limit(void)
{
    struct ke_lookaside_list pool;
    ke_lookaside_list_init(&pool, 1, 32, 42, malloc, free);
    void *a = ke_lookaside_list_alloc(&pool);
    void *b = ke_lookaside_list_alloc(&pool);
    CHECK(a && b);
    ke_lookaside_list_free(&pool, a);
    ke_lookaside_list_free(&pool, b);
    int cached = ke_lookaside_list_free_objects(&pool);
    ke_lookaside_list_destroy(&pool);
    CHECK(cached <= 1);
    return 0;
}

int main(void)
{
    int failed = 0;
    RUN(basic);
    RUN(independent_references);
    RUN(allocation_failure);
    if (getenv("KE_AUDIT")) {
        RUN(trim_one);
        RUN(cache_limit);
    }
    return failed != 0;
}
