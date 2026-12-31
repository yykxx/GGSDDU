#include "test.h"
#include "ke/dlist.h"

static int basic(void)
{
    struct ke_dlist l;
    struct ke_dlist_node a, b, c;
    KE_DLIST_INIT(&l);
    KE_DLIST_ADD_BACK(&l, &b);
    KE_DLIST_ADD_FRONT(&l, &a);
    KE_DLIST_ADD_BACK(&l, &c);
    KE_DLIST_REMOVE(&l, &b);
    CHECK(KE_DLIST_NEXT(&a) == &c && KE_DLIST_PREV(&c) == &a);
    KE_DLIST_DEL_BACK(&l);
    CHECK(KE_DLIST_TAIL(&l) == &a && KE_DLIST_LEN(&l) == 1);
    KE_DLIST_DEL_FRONT(&l);
    CHECK(!KE_DLIST_FRONT(&l) && !KE_DLIST_TAIL(&l));
    return 0;
}

static int batch_reuse(void)
{
    struct ke_dlist container;
    struct ke_dlist_node nodes[32] = {0};
    KE_DLIST_INIT(&container);
    for (int round = 0; round < 3; ++round) {
        for (int i = 0; i < 32; ++i) {
            KE_DLIST_ADD_FRONT(&container, &nodes[i]);
            CHECK(KE_DLIST_LEN(&container) == i + 1);
        }
        for (int i = 0; i < 32; ++i) {
            CHECK(KE_DLIST_FRONT(&container) == &nodes[31 - i]);
            KE_DLIST_DEL_FRONT(&container);
            CHECK(KE_DLIST_LEN(&container) == 31 - i);
        }
        CHECK(!KE_DLIST_FRONT(&container));
    }
    return 0;
}

static int mixed_operations(void)
{
    struct ke_dlist container;
    struct ke_dlist_node nodes[32] = {0};
    KE_DLIST_INIT(&container);
    KE_DLIST_ADD_FRONT(&container, &nodes[1]);
    KE_DLIST_INSERT_BACK(&container, &nodes[1], &nodes[2]);
    KE_DLIST_INSERT_FRONT(&container, &nodes[1], &nodes[0]);
    CHECK(KE_DLIST_FRONT(&container) == &nodes[0]);
    CHECK(KE_DLIST_TAIL(&container) == &nodes[2]);
    CHECK(KE_DLIST_PREV(&nodes[1]) == &nodes[0]);
    CHECK(KE_DLIST_NEXT(&nodes[1]) == &nodes[2]);
    CHECK(KE_DLIST_LEN(&container) == 3);
    return 0;
}

int main(void)
{
    int failed = 0;
    RUN(basic);
    RUN(batch_reuse);
    RUN(mixed_operations);
    return failed != 0;
}
