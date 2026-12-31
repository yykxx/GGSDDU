#include "test.h"
#include "ke/queue.h"

static int basic(void)
{
    struct ke_queue q;
    struct ke_queue_node a, b;
    KE_QUEUE_INIT(&q);
    KE_QUEUE_PUSH(&q, &a);
    KE_QUEUE_PUSH(&q, &b);
    CHECK(KE_QUEUE_FRONT(&q) == &a && KE_QUEUE_END(&q) == &b);
    KE_QUEUE_POP(&q);
    CHECK(KE_QUEUE_FRONT(&q) == &b);
    KE_QUEUE_POP(&q);
    KE_QUEUE_POP(&q);
    CHECK(!KE_QUEUE_LEN(&q) && !KE_QUEUE_END(&q) && !KE_QUEUE_FRONT(&q));
    return 0;
}

static int batch_reuse(void)
{
    struct ke_queue container;
    struct ke_queue_node nodes[32] = {0};
    KE_QUEUE_INIT(&container);
    for (int round = 0; round < 3; ++round) {
        for (int i = 0; i < 32; ++i) {
            KE_QUEUE_PUSH(&container, &nodes[i]);
            CHECK(KE_QUEUE_LEN(&container) == i + 1);
        }
        for (int i = 0; i < 32; ++i) {
            CHECK(KE_QUEUE_FRONT(&container) == &nodes[i]);
            KE_QUEUE_POP(&container);
            CHECK(KE_QUEUE_LEN(&container) == 31 - i);
        }
        CHECK(!KE_QUEUE_FRONT(&container));
    }
    return 0;
}

static int mixed_operations(void)
{
    struct ke_queue container;
    struct ke_queue_node nodes[32] = {0};
    KE_QUEUE_INIT(&container);
    KE_QUEUE_PUSH(&container, &nodes[0]);
    KE_QUEUE_PUSH(&container, &nodes[1]);
    KE_QUEUE_PUSH(&container, &nodes[2]);
    KE_QUEUE_REM(&container, &nodes[1]);
    CHECK(KE_QUEUE_LEN(&container) == 2);
    KE_QUEUE_POP(&container);
    CHECK(KE_QUEUE_FRONT(&container) == &nodes[2]);
    CHECK(KE_QUEUE_END(&container) == &nodes[2]);
    return 0;
}

static int remove_tail_then_push(void)
{
    struct ke_queue q;
    struct ke_queue_node a, b, c;
    KE_QUEUE_INIT(&q);
    KE_QUEUE_PUSH(&q, &a);
    KE_QUEUE_PUSH(&q, &b);
    KE_QUEUE_REM(&q, &b);
    KE_QUEUE_PUSH(&q, &c);
    CHECK(KE_QUEUE_LEN(&q) == 2);
    KE_QUEUE_POP(&q);
    CHECK(KE_QUEUE_FRONT(&q) == &c);
    return 0;
}

int main(void)
{
    int failed = 0;
    RUN(basic);
    RUN(batch_reuse);
    RUN(mixed_operations);
    if (getenv("KE_AUDIT")) {
        RUN(remove_tail_then_push);
    }
    return failed != 0;
}
