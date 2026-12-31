#include "test.h"
#include "ke/stack.h"

static int basic(void)
{
    struct ke_stack s;
    struct ke_stack_node a, b;
    KE_STACK_INIT(&s);
    KE_STACK_PUSH(&s, &a);
    KE_STACK_PUSH(&s, &b);
    CHECK(KE_STACK_TOP(&s) == &b && KE_STACK_LEN(&s) == 2);
    KE_STACK_POP(&s);
    CHECK(KE_STACK_TOP(&s) == &a);
    KE_STACK_POP(&s);
    CHECK(!KE_STACK_TOP(&s) && !KE_STACK_LEN(&s));
    return 0;
}

static int batch_reuse(void)
{
    struct ke_stack container;
    struct ke_stack_node nodes[32] = {0};
    KE_STACK_INIT(&container);
    for (int round = 0; round < 3; ++round) {
        for (int i = 0; i < 32; ++i) {
            KE_STACK_PUSH(&container, &nodes[i]);
            CHECK(KE_STACK_LEN(&container) == i + 1);
        }
        for (int i = 0; i < 32; ++i) {
            CHECK(KE_STACK_TOP(&container) == &nodes[31 - i]);
            KE_STACK_POP(&container);
            CHECK(KE_STACK_LEN(&container) == 31 - i);
        }
        CHECK(!KE_STACK_TOP(&container));
    }
    return 0;
}

static int mixed_operations(void)
{
    struct ke_stack container;
    struct ke_stack_node nodes[32] = {0};
    KE_STACK_INIT(&container);
    KE_STACK_POP(&container);
    CHECK(!KE_STACK_LEN(&container));
    KE_STACK_PUSH(&container, &nodes[0]);
    KE_STACK_PUSH(&container, &nodes[1]);
    KE_STACK_POP(&container);
    KE_STACK_PUSH(&container, &nodes[2]);
    CHECK(KE_STACK_TOP(&container) == &nodes[2]);
    KE_STACK_POP(&container);
    CHECK(KE_STACK_TOP(&container) == &nodes[0]);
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
