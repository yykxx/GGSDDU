#include "test.h"
#include "ke/list.h"

static int basic(void)
{
    struct ke_list l;
    struct ke_list_node a, b, c;
    KE_LIST_INIT(&l);
    KE_LIST_ADD_FRONT(&l, &a);
    KE_LIST_ADD_FRONT(&l, &b);
    KE_LIST_ADD_FRONT(&l, &c);
    KE_LIST_REMOVE(&l, &b);
    CHECK(KE_LIST_LEN(&l) == 2 && KE_LIST_NEXT(&c) == &a);
    KE_LIST_DEL_FRONT(&l);
    CHECK(KE_LIST_FRONT(&l) == &a);
    KE_LIST_DEL_FRONT(&l);
    CHECK(!KE_LIST_FRONT(&l) && !KE_LIST_LEN(&l));
    return 0;
}

static int batch_reuse(void)
{
    struct ke_list container;
    struct ke_list_node nodes[32] = {0};
    KE_LIST_INIT(&container);
    for (int round = 0; round < 3; ++round) {
        for (int i = 0; i < 32; ++i) {
            KE_LIST_ADD_FRONT(&container, &nodes[i]);
            CHECK(KE_LIST_LEN(&container) == i + 1);
        }
        for (int i = 0; i < 32; ++i) {
            CHECK(KE_LIST_FRONT(&container) == &nodes[31 - i]);
            KE_LIST_DEL_FRONT(&container);
            CHECK(KE_LIST_LEN(&container) == 31 - i);
        }
        CHECK(!KE_LIST_FRONT(&container));
    }
    return 0;
}

static int mixed_operations(void)
{
    struct ke_list container;
    struct ke_list_node nodes[32] = {0};
    KE_LIST_INIT(&container);
    KE_LIST_ADD_FRONT(&container, &nodes[0]);
    KE_LIST_ADD_FRONT(&container, &nodes[1]);
    KE_LIST_ADD_FRONT(&container, &nodes[2]);
    KE_LIST_REMOVE_AFTER(&container, &nodes[2]);
    CHECK(KE_LIST_NEXT(&nodes[2]) == &nodes[0]);
    CHECK(KE_LIST_LEN(&container) == 2);
    KE_LIST_REMOVE(&container, &nodes[0]);
    CHECK(!KE_LIST_NEXT(&nodes[2]) && KE_LIST_LEN(&container) == 1);
    return 0;
}

static int remove_after_tail(void)
{
    struct ke_list list;
    struct ke_list_node only;
    KE_LIST_INIT(&list);
    KE_LIST_ADD_FRONT(&list, &only);
    KE_LIST_REMOVE_AFTER(&list, &only);
    CHECK(KE_LIST_FRONT(&list) == &only && KE_LIST_LEN(&list) == 1);
    return 0;
}

static int matches(struct ke_list_node *node, void *target)
{
    return node == target;
}

static int search_result(void)
{
    struct ke_list list;
    struct ke_list_node a, b, missing, *result = &a;
    KE_LIST_INIT(&list);
    KE_LIST_SEARCH(&result, &list, matches, &a);
    CHECK(result == NULL);
    KE_LIST_ADD_FRONT(&list, &a);
    KE_LIST_ADD_FRONT(&list, &b);
    KE_LIST_SEARCH(&result, &list, matches, &a);
    CHECK(result == &a);
    KE_LIST_SEARCH(&result, &list, matches, &missing);
    CHECK(result == NULL);
    CHECK(list.head == &b && list.len == 2);
    return 0;
}

struct clear_log {
    struct ke_list *list;
    struct ke_list_node *seen[2];
    int calls;
};

static void record_removal(struct ke_list_node *node, void *data)
{
    struct clear_log *log = data;
    if (log->calls < 2 && log->list->len == 1 - log->calls &&
        log->list->head != node)
        log->seen[log->calls] = node;
    ++log->calls;
}

static int clear_order(void)
{
    struct ke_list list;
    struct ke_list_node a, b;
    struct clear_log log = {.list = &list};
    KE_LIST_INIT(&list);
    KE_LIST_ADD_FRONT(&list, &a);
    KE_LIST_ADD_FRONT(&list, &b);
    KE_LIST_CLEAR(&list, record_removal, &log);
    CHECK(!list.head && !list.len);
    CHECK(log.calls == 2 && log.seen[0] == &b && log.seen[1] == &a);
    KE_LIST_CLEAR(&list, record_removal, &log);
    CHECK(log.calls == 2);
    return 0;
}

int main(void)
{
    int failed = 0;
    RUN(basic);
    RUN(search_result);
    RUN(clear_order);
    RUN(batch_reuse);
    RUN(mixed_operations);
    if (getenv("KE_AUDIT")) {
        RUN(remove_after_tail);
    }
    return failed != 0;
}
