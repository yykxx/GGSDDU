#include "test.h"
#include "ke/set.h"

struct set_item {
    struct ke_set_node node;
    int key;
};

static ke_stat_t compare_set(void *a, void *b)
{
    return compare_ints(&((struct set_item *)a)->key, &((struct set_item *)b)->key);
}

static int basic(void)
{
    struct ke_set tree;
    struct ke_set_node *found;
    struct set_item items[5] = {0};
    int order[] = {2, 0, 4, 1, 3};
    OK(ke_set_init(&tree, compare_set));
    for (int i = 0; i < 5; ++i) {
        int k = order[i];
        items[k].key = k;
        OK(ke_set_insert(&tree, &items[k].node));
    }
    OK(ke_set_search(&found, &tree, compare_set, &items[1]));
    CHECK(found == &items[1].node);
    OK(ke_set_delete2(&tree, &items[2].node));
    int count;
    OK(ke_set_nelem(&count, &tree));
    CHECK(count == 4);
    OK(ke_set_first(&found, &tree));
    CHECK(found == &items[0].node);
    OK(ke_set_next(&found, &tree, &items[1].node));
    CHECK(found == &items[3].node);
    OK(ke_set_last(&found, &tree));
    CHECK(found == &items[4].node);
    CHECK(ke_set_search(&found, &tree, compare_set, &items[2]) == KE_STAT_MISS_ELEMT);
    return 0;
}

static int ordered_keys(void)
{
    struct ke_set tree;
    struct ke_set_node *found = NULL;
    OK(ke_set_init(&tree, compare_set));
    struct set_item items[31] = {0};
    for (int i = 0; i < 31; ++i)
        items[i].key = i - 15;
    for (int k = 0; k < 31; ++k) {
        OK(ke_set_insert(&tree, &items[k].node));
        CHECK(tree.tree.len == k + 1);
    }
    for (int k = 30; k >= 0; --k) {
        OK(ke_set_search(&found, &tree, compare_set, &items[k]));
        CHECK(found == &items[k].node);
        if (k > 0) {
            OK(ke_set_prev(&found, &tree, &items[k].node));
            CHECK(found == &items[k - 1].node);
        } else {
            CHECK(ke_set_prev(&found, &tree, &items[k].node) == KE_STAT_MISS_ELEMT);
        }
    }
    return 0;
}

static int delete_permutation(void)
{
    struct ke_set tree;
    struct ke_set_node *found = NULL;
    OK(ke_set_init(&tree, compare_set));
    struct set_item items[31] = {0};
    for (int i = 0; i < 31; ++i)
        items[i].key = i - 15;
    /* Both strides visit every key once modulo 31. */
    for (int i = 0; i < 31; ++i) {
        int k = i * 13 % 31;
        OK(ke_set_insert(&tree, &items[k].node));
    }
    for (int i = 0; i < 31; ++i) {
        int k = i * 7 % 31;
        OK(ke_set_delete(&tree, compare_set, &items[k]));
        CHECK(tree.tree.len == 30 - i);
        for (int j = i + 1; j < 31; ++j) {
            int remaining = j * 7 % 31;
            OK(ke_set_search(&found, &tree, compare_set, &items[remaining]));
            CHECK(found == &items[remaining].node);
        }
    }
    CHECK(!tree.tree.root);
    return 0;
}

int main(void)
{
    int failed = 0;
    RUN(basic);
    RUN(ordered_keys);
    RUN(delete_permutation);
    return failed != 0;
}
