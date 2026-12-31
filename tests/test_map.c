#include "test.h"
#include "ke/map.h"

static int basic(void)
{
    struct ke_map map;
    int x = 5, y = 2, lookup = 5, count;
    struct ke_map_node a = {.key = &x, .value = &y}, b = {.key = &y}, *found;
    OK(ke_map_init(&map, compare_ints));
    OK(ke_map_insert(&map, &a));
    OK(ke_map_insert(&map, &b));
    OK(ke_map_search(&found, &map, &lookup));
    CHECK(found == &a && found->value == &y);
    OK(ke_map_first(&found, &map));
    CHECK(found == &b);
    OK(ke_map_delete(&map, &lookup));
    OK(ke_map_nelem(&count, &map));
    CHECK(count == 1);
    CHECK(ke_map_search(&found, &map, &x) == KE_STAT_MISS_ELEMT);
    return 0;
}

static int ordered_keys(void)
{
    struct ke_map tree;
    struct ke_map_node *found = NULL;
    OK(ke_map_init(&tree, compare_ints));
    int keys[31];
    struct ke_map_node items[31] = {0};
    for (int i = 0; i < 31; ++i) {
        keys[i] = i - 15;
        items[i].key = &keys[i];
        items[i].value = &keys[30 - i];
    }
    for (int k = 0; k < 31; ++k) {
        OK(ke_map_insert(&tree, &items[k]));
        CHECK(tree.tree.len == k + 1);
    }
    for (int k = 30; k >= 0; --k) {
        OK(ke_map_search(&found, &tree, &keys[k]));
        CHECK(found == &items[k]);
        CHECK(*(int *)found->value == 15 - k);
        if (k > 0) {
            OK(ke_map_prev(&found, &tree, &items[k]));
            CHECK(found == &items[k - 1]);
        } else {
            CHECK(ke_map_prev(&found, &tree, &items[k]) == KE_STAT_MISS_ELEMT);
        }
    }
    return 0;
}

static int delete_permutation(void)
{
    struct ke_map tree;
    struct ke_map_node *found = NULL;
    OK(ke_map_init(&tree, compare_ints));
    int keys[31];
    struct ke_map_node items[31] = {0};
    for (int i = 0; i < 31; ++i) {
        keys[i] = i - 15;
        items[i].key = &keys[i];
        items[i].value = &keys[30 - i];
    }
    /* Both strides visit every key once modulo 31. */
    for (int i = 0; i < 31; ++i) {
        int k = i * 13 % 31;
        OK(ke_map_insert(&tree, &items[k]));
    }
    for (int i = 0; i < 31; ++i) {
        int k = i * 7 % 31;
        OK(ke_map_delete(&tree, &keys[k]));
        CHECK(tree.tree.len == 30 - i);
        for (int j = i + 1; j < 31; ++j) {
            int remaining = j * 7 % 31;
            OK(ke_map_search(&found, &tree, &keys[remaining]));
            CHECK(found == &items[remaining]);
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
