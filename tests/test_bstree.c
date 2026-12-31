#include "test.h"
#include "ke/bstree.h"

struct bstree_item {
    struct ke_bstree_node node;
    int key;
};

static ke_stat_t compare_bstree(void *a, void *b)
{
    return compare_ints(&((struct bstree_item *)a)->key, &((struct bstree_item *)b)->key);
}

static int basic(void)
{
    struct ke_bstree tree;
    struct ke_bstree_node *found;
    struct bstree_item items[5] = {0};
    int order[] = {2, 0, 4, 1, 3};
    OK(ke_bstree_init(&tree, compare_bstree));
    for (int i = 0; i < 5; ++i) {
        int k = order[i];
        items[k].key = k;
        OK(ke_bstree_insert(&tree, &items[k].node));
    }
    OK(ke_bstree_search(&found, &tree, compare_bstree, &items[1]));
    CHECK(found == &items[1].node);
    OK(ke_bstree_delete2(&tree, &items[2].node));
    CHECK(tree.root && !tree.root->parent && tree.len == 4);
    OK(ke_bstree_first(&found, &tree));
    CHECK(found == &items[0].node);
    OK(ke_bstree_next(&found, &tree, &items[1].node));
    CHECK(found == &items[3].node);
    OK(ke_bstree_last(&found, &tree));
    CHECK(found == &items[4].node);
    CHECK(ke_bstree_search(&found, &tree, compare_bstree, &items[2]) == KE_STAT_MISS_ELEMT);
    return 0;
}

static int ordered_keys(void)
{
    struct ke_bstree tree;
    struct ke_bstree_node *found = NULL;
    OK(ke_bstree_init(&tree, compare_bstree));
    struct bstree_item items[31] = {0};
    for (int i = 0; i < 31; ++i)
        items[i].key = i - 15;
    for (int k = 0; k < 31; ++k) {
        OK(ke_bstree_insert(&tree, &items[k].node));
        CHECK(tree.len == k + 1);
    }
    for (int k = 30; k >= 0; --k) {
        OK(ke_bstree_search(&found, &tree, compare_bstree, &items[k]));
        CHECK(found == &items[k].node);
        if (k > 0) {
            OK(ke_bstree_prev(&found, &tree, &items[k].node));
            CHECK(found == &items[k - 1].node);
        } else {
            CHECK(ke_bstree_prev(&found, &tree, &items[k].node) == KE_STAT_MISS_ELEMT);
        }
    }
    return 0;
}

static int delete_permutation(void)
{
    struct ke_bstree tree;
    struct ke_bstree_node *found = NULL;
    OK(ke_bstree_init(&tree, compare_bstree));
    struct bstree_item items[31] = {0};
    for (int i = 0; i < 31; ++i)
        items[i].key = i - 15;
    /* Both strides visit every key once modulo 31. */
    for (int i = 0; i < 31; ++i) {
        int k = i * 13 % 31;
        OK(ke_bstree_insert(&tree, &items[k].node));
    }
    for (int i = 0; i < 31; ++i) {
        int k = i * 7 % 31;
        OK(ke_bstree_delete(&tree, compare_bstree, &items[k]));
        CHECK(tree.len == 30 - i);
        for (int j = i + 1; j < 31; ++j) {
            int remaining = j * 7 % 31;
            OK(ke_bstree_search(&found, &tree, compare_bstree, &items[remaining]));
            CHECK(found == &items[remaining].node);
        }
    }
    CHECK(!tree.root);
    return 0;
}


/* Keys A..H map to slots 0..7. Track membership independently of the tree. */
static int validate(struct ke_bstree_node *node, struct bstree_item *items,
                    int low, int high, unsigned *seen,
                    struct ke_bstree_node *parent)
{
    if (!node)
        return 0;
    int k = ((struct bstree_item *)node)->key;
    CHECK(low < k && k < high);
    CHECK(node == &items[k].node);
    CHECK(!(*seen & (1u << k)));
    *seen |= 1u << k;
    CHECK(node->parent == parent);
    CHECK(validate(node->left, items, low, k, seen, node) == 0);
    CHECK(validate(node->right, items, k, high, seen, node) == 0);
    return 0;
}

/* Uppercase inserts, lowercase searches, digits delete. ! deletes absent key 8. */
static int sequence(const char *steps)
{
    struct bstree_item items[9] = {0};
    struct ke_bstree tree;
    unsigned present = 0;
    int count = 0;
    OK(ke_bstree_init(&tree, compare_bstree));
    for (int i = 0; i < 9; ++i)
        items[i].key = i;

    for (; *steps; ++steps) {
        char op = *steps;
        struct ke_bstree_node *found = NULL;
        if (op >= 'A' && op <= 'H') {
            int k = op - 'A';
            CHECK(!(present & (1u << k)));
            OK(ke_bstree_insert(&tree, &items[k].node));
            present |= 1u << k;
            ++count;
        } else if (op >= 'a' && op <= 'h') {
            int k = op - 'a';
            ke_stat_t status = ke_bstree_search(&found, &tree, compare_bstree, &items[k]);
            if (present & (1u << k)) {
                CHECK(status == KE_STAT_OK && found == &items[k].node);
            } else {
                CHECK(status == KE_STAT_MISS_ELEMT);
            }
        } else {
            CHECK(op == '!' || (op >= '0' && op <= '7'));
            int k = op == '!' ? 8 : op - '0';
            ke_stat_t status = ke_bstree_delete(&tree, compare_bstree, &items[k]);
            if (present & (1u << k)) {
                CHECK(status == KE_STAT_OK);
                present &= ~(1u << k);
                --count;
            } else {
                CHECK(status == KE_STAT_MISS_ELEMT);
            }
        }
        unsigned seen = 0;
        CHECK(tree.len == count);
        CHECK(validate(tree.root, items, -1, 8, &seen, NULL) == 0);
        CHECK(seen == present);
    }
    return 0;
}

static int singleton_reuse(void)
{
    return sequence("Aa0Aa0");
}

static int miss_between_keys(void)
{
    return sequence("ACb!ac");
}

static int alternating_extremes(void)
{
    return sequence("DBFACEGagbfced0615243");
}

static int leaf_removal(void)
{
    return sequence("DBFACEG0246");
}

static int left_child(void)
{
    return sequence("DBA1a3");
}

static int right_child(void)
{
    return sequence("DBC1c3");
}

static int direct_successor(void)
{
    return sequence("DBFG3");
}

static int deep_successor(void)
{
    return sequence("DBHFEG3efg");
}

static int left_spine(void)
{
    return sequence("HGFEDCBA76543210");
}

static int right_spine(void)
{
    return sequence("ABCDEFGH01234567");
}

static int exhaustive_five_keys(void)
{
    char steps[] = "ABCDE01234";
    int combinations = 0;
    do {
        memcpy(steps + 5, "01234", 5);
        do {
            if (sequence(steps)) {
                fprintf(stderr, "Failed sequence: %s\n", steps);
                return 1;
            }
            ++combinations;
        } while (next_order(steps + 5));
    } while (next_order(steps));
    CHECK(combinations == 120 * 120);
    return 0;
}

static int empty_endpoints(void)
{
    struct ke_bstree tree;
    struct ke_bstree_node *first = NULL, *last = NULL;
    OK(ke_bstree_init(&tree, compare_bstree));
    ke_stat_t a = ke_bstree_first(&first, &tree);
    ke_stat_t b = ke_bstree_last(&last, &tree);
    CHECK(KE_STAT_FAILED(a) && KE_STAT_FAILED(b));
    CHECK(a == b);
    return 0;
}

static int interleaved_operations(void)
{
    return mixed_histories(sequence);
}

int main(void)
{
    int failed = 0;
    RUN(basic);
    RUN(ordered_keys);
    RUN(delete_permutation);
    RUN(singleton_reuse);
    RUN(miss_between_keys);
    RUN(alternating_extremes);
    RUN(leaf_removal);
    RUN(left_child);
    RUN(right_child);
    RUN(direct_successor);
    RUN(deep_successor);
    RUN(left_spine);
    RUN(right_spine);
    RUN(exhaustive_five_keys);
    RUN(interleaved_operations);
    if (getenv("KE_AUDIT")) {
        RUN(empty_endpoints);
    }
    return failed != 0;
}
