#include <setjmp.h>
#include "test.h"
#include "ke/splay.h"

struct splay_item {
    struct ke_splay_node node;
    int key;
};

static ke_stat_t compare_splay(void *a, void *b)
{
    return compare_ints(&((struct splay_item *)a)->key, &((struct splay_item *)b)->key);
}

static int basic(void)
{
    struct ke_splay tree;
    struct ke_splay_node *found;
    struct splay_item items[5] = {0};
    int order[] = {2, 0, 4, 1, 3};
    OK(ke_splay_init(&tree, compare_splay));
    for (int i = 0; i < 5; ++i) {
        int k = order[i];
        items[k].key = k;
        OK(ke_splay_insert(&tree, &items[k].node));
    }
    OK(ke_splay_search(&found, &tree, compare_splay, &items[1]));
    CHECK(found == &items[1].node);
    CHECK(tree.root == found);
    OK(ke_splay_delete(&found, &tree, compare_splay, &items[2]));
    CHECK(found == &items[2].node && tree.len == 4);
    CHECK(ke_splay_search(&found, &tree, compare_splay, &items[2]) == KE_STAT_MISS_ELEMT);
    return 0;
}

static int ordered_keys(void)
{
    struct ke_splay tree;
    struct ke_splay_node *found = NULL;
    OK(ke_splay_init(&tree, compare_splay));
    struct splay_item items[31] = {0};
    for (int i = 0; i < 31; ++i)
        items[i].key = i - 15;
    for (int k = 0; k < 31; ++k) {
        OK(ke_splay_insert(&tree, &items[k].node));
        CHECK(tree.len == k + 1);
    }
    for (int k = 30; k >= 0; --k) {
        OK(ke_splay_search(&found, &tree, compare_splay, &items[k]));
        CHECK(found == &items[k].node);
        CHECK(tree.root == found);
    }
    return 0;
}

static int delete_permutation(void)
{
    struct ke_splay tree;
    struct ke_splay_node *found = NULL;
    OK(ke_splay_init(&tree, compare_splay));
    struct splay_item items[31] = {0};
    for (int i = 0; i < 31; ++i)
        items[i].key = i - 15;
    /* Both strides visit every key once modulo 31. */
    for (int i = 0; i < 31; ++i) {
        int k = i * 13 % 31;
        OK(ke_splay_insert(&tree, &items[k].node));
    }
    for (int i = 0; i < 31; ++i) {
        int k = i * 7 % 31;
        OK(ke_splay_delete(&found, &tree, compare_splay, &items[k]));
        CHECK(found == &items[k].node);
        CHECK(tree.len == 30 - i);
        for (int j = i + 1; j < 31; ++j) {
            int remaining = j * 7 % 31;
            OK(ke_splay_search(&found, &tree, compare_splay, &items[remaining]));
            CHECK(found == &items[remaining].node);
        }
    }
    CHECK(!tree.root);
    return 0;
}


/* Keys A..H map to slots 0..7. Track membership independently of the tree. */
static int validate(struct ke_splay_node *node, struct splay_item *items,
                    int low, int high, unsigned *seen)
{
    if (!node)
        return 0;
    int k = ((struct splay_item *)node)->key;
    CHECK(low < k && k < high);
    CHECK(node == &items[k].node);
    CHECK(!(*seen & (1u << k)));
    *seen |= 1u << k;
    CHECK(validate(node->left, items, low, k, seen) == 0);
    CHECK(validate(node->right, items, k, high, seen) == 0);
    return 0;
}

/* Uppercase inserts, lowercase searches, digits delete. ! deletes absent key 8. */
static int sequence(const char *steps)
{
    struct splay_item items[9] = {0};
    struct ke_splay tree;
    unsigned present = 0;
    int count = 0;
    OK(ke_splay_init(&tree, compare_splay));
    for (int i = 0; i < 9; ++i)
        items[i].key = i;

    for (; *steps; ++steps) {
        char op = *steps;
        struct ke_splay_node *found = NULL;
        if (op >= 'A' && op <= 'H') {
            int k = op - 'A';
            CHECK(!(present & (1u << k)));
            OK(ke_splay_insert(&tree, &items[k].node));
            present |= 1u << k;
            ++count;
            CHECK(tree.root == &items[k].node);
        } else if (op >= 'a' && op <= 'h') {
            int k = op - 'a';
            ke_stat_t status = ke_splay_search(&found, &tree, compare_splay, &items[k]);
            if (present & (1u << k)) {
                CHECK(status == KE_STAT_OK && found == &items[k].node);
                CHECK(tree.root == found);
            } else {
                CHECK(status == KE_STAT_MISS_ELEMT);
            }
        } else {
            CHECK(op == '!' || (op >= '0' && op <= '7'));
            int k = op == '!' ? 8 : op - '0';
            ke_stat_t status = ke_splay_delete(&found, &tree, compare_splay, &items[k]);
            if (present & (1u << k)) {
                CHECK(status == KE_STAT_OK);
                CHECK(found == &items[k].node);
                present &= ~(1u << k);
                --count;
            } else {
                CHECK(status == KE_STAT_MISS_ELEMT);
            }
        }
        unsigned seen = 0;
        CHECK(tree.len == count);
        CHECK(validate(tree.root, items, -1, 8, &seen) == 0);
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

static int zig_left(void)
{
    return sequence("ABa");
}

static int zig_right(void)
{
    return sequence("BAb");
}

static int zig_zig_left(void)
{
    return sequence("ABCDEa");
}

static int zig_zig_right(void)
{
    return sequence("EDCBAe");
}

static int interior_access(void)
{
    return sequence("ACBacb");
}

static int hot_key(void)
{
    return sequence("ABCDEFGHddddahddd");
}

static int join_subtrees(void)
{
    return sequence("ACB1ac02");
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

/* Record invalid callback arguments without dereferencing them. */
static jmp_buf invalid_comparison;

static ke_stat_t observe_compare(void *a, void *b)
{
    if (!a || !b) {
        longjmp(invalid_comparison, 1);
    }
    return compare_splay(a, b);
}

static int empty_search(void)
{
    struct ke_splay tree;
    struct ke_splay_node *found = NULL;
    struct splay_item key = {.key = 1};
    OK(ke_splay_init(&tree, compare_splay));
    if (setjmp(invalid_comparison)) {
        fprintf(stderr, "empty_search: comparator received NULL\n");
        return 1;
    }
    ke_stat_t result = ke_splay_search(&found, &tree, observe_compare, &key);
    CHECK(result == KE_STAT_MISS_ELEMT);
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
    RUN(zig_left);
    RUN(zig_right);
    RUN(zig_zig_left);
    RUN(zig_zig_right);
    RUN(interior_access);
    RUN(hot_key);
    RUN(join_subtrees);
    RUN(exhaustive_five_keys);
    RUN(interleaved_operations);
    if (getenv("KE_AUDIT")) {
        RUN(empty_search);
    }
    return failed != 0;
}
