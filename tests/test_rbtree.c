#include "test.h"
#include "ke/rbtree.h"

struct rbtree_item {
    struct ke_rbtree_node node;
    int key;
};

static ke_stat_t compare_rbtree(void *a, void *b)
{
    return compare_ints(&((struct rbtree_item *)a)->key, &((struct rbtree_item *)b)->key);
}

/* Return -1 for a red-red edge or unequal black heights. */
static int black_height(const struct ke_rbtree_node *node)
{
    if (!node)
        return 1;
    if (node->color == KE_RED &&
        ((node->left && node->left->color == KE_RED) ||
         (node->right && node->right->color == KE_RED)))
        return -1;
    int left = black_height(node->left);
    int right = black_height(node->right);
    if (left < 0 || left != right)
        return -1;
    return left + (node->color == KE_BLACK);
}

static int basic(void)
{
    struct ke_rbtree tree;
    struct ke_rbtree_node *found;
    struct rbtree_item items[5] = {0};
    int order[] = {2, 0, 4, 1, 3};
    OK(ke_rbtree_init(&tree, compare_rbtree));
    for (int i = 0; i < 5; ++i) {
        int k = order[i];
        items[k].key = k;
        OK(ke_rbtree_insert(&tree, &items[k].node));
        CHECK(tree.root && tree.root->color == KE_BLACK);
        CHECK(black_height(tree.root) > 0);
    }
    OK(ke_rbtree_search(&found, &tree, compare_rbtree, &items[1]));
    CHECK(found == &items[1].node);
    OK(ke_rbtree_delete2(&tree, &items[2].node));
    CHECK(tree.root && tree.root->color == KE_BLACK);
    CHECK(black_height(tree.root) > 0);
    OK(ke_rbtree_first(&found, &tree));
    CHECK(found == &items[0].node);
    OK(ke_rbtree_next(&found, &tree, &items[1].node));
    CHECK(found == &items[3].node);
    OK(ke_rbtree_last(&found, &tree));
    CHECK(found == &items[4].node);
    CHECK(ke_rbtree_search(&found, &tree, compare_rbtree, &items[2]) == KE_STAT_MISS_ELEMT);
    return 0;
}

static int ordered_keys(void)
{
    struct ke_rbtree tree;
    struct ke_rbtree_node *found = NULL;
    OK(ke_rbtree_init(&tree, compare_rbtree));
    struct rbtree_item items[31] = {0};
    for (int i = 0; i < 31; ++i)
        items[i].key = i - 15;
    for (int k = 0; k < 31; ++k) {
        OK(ke_rbtree_insert(&tree, &items[k].node));
        CHECK(tree.len == k + 1);
    }
    for (int k = 30; k >= 0; --k) {
        OK(ke_rbtree_search(&found, &tree, compare_rbtree, &items[k]));
        CHECK(found == &items[k].node);
        if (k > 0) {
            OK(ke_rbtree_prev(&found, &tree, &items[k].node));
            CHECK(found == &items[k - 1].node);
        } else {
            CHECK(ke_rbtree_prev(&found, &tree, &items[k].node) == KE_STAT_MISS_ELEMT);
        }
    }
    return 0;
}

static int delete_permutation(void)
{
    struct ke_rbtree tree;
    struct ke_rbtree_node *found = NULL;
    OK(ke_rbtree_init(&tree, compare_rbtree));
    struct rbtree_item items[31] = {0};
    for (int i = 0; i < 31; ++i)
        items[i].key = i - 15;
    /* Both strides visit every key once modulo 31. */
    for (int i = 0; i < 31; ++i) {
        int k = i * 13 % 31;
        OK(ke_rbtree_insert(&tree, &items[k].node));
    }
    for (int i = 0; i < 31; ++i) {
        int k = i * 7 % 31;
        OK(ke_rbtree_delete(&tree, compare_rbtree, &items[k]));
        CHECK(tree.len == 30 - i);
        CHECK(!tree.root || tree.root->color == KE_BLACK);
        CHECK(black_height(tree.root) > 0);
        for (int j = i + 1; j < 31; ++j) {
            int remaining = j * 7 % 31;
            OK(ke_rbtree_search(&found, &tree, compare_rbtree, &items[remaining]));
            CHECK(found == &items[remaining].node);
        }
    }
    CHECK(!tree.root);
    return 0;
}


/* Keys A..H map to slots 0..7. Track membership independently of the tree. */
static int validate(struct ke_rbtree_node *node, struct rbtree_item *items,
                    int low, int high, unsigned *seen,
                    struct ke_rbtree_node *parent)
{
    if (!node)
        return 0;
    int k = ((struct rbtree_item *)node)->key;
    CHECK(low < k && k < high);
    CHECK(node == &items[k].node);
    CHECK(!(*seen & (1u << k)));
    *seen |= 1u << k;
    CHECK(node->parent == parent);
    CHECK(node->color == KE_RED || node->color == KE_BLACK);
    CHECK(validate(node->left, items, low, k, seen, node) == 0);
    CHECK(validate(node->right, items, k, high, seen, node) == 0);
    return 0;
}

/* Uppercase inserts, lowercase searches, digits delete. ! deletes absent key 8. */
static int sequence(const char *steps)
{
    struct rbtree_item items[9] = {0};
    struct ke_rbtree tree;
    unsigned present = 0;
    int count = 0;
    OK(ke_rbtree_init(&tree, compare_rbtree));
    for (int i = 0; i < 9; ++i)
        items[i].key = i;

    for (; *steps; ++steps) {
        char op = *steps;
        struct ke_rbtree_node *found = NULL;
        if (op >= 'A' && op <= 'H') {
            int k = op - 'A';
            CHECK(!(present & (1u << k)));
            OK(ke_rbtree_insert(&tree, &items[k].node));
            present |= 1u << k;
            ++count;
        } else if (op >= 'a' && op <= 'h') {
            int k = op - 'a';
            ke_stat_t status = ke_rbtree_search(&found, &tree, compare_rbtree, &items[k]);
            if (present & (1u << k)) {
                CHECK(status == KE_STAT_OK && found == &items[k].node);
            } else {
                CHECK(status == KE_STAT_MISS_ELEMT);
            }
        } else {
            CHECK(op == '!' || (op >= '0' && op <= '7'));
            int k = op == '!' ? 8 : op - '0';
            ke_stat_t status = ke_rbtree_delete(&tree, compare_rbtree, &items[k]);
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
        CHECK(!tree.root || tree.root->color == KE_BLACK);
        CHECK(black_height(tree.root) > 0);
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

static int left_left(void)
{
    return sequence("CBA");
}

static int right_right(void)
{
    return sequence("ABC");
}

static int left_right(void)
{
    return sequence("CAB");
}

static int right_left(void)
{
    return sequence("ACB");
}

static int red_uncle(void)
{
    return sequence("DBFAC");
}

static int black_leaf(void)
{
    return sequence("BACD0");
}

static int mirror_black_leaf(void)
{
    return sequence("CBDA3");
}

static int root_replacement(void)
{
    return sequence("BAC1");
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
    struct ke_rbtree tree;
    struct ke_rbtree_node *first = NULL, *last = NULL;
    OK(ke_rbtree_init(&tree, compare_rbtree));
    ke_stat_t a = ke_rbtree_first(&first, &tree);
    ke_stat_t b = ke_rbtree_last(&last, &tree);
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
    RUN(left_left);
    RUN(right_right);
    RUN(left_right);
    RUN(right_left);
    RUN(red_uncle);
    RUN(black_leaf);
    RUN(mirror_black_leaf);
    RUN(root_replacement);
    RUN(exhaustive_five_keys);
    RUN(interleaved_operations);
    if (getenv("KE_AUDIT")) {
        RUN(empty_endpoints);
    }
    return failed != 0;
}
