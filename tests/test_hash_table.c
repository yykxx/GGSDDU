#include "test.h"
#include "ke/hash_table.h"
#include <stddef.h>

static int hash_key(void *key)
{
    return *(int *)key;
}

struct entry {
    struct ke_hash_link_table_node node;
    int key;
};

static int basic(void)
{
    struct entry a = {.key = 1}, b = {.key = 3};
    struct ke_hash_link_table table;
    struct ke_hash_link_table_node *found;
    OK(ke_hash_link_table_init(&table, 2, malloc, hash_key,
                               offsetof(struct entry, key), compare_ints));
    OK(ke_hash_link_table_insert(&table, &a.node));
    OK(ke_hash_link_table_insert(&table, &b.node));
    CHECK(table.total_num == 2);
    OK(ke_hash_link_table_get(&found, &table, &a.key));
    CHECK(found == &a.node);
    OK(ke_hash_link_table_rem(&table, &a.node));
    CHECK(ke_hash_link_table_get(&found, &table, &a.key) == KE_STAT_MISS_ELEMT);
    OK(ke_hash_link_table_get(&found, &table, &b.key));
    CHECK(found == &b.node && table.total_num == 1);
    ke_hash_link_table_destroy(&table, free, NULL, NULL);
    return 0;
}

static int bucket_counts(void)
{
    struct ke_hash_link_table table;
    struct entry items[32] = {0};
    struct ke_hash_link_table_node *found;
    unsigned count;
    OK(ke_hash_link_table_init(&table, 4, malloc, hash_key,
                               offsetof(struct entry, key), compare_ints));
    for (int i = 0; i < 32; ++i) {
        items[i].key = i;
        OK(ke_hash_link_table_insert(&table, &items[i].node));
    }
    for (int i = 0; i < 4; ++i) {
        OK(ke_hash_link_table_elem_num(&count, i, &table));
        CHECK(count == 8);
    }
    for (int i = 0; i < 32; i += 2)
        OK(ke_hash_link_table_rem(&table, &items[i].node));
    OK(ke_hash_link_table_elem_num(&count, -1, &table));
    CHECK(count == 16);
    for (int i = 0; i < 32; ++i) {
        ke_stat_t status = ke_hash_link_table_get(&found, &table, &i);
        if (i % 2)
            CHECK(status == KE_STAT_OK && found == &items[i].node);
        else
            CHECK(status == KE_STAT_MISS_ELEMT);
    }
    ke_hash_link_table_destroy(&table, free, NULL, NULL);
    return 0;
}

static int allocation_failure(void)
{
    struct ke_hash_link_table table;
    CHECK(ke_hash_link_table_init(&table, 4, fail_alloc, hash_key,
                                  offsetof(struct entry, key), compare_ints)
          == KE_STAT_MEMALLOC_ERROR);
    return 0;
}

int main(void)
{
    int failed = 0;
    RUN(basic);
    RUN(bucket_counts);
    RUN(allocation_failure);
    return failed != 0;
}
