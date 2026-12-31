# libke unit tests

Each data structure has its own `test_<module>.c` file, `main` function, and executable.
`test.h` provides shared assertions and an integer comparator. You need GNU Make and a C99 compiler.

## Running the tests

Run these commands from the repository root.

```sh
make -C tests test         # Run all 80 standard tests
make -C tests audit        # Run all 88 tests, including 8 additional checks
make -C tests rbtree       # Build and run only the red-black tree tests
make -C tests queue stack  # Run two selected modules
make -C tests clean        # Remove the test executables
```

Available modules are `list`, `dlist`, `queue`, `stack`, `bitset`, `mempool`,
`lookaside_list`, `hash_table`, `map`, `set`, `bstree`, `rbtree`, and `splay`.

The Makefile builds executables in `tests/build/` and enables `KE_STRICT_CHECK` by default.
Each executable runs `basic` first, followed by the other cases. The output identifies
the source file and test name. If an assertion fails, the test reports the file,
line number, and expression. The remaining cases and modules continue to run.
Any failure results in a nonzero exit status.

On Linux with GCC, use the following commands to rebuild and run the standard suite
with AddressSanitizer and UndefinedBehaviorSanitizer.

```sh
make -C tests -B test CFLAGS="-g -fsanitize=address,undefined -no-pie"
make -C tests clean
```

To add a module, create `test_<module>.c`. The Makefile discovers the test and links
the matching implementation file if one exists. See the rules for `map` and `set`
for examples of additional source dependencies.

## Test coverage

Each module can run independently, for example with `make -C tests bitset`.
Fixed inputs make failures reproducible.

| Modules | Scenarios |
| --- | --- |
| `list`, `dlist`, `queue`, `stack` | Insert and remove 32 nodes three times, checking order and length. Also test successor removal, insertion at both ends of a doubly linked list, removal from the middle of a queue, popping an empty stack, and alternating pushes and pops. |
| `bitset` | Check integer growth, exact sizing, and overflow fallback. Set 257 bits across byte boundaries and clear even-numbered bits twice. Simulate a failed resize, check that existing bits survive, and retry successfully. |
| `mempool` | Verify every byte of 40 allocations of different sizes. Simulate failures in both `alloc` and `calloc`. |
| `lookaside_list` | Check independent reference counts, cache reuse and destruction, and allocation failures. |
| `hash_table` | Distribute 32 keys across four buckets, remove even keys, and verify counts and lookup results for every key. Simulate initialization failure. |
| `bstree`, `rbtree`, `set`, `map`, `splay` | Insert keys from -15 to 15 and look them up in reverse order. Use different fixed permutations for insertion and deletion, checking the count and every remaining key after each deletion. Also verify map values and tree invariants. |

## Tree tests

Run `make -C tests bstree splay rbtree` to exercise all three trees.

- `bstree` has 15 standard tests covering leaves, nodes with one child, immediate and deeper successors, and left- and right-skewed trees.
- `splay` has 15 standard tests covering left and right rotations, zig-zig rotations, repeated access to a hot key, and joining subtrees after root deletion.
- `rbtree` has 16 standard tests covering LL, RR, LR, and RL rotations, red uncles, black leaf deletion on either side, and root replacement.

All three suites exercise single-node reuse, unsuccessful lookups, and alternating
access patterns. The `sequence` helper interprets each character as one operation.

| Input | Operation |
| --- | --- |
| `A` through `H` | Insert key 0 through 7 |
| `a` through `h` | Look up key 0 through 7 |
| `0` through `7` | Delete the corresponding key |
| `!` | Attempt to delete absent key 8 |

After each operation, the tests check key order, node identity, membership, and size.
The binary search tree and red-black tree tests also verify parent pointers.
Red-black tree checks cover the root color, adjacent red nodes, and black height.
Splay tree checks verify the root after insertions and successful lookups.

`exhaustive_five_keys` inserts all five distinct keys, then deletes them all.
It exercises all 120 insertion orders paired with all 120 deletion orders.
The 14,400 combinations count as one test per tree. On failure, the test prints
an operation string that can be passed directly to `sequence`.

The standard suite also runs 512 interleaved operations for each of 256 fixed
seeds per tree. It checks structure and membership after every operation.
These tests use eight distinct keys. They do not cover large trees or duplicate keys.

## Audit of the original implementation (69c0802)

Run `make -C tests audit` for the standard suite plus eight regression checks.
To include the extra checks for a single module, run a command such as
`KE_AUDIT=1 make -C tests splay`. The default `test` target skips these checks.

The table describes the original behavior and the fixes in the current version.
Line numbers refer to commit `69c0802`.

| Check | Original behavior and cause | Fix |
| --- | --- | --- |
| `splay / empty_search` | In `splay.c`, line 219 passed an empty root to the splay routine. Line 41 called the comparator with NULL, and line 87 dereferenced the empty root. The first run crashed. The test now uses `longjmp` to report the invalid comparator argument before the crash. | Return `KE_STAT_MISS_ELEMT` immediately for an empty tree. Deletion uses the same search path. |
| `queue / remove_tail_then_push` | In `queue.h` lines 75-77, removing the tail of a multi-node queue left `tail` pointing to the removed node. The next enqueued node was unreachable from the head. | Track the predecessor and update `tail`. |
| `bitset / allocator_contract` | In `bitset.c` lines 53-62, the default allocator used `malloc`, so untouched bits could be set. | Pass `NULL, NULL` for the default `calloc` and `free` pair. Custom allocators must supply zero-filled buffers on initialization and growth. The library copies the used bytes without clearing the buffer again. |
| `list / remove_after_tail` | In `list.h` lines 94-97, the length decreased even when there was no successor. A single-node list lost its head. | Decrement the length only after removing a node. |
| `lookaside_list / trim_one` | In `lookaside_list.c` lines 208-226, the loop ignored the requested count, its bound shrank during removal, and the return counter never increased. Asking to free one of four objects left two and returned zero. | Stop at the requested count or an empty cache and return the number freed. |
| `lookaside_list / cache_limit` | In `lookaside_list.c` line 190, a strict greater-than comparison allowed two cached objects when the limit was one. | Free the incoming object when the cache is already at capacity. |
| `rbtree / empty_endpoints` | In `rbtree.c` lines 295 and 315, `first` returned `KE_STAT_ERROR` and `last` returned `KE_STAT_MISS_ELEMT` for an empty tree. Both indicated failure, and the header did not require identical codes. | Use `KE_STAT_MISS_ELEMT` for both endpoints. |

The eighth check, `bstree / empty_endpoints`, already passed on the original
implementation. The audit covers only the selected libke behaviors described above.
