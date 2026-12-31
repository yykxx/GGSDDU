Code for learning and practice. Written few years ago.

Data Structure And Algorithm:

    Red-Black Tree.
    Splay Tree.
    Binary-Search Tree.
    Link List, Hash Table, STL-like Map, STL-like Set, queue.
    Memory Pool.


## Freestanding builds

Hosted builds use the C library by default. To build without hosted headers,
compile every library source and its consumers with the same definitions.
For example, use these flags with a target-specific adapter on the include path.

```sh
-DKE_FREESTANDING -DKE_PLATFORM_HEADER='"my_kernel_platform.h"' -ffreestanding -fno-builtin
```

The adapter supplies size_t, NULL, offsetof, int32_t, uint8_t, uint16_t,
uint32_t, uint64_t and the macros KE_ASSERT, KE_MEMSET and KE_MEMCPY. The memory
operations follow the C memset and memcpy contracts. Choose assertion handling
and allocator callbacks appropriate for the execution context. Include any
hosted headers your application uses directly, including stdio.h for printf.

Freestanding bitsets require a zero-filling allocator and matching release
callback. Hosted builds still accept two NULL callbacks. Both modes reject
zero initial capacity. Set `grow_percent` after initialization to control
the extra capacity. The default of 125 adds 125% (100 bytes become 225).
Fractional bytes round down. If the result is too small or would overflow,
the bitset grows directly to the requested size. Zero selects exact growth.
Setting the last bit of a byte no longer reserves an extra byte.

**ABI change:** The integer field `grow_percent` and `KE_BS_DEF_GROW_PERCENT`
replace `factor` and `KE_BS_DEF_FACTOR` in both modes. Rebuild all callers.
Function signatures are unchanged.

Run `make -C tests freestanding CC=gcc` from the repository root on x86-64 Linux.
The check builds the library without system include directories, rejects unresolved
symbols after a relocatable link, and runs the audit suite with a hosted driver.
The test adapter is a fixture. Validate production adapters with the target kernel
build system and runtime before deployment.
