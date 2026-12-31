# libke 单元测试

每个数据结构对应一个 test_<模块名>.c 文件，拥有独立的 main 函数和可执行文件。test.h 提供断言和整数比较函数。需要 GNU Make 和 C99 编译器。

在仓库根目录运行以下命令。

```sh
make -C tests test         # 全部运行
make -C tests rbtree       # 只编译并运行红黑树测试
make -C tests queue stack  # 运行指定的两组
make -C tests clean        # 清理测试程序
```

可用模块名包括 list、dlist、queue、stack、bitset、mempool、lookaside_list、hash_table、map、set、bstree、rbtree、splay。

程序生成在 tests/build/ 下，默认启用 KE_STRICT_CHECK。断言失败时输出文件、行号和表达式。全量运行时各模块独立执行，任一失败都会使最终退出码非零。

在支持 ASan 和 UBSan 的 Linux GCC 环境中可运行以下命令。

```sh
make -C tests -B test CFLAGS="-g -fsanitize=address,undefined -no-pie"
make -C tests clean
```

位图审查用例使用预填 0xff 的分配器，验证 ke_bitset_init 会主动清零初始缓冲区。

新增 test_<模块名>.c 后，Makefile 会自动发现测试并链接同名模块的实现文件。额外的源码依赖可参考 map 和 set 的规则。

## 测试场景

常规测试共 78 个用例。每个程序先运行 basic，再执行扩展测试。输出包含源文件名和用例名。单项断言失败后继续运行其余用例，最终返回非零状态。

| 模块 | 扩展测试 |
| --- | --- |
| list、dlist、queue、stack | 重复 3 轮装入和取出 32 个节点，检查顺序和长度。另测单链表删除后继、双链表两端插入、队列移除中间节点、空栈弹出及交替压栈出栈 |
| bitset | 跨字节设置 257 位，重复清除偶数位。模拟扩容失败，验证已有位保留及重试成功 |
| mempool | 逐字节核对 40 次不同大小的分配，模拟 alloc 和 calloc 分配失败 |
| lookaside_list | 多对象独立引用计数、缓存复用和销毁，模拟分配失败 |
| hash_table | 32 个键分配到 4 个桶，删除偶数键后检查数量和每个键的查询结果，模拟初始化失败 |
| bstree、rbtree、set、map、splay | 顺序插入 -15 到 15 后逆序查找。再用两种固定排列插入和删除，每次删除后检查数量和全部剩余键。红黑树还检查根颜色、红色相邻节点和黑高，伸展树检查查找后的根，map 核对值 |

各模块独立运行，例如 make -C tests bitset。固定输入使失败场景可以重复执行。

## 三种树的专项测试

运行 `make -C tests bstree splay rbtree`。

- bstree 共 15 项，覆盖叶节点、单侧子树、直接与深层后继、左右退化链。
- splay 共 15 项，覆盖左右单旋、同向双旋、热点键反复访问及删除根节点后合并子树。
- rbtree 共 16 项，覆盖 LL、RR、LR、RL、红叔节点、两侧黑叶删除和根替换。

三者均测试单节点复用、未命中和交替访问。sequence 中 A 到 H 表示插入键 0 到 7，小写字母表示查询，数字表示删除，! 表示删除不存在的键 8。每步核对键的顺序、节点身份、成员集合和数量。二叉搜索树与红黑树还核对父指针，红黑树检查颜色及黑高，伸展树检查插入与查询命中后的根。

exhaustive_five_keys 穷举 5 个不同键先全部插入、再全部删除的 120 × 120 种顺序组合。每种树计为一项测试，失败时输出可直接传给 sequence 的操作串。

## 原实现审查（69c0802）

常规测试增加了三棵树的交错操作，每棵树使用 256 个固定种子，每个种子执行 512 步。每步检查结构与成员集合。只使用 8 个不同键，不能据此推断大规模树或重复键的行为。

运行 `make -C tests audit` 会执行常规测试及 8 个额外检查。修复版共 86 项。下表记录原版历史问题。可用 `KE_AUDIT=1 make -C tests splay` 单独复现。默认 test 保留常规测试，不能代替 audit。

| 检查 | 原版表现与原因 | 建议 |
|---|---|---|
| splay / empty_search | splay.c 第 219 行把空根传给伸展函数，第 41 行以 NULL 调用比较器，第 87 行继续访问空节点。首次运行发生段错误。现在测试用 longjmp 在比较器收到 NULL 时提前报错 | 空树直接返回 KE_STAT_MISS_ELEMT，删除也复用查询 |
| queue / remove_tail_then_push | queue.h 第 75–77 行删除非唯一尾节点后 tail 仍指向旧节点，随后入队的节点从头部无法到达 | 跟踪前驱并同步 tail |
| bitset / untouched_neighbor | bitset.c 第 53–62 行未清零初始缓冲区，使用填充 0xff 的分配器设置第 1 位后，第 2 位也显示已设置 | 初始化时清零整个缓冲区 |
| list / remove_after_tail | list.h 第 94–97 行没有后继仍递减长度，单节点链表因此丢失头节点 | 仅在实际移除后更新长度 |
| lookaside_list / trim_one | lookaside_list.c 第 208–226 行忽略请求数量，循环上限随删除缩小，返回计数未递增。缓存 4 个请求释放 1 个后剩 2 个，返回 0 | 以请求数及剩余数量为界，累计实际释放数 |
| lookaside_list / cache_limit | lookaside_list.c 第 190 行入缓存前使用大于判断，上限为 1 时可缓存 2 个 | 达到上限时直接释放 |
| rbtree / empty_endpoints | rbtree.c 第 295、315 行空树 first 返回 KE_STAT_ERROR，last 返回 KE_STAT_MISS_ELEMT。两者都报告失败，头文件未约定必须一致 | 接口一致性建议，统一未命中状态或明确文档 |

bstree 的空树首尾查询一致性检查通过。以上只覆盖 libke 的选定行为。上述修复已包含在当前版本中。
