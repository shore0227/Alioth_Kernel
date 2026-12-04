# Alioth Kernel SCHED_EXT BPF 开发文档

- 目标平台：ARM64
- 目标内核：`6.1.141-android14-alioth-r1c25-g5752fa5e80c9`
- 主线参照：Linux v6.18
- 编译验证：Clang 20.1.8
- 用户态 libbpf：上游 v1.7.0

## 入口头

BPF 源文件包含：

```c
#include "alioth_scx.bpf.h"
```

该入口头包含目标 `vmlinux.h` 及必要 libbpf 头。额外引入另一份 `vmlinux.h`、内核 `linux/sched.h` 或完整主线 SCX 公共头会产生类型及宏重定义。

入口头内容：

| 内容 | 说明 |
|---|---|
| 49 个 SCX kfunc 声明 | 本目标支持清单；未列出的新主线接口不在本目标支持范围内 |
| 3 个引用/RCU 配套 kfunc 声明 | — |
| 回调宏、常量补充 | `BPF_MAX_LOOPS=8388608`、`BPF_MAP_TYPE_CGRP_STORAGE=32` 由入口头定义 |

## 当前内核适配

| 项目 | 适配要求 |
|---|---|
| `task_struct.scx` | `CONFIG_SLIM_SCHED=y`，该成员为带 RCU 标记的指针，非主线内嵌结构。`p->scx` 先保存为局部指针，再判空、访问；判空后使用已保存的局部指针，判空后重新读取 `p->scx` 不能保证与判空时的指针一致 |
| SCX 成员访问 | 主线 `p->scx.slice`、`p->scx.dsq_vtime`、`p->scx.weight` 通过上述局部指针访问。CO-RE 不将内嵌结构自动转换为指针解引用；局部指针的使用范围限于其 RCU 保护期 |
| `rq.scx` | `rq.scx` 的类型为 `struct scx_rq *`，读取前进行指针判空 |
| 接口范围 | 以入口头中的 49 个 kfunc 声明为本目标清单 |
| 用户态 libbpf | 使用上游 v1.7.0 |

## 调用约束

- `scx_bpf_dsq_insert*` 的适用上下文为 `select_cpu` / `enqueue` / `dispatch`；`scx_bpf_dispatch_nr_slots`、`scx_bpf_dispatch_cancel`、`scx_bpf_dsq_move_to_local` 的适用上下文为 `dispatch`；`scx_bpf_reenqueue_local` 的适用上下文为 `cpu_release`。错误上下文可能触发运行期退出。
- `scx_bpf_create_dsq` 标记为 `KF_SLEEPABLE`。当前允许标记为可睡眠的回调为：`init_task`、`cgroup_init`、`cgroup_exit`、`cgroup_prep_move`、`cpu_online`、`cpu_offline`、`init`、`exit`；其他回调不使用可睡眠宏。
- 引用释放：
  - `scx_bpf_get_possible_cpumask` / `get_online_cpumask` 的引用由 `scx_bpf_put_cpumask` 释放；
  - idle cpumask / smtmask 引用由 `scx_bpf_put_idle_cpumask` 释放；
  - `scx_bpf_task_cgroup` 的引用由 `bpf_cgroup_release` 释放。
- DSQ 迭代器遵守 `new` / `next` / `destroy` 生命周期；借用指针不构成持有引用。
- 读取任务的 `scx` 成员在回调提供的 RCU 保护范围内完成；可睡眠回调不默认处于相同的 RCU 保护范围。显式保护使用配对的 `bpf_rcu_read_lock` / `bpf_rcu_read_unlock`，显式 RCU 保护区内不执行睡眠操作。只读观测使用 CO-RE 读取；该读取不授予直接写权限。
- `scx_bpf_cpuperf_set` 的参数为性能目标尺度（`SCX_CPUPERF_ONE=1024`），实际调频取决于 governor。
- `.flags` 中 `SCX_OPS_SWITCH_PARTIAL` 表示仅接管显式选择 SCHED_EXT 的任务；使用内建 idle 选择函数且实现自有 `update_idle` 时，`SCX_OPS_KEEP_BUILTIN_IDLE` 参与该组合。
- `scx_exit_info` 使用目标字段 `kind`、`exit_code`、`flags` 等。

## 编译

在包含 `alioth_scx.bpf.h` 的目录执行；`SRC`、`OBJ` 指向源文件和输出路径。

```sh
SRC=/absolute/path/to/your_scheduler.bpf.c
OBJ=/absolute/path/to/your_scheduler.bpf.o
clang-20 -target bpfel -D__TARGET_ARCH_arm64 -mcpu=v3 \
  -O2 -g -Wall -Werror -I. -Iinclude -c "$SRC" -o "$OBJ"
```

输出为 eBPF ELF 对象。

## 加载检查

加载前检查项：

- `uname -r` 等于目标内核；
- `/sys/kernel/btf/vmlinux` 可读；
- `/sys/kernel/sched_ext/state` 的现有状态已确认。

加载后 `/sys/kernel/sched_ext/state` 为 `enabled`；卸载后为 `disabled`。

## 许可证

- `alioth_scx.bpf.h`：GPL-2.0-only
- `include/bpf/*`：保留上游许可证标记，按 BSD-2-Clause 分发
