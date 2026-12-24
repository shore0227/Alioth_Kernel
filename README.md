## Alioth Kernel

## 注意事项
> - 当前内核基于 **OnePlus 12 6.1.141 oki** 构建，内核版本不一致的设备**不要刷入**。  
> - 目前仅在 Realme GT6 RMX_3800_16.0.10.510 上完成过测试，其它平台**不能保证无故障**
> - 刷入前请**自行备份 boot 与关键数据**，并做好救砖准备。变砖风险自负

## 已实现的功能

- 移植上游 6.12 / 6.18 **SCHED_EXT**，支持 BPF 程序加载，支持部分接管与全局接管
- 移植上游 6.6 **EEVDF 调度器**，取代 CFS 作为默认调度器
- **BBR 更新至 BBR v3**
- lz4 更新至 1.10.0，zstd 更新至 1.5.7
- 支持 **SSG**，启用 **BBG（Baseband Guard）**
- 移植 memcomp 内存压缩后端

## 代码来源与许可

本项目以 **GPL-2.0** 发布

| 上游项目 | 许可证 | 在本项目中的作用 |
|---|---|---|
| [nakixii/memcomp](https://github.com/nakixii/memcomp) | **GPL-2.0** | memcomp 核心设计、RFC 补丁系列与实现逻辑 |
| [ltcdz5/gt5pro-pulse-kernel](https://github.com/ltcdz5/gt5pro-pulse-kernel) | **GPL-2.0** | Linux 6.1 memcomp 移植参考 |

**GPL-2.0 合规说明：**  
- 本仓库根目录包含 `LICENSE`（GPL-2.0 全文）与 `NOTICE`（上游版权与来源汇总）
- memcomp 相关源文件保留原始版权声明与 SPDX 标识
- 任何基于本仓库的再分发，必须保留上述许可证文本、版权声明与 NOTICE 中的归属信息，并明确告知下游用户 memcomp 代码的 GPL-2.0 来源

## 已知限制

- 本项目定位为开发平台，**不承诺一定会带来正向提升**
- memcomp 的实际效果 **并未完成验证**

## 致谢

- [nakixii/memcomp](https://github.com/nakixii/memcomp)：memcomp 核心设计与上游补丁
- [ltcdz5/gt5pro-pulse-kernel](https://github.com/ltcdz5/gt5pro-pulse-kernel)：memcomp 6.1 移植参考
- 所有向 Linux 内核社区提交 SCHED_EXT、EEVDF、BBR v3 及相关子系统的开发者
