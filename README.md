# GhostLock (CVE-2026-43499) on Kirin 990 5G / Huawei P40 Pro — 移植进度复盘

> 一个**非持久 root** 的内核提权移植记录：华为 P40 Pro（ELS-AN00，麒麟 990 5G，HarmonyOS 4.2 /
> Android 12，内核 5.10.43）上把 GhostLock 跑到 `uid 0`，随后逐层把能力面推到**窗口 PoC**
> （`u:r:init:s0` + 块设备可读写 + 干净退出），并把 SELinux / HKIP / 进程面（fork / exec）的候选一条条判死。
> 成败都写：**持久化至今没有软件路径**。
>
> 英文一句话：*A field report of porting GhostLock (CVE-2026-43499) to a Kirin 990 5G device:
> non-persistent uid-0 root from `adb shell` alone, pushed to a short in-kernel read/write window,
> with every SELinux/HKIP bypass, fork and exec candidate falsified — includes the evidence index
> and the exact reason each one died.*
>
> 本仓库只放**已脱敏**的复盘与证据索引；原始证据（pstore 转储、反汇编、运行日志）留在私有工作仓库。
> 不含设备 SN / IMEI / 基带 / 账号 / 主机路径。

关键词 / Keywords：GhostLock、CVE-2026-43499、Linux 内核提权、LPE、root、非持久 root、
华为 P40 Pro、ELS-AN00、麒麟 990 5G（Kirin 990 5G）、HarmonyOS 4.2、Android 12、内核 5.10.43、
SELinux、HKIP（Huawei Kernel Integrity Protection）、KASLR、`perf_event_paranoid`、`futex`、
任意读原语 / 任意写原语、adb shell、MRX-W09、GOT-W29。

---

## 1. 一句话结论

**拿到了「重启即失效的 root」**：`uid 0` + 一组 capabilities，但仍在 `u:r:shell:s0` 域里；
从 `adb shell` 起算约 **42 秒**进入（早期测得 39 s），之后每次提权约 2 秒；重启后一切恢复原状。
**生命周期（2026-11-25 实测）**：`adb kill-server` 后存活；**物理拔 USB 则 worker 被杀 → panic → 自动重启**
⇒ 使用期间必须保持 USB 连接。
**拿不到完整 root**：SELinux 的 MAC 面 7 条候选**全部判死**，所以域换不掉、策略改不了
（`/system` 不可写、SELinux 无法 permissive）。持久 root 因此只剩「解 BL」这一条路。

**当前强度（2026-11-27 之后，逐条都有上机判据）**：已经从「4 发一次性写」推进到**窗口 PoC + 两个可用域**——
`u:r:init:s0` 域里 `uid 0`（合法 `setresuid`，**不再需要 `pid==0`**）+ `CapEff` 全 41 位，
`O_RDONLY` 打 5 个关键块设备全 0、`O_RDWR` 允许集 = `boot`/`misc`/`userdata`/`vbmeta`/`sda`/`sdd41`，
窗口 ~100–250 s，且**有干净退出的解法**（消毒 `file+0xd8`）。
但**进程面仍是进程内一次性**：fork 崩、exec 在 init 域被拒（其中一侧的否决在 SELinux 策略**之外**）、
换域前 exec 成功但新进程立刻 vvar 崩溃 ⇒ 拿不到「可下命令的 root shell」，也没有持久化。
详见 §7c–§7e 与 §8。

## 2. 前提条件（都是实测，不是假设）

| 项 | 实测值 |
|---|---|
| 设备 | 华为 P40 Pro，ELS-AN00，麒麟 990 5G |
| 系统 | HarmonyOS 4.2 / Android 12（SDK 31），零售版 |
| 内核 | 5.10.43，构建日 **2025-11-04**（判据只看 `uname -v`，不看 `security_patch` 展示值） |
| BL 状态 | `ro.boot.flash.locked=1`、`verifiedbootstate=green` ⇒ **未解锁**，全程没有短接、没有刷机 |
| 入口 | 只要 `adb shell`（uid 2000 / `u:r:shell:s0`）——不重签 APK、不要 Shizuku、不需要任何 app 配合 |
| 漏洞是否已修 | **没修**：`remove_waiter@0x19d830` 仍用 `current` 取任务指针；内核构建日早于全部 2026 年的 LPE |

## 3. 走过的四步（每步都有可复现判据）

1. **零写泄露**：`perf_event_paranoid = -1`，`perf_event_open` 在 shell 域放行 ⇒ 采样直接拿到
   KASLR slide 与 `current`（task_struct）。这一步不写内核，失败也炸不了设备。
2. **写原语**：`sysctl_perf_event_paranoid` 从 `-1` 改成 `0` 落盘成功。约束很硬——
   只能用「leaf-zero（镜像零页）」当伪锁，且带值写只能装「前 16 字节全 0」的目标，目标必须 8 B 对齐。
3. **任意读**：`random/uuid` 的 `ctl_table`（`.data` 段，镜像偏移 `0x3acb8c0`）当读出口；
   读 A 不改 A，但会把 uuid 指针写到 A+8，这个副作用后面变成了新的判据。
4. **终点**：`task->cred=init_cred` 接线成功（pstore 里能读到 `PID:0`），但 `init_cred.security(+0x78)=NULL`
   ⇒ 第一个 LSM hook 就 oops。最终改成「保持 `u:r:shell:s0` 域 + 只换 cred 的 uid/caps」，终点打通。

写序是硬约束，顺序错了必然 panic：`pre-pid` 写 caps/securebits → 零 pid → **post-pid 只剩 1 次 spray**
→ `setresuid` → `execve`。pid==0 任务一旦 exit 就 `panic("Attempted to kill the idle task")`，
所以「不返回」反而能把窗口拉到 **≥11 分钟**（实测）。

## 4. 判死清单（这部分信息量最大）

| 候选 | 结局 | 死因（关键） |
|---|---|---|
| W1：SELinux permissive | 设计级不可达 | `get_selinux_enforcing` 编译成 `mov w0,#1; ret`，`CONFIG_SECURITY_SELINUX_DEVELOP` 未设 ⇒ `selinux_state` 里根本没有 `enforcing` 成员 |
| `selinux_state+1`（initialized）zero | 判死 | 本镜像 `security_compute_av` 没有「未初始化 ⇒ `allowed=~0`」这一支 |
| `selinux_state+8` 指针清 0 / 指向零页 | 判死 | 它是 Huawei **prmem 保护池**里 8 字节分配，被区间校验；动它两次实测整机进 D 态 |
| `*(state+8)` 的 pointee bit0 清零（第 7 条） | 上机即 **整机 spin** | pointee 恰 8 B、读者只有两处 `ldarb`，理论无 collateral，实测仍死 ⇒ 判死 |
| `cred->security` 换域 | 结构性不可行 | 需要构造合法的 `task_security_struct`，且换完域名要看 LSM 是否复核 |
| HKIP 白名单位图（critdata） | 写被静默丢弃 | 位图本身受保护，写入不落地 |
| `misc` 分区写 BCB 解锁 | 判死 | AOSP BCB，token 词表里**没有** unlock |

方法论教训：**拿到写原语 ≠ 写进去了**。中途有一版 route 报全绿，实际内核一个字节都没改——
从那以后每个证据目录都要求有 pstore / 反汇编这类**外部观测面**。

## 5. 拿到的能力面（以及它的边界）

- **有**：`uid 0`、`CapPrm=CapEff=CapBnd=ffffff8077ac0fff`、`context=u:r:shell:s0`；
  常驻 root worker，`run` 端到端 ≈ 2 s；进程可看、`am/pm/dumpsys` 可用（与 shell 等价）。
- **没有**：caps 只有**低 12 位可控**（位图 = payload 页基址 + 偏移，高 20 位随 KASLR 漂移）
  ⇒ 不能按需补 `SYS_MODULE`/`NET_ADMIN`；跨 uid 的 `kill`、`PTRACE_SEIZE`、`/proc/pid/mem` 全被拒；
  `/data/local/tmp` 建文件仍 EACCES（uid 0 但非 owner + shell 域）。
- **代价**：被顶替的是 pid==0 的 idle 任务，收尾必然 panic 重启 ⇒ 这是「一次会话里干完活」的 root，
  不是日常 root。

### 5b. 窗口 PoC 层的真实能力面（2026-11-30 之后，取代上面的浅层描述）

| 项 | 实测 |
|---|---|
| 域 / 身份 | `u:r:init:s0`（块设备、root-only 文件可开）或 `u:r:ueventd:s0`（设备标识 sysfs 可读）；一次 boot 只能选一个；`uid 2000 → 0` 走合法 `setresuid`，`CapEff=000001ffffffffff` **保持不变**（`securebits=47` ⇒ `cap_emulate_setxuid` 整段跳过） |
| 块设备 | `O_RDONLY`：`boot`/`misc`/`super`/`sda`/`userdata` 全部 `open=0`；`O_RDWR` 允许集 = `boot`/`misc`/`userdata`/`vbmeta`/`sda`/`sdd41`；`super`/`oeminfo` = `EACCES(13)`（按设备标签拒，非全局） |
| 窗口 | ~100–250 s；路由命中率约 **1/3**；重启失效 |
| 退出 | **可以干净退出**：读原语的附带写会污染 `file+0xd8`（`eventpoll_release_file` 崩溃的统一地址），A2 消毒后 1 boot 实证 pstore 干净、uptime 连续 |
| 仍不能 | 改 MAC（`load_policy` 全策略 0 条 allow）、`.text` patch、模块、ptrace 跨域、**fork**（假 mm 下 `copy_mnt_ns+0x2c` 运行期陷阱）、**exec**（见 §7e） |

## 6. 设备权威数值（便于别人对照，不是通用）

| 符号 / 字段 | 值或偏移 |
|---|---|
| `task_struct` 偏移 | `pid=0x640`、`real_cred=0x7f8`、`cred=0x800`、`comm=0x808` |
| `selinux_state` | `0xffffffc013e13ac8`（`*(state+8)` 运行时 `0xfffffffe87ff0ff8`） |
| `init_cred` | `0xffffffc0134a46a0` |
| 零页（leaf-zero 伪锁） | `image+0x3e00bc8` |
| `random/uuid` ctl_table | `.data`，镜像 delta `0x3acb8c0` |
| `struct rt_mutex_waiter` | 厂商在 `+0x40` 加了 `u32 qos` + `u32 flag`，`prio→0x48`、`deadline→0x50`，无 `ww_ctx` |

> 这些值**只对同一镜像**成立，换版本必重新从固件机器码复算。

## 7. 证据索引

逐目录结论见 [docs/evidence-index.md](docs/evidence-index.md)（33 个证据目录里与本议题相关的 30 个，
每个一句结论 + 关键数字）。

## 7b. 2026-11-25 更新（生命周期刻画 + 内核面逐个判死）

**root 生命周期**（证据 `evidence/2026-11-25-detached-root`）

| 实验 | 结果 |
|---|---|
| 起 worker 到 root | 42 s → `uid=0(root)`、`context=u:r:shell:s0` |
| worker 进程形态 | 父为 `setsid` 后的 shell，子进程 PPID=1（不挂在 adbd 会话上） |
| `adb kill-server` 等 35 s 重连 | 心跳继续增长 ⇒ **存活** |
| **物理拔 USB** | **worker 被杀 → `panic("Attempted to kill the idle task")` → 自动重启**（`ro.boot.bootreason=abnormal`） |

⇒ 修正一条此前的推断：`kill-server` 存活 ≠ 拔线存活。物理拔线会让 adbd 的 transport 消失，
清理范围比断连接大，`setsid` 逃不掉。要用「拔线仍在」只能找一个非 adb 会话的常驻宿主（无非 root 手段，未排期）。

**「免 PC 自启动」判死**：华为 EMUI 10 → HarmonyOS 4.3 **全系没有「无线调试」**（官方 FAQ 只推 USB 调试；
设备侧 `adb_wifi_enabled` 键存在但 `settings put` 静默失败，旁边是华为自定义 `allow_charging_adb`）。
`adb tcpip 5555` 可用（实测 `restarting in TCP mode port: 5555`），但重启失效、首次仍需插线；
且机内进程无 root 无法把 key 写进 `/data/misc/adb/adb_keys`，过了连接也过不了认证。

**「更强写原语」逐个上机排除**（证据 `evidence/2026-11-25-bpf-surface`，工具 `bpfprobe.c` / `mali-probe.c`）

| 面 | 实测 | 判定 |
|---|---|---|
| nftables | `netlink_firewall`/`nflog`/`xfrm` 全 EACCES(MAC)；config 只编 IPv6 族 | 不可达 |
| **BPF** | `bpf(BPF_MAP_CREATE)` / `bpf(BPF_PROG_LOAD)` 均 EACCES，verifier log 空 | 不可达 |
| **Mali kbase** | `/dev/mali0` 0666 且 open 成功，但 `VERSION_CHECK`/`SET_FLAGS` 全 EPERM（major 0–2 × minor 0–40 穷举） | 不可达 |
| keyring | `keyctl(GET_KEYRING_ID)` OK、`add_key` EACCES | 只读 |
| 2025-11 后 12 个 CVE 候选 | config 全拦；唯一幸存 CVE-2026-23111（nf_tables catchall）在本机**代码路径不存在**（7 个关键符号为 0，该路径 5.10.188 才回补） | 无 |
| 仍开着未测透 | `/dev/ion`、`/dev/binder`、`/dev/hwbinder` ioctl 面；253 个 `CONFIG_(HUAWEI\|HISI)*` 的 `/sys` 节点；`/proc/slabinfo` 可读（堆布局泄露，非原语） | 待办 |

**外围**：上游 kirin-tool 维护者合并了我们的 GUI 修复（PR #2），按 scope 关闭了 CLI/MCP 那条（「这个仓库要做 Kirin-Tool 的忠实 Linux 移植」）；
已按新 scope 提 PR #5（4 个「假成功」修复 + 1 个上游本来就红的 boundary 哈希修复；0 error / 149 warning = 基线，4 套 harness PASS）。

## 7c. 2026-11-27 ~ 11-29 更新：从「4 发一次性写」到窗口 PoC

这一段是把写原语的**强度**重新打开后得到的东西（机制、判据全在私有仓，这里只留结论）。

| 成立 | 一句话判据 |
|---|---|
| 常驻任意内核读写 | 用户页 physmap 别名 + 假 `mm_struct`（P6），窗口内 `pread/pwrite` 可用 |
| 可用域二选一 | `u:r:init:s0`(73) 块设备/root-only 文件可开；`u:r:ueventd:s0`(546) 设备标识 sysfs 可读但块设备 `open=13`；`vold` 抓不到 |
| `uid 0 + CapEff 全 41 位` | 写 `cred` 字段 / 后来的合法 `setresuid` 两条路都通；不碰 `task->pid` 则无 HKIP `brk` |
| 窗口内真读分区 | `sda` 32 B 实体数据、`/dev/kmsg` 首轮 131 KB、`teeos` 8,323,072 B 全量（与出货镜像去 4 KiB 打包头后逐字节一致 ⇒ 原机 TEE 未被改写） |
| 干净退出 | 读原语附带写污染 `file+0xd8`（24 份 pstore 地址统一）⇒ `eventpoll_release_file` 崩；A2 消毒 1 boot 实证 pstore 无 oops、uptime 连续 |
| 批量只读取证 | `ELS_DUMP_LIST` 一窗口取回 7 个缺件分区（13,385,728 B），判据 8/8 PASS，零块设备写 |

| 判死 | 死因 |
|---|---|
| `.text` patch | 2/2 panic |
| permissive（`enforce`/`disable`） | `CONFIG_SECURITY_SELINUX_DEVELO`/`_DISABLE` 未编，成员不存在 |
| HKIP 位图 EL1 直写 | EL2 ROWM，静默丢弃 |
| 还原 `file->private_data` | 需 clone ⇒ 假 mm 下 fork 必崩 |
| `userns` 提权（CVE-2022-0185 / 2024-1086 / 2023-0386） | ns 可建且 `CapEff` 满，但 `cap_userns:sys_admin` 与 `netlink_netfilter_socket` 被 AVC 拒 |
| 持久解锁（软件侧） | 短接 → BD 工厂 BL 的现场实验已关闭：`oem unlock-state` 文案确实变了，但 `oem lock-state info` = `FB LockState: LOCKED` ⇒ 真正拦人的是 FB 锁位（oeminfo item `0x82` 的内嵌公钥 RSA 验签），不是 FRP 数据 |

## 7d. 2026-12-09 更新：进程面（P7′ / P8 / fork / exec 判死）

1. **P7′ 成立**：`u:r:init:s0` 下合法 `setresuid(0)` 把 `uid 2000→0`、`CapEff` 仍全 41 位；换域后再写 cred 全 `EACCES` ⇒ 那 41 位只能是内核自己留的。
   机制 = `securebits=47`（`SECURE_NO_SETUID_FIXUP`）让 `cap_emulate_setxuid` 整段被跳过 ⇒ 我们自己的「净降级」预测被真机否证。
2. **P8 假 fops 落点成立**：写 `ptmx_cdev+0x48` 后 `open("/dev/ptmx")` + ioctl 干净落 `ENOTTY`（表里定的返回码），页回读零化、pstore 干净、重启后自动复原。
   失败轮如实留档（落点成立但页内容是垃圾 ⇒ `try_module_get` 崩），不计 pass。
3. **fork 不成立**：子进程在 `copy_mnt_ns+0x2c` 撞运行期陷阱、整机复位，子进程一行用户态代码未跑；同签名在 `uid=2000` 历史轮次也出现过 ⇒ 不是 uid0 特有。
4. **init 域 exec 自备 ELF 判死（D-46）**：可写标签 ∩ 可执行标签 = ∅；`memfd` 落在 `init_tmpfs`，init 对它无 `execute` ⇒ 换载体不可能翻盘。
   唯一剩下的链是 `adbd→shell` 域转换（**未测**）。

## 7e. 2026-12-13 更新：exec 面收口 —— 策略说可以，内核说 13

先说工程面（诚实记录）：以前上机二进制只活在 `/tmp`，重启就没了。现在重建脚本能复现出与 12-03 上机件**逐字节一致**的产物（md5 `e2204730…`，两次独立重建同 md5），另加旋钮覆盖检查器（带 `--selftest`）：
P8 的 7 个旋钮 7/7 在库、**12-09 exec 轴的 5–13 个旋钮不在任何 patch 里** ⇒ 当时不可重建；
好在 `/data/local/tmp` 跨重启保留，一次只读 pull 把 7 个二进制取回，md5 与历史记录逐个对上（其中 `ghostlock-batch` 与重建版完全相同 ⇒ 重建链被独立验证）。

| 实测 | 结果 | 判读 |
|---|---|---|
| `init` 域 `execve("/system/bin/sh")` | `errno=13`，照常干净退出，uptime 118→404 s 连续，pstore 无 oops | **策略内**：init 对 `file:execute_no_trans` 的 allow 规则数 = 0，且全策略无 `(typetransition init shell_exec …)` |
| `init` 域 `execve("/system/bin/toolbox")`（label `toolbox_exec`，三腿全绿） | **`errno=13`**（阳性预测被推翻） | **策略之外**：在 init 域直查 `/sys/fs/selinux/access` 得到 `init→toolbox_exec:execute` / `init→toolbox:transition` / `toolbox→toolbox_exec:entrypoint` **全 allow**，十个位图与仓内 `policy.bin` 逐个对上 ⇒ 否决来自 HKIP / 厂商 `bprm` 钩子或 `bprm->cred` 不一致（**未判**） |
| 换域**前**（shell 域、同一窗口状态）`execve("/system/bin/sh")` | **成功**（无 failed 行、comm→`sh`），~20 s 后 `vvar_fault+0x30 ← special_mapping_fault` NULL deref ⇒ 内核 panic、自动重启 | exec 机制本身可用，但新进程碰 vvar 就死 ⇒「先 exec 出去拿干净 mm」**不可用** |

顺带的天花板：策略上一跳可达 334 个域，但落点由被 exec 的守护进程 main 决定，我们只能决定 argv ⇒ 拿不到命令面；唯一 argv 驱动的通用工具 `toolbox` 域比 init **更弱**（净降级）。**扩权限这条轴到顶，只剩可靠性与生命周期。**

三次「读数骗人」型事故（都已修，写在这里给同好避坑）：
① 查询接口格式错 ≠ 策略拒绝（四段带类名 vs 5.10 只收 `scon tcon <class 数字>`，解析失败一律 `EINVAL 22`，八腿全 22 差点被读成「全拒」）；
② `/sys/fs/selinux/class/*/perms/*` 印的是 **1 基**值、`allowed` 位图用 **0 基**位号（位号 = 值 − 1）；
③ 部署脚本内部用裸 `adb`（默认端口）与固定端口抢 usbfs 接口 ⇒ **`adb reboot` 静默丢失、clean boot 没发生**，脚本仍按未重启继续跑。

## 8. 现在到哪、下一步

**路线 C 状态（2026-12-13）**：机制、写/读原语、终点几何、能力面全部闭合；MAC 面 7/7 判死；进程面的 fork / exec 两条也已定性（fork 不是 uid0 特有、exec 一侧在策略外）。收益已达这套策略的天花板。
**持久解锁**：软件侧最后一条（短接 → BD 工厂 BL）已于 2026-12-01 现场关闭 ⇒ 只剩外部条件（官方解锁码 / 官方售后），不再排期。

仍开着、但都**未排期**的候选（按价值排序，判据都已写死）：

1. **P8 第 3 段**：假 fops 的 `read`/`write` 槽做成常驻内核读写（落点已成立、页身份已验、旋钮 7/7 可重建）——这是唯一能把「窗口上机」与「fork 不可用」两件事一起解封的单点。
2. **toolbox 一跳 EACCES 的确切出口**：HKIP / 厂商 `bprm` 钩子的离线审计（缺厂商源码，目前只剩实机观测面）。
3. **可靠性**：路由命中率 ~1/3，miss 签名统一在换域前的 `rt_mutex_adjust_prio_chain+0x14dc` ⇒ 提高成功率才是「日常可用」的前提。
4. **adbd→shell 链**：唯一一条 `exec → shell` 域转换（未测，且 §7e 的 vvar 崩是它的负面前提）。

不排：新 CVE 线（现有 16 条候选都不给 CFI 合法的任意调用）、域扩张上机（纸面权限、拿不到命令面）、持久化（无软件路径）。
设备当前状态：出厂零售 4.2.0.121，可正常开机，BL 仍 locked；所有实验都从这个「已知好状态」回滚。

## 9. 相关

- 同一台设备上的刷机 / 救砖工具线（Linux 下的 GUI + CLI + MCP 刷写工具，含这次实验用的 fastboot 引擎）：
  <https://github.com/xiaquwan1001/kirin-tool-linux-refresh>
- 酷安帖（进度分享版）：<https://www.coolapk.com/feed/75225799>；2026-11-25 更新帖：<https://www.coolapk.com/feed/75262475>；
  2026-12-09 进度 4：<https://www.coolapk.com/feed/75516434>；2026-12-13 进度 5（exec 面收口）：<https://www.coolapk.com/feed/75605809>。

## 10. 免责与边界

- 只在**自己持有的设备**上做，只读取证；不刷 `oeminfo`/`nvme`/`persist`/`modem_secure` 这类不可逆分区；
  每次实验后回滚到可正常开机的零售系统。
- 本文不含可用于其他设备的指纹、密钥或账号信息；偏移数值仅对本文所述镜像成立。
- **不提供成品利用代码**。这里是研究记录，不是教程；照搬到自己设备上变砖自负。
- 文本许可：CC BY 4.0（署名转发即可）。
