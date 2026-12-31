# GhostLock (CVE-2026-43499) on Kirin 990 5G / Huawei P40 Pro — 非持久 root 移植复盘（4.2 / 2.0 双线）

> 一个**非持久 root** 的内核提权移植记录：华为 P40 Pro（ELS-AN00，麒麟 990 5G）。
> **最新主线（2026-12-31）**：HarmonyOS **2.0.0.280**（内核 4.14.116）实机**非持久 root 成功** ——
> 移植 `xiaobright/ghostlock-hlk-al00` 的 GhostLock 4.14 全链，适配改动只有 7 个符号地址 +
> `mm_struct` slab 几何；随后把能力面扩到 `/proc/1/mem`、块设备只读、`fork/exec` 子进程、
> `setcon(adbd)`、mount namespace，并解决了 AVC 旧缓存、keyring ENOKEY、干净重启、pid=0 被杀 panic 等工程坑。
> **round19–21 稳定性收尾**：慢 trigger 根因定位（S 页回收失败）后用 order-3 排空/ION 扩池把样本成功率推到
> 16/18（88.9%）；round20 实测 **23/23 success、0 panic**，`GHOST_CLEAN_REBOOT=1` 自动 clean reboot 4/4 PASS、
> capture `hit=0` 0/6；round21 用受控强制 skip 注入验证 retry-on-skip 三例全 PASS（0 panic）。
> **round22–28 稳定性/回归与诊断（2026-12-27 ~ 12-29）**：故障注入套件 S1–S8 8/8 PASS（0 panic）；
> 100 次 stress 样本（旧版 r22 二进制）**92/100（92.0%）**，2 例 `cred.c:618` panic 自愈；`cred_oracle` + keyprep 修复后
> 新二进制样本无 cred618；cgroup 迁移抗 adbd 重启（ghost 迁 `/acct/uid_0`）成立并落地为自动步骤，
> 方案 A″ 单 boot 把 permissive 窗口从 2 个 type 扩到 384 个 type（777..1160）；
> clean baseline 30 样本 **29/30**、10 样本 **9/10**，soak **30+30+60 min** 三场全 PASS（0 离线/0 panic）；
> 生命周期收尾改为默认 clean reboot（clear 失败回落 sys_reboot）；`capture hit=0` 归因为 Mode A（nice 状态机，
> Fix-1 修复：注入 1/1 + clean **10/10**）与 Mode B（reader 被抢占，无确定性修法，保持 fail-closed）；
> r28 诊断批合并 20 样本 **18/20 success**，`hit=1` 18/19，**Mode B 直证 1 例**（reader-miss）；
> 离线 P2 诊断精度修复已构建 r28b（后于 round29 上机确认 2/2）。Route D（1MB dmesg 环满）与 ION 方案 B 均未复活（封存）；
> 已知 `+0x140` stamp-loss panic 与 Mode B 仍存在。
> **round29–32 收尾（2026-12-29 ~ 12-30）**：r28b 诊断精度修复上机确认 2/2；`r28b + M2 自迁移` clean 基线 20 样本 **18/20（90.0%）**、M2 `verify=ok` 18/18、`hit=1` 19/19，并完成 **60 min clean soak**（心跳 59/59、0 离线、screen/USB 扰动下 adbd 重启后 ghost 存活）；
> P1「safe-abort 收尾改 clean reboot」落地为 `r31`（T 已 `pid=0`/`init_cred` 时直接 `sys_reboot` → clean reboot；早退出点 EPERM fail-closed 保持 holding），经独立离线评审 + 2 个注入 boot 验证（code31 clean reboot / code13 fail-closed）；`r31` clean 回归 20 样本 **17/20（85.0%）**（3 例均为已知类）。
> **round29–32 基线收尾口径**：旧 GhostLock 基线候选表清零；剩余为已知自限失败类——`+0x140` stamp-loss panic（约 5%，自愈）、Mode B reader 被抢占（约 3.4%，fail-closed）、慢 trigger 安全 abort（r31 起已过 `pid0` 的 abort 走 clean reboot）。
> **round33–37 新线（2026-12-31）**：在 2.0.0.280 单 boot 验证 **HLK 服务栈**（`glsrv`/`gl-su`/`keyprobe`/App 授权）；round33 的 USB 扰动 idle-task panic 经 round34 隔离归因为 launch wrapper 缺陷，改为直启 `setsid` 后 4/4 场景 PASS。另一条 **JITBreak P1** 离线/上机探索线：round35 首步无害验证 PASS，round36 完成 RAM 校准并直证 JIT race/PTE-page 回收/任意物理 R/W/扫描 cred 置零得 `getuid=0`，round37 改只读 cred 识别并回归 GPU+mprotect+churn_big 窗口；**P1 全链仍未收口，剩余阻塞在 task/cred 定位**。旧 GhostLock 基线的已知失败类与边界保持不变，不声称稳定或持久解锁。
> **4.2 线（内核 5.10.43）**：早前从零移植到窗口 PoC，随后在窗口内拿到**全局 permissive
> （`PERMISSIVE-OK`）**与**假 fops 任意内核读（`ALIAS-READ-OK`）**；旧的 7 条 MAC 候选判死仍成立
> （C1 走的是另一条候选面）。
> 所有版本线都**非持久**：`flash.locked=1` 不动，无分区/块设备写，重启即回滚；持久化至今没有软件路径。
>
> 英文一句话：*A field report of porting GhostLock (CVE-2026-43499) to a Kirin 990 5G device:
> non-persistent uid-0 root on HarmonyOS 2.0.0.280 (kernel 4.14.116) with fork/exec and clean reboot,
> plus the earlier 4.2 / 5.10.43 line's in-window global permissive and fake-fops arbitrary kernel read —
> includes all falsified candidates, engineering pitfalls, and the evidence index.*
>
> 本仓库只放**已脱敏**的复盘与证据索引；原始证据（pstore 转储、反汇编、运行日志）留在私有工作仓库。
> 不含设备 SN / IMEI / 基带 / 账号 / 主机路径。
>
> 关键词 / Keywords：GhostLock、CVE-2026-43499、Linux 内核提权、LPE、root、非持久 root、
> 华为 P40 Pro、ELS-AN00、麒麟 990 5G（Kirin 990 5G）、HarmonyOS 2.0.0.280、HarmonyOS 4.2、
> Android 10 / 12、内核 4.14.116 / 5.10.43、SELinux、permissive、HKIP（Huawei Kernel Integrity Protection）、
> KASLR、KernelSnitch、`futex`、任意读原语 / 任意写原语、adb shell、fork/exec、setcon、clean reboot、
> MRX-W09、GOT-W29。

---

## 0. 一页速览（两条版本线）

| 项 | **2.0 线（当前主线）** | **4.2 线（早期）** | 3.0 线 |
|---|---|---|---|
| 系统 / 内核 | HarmonyOS 2.0.0.280（C00E230R6P6），Android 10 / SDK 29，内核 **4.14.116**（2022-09-29 构建） | HarmonyOS 4.2.0.121，Android 12 / SDK 31，内核 **5.10.43**（2025-11-04 构建） | 103.x（内核/构建日未知） |
| BL / 入口 | `flash.locked=1`、green、enforcing；只要 `adb shell` | 同左；只要 `adb shell` | 未投入 |
| 最高成果 | **实机 uid=0（单 boot、无 panic）**：移植 HLK-AL00 GhostLock 4.14 全链；`cred=&init_cred` + `permissive_map` fake ebitmap；broker 下发 root 命令；`fork/exec` 子进程成功；clean reboot 可选；单 boot 验证 HLK 服务栈（`glsrv`/`gl-su`/App 授权）；JITBreak P1 探索线直证任意物理 R/W，但全链未收口 | **窗口内全局 permissive（`PERMISSIVE-OK`）** + **假 fops 任意内核读（`ALIAS-READ-OK`）** + 窗口 PoC / 两个可用域 | — |
| 边界 | 非持久、`flash.locked=1` 不变；`permissive_map` 单节点窗口 384 个 type（777..1160）；pid=0 线程被杀会 idle-task panic 自愈；成功率非确定；HLK 服务栈依赖已 root 的 launch wrapper 会话（直启 `setsid`）；JITBreak P1 仅为未收口探索线（剩余阻塞 task/cred 定位） | 窗口 ~100–250 s、路由命中率 ~20%（35 boot / 7 hit）；12-19 上机 16 boot / 0 hit 后停；设备后来转 2.0 线 | — |
| 文档 / 证据 | 本文 §1；证据索引 `docs/evidence-index.md` H 节 | 本文 §2；证据索引 A–G 节 | — |

> 设备当前在 HarmonyOS 2.0.0.280；回 4.2 需要整包回刷 4.2.0.121（回滚包在私有仓）。
> 更新时间：2026-12-31。

---

## 1. 2.0 线：HarmonyOS 2.0.0.280 非持久 root（2026-12-25/26）

### 1.1 设备与直证

| 项 | 读数 |
|---|---|
| 型号 / 系统 | ELS-AN00 / `ELS-AN00 2.0.0.280(C00E230R6P6)`，Android 10 / SDK 29 |
| 内核 | `4.14.116 #1 SMP PREEMPT Thu Sep 29 03:46:33 CST 2022`（clang 9.0.3） |
| 锁态 | `ro.boot.flash.locked=1`、`verifiedbootstate=green`、`veritymode=enforcing`（利用前后不变） |
| SELinux | `Enforcing`、`policyvers=29.0`；shell=`u:r:shell:s0` |
| config 关键项 | `FUTEX_PI=y`、`LTO_CLANG=y`、`CFI_CLANG=y`、`MODULE_SIG_FORCE=y`+`MODVERSIONS=y`、`PANIC_ON_OOPS=y`、`HKIP_PRMEM=y`、`HKIP_SELINUX_PROT=y`、`HKIP_PROTECT_CRED` 未编、`SELINUX_DEVELOP/DISABLE` 未编、`STATIC_USERMODEHELPER` 未编、`perf_event_paranoid=3`、`/proc/kallsyms` 拒绝 |
| 判据来源 | 2.0.0.280 只读直证 + 官方 CDN 全量包 `boot.img` / `Image` / `kallsyms` 反汇编（私有仓） |

### 1.2 新路线：移植 GhostLock 4.14 全链

来源 `xiaobright/ghostlock-hlk-al00`（HLK-AL00 / HarmonyOS 2.0.0.270 / 4.14.116）。链条：

`KernelSnitch 泄 mm_struct` → order-3 `mm_struct` slab 回收为 AF_UNIX skb 页 → MCAST 盖章 →
`FUTEX_CMP_REQUEUE_PI` EDEADLK 回滚 → `rb_erase_cached` 写原语 → `rt_sched_class` 泄 KASLR slide →
`pid=0` 绕 HKIP → `real_cred/cred=&init_cred` → `permissive_map` 指向页内 fake ebitmap
（`kernel=786` / `shell=1160`）。

相对 HLK 原稿的适配改动（逐项有 280 镜像/设备直证）：

| 项 | HLK-AL00 原值 | 280（ELS-AN00） |
|---|---|---|
| `mm_struct` slab 几何 | 34 obj | **1024 B / 32 obj/slab**，爆破步长 **0x400**，`pre=30` |
| 符号地址（7 个） | HLK kallsyms | 280 kallsyms（`policydb` 的 `PD_LINK`、`init_cred`、`init_user_ns`、`init_task`、`rt_sched_class`、`fair_sched_class` 等） |
| 无需改动 | — | 任务/cred 偏移（`pid=0x830`、`real_cred=0x9F0`、`cred=0x9F8`、`pi_lock=0xAE0`…）、`permissive_map.node/highbit=+0x1C0/+0x1C8`、MCAST/futex 栈几何、`remove_waiter` 未修形式、HKIP `pid==0` 豁免、`get_selinux_enforcing` 恒 1 |

**成功判据**（2026-12-25 首次）：单 boot、无 panic、`boot_id`/uptime 连续，
`[rt] FINAL uid=0 gid=0 ctx='u:r:shell:s0'`；`flash.locked=1` 不变；未写 boot/vbmeta/super/misc/oeminfo、
零分区/块设备写。root 线程进入文件邮箱 broker（`/data/local/tmp/ghost_cmd` → 执行 → `/data/local/tmp/ghost_out`），
实测 `id` 返回 `uid=0 gid=0`。

> 域说明：root 线程 `/proc/self/attr/current` 仍显示 `u:r:shell:s0`（task blob），但 dmesg AVC 行直证其
> cred 域为 `u:r:kernel:s0` 且 `permissive=1`（`permissive_map` 只放行 `kernel` / `shell` 两个 type）。

### 1.3 能力面（2026-12-25 多轮实测）

**成立**：
- `/proc/1/mem` 只读打开并 `pread` 成功（读到 init ELF `7f454c46`）；`/proc/1/maps` 可读；
- 设备节点只读 open 正常（mali0/ashmem/binder/hwbinder/ion/fuse/kmsg/ptmx/random/zero）；
  `/dev/block/by-name/boot` 只读 `pread` 成功（`ANDROI`），**未写任何块设备/分区**；
- 可 create `/data/local/tmp`、`/data/local`、`/data/adb`、`/data/vendor`、`/dev`；`/system`、`/vendor`、`/init` O_WRONLY = EROFS(30)；
- `unshare(CLONE_NEWNS)+mount(tmpfs)` 成功并可写（含 `context=` 标签）；`NEWUTS/NEWIPC/NEWNET` = EINVAL；
  `setxattr(security.selinux)` 可在 `/dev` 临时文件上重标；
- selinuxfs 只读可读 `/sys/fs/selinux/policy`（1,036,103 B）；`load/enforce/disable` 未写；
  `/sys/fs/selinux/avc/cache_threshold` 可读写（瞬态 64 后写回 512）；
- keyring：T 有 session/user/user-session keyring，`add_key` 成功；fscrypt keyring 握手修复后可用；
- `CAP_SYSLOG` 读 `dmesg` 成功；`/proc/kcore`、`/dev/mem` 不存在，kallsyms 被 HUAWEI_HIDESYMS 置 0；
- **fork/exec 成功**（专用 boot）：T fork 子进程继承 fake root cred（`uid=0 gid=0`）；
  子进程 `execve("/system/bin/sh")` 成功：`uid=0(root) gid=0(root) context=u:r:kernel:s0`，`EXEC_RC=0`，无 panic；
  子进程 `_exit(42)` / `exec sh; exit 7` 均被父正常 `wait` 回收；
  fork 子进程 `setcon('u:r:adbd:s0')` 成功，随后 `exec sh` 成功（`context=u:r:shell:s0`、`EXEC_RC=0`）；
- 只读面增量：root T 可读 shell 不可读的 `/vendor/bin/hisecd`、`hwsecurity-service`。

**边界 / 缺口**：未测任意 8B 读写 / fake fops 扩展；未写 selinuxfs `load`（评估不建议短期写）；
`permissive_map` 只放行两个 type，不是全 type permissive；fscrypt keyring 握手仍有间歇失败
（修后两个独立 boot 复现成功，但更早一轮 2/2 失败）。

### 1.4 工程坑与修复（这部分对同好最有参考价值）

1. **旧 AVC 缓存节点**：`permissive_map` 只在 cache miss 重算时置 `AVD_FLAGS_PERMISSIVE`，
   之前缓存的 deny（如 shell→init:key、`/data/local/tmp` 创建）会继续拒绝 ⇒ `EACCES(13)`。
   修复 = 安全 churn：`cache_threshold 512 → 64 → 多类 AVC miss → 写回 512`（直证 `C_tmp` 从 fail/13 变 ok/0，
   两个独立 boot 复现；**不用 `threshold=0`**，避免额外扰动）。同源修复了 keyring `/data` ENOKEY(126)
   （keyprep 前先 churn）。
2. **pid=0 线程被外部杀死 ⇒ idle-task panic**：fake `pid=0` 的 T 收到致命信号或 `adb reboot` 会 `do_exit` 触发
   `Attempted to kill the idle task!` 自愈重启（pstore 直证 `CPU:0 PID:0 Comm:ghost1-280`）。
   信号硬化（忽略 TERM/HUP/INT/QUIT/PIPE/USR2 + 阻塞可捕获信号）后 root-active 存活 **10m33s**
   （此前约 2 分钟自发 panic）；`oom_score_adj=-1000`、`VmRSS≈1.1MB` 排除 lmkd/OOM 归因，
   但系统 kill 路径仍可能命中。
3. **干净重启路线（`GHOST_RESTORE_PID=1` + `GHOST_CLEAR_MAP=after`）**：
   先清 `policydb.permissive_map.highbit`（leaf-zero `P4_LOCK_CLEAR=0x000`，交替 19/18 nice 触发），
   再 right 变体写 `*(task+0x830)=S+0xE68`（pid/tgid 非 0）恢复 pid，随后**立即** `adb reboot` 得
   `ro.boot.bootreason=reboot`、pstore 无 panic；重启后 2.0.0.280 / locked=1 / enforcing / threshold=512 正常。
   注意：restorepid 后延迟重启会因 T 死亡释放 payload 页、而 `permissive_map` 仍指向该页 ⇒
   `security_compute_av` Oops。另外清 highbit 的 leaf-zero 不能重用旧锁；直接 trigger 必须交替 nice
   （否则 `__sched_setscheduler` 早退）。
4. **其它实现坑**：`spray_prefill` 必须盯 `dma-kmalloc-8k`（AF_UNIX 3776 B DGRAM 的 skb 数据落这里，不是 4k）；
   marker 重试扫描缓冲原 `b[0x548]` 读不到重试锁的 `ph->right`；KernelSnitch 低候选门限 5→3
   （高负载下真页偶发只有 3–4 个候选）；盖章线程钉 CPU7（避开后台 dexopt 占小核）。
5. **成功率（round9，样本仍小）**：9 次尝试 **3 成功 / 3 stamp-loss panic / 3 KS 低候选拒绝**；
   第二版（CPU7 + 门限 3）4 次 **2 成功** / 1 panic（marker 阶段 `+0x28c`）/ 1 KS 拒绝。
   确定性 bug 已修；`rt_mutex_adjust_prio_chain` stamp-loss 与 marker 阶段随机 panic 未根除，靠跨 boot 重试。
   失败均安全（安全退出 / holding / panic 自愈），无持久影响。

### 1.5 2.0 线的未决

- 任意 8B 读写 / fake fops 扩展（280 离线标定：结构与旧式 CFI_CLANG 链成立，但**载体页 slide 时序**未解——
  已知页 S 在 spray 时内容冻结、slide 之后才泄出，ION alias 0/300+ 命中；写升级排读链之后）；
  round33–37 新增 HLK 服务栈与 JITBreak P1 探索线（§1.9）：服务栈可用，JITBreak P1 全链未收口（剩余阻塞 task/cred 定位）；
- `permissive_map` 扩全 type（280 共 2775 type，单 `ebitmap_node` 上限 384 位 ⇒ 全 type 需 8 节点 +
  可写载体，socket 载体不可达、ION B1 负结果 ⇒ 不做；round24 已用单节点把窗口扩到 384 个 type 777..1160）；
- selinuxfs `load` 写（未排期，不建议短期写）；
- root-active 下避免 pid=0 被外部杀 / 稳定 clean reboot（round20 的 `GHOST_CLEAN_REBOOT=1` 已实测 4/4 自动重启）；
- retry-on-skip 已用受控 `GHOST_FORCE_SKIP_AT` 注入验证（round21 三例 PASS），自然 delay-skip 正样本仍待更长采样；
- fscrypt keyring 握手稳定性；更大样本的成功率统计。

### 1.6 2026-12-26 稳定性收尾（round10–21）

| 轮次 | 关键结果 |
|---|---|
| round10–13 | handoff 延迟仪表 + T 线程 CPU 解耦（`GHOST_TRIG_CPU` 默认 CPU2）；慢 trigger 延迟守卫 0 panic；USB 预切换 `rndis,adb` 规避 adbd 重启杀进程；root-active 存活 895 s |
| round14 | 慢 trigger 后换锁重试**否决**：12/20 panic（`rt_mutex_adjust_prio_chain+0x28c`、`x3=S+0x600`），改回「慢 trigger 安全失败」 |
| round15–18 | 单次 marker + 2 reader（缓冲改栈局部修竞争）；capture `hit=0` 消失；`stay_on=7+Awake` 固化；12 次 4 成功 / 8 安全失败 / 0 panic |
| round19 | **慢 trigger 根因 = S 页未被 payload 回收**（整页 diff：慢/落空 `dev=0 diffs=0`，成功 `diffs=18`）；`__free_one_page` 把页放空闲链表尾，Unmovable order3≈975 ⇒ 新增 `GHOST_DRAIN3=1100` 排空 + `ION64=800` 扩池；CPU2 下 16/18 成功（88.9%），成功链 `enter->ret` 15–44µs |
| round20 | 默认 cleanexit 根因 = restorepid 后 HKIP `UID root escalation!` → 组退出打断辅助线程 futex cleanup → `+0x140` panic；新增 `GHOST_CLEAN_REBOOT=1`（T 仍 pid=0 时直接 `sys_reboot(RESTART)`）：4/4 自动重启，`bootreason=reboot`，pstore 完整 clean shutdown、crash 0 命中；capture 锁页首化使 `MSG_PEEK` 1432B→24B，hit=1 23/23；全轮 **23/23 success、0 panic、0 LOCK_BAD** |
| round21 | 新增测试旋钮 `GHOST_FORCE_SKIP_AT=N`（触发线程第 N 次触发直接返回 -777，不进 `sched_setattr`）验证 retry-on-skip：marker 正例 retry 成功、W1 `pw_stamp_trig` helper 正例 retry 成功、`GHOST_TRIG_RETRY=0` 负例安全失败（`root_phases=11` holding），三例 **3/3 PASS、0 panic** |

### 1.7 2026-12-27 ~ 12-29 稳定性/回归与诊断（round22–28）

| 轮次 | 关键结果 |
|---|---|
| round22 | 故障注入（fault-injection）套件 S1–S8 **8/8 PASS、0 panic**（marker miss → holding、capture miss w0/w1、LOCK_BAD scan+guard、KS fail low/model/timeout）；S9（clear-map 失败 + holding + host reboot）为负结果：预期 idle-task panic 自愈；stress100 冒烟 5/5、soak 30 min PASS；只读 cgroup 探测 PASS（self/adbd 在 `/uid_0/pid_*`） |
| round23 | 100 次 stress 全量：真正 success **92/100（92.0%）**（fail-rootphases 5、fail-no-broker 1、panic 2，两次同为 `cred.c:618 BUG_ON(task->cred != old)`，keyprep `keyctl JOIN_SESSION_KEYRING` 命中，自愈重启）；零写 access oracle P1–P23 全可解析且 allowed 与离线表一致；cgroup 迁移探测 PASS（`/dev/cpuset/top-app/cgroup.procs`）；USB 对抗 soak 复现 idle-task panic 自愈 |
| round24 | 生命周期 D 方案 **4/4 PASS**（默认 clean reboot、clear 失败回落 `sys_reboot`、holding+host reboot 预期 panic 自愈、idle 5 s 自愈）；cgroup 迁移抗 adbd 重启 V-a/b/c PASS（ghost 迁 `/acct/uid_0/cgroup.procs`，USB 切 adbd 后存活 120 s、broker 通）；方案 A″ Step0+1 PASS（socket 载体 48 B `maps=~0`，permissive 覆盖 777..1160 共 384 个 type，P1–P23 allowed/flags mismatch 0）；`cred_oracle` + keyprep 修复 S1/S2 PASS（强制 real_cred miss 走 `RT_CRED_FAIL`，无 cred618）；ION 方案 B B1 负结果，Go/No-Go = No-Go（H1 未证实） |
| round25 | stress 基线 30 样本 **29/30（96.7%）**、0 panic，唯一失败为已知 `capture hit=0`；cgroup 迁移 10 样本 **10/10**；soak s1/s2（各 10 min + USB 对抗）2/2 PASS；Route D Stage 0 只读 gate FAIL（D1：dmesg 1 MB 环满、无 layout 行），Stage 1 按 fail-closed 未执行 |
| round26 | clean 基线 10 样本 **9/10（90.0%）**、0 panic（唯一失败同型 `capture hit=0`；与 round25 基线分开计，不合并）；soak **30+30+60 min** 三场全 PASS（0 离线/0 扰动/0 panic、`migrate_cgroup=ok`）；timer A/B 直证「`svc usb setFunctions` → adbd 重启 → pre-root ghost 消失 / root-active idle-task panic 自愈」+ same-config no-op 对照；Stage 0 提前到 boot 后 ~28 s 仍 FAIL；ION B1 两次 SLOW（H1 未证实）；S9 闭环（预期 panic 自愈）；r22 旧版二进制 20 样本抽检 17/20 + 1 例 cred618（**旧版样本不与 r25/r24w 新样本混算**） |
| round27 | `capture hit=0` 离线归因为两机制：**Mode A**（nice 按命令序号奇偶，延迟门 skip 不写 nice ⇒ 重试同 nice 早退、walk 未发生）与 **Mode B**（walk 已发生但 reader 采样瞬态漏采，~1/60 量级）；**Fix-1**（nice 状态机）注入 1/1 + clean **10/10 success**、0 panic；**M2 自迁移 cgroup** 2/2 有效样本 PASS（`[rt] migrate_cgroup verify=ok` 早于 FINAL，host 读 `3:cpuacct:/uid_0`）；D1b 只读探针 FAIL ⇒ Route D 封存不排期 |
| round28 | 离线 capture 诊断行（`capture-miss none/no-walk/reader-miss` + `[cap] polls/cpu_us`）+ `g_phased` 死线程门控构建 r28（评审 PASS-with-notes、4 条 P2）；M2+Fix-1 合跑两批合计有效成功 **5/5**（1+4）、0 panic；r28 clean 诊断批补跑至 **20 样本 = 18/20 success（90.0%）**，2 例均为已知 `+0x140` stamp-loss panic；进入 capture 的 19 样本 `hit=1` **18/19**，miss none 18 / **reader-miss 1（Mode B 直证：`polls=32,10 cpu_us=155,0`，reader 被抢占）** / no-walk 0；离线修 P2 F1/F2 精度构建 r28b（后于 round29 上机确认 2/2） |

**边界（round22–28 之后不变，round29–32 收尾后同口径）**：仍为**非持久 root**、`flash.locked=1` 不变、零分区/块设备写；
Mode B（reader 抢占导致的 `capture hit=0`）保持 **fail-closed**（`root_phases=13` → holding → 重启，无确定性修法）；
Route D 与 ION 方案 B 均封存（Route D 依赖 1 MB dmesg ring 留存窗口，ION B1 未进 marker 写回）；
已知 `rt_mutex_adjust_prio_chain+0x140` stamp-loss panic 仍存在（round28/r30/r32 各 1–2 例，均自愈重启、不变量 PASS）；
`r31` 起已过 `pid0` 的 safe-abort 直接 clean reboot（早退出点仍 fail-closed holding）。

离线调研结论（2026-12-26，详见私有仓报告）：CVE-2022-42703（anon_vma UAF）在 280 未修且 shell 可达，但
Project Zero「stack attack」绑定 x86 固定栈/ptrace/prefetch，arm64 4.14 无等价原语且无 MADV_PAGEOUT/KASAN ⇒
**No-Go/降级**；4.14.116 其它候选（AF_UNIX UAF、Binder Bad Spin）无更稳现成链 ⇒ GhostLock 仍是基线。

### 1.8 2026-12-29 ~ 12-30 收尾（round29–32）

| 轮次 | 关键结果 |
|---|---|
| round29 | r28b 上机确认 **2/2 success**、0 panic；`capture-miss none` 2/2、`[cap] polls/cpu_us` 读数无 0 |
| round30 | `r28b + M2 自迁移` clean 基线 **20 样本 = 18/20（90.0%）**（1 例已知 `+0x140` rtmutex 自愈 panic、1 例慢 trigger code31 安全失败）；M2 `verify=ok` 18/18 早于 FINAL；进入 capture 19 样本 `hit=1` 19/19；同批附带 **60 min clean soak 完整通过**（心跳 59/59、0 离线、pstore clean、`boot_id` 不变、screen×2/USB×1 扰动下 adbd 重启后 ghost 存活） |
| round31 | `safe-abort → clean reboot`（`r31`）：把 `do_clean_exit` 首发 `sys_reboot` 抽为共享 `clean_reboot_once`；`root/oracle/pw` 三处 holding 出口只在 `pr!=0` 且 `g_clean_reboot=1` 时请求 T 执行（无应答 5 s / 被 skip / 失败 → 回落 holding）。独立离线评审 PASS-with-notes（可复现构建三方同 sha、无 must-fix）；2 个注入 boot PASS：`code31`（已 `pid0`/`init_cred`）→ clean reboot（`bootreason=reboot`、pstore clean、不变量 PASS）；`code13`（shell cred）→ `-EPERM` fail-closed 保持 holding。纪律：clean reboot 不 fsync，取证需设备侧周期 `sync` |
| round32 | `r31` clean 回归 **20 样本 = 17/20（85.0%）**；3 例非 success 均为已知类（`+0x140` rtmutex 1、Mode B code13 1、慢 trigger code11 1）；M2 `verify=ok` 17/17、invariants 20/20、`hit=1` 17/18、`bad-G` 0；两次 abort 均在早阶段 EPERM fail-closed |
| 收尾（当时口径） | 旧 GhostLock 基线候选表清零；主机侧 USB 共享定时器删除（改单次触发）；已知自限失败类只作记录、不排修复。后续 round33–37 在 2.0.0.280 上新增 HLK 服务栈/App 授权与 JITBreak P1 探索线（见 §1.9），旧基线已知失败类不变 |

### 1.9 2026-12-31 服务栈与 JITBreak P1（round33–37）

| 轮次 | 关键结果 |
|---|---|
| round33 | 单 boot 两段：lane4 只读段 **25/25 PASS**（含 `/proc/iomem`，但 broker 短读只取到 6 段，round36 补齐）、G4 oracle **18/18 PASS**；HLK 服务栈 Phase 2.5–6 **PASS**（`serve attempt=1`、`setcon=11/0`、`glsrv uid/gid=0`、`@ghostlock`、`setlabel shell_exec`、`gl_allow=2000`、`gl-su -c id -u=0 rc=0`、未授权拒绝 `rc=126`）；`GhostLockManager-debug.apk` 安装并授权 `APP_UID=10216`（界面/终端人工复核未做）；亮灭屏 PASS，USB 扰动两次复现 idle-task panic 自愈（**round34 已归因修正**） |
| round34 | USB 扰动归因隔离：`setsid nohup sh -c "..."` wrapper 使 ghost 不是会话首进程，`svc usb setFunctions` 重启 adbd 时被进程组连带 SIGKILL 杀掉 pid=0 的 T → idle-task panic 自愈；**wrapper 4/4 panic，直启 `setsid nohup ./<bin> root` 后 r31/r28b × HLK/App 4/4 场景 PASS**（adbd 重启后 ghost 存活、`boot_id` 不变、`gl-su id=0`/glsrv 存活、cleanexit、pstore clean、`bootreason=reboot`）；相关 runner/脚本已修并加 selftest 断言 |
| round35 | JITBreak P1 首步无害验证（adb shell 域）**PASS**：`uid=2000`、`Seccomp=0`、`CapEff=0`、`u:r:shell:s0`；`open /dev/mali0` OK、`VERSION_CHECK` magic `0x80` → `major=11 minor=16 rc=0`、`SET_FLAGS(0)` rc=0；`dlopen libOpenCL` OK、`clGetPlatformIDs np=1`、`libGLES_mali.so` base `0x7d83650000`；GOT 页 `r--p` → `mprotect(RW)` rc=0 → 原值写回 OK → 恢复 RO；无内核写、无 panic、`boot_id` 不变、pstore clean |
| round36 | **G2-6 RAM 校准完成**：r31 broker 分块 `hex /proc/iomem` 重组得完整 6516 B / 167 行，**8 段 System RAM**（含 `0x100000000-0x1ffffffff` 与 `0x800000000-0x81fffffff`），MemTotal `7606416 kB`；JIT race/PTE-page 回收/任意物理 R/W/扫描到本进程 cred 并物理置零得 `getuid()==0` 均已直证；attempt4 找到本进程 task/cred 并打印 `*** ROOT: getuid=0 ... ***`，但随后受 HKIP `UID root escalation!` 与 PTE 窗口重映射影响退出；attempt6 JIT race 早失败；**P1 全链未收口**，批末设备干净 |
| round37 | **P1 全链仍未收口**；改进① cred 识别改只读（不再以临时写 uid=0/哨兵识别 cred，避免 HKIP；最终走 `uid=2000 + cap_effective + SELinux → setresuid(0,0,1)` 的 shield-free 路线，但未到达）；改进② 证伪 CPU self-map（CPU alias 写 PTE 页对页表遍历不可见），回归 **GPU fill + mprotect + churn_big** 窗口，可稳定读到真实 RAM 内容，退出前 GPU 清窗+写零+读 fault 校验，批末 pstore 干净无 Bad page map；JIT race 早失败以同 boot 重试/`JITBREAK_RACE_US` 档位/commit 绑 CPU1 缓解。**剩余阻塞 = task/cred 定位**：最终 attempt18 扫描正常（`pidcand=25`、`comm=0`、`pairok=1/uidok=0`），但 `task+0x9f0` 校验多数为 0/不符合 cred 指针，未能找到本进程 task/cred，未进入 `verify_root` |

**边界（round33–37 之后）**：仍为**非持久 root**、`flash.locked=1` 不变、零分区/块设备写；HLK 服务栈/App 授权依附于单 boot root 会话，重启即失效；JITBreak P1 是独立探索线，当前只到物理 R/W 与诊断阶段，**未得到稳定 root、未收口、不改变持久解锁无软件路径的结论**；旧 GhostLock 基线的已知失败类（`+0x140` stamp-loss、Mode B fail-closed、慢 trigger 安全 abort）继续按 §1.7–§1.8 口径保留。

---

## 2. 4.2 线（5.10.43，2026-11 ~ 12-19）复盘

### 2.1 一句话结论（4.2，截至 12-13）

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
详见 §2.9–§2.11 与 §2.13。

### 2.2 前提条件（4.2，都是实测，不是假设）

| 项 | 实测值 |
|---|---|
| 设备 | 华为 P40 Pro，ELS-AN00，麒麟 990 5G |
| 系统 | HarmonyOS 4.2 / Android 12（SDK 31），零售版 |
| 内核 | 5.10.43，构建日 **2025-11-04**（判据只看 `uname -v`，不看 `security_patch` 展示值） |
| BL 状态 | `ro.boot.flash.locked=1`、`verifiedbootstate=green` ⇒ **未解锁**，全程没有短接、没有刷机 |
| 入口 | 只要 `adb shell`（uid 2000 / `u:r:shell:s0`）——不重签 APK、不要 Shizuku、不需要任何 app 配合 |
| 漏洞是否已修 | **没修**：`remove_waiter@0x19d830` 仍用 `current` 取任务指针；内核构建日早于全部 2026 年的 LPE |

### 2.3 走过的四步（每步都有可复现判据）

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

### 2.4 判死清单（4.2 的候选，这部分信息量最大）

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

### 2.5 早期能力面（11-15 ~ 11-17，以及它的边界）

- **有**：`uid 0`、`CapPrm=CapEff=CapBnd=ffffff8077ac0fff`、`context=u:r:shell:s0`；
  常驻 root worker，`run` 端到端 ≈ 2 s；进程可看、`am/pm/dumpsys` 可用（与 shell 等价）。
- **没有**：caps 只有**低 12 位可控**（位图 = payload 页基址 + 偏移，高 20 位随 KASLR 漂移）
  ⇒ 不能按需补 `SYS_MODULE`/`NET_ADMIN`；跨 uid 的 `kill`、`PTRACE_SEIZE`、`/proc/pid/mem` 全被拒；
  `/data/local/tmp` 建文件仍 EACCES（uid 0 但非 owner + shell 域）。
- **代价**：被顶替的是 pid==0 的 idle 任务，收尾必然 panic 重启 ⇒ 这是「一次会话里干完活」的 root，
  不是日常 root。

#### 2.5.1 窗口 PoC 层的真实能力面（2026-11-30 之后，取代上面的浅层描述）

| 项 | 实测 |
|---|---|
| 域 / 身份 | `u:r:init:s0`（块设备、root-only 文件可开）或 `u:r:ueventd:s0`（设备标识 sysfs 可读）；一次 boot 只能选一个；`uid 2000 → 0` 走合法 `setresuid`，`CapEff=000001ffffffffff` **保持不变**（`securebits=47` ⇒ `cap_emulate_setxuid` 整段跳过） |
| 块设备 | `O_RDONLY`：`boot`/`misc`/`super`/`sda`/`userdata` 全部 `open=0`；`O_RDWR` 允许集 = `boot`/`misc`/`userdata`/`vbmeta`/`sda`/`sdd41`；`super`/`oeminfo` = `EACCES(13)`（按设备标签拒，非全局） |
| 窗口 | ~100–250 s；路由命中率约 **1/3**；重启失效 |
| 退出 | **可以干净退出**：读原语的附带写会污染 `file+0xd8`（`eventpoll_release_file` 崩溃的统一地址），A2 消毒后 1 boot 实证 pstore 干净、uptime 连续 |
| 仍不能 | 改 MAC（`load_policy` 全策略 0 条 allow）、`.text` patch、模块、ptrace 跨域、**fork**（假 mm 下 `copy_mnt_ns+0x2c` 运行期陷阱）、**exec**（见 §7e） |

### 2.6 设备权威数值（4.2 镜像，便于别人对照，不是通用）

| 符号 / 字段 | 值或偏移 |
|---|---|
| `task_struct` 偏移 | `pid=0x640`、`real_cred=0x7f8`、`cred=0x800`、`comm=0x808` |
| `selinux_state` | `0xffffffc013e13ac8`（`*(state+8)` 运行时 `0xfffffffe87ff0ff8`） |
| `init_cred` | `0xffffffc0134a46a0` |
| 零页（leaf-zero 伪锁） | `image+0x3e00bc8` |
| `random/uuid` ctl_table | `.data`，镜像 delta `0x3acb8c0` |
| `struct rt_mutex_waiter` | 厂商在 `+0x40` 加了 `u32 qos` + `u32 flag`，`prio→0x48`、`deadline→0x50`，无 `ww_ctx` |

> 这些值**只对同一镜像**成立，换版本必重新从固件机器码复算。

### 2.7 证据索引

逐目录结论见 [docs/evidence-index.md](docs/evidence-index.md)（33 个证据目录里与本议题相关的 30 个，
每个一句结论 + 关键数字）。

### 2.8 2026-11-25 更新（生命周期刻画 + 内核面逐个判死）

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

### 2.9 2026-11-27 ~ 11-29 更新：从「4 发一次性写」到窗口 PoC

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

### 2.10 2026-12-09 更新：进程面（P7′ / P8 / fork / exec 判死）

1. **P7′ 成立**：`u:r:init:s0` 下合法 `setresuid(0)` 把 `uid 2000→0`、`CapEff` 仍全 41 位；换域后再写 cred 全 `EACCES` ⇒ 那 41 位只能是内核自己留的。
   机制 = `securebits=47`（`SECURE_NO_SETUID_FIXUP`）让 `cap_emulate_setxuid` 整段被跳过 ⇒ 我们自己的「净降级」预测被真机否证。
2. **P8 假 fops 落点成立**：写 `ptmx_cdev+0x48` 后 `open("/dev/ptmx")` + ioctl 干净落 `ENOTTY`（表里定的返回码），页回读零化、pstore 干净、重启后自动复原。
   失败轮如实留档（落点成立但页内容是垃圾 ⇒ `try_module_get` 崩），不计 pass。
3. **fork 不成立**：子进程在 `copy_mnt_ns+0x2c` 撞运行期陷阱、整机复位，子进程一行用户态代码未跑；同签名在 `uid=2000` 历史轮次也出现过 ⇒ 不是 uid0 特有。
4. **init 域 exec 自备 ELF 判死（D-46）**：可写标签 ∩ 可执行标签 = ∅；`memfd` 落在 `init_tmpfs`，init 对它无 `execute` ⇒ 换载体不可能翻盘。
   唯一剩下的链是 `adbd→shell` 域转换（**未测**）。

### 2.11 2026-12-13 更新：exec 面收口 —— 策略说可以，内核说 13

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

### 2.12 2026-12-15 ~ 12-19 更新（进度 6）：C1 全局 permissive + 假 fops 任意内核读

> 这一段把 4.2 线的「MAC 面 7/7 判死」之后重新打开的两个新面做成了：
> **窗口内全局 permissive** 与 **单 boot 进程内任意内核读**。

| 项 | 读数 |
|---|---|
| C1 全局 permissive（12-15 `PERMISSIVE-OK`） | 把 `selinux_state+8` 的 8 B 指针改指到只读保护池页的 `+1` 字节（首字节 bit0=0）⇒ `security_compute_av` 直接返回 `allowed=~0`；判据：写前 `open("/sys/fs/selinux/policy")`=13（历史基线）、写后 `fd=5 errno=0`，随后还原原值；两轮 **35 boot / 7 hit**；零块设备写、`flash.locked=1` 不变 |
| C1 四条硬教训 | ① fake-mm 的 `/proc/self/mem`（GUP）碰镜像映射 `.bss` 会卡死（R 态、stime 狂涨）；② 必须走线性映射别名，真实物理基实测 `0x80000`（64 KiB 对齐），不是 profile 假设值；③ 物理基扫描可行且安全（未映射页 read 快速失败，不 spin；64 KiB 步长第 9 个候选命中）；④ 判据 tuple 必须在写后首次评估（写前先 open 会把 deny 进 AVC 缓存） |
| P8 alias 假 fops 任意内核读（12-16 `ALIAS-READ-OK`） | 假 `file_operations` 表放进页表别名页（`SELFPAGE2` 载体的页内 `0x100`），KCFI 接受假表（r1 写 `ptmx_cdev->ops` 后 ioctl 真进 `tty_ioctl+0x2c` panic 即证）；r5：`ASHMEM_SET_NAME` 覆写 `configfs_buffer->page` 后 `pread` 读出 `init_task.comm="swapper/0"` ⇒ 单 boot 进程内任意内核读（未开假 mm） |
| 12-19 离线复核 | core_pattern / modprobe_path / uevent_helper 全族判死（`CONFIG_STATIC_USERMODEHELPER=y` + 空串，机器码硬写空串）；R4 `load_policy` 离线可产出 policy.new，但 `selinux_policy_commit` 首载会写 `state+8` 指向地址并封只读页 ⇒ permissive 态会 EL1 permission fault panic（规避：load 前先还原 `state+8` 为 `prot`，依赖 permissive 期缓存的 AVC 节点；未上机）；C2 候选 `simple_attr_write` + `debugfs_u64_set/get` 同时给 8B 内核读写（未上机） |
| 两条「必崩」归因纠正 | 旧口径「fork 崩 `copy_mnt_ns+0x2c`、换域前 exec 后 `vvar_fault+0x30` NULL deref」是**读原语附带写** `*(value+8)=target` 自伤：读 `task->files`（`task+0x830`）时把 `task+0x838` = `task->nsproxy` 写成了 uuid `.data` 槽地址 `df` ⇒ `nsproxy->time_ns=*(df+0x30)=0`、`copy_mnt_ns` 把 `.text` 地址当 `mnt_namespace` 做 refcount++ 撞写保护。只要 `task+0x838` 保持合法（普通进程=`&init_nsproxy`），两道崩都不应出现；`ELS_NSRESTORE=1` patch 已备，未上机（2.0 线则用新路线直接得到 fork/exec 成功） |
| 12-19 上机 | perm-probe-v2：**16 boot / 0 hit**（adb-lost 10、exited 6，pstore 无 panic 签名，最深到 `selfpage2 W1b`）；未到 permissive 门口，能力扫/fork/exec/R4/C2 判据未取到；随后停止上机、设备干净重启（`bootreason=reboot`、电量 99%、无残留） |
| 命中率只读调查 | 35/7=20% 是多段链乘积（单轮 17 次 route 写），非单一硬币；真随机源 = sigreturn route 的 stamp 循环与 5 ms 后消费 walk 重叠，撞上即 `rt_mutex BUG_ON` → panic；perf 票数无区分度、slide 455/455 稳定；多数 C1 miss 是确定性错误（物理基常量选错、fake-mm 读 `.bss`）或未判无日志，不是单一 route BUG |

### 2.13 4.2 线现状（截至 2026-12-19）

**4.2 线（2026-12-19 收口）**：机制、写/读原语、窗口能力面、permissive 与 alias 任意读均已闭合；
MAC 面 7/7 旧候选判死不变（C1 是新的候选面）。12-19 perm-probe-v2 16 boot / 0 hit 后**停止 4.2 上机**；
设备随后升级到 HarmonyOS 2.0.0.166 → 2.0.0.280，主线转 2.0 线。4.2-only 产物属 5.10.43 专属离线基线，
回 4.2 需整包回刷 4.2.0.121（回滚包在私有仓）。

**持久解锁**：软件侧最后一条（短接 → BD 工厂 BL）已于 2026-12-01 现场关闭 ⇒ 只剩外部条件
（官方解锁码 / 官方售后），不再排期。

**若将来重回 4.2 线仍开的候选**（均未排期）：nsproxy 还原后 fork/exec 验证、R4 规避序列、
permissive 之后各权限面逐条复测、命中率/route 随机性。**注：这些问题在 2.0 线已用新路线直接绕开并取得成功。**
不排：新 CVE 线（现有候选不给 CFI 合法任意调用）、域扩张上机（纸面权限、拿不到命令面）、持久化（无软件路径）。

**历史窗口提示**：2026-12-16 起设备在 EMUI 10.1/11 降级态出现系统内 USB/adb 零枚举；升到 HarmonyOS 2.0.0.166
后立刻恢复枚举（降级解锁 BL 路线阶段性放弃，非机制判死）。该段作为 2.0 线的入口背景，详见私有证据。

## 3. 相关链接与发布记录

- 本仓库（公开复盘与证据索引）：<https://github.com/xiaquwan1001/P40pro-ghostlock>
- 同一台设备上的刷机 / 救砖工具线（Linux 下的 GUI + CLI + MCP 刷写工具，含这次实验用的 fastboot 引擎）：
  <https://github.com/xiaquwan1001/kirin-tool-linux-refresh>
- 酷安帖：
  - 进度分享版：<https://www.coolapk.com/feed/75225799>
  - 2026-11-25 更新（生命周期 + 内核面逐个判死）：<https://www.coolapk.com/feed/75262475>
  - 2026-12-09 进度 4：<https://www.coolapk.com/feed/75516434>
  - 2026-12-13 进度 5（exec 面收口）：<https://www.coolapk.com/feed/75605809>
  - 2026-12-19 进度 6（C1 permissive + 假 fops 任意读）：<https://www.coolapk.com/feed/75633840>
  - 2026-12-26 2.0.0.280 非持久 root 新路线与成果：<https://www.coolapk.com/feed/75805708>
  - 2026-12-26 进度 8（稳定性收尾 round19–21：23/23 成功、clean reboot、retry-on-skip 强制验证）：<https://www.coolapk.com/feed/75817059>
  - 2026-12-29 进度 9（round22–28 稳定性/回归/诊断：100 次 92%、soak 140 分钟、20 样本 18/20、Mode B 直证）：<https://www.coolapk.com/feed/75862747>

## 4. 免责与边界

- 只在**自己持有的设备**上做，只读取证；不刷 `oeminfo`/`nvme`/`persist`/`modem_secure` 这类不可逆分区；
  每次实验后回滚到可正常开机的零售系统。
- 本文不含可用于其他设备的指纹、密钥或账号信息；偏移数值仅对本文所述镜像成立。
- **不提供成品利用代码**。这里是研究记录，不是教程；照搬到自己设备上变砖自负。
- 文本许可：CC BY 4.0（署名转发即可）。
