# 证据索引（route C / GhostLock 相关）

原始证据（pstore 转储、反汇编、运行日志、二进制）留在私有工作仓库，这里只留**每份证据的结论**，
便于别人对照自己的镜像复核。设备 SN 已打码为 `<SN>`；所有数值只对本文所述镜像成立。

约定：每条 = 「目录 → 一句话结论」。目录名里的日期即实验日期。

## A. 起点与可行性

| 证据目录 | 一句话结论 |
|---|---|
| `2026-11-12-route-c-attack` | 首次真机攻击：native exit code=1（失败），但**路线本身被真机验证**——profile 能被载入并跑到终点前的步骤 |
| `2026-11-14-route-c-anchor` | 四步判定里最关键的一步：**写原语已证**（`perf_event_paranoid` -1→0 落盘，回读与 pstore 双证） |
| `2026-11-14-route-c-secimage` | cred 指针写**确实落地**（pstore `PID:0`），真实阻塞是 `init_cred.security(+0x78)=NULL` ⇒ 第一个 LSM hook oops |
| `2026-11-15-route-c-waiter-order` | 离线修正：厂商在 `rt_mutex_waiter+0x40` 增加 `qos`/`flag`，上游 11 字 strip 的 `prio/deadline/ww_ctx` 布局对本镜像不成立 |

## B. 读原语与 uid 0

| 证据目录 | 一句话结论 |
|---|---|
| `2026-11-15-route-c-simple-root` | **任意读原语成立**（`random/uuid` ctl_table）+ 就地改自身 cred ⇒ `uid 0` 且保留 `u:r:shell:s0` |
| `2026-11-14-route-c-endpoint5` | 终点第 5 步（pointer 写）的树故障实验：用未映射 VA 反推「被走的 waiter 是不是本次 stamp」 |
| `2026-11-14-route-c-ptrprobe` | 落点探针失败 + 方向纠正（写「自报 landed」不代表落在 target） |
| `2026-11-14-route-c-park` | park 已到，但证据通道全被 SELinux 拒；7 次真机 run（含 3 次 panic 自动重启，设备未 brick） |
| `2026-11-14-route-c-capability` | park 后唯一可用的 exfil 通道 = `prctl(PR_SET_NAME)` + `/proc/<pid>/status` 的 `Name:`（15 字节/槽） |
| `2026-11-14-route-c-dump` | 分区转储通了：父进程 `pread` → 64 KB 共享窗 → fork 的 shell 子进程落盘 |
| `2026-11-14-route-c-survey` | root 窗口内 11 个分区内容普查（纯只读，69 MB 原始镜像留私有仓） |

## C. 能力面（caps / securebits / 窗口）

| 证据目录 | 一句话结论 |
|---|---|
| `2026-11-15-route-c-root-shell` | 能执行命令的 `uid 0` shell（exec 顶替 pid=0 任务）；`CapEff=0` 的能力边界 |
| `2026-11-15-route-c-root-worker` | 升级成**常驻 root worker**（0666 文件下发命令），`run` 端到端 ≈ 2 s，不再需要每次 spray |
| `2026-11-15-route-c-window` | 订正：「≈14 s 软复位」不是厂商计时器，而是 pid==0 任务 `do_exit` 触发 `Attempted to kill the idle task` ⇒ **不返回即可延窗**（实测 ≥11 min） |
| `2026-11-15-route-c-caps-attempt` | 负结果：带值写自报 landed，但 `CapEff` 仍 0（后被证为**误判**） |
| `2026-11-15-route-c-caps-ok` | 用落点探针纠正上一次误判，caps 真正写进 `cred`；发现 `execve` 会丢 effective caps |
| `2026-11-15-route-c-caps-exec` | `execve` 攻关：HKIP 判据 + 内核 cap 语义 + `init_cred` 指针写「落地即死」现场 |
| `2026-11-16-caps-exec-securebits` | **真因是 `cred->securebits=47`（`SECURE_NOROOT`）** ⇒ `handle_privileged_root()` 直接 return；这才是 exec 后 caps 全 0 的原因 |
| `2026-11-17-pending-verify` | 能力面 10 项上机（8 闭环）：跨 uid `kill`/ptrace/`/proc/pid/mem` 全拒、caps 只低 12 位可控、HKIP 判在 cred 变更、`am/pm/dumpsys` 与 shell 等价 |

## D. MAC 面判死（7 条候选）

| 证据目录 | 一句话结论 |
|---|---|
| `2026-11-14-route-c-misc` | `misc` 机制定案：AOSP BCB，token 词表**无 unlock** ⇒「写 misc 能解锁」作废（纯离线，28 条判据自检） |
| `2026-11-16-selinux-swap-blocked` | `cred->security` 换域**结构性不可行**：带值写要求被写指针是 walk-safe rb 节点（前 16 B 为 0），而任何真实 `task_security_struct` 前 8 B 是 `{osid,sid}` |
| `2026-11-16-hkip-whitelist` | HKIP 白名单位图 = `critdata`，**我们的内核写被静默丢弃**；且 HKIP 判定点不止一处 |
| `2026-11-16-selinux-zero-discriminator` | `selinux_state` 判别：门槛不在 `initialized`，写也不是被丢弃（推翻了 11-14 的 HKIP 归因） |
| `2026-11-16-static-mac-fastpath` | 静态复核：permit-all 快速分支确实存在 ⇒「MAC 面全判死」需修正，新候选 = `*(state+8)` 的 pointee |
| `2026-11-17-static-state8-pointee` | 静态定查：`*(state+8)` 是华为 prmem 池的 8 B 分配（`selinux_protection_init`），读者仅 2 处 `ldarb`，其余 7 字节无消费者 ⇒ leaf-zero 整字无 collateral |
| `2026-11-17-state8-pointee-write` | 第 7 条候选上机 ⇒ **整机 spin**，理论可行但实测判死（至此 7/7 全死） |

## D2. 生命周期与「更强原语」排查（2026-11-25）

| 证据目录 | 一句话结论 |
|---|---|
| `2026-11-25-detached-root` | root worker 42 s 到 `uid=0`；`adb kill-server` 后存活 35 s+；**物理拔 USB ⇒ worker 被杀 → panic 自动重启**（`bootreason=abnormal`）⇒ root 期间必须保持 USB |
| `2026-11-25-bpf-surface` | 内核「更强写原语」逐个上机排除：**BPF**（`bpf()`/`BPF_PROG_LOAD` 均 EACCES，verifier 未进入）、**Mali kbase**（`/dev/mali0` 0666 可 open，但 `VERSION_CHECK`/`SET_FLAGS` 全 EPERM）、keyring（`add_key` EACCES）、节点可达性 22 项、`/proc/slabinfo` 可读 |

## E. 相邻事实（解锁侧，供对照）

| 证据目录 | 一句话结论 |
|---|---|
| `2026-11-11T1030-fastboot-vendor-stage` | 厂商「Unlock Fastboot」= **假解锁**：搬运链路全通（`12d1:3609`→`18d1:d00d`、`product=kirin990`），但 `oem unlock` 恒回 `already fastboot unlocked`，重启后 `flash.locked=1` |

## F. 窗口 PoC 与取证完整性（2026-11-27 ~ 12-03）

| 证据目录 | 一句话结论 |
|---|---|
| `2026-11-29-alias-bootA2` | **干净退出成立**：读原语的附带写污染 `file+0xd8`（`eventpoll_release_file`），A2 消毒后 1 boot 实测 pstore 无 oops、设备不重启、uptime 连续 |
| `2026-11-30-cleanA2` | 换域后版本的 clean-A2 4/4 样本走到 `_exit(0)`；同时给出 `O_RDWR` 允许集（`boot`/`misc`/`userdata`/`vbmeta`/`sda`/`sdd41`）与 `super`/`oeminfo` = 13 的按标签拒绝 |
| `2026-11-30-e49-ueventd-domain` | 可用域二选一：`ueventd`(546) 能读设备标识 sysfs（model/vendor/rev/unique_number），但块设备 `open=13`；`init`(73) 反过来 |
| `2026-12-01-userns-probe` | `userns` 可建且 ns 内 `CapEff` 满，但 `cap_userns:sys_admin` 与 `netlink_netfilter_socket` 被 AVC 拒 ⇒ 三条 userns LPE 仍不可用 |
| `2026-12-01T0957-window-b2b` | 短接 → BD 工厂 BL 的终局：`oem unlock-state` 文案确实变了，但 `oem lock-state info` = `FB LockState: LOCKED` ⇒ 拦人的是 FB 锁位（item `0x82` 内嵌公钥 RSA），不是 FRP 数据 ⇒ 持久解锁软件侧关闭 |
| `2026-12-02-teeos-dump` | `teeos` 8,323,072 B 全量只读 dump，与出货镜像去 4 KiB 打包头后逐字节一致（sha256 同）⇒ **原机 TEE 未被改写**，判据 10/10 |
| `2026-12-02-r4-pageidentity` | 页身份成立（`ELS_FOPS=1` 回读 `kConfigfsReadFile/WriteFile+slide`）；附带写实测落 `0x11a8`，订正旧文档的 `0xf88` |
| `2026-12-03-batch-dump` | `ELS_DUMP_LIST` 一窗口取回 7 个缺件分区（13,385,728 B），判据 8/8；`frp` 全零、裸盘 GPT 74 条无 `xloader`/`rescue_*` |

## G. 进程面与 exec 面（2026-12-09 ~ 12-13）

| 证据目录 | 一句话结论 |
|---|---|
| `2026-12-09-p7prime` | **P7′ 成立**：init 域合法 `setresuid(0)` ⇒ `uid 2000→0`、`CapEff` 保持全 41 位；机制 `securebits=47` 跳过 `cap_emulate_setxuid` |
| `2026-12-09-p8land` | **P8 假 fops 落点成立**：写 `ptmx_cdev+0x48` 后 ioctl 干净落 `ENOTTY`；r1（表内容垃圾 ⇒ `try_module_get` 崩）如实留档、不计 pass |
| `2026-12-09-p7fork` | fork 在 `copy_mnt_ns+0x2c` 撞运行期陷阱、整机复位；同签名在 `uid=2000` 历史轮次已见 ⇒ 不是 uid0 特有 |
| `2026-12-09-p7exec-round3` | init 域「可写标签 ∩ 可执行标签 = ∅」+ 无 `execute_no_trans` ⇒ 自备 ELF / memfd / `/system/bin/sh` 结构性不可 exec（D-46） |
| `2026-12-10-rebuild-glk` | 上机二进制**可复现**：`rebuild-glk.sh` 产出 md5 `e2204730…` 与 12-03 上机件逐字节一致；`knob-coverage.py` 查出 12-09 exec 轴 5–13 个旋钮不在 patch 里 |
| `2026-12-13-binary-salvage` | 从 `/data/local/tmp` 只读 pull 回 7 个二进制（md5 与历史记录逐个对上），`ghostlock-batch` 与重建版相同 ⇒ 重建链独立验证 |
| `2026-12-13-execprobe` | exec 面定论：`init→sh` = 13（策略内）、**`init→toolbox` = 13 但策略三腿全 allow**（否决在策略之外）、换域前 exec 成功但新 sh 碰 vvar 即 panic（`vvar_fault+0x30`）；E41Q3 位图与仓内 `policy.bin` 逐个对上 |

## G2. 4.2 线后段：permissive / 假 fops 任意读 / 降级线关闭（2026-12-14 ~ 12-19）

| 证据目录 | 一句话结论 |
|---|---|
| `2026-12-14-p8cfi` | P8 假表 `.unlocked_ioctl` 槽：5 boot 未达成判据（ENOTTY 未生效），根因收敛到页身份；r4 自伤 panic 如实留档 |
| `2026-12-15-p8pageid` | 页身份 oracle：可信轮读到 `init_task.comm="swapper/"`，但 `payload_base` 所指页三点探测全 0 ⇒ `PAGE-NOT-OURS`；附带写不能指 text（r3 panic） |
| `2026-12-16-fopsalias` | **`ALIAS-READ-OK`**：假 fops 放进 physmap alias 页（页身份构造保证），KCFI 接受；r5 经 `ASHMEM_SET_NAME` 覆写 `configfs_buffer->page` 后 `pread` 读出 `init_task.comm="swapper/0"` ⇒ 单 boot 进程内任意内核读 |
| `2026-12-16-permissive` | **C1 `PERMISSIVE-OK`**：写 `selinux_state+8` 指向只读保护池页 +1 使 `security_compute_av` 返回 `allowed=~0`；写前 policy open=13 → 写后 fd=5 errno=0，随后还原；两轮 35 boot / 7 hit |
| `2026-12-16-emui11-flash` | 降级线：EMUI 11.0.0.168 经临时 loader fastboot 全量刷入 50/50、首启成功，但系统内 USB/adb 仍零枚举 |
| `2026-12-16-emui11-180-nousb` | 升到 11.0.0.180 仍无任何 `12d1:*`/`18d1:*` 枚举 ⇒ 按用户口径降级解锁 BL 路线阶段性放弃（非机制判死） |
| `2026-12-16-harmony2-usb-restore` | 升到 HarmonyOS 2.0.0.166 后立刻恢复 `12d1:108a` 与 adb；降级线排期关闭（F-08） |
| `2026-12-18-harmony2-feasibility` | HarmonyOS 2.0 只读可行性：2.0.0.166 / 4.14.116 / `FUTEX_PI=y` / CFI_CLANG / HKIP 项 / `SELINUX_DEVELOP` 未编 / perf_event_paranoid=3 / kallsyms 拒绝 |
| `2026-12-19-permprobe-v2` | perm-probe-v2 上机 16 boot / 0 hit（adb-lost 10、exited 6，pstore 无 panic 签名），未到 permissive 门口；随后停 4.2 上机 |
| `2026-12-20-harmony2-direct` | 2.0.0.166 系统内零写只读直证：config/policy props；`STATIC_USERMODEHELPER` 未编、HKIP 项、policyvers 29.0 |

## H. 2.0 线：HarmonyOS 2.0.0.280 非持久 root（2026-12-25 ~ 12-31）

| 证据目录 | 一句话结论 |
|---|---|
| `2026-12-25-280-direct` | 2.0.0.280 只读直证：4.14.116（2022-09-29）、Android 10/SDK29、`flash.locked=1`/green/enforcing、关键 config 与 policyvers=29.0 |
| `2026-12-25-root-280` | **2.0.0.280 实机非持久 root 首次成功**：移植 HLK-AL00 GhostLock 4.14 全链，`FINAL uid=0 gid=0 ctx='u:r:shell:s0'`，单 boot 无 panic，`locked=1` 不变；broker 邮箱执行 `id` |
| `2026-12-25-capability` | 能力面扩展：`/proc/1/mem` 只读 pread、`boot` 分区只读 pread（未写）、设备节点只读、`/data` 可创建、`unshare(CLONE_NEWNS)+mount tmpfs`、`setxattr(selinux)`、selinuxfs 只读、CAP_SYSLOG dmesg、keyring `add_key` |
| `2026-12-25-capability2` | 定位 final `/data/local/tmp` EACCES(13) 根因 = AVC 旧缓存节点（permissive_map 仅 cache miss 重算）；`cache_threshold` 512→0→churn 可恢复（后续改用安全 churn，不用 0）；selinuxfs 只读枚举 |
| `2026-12-25-capability3` | 安全 churn（512→64→多类 miss→512）两次独立 boot 修复 EACCES；pstore 直证异常重启根因 `Attempted to kill the idle task!`（fake pid=0 被信号）；**fork/exec 成功**：子进程 exec sh 得 `context=u:r:kernel:s0` |
| `2026-12-25-capability4` | 安全 churn 集成 final 首步通过；fork 子进程 `_exit(42)`/`exec exit 7` 正常 wait 回收；`setcon(adbd)` 后 exec sh 得 `u:r:shell:s0`；直证 pid=0 线程被系统 kill 会 idle-task panic |
| `2026-12-25-stability5` | pstore call trace 取到 panic 在 `do_exit ← do_group_exit ← get_signal`；信号硬化后 root-active 存活 10m33s（kill TERM/HUP/INT/QUIT/USR2 均存活）；修正 KernelSnitch 假拒绝；fscrypt keyring 本轮 2/2 ENOKEY（下轮修复） |
| `2026-12-25-round6` | keyring `/data` ENOKEY 根因同样为旧 AVC 节点；keyprep 前先 churn 修复（两 boot 复现）；`GHOST_RESTORE_PID=1` 写 pid/tgid 非 0 后立即 `adb reboot` 得 `bootreason=reboot` 干净重启；marker socket=-1 仍确定性失败 |
| `2026-12-25-round7` | 候选 A（ION/v4 marker）仍未定位 marker=-1；restorepid 后延迟重启 ⇒ T 死亡释放 payload 页、permissive_map 悬空 ⇒ `security_compute_av` Oops（故必须立即 reboot）；日志仪表与 brute 静默退出检测 |
| `2026-12-25-round8` | **干净退出闭环成立**：`GHOST_CLEAR_MAP=after` 先清 `policydb.permissive_map.highbit` 再 restorepid，`adb reboot` 得 `bootreason=reboot`、pstore 无 panic；修锁重用/nic 早退两坑；stamp-loss 复现 |
| `2026-12-25-round9` | AF_UNIX 3776B DGRAM 数据落 `dma-kmalloc-8k`（slabprobe 直证）；修 marker 扫描缓冲 `b[0x548]`→`b[SPRAY_LEN]`；KS 门限 5→3；盖章线程 CPU7；9 次尝试 3 成功 / 3 stamp-loss panic / 3 KS 拒绝（第二版 4 次 2 成功） |
| `2026-12-26-round10..18` | handoff 延迟仪表 + T 钉 CPU2（handoff ms→µs）；慢 trigger 延迟守卫 0 panic；USB 预切换 `rndis,adb` 规避 adbd 重启杀进程；单次 marker + 2 reader 修竞争后 `capture hit=0` 消失；round14 换锁重试否决（12/20 panic，`x3=S+0x600`）；存活 895 s |
| `2026-12-26-round19` | **慢 trigger 根因 = S 页未回收**（整页 diff：慢/落空 `diffs=0`，成功 `diffs=18`）；`GHOST_DRAIN3=1100`+`ION64=800` 排空 Unmovable 空闲链表；CPU2 下 16/18 成功（88.9%），成功链 `enter->ret` 15–44µs |
| `2026-12-26-round20` | **23/23 success、0 panic、0 LOCK_BAD、0 adb-offline**；`GHOST_CLEAN_REBOOT=1` 4/4 自动 clean reboot（`bootreason=reboot`、pstore 完整 clean shutdown、crash 0 命中、无 restorepid/exit_group）；capture 锁页首化 `MSG_PEEK` 1432B→24B，hit=1 23/23；round19 基线二进制未覆盖 |
| `2026-12-26-round21` | 受控强制 skip 注入 `GHOST_FORCE_SKIP_AT=N` 验证 retry-on-skip：marker 正例 retry 成功、W1 helper `pw_stamp_trig` 正例 retry 成功、`GHOST_TRIG_RETRY=0` 负例安全失败（`root_phases=11`），三例 3/3 PASS、0 panic |
| `2026-12-27-round22-*` | 故障注入套件 S1–S8 **8/8 PASS、0 panic**（marker/capture miss、LOCK_BAD、KS fail low/model/timeout）；S9（clear-map 失败 + holding + host reboot）预期 idle-task panic 自愈；stress100 冒烟 5/5；soak 30 min PASS；只读 cgroup 探测 PASS |
| `2026-12-27-round23-T2-1` | 零写 `/sys/fs/selinux/access` oracle P1–P23 全部可解析，allowed 与离线表逐字一致 |
| `2026-12-27-round23-T2-2` | ION 载体标定：载体 HIT（`alloc64=1`、`slot0==S`），但 walk `WALK_UNKNOWN`（未产生 owner 写入）⇒ 面向方案 B 的负结果 |
| `2026-12-27-round23-T3-4` | root broker 可写 `/dev/cpuset/top-app/cgroup.procs` 迁移进程并生效（`/` → `/top-app`），0 panic |
| `2026-12-27-round23-T4-5` | USB 对抗 soak：扰动杀 adbd-cgroup ghost ⇒ idle-task panic 自愈（bootreason=abnormal，不变量 PASS） |
| `2026-12-27-round23-T4-2` | stress100 全量 100 次：真正 success **92/100（92.0%）**（fail-rootphases 5、fail-no-broker 1、panic 2）；2 例 panic 同为 `cred.c:618 BUG_ON(task->cred != old)`（keyprep `keyctl JOIN_SESSION_KEYRING` 命中，自愈重启） |
| `2026-12-27-round24-D` | 生命周期 D 方案 4/4 PASS：默认 1 s clean reboot、clear 失败回落 `sys_reboot`、holding+host reboot 预期 panic 自愈、idle 5 s 自愈；均不变量 PASS |
| `2026-12-27-round24-T3-4` | cgroup 迁移抗 adbd 重启 V-a/b/c 全 PASS：ghost 迁 `/acct/uid_0/cgroup.procs` 后 USB 切 adbd、ghost 存活、broker 通、120 s 稳定、0 panic |
| `2026-12-27-round24-A` | 方案 A″ Step0+1 PASS：socket 载体 48 B `maps=~0`，P1–P23 allowed/flags mismatch 全 0（覆盖 777..1160），clean reboot 后 P1 flags=0 |
| `2026-12-27-round24-ION` | 方案 B 前置 B1 负结果：`merged alloc64=1` 与 `payload_scan ok` 成功，但 marker 写回无命中（trigger SLOW 安全中止）⇒ Go/No-Go = **No-Go**（H1 未证实） |
| `2026-12-27-round24-W1` | `cred_oracle` + keyprep 修复 S1/S2 全 PASS：正向 `CRED_ORACLE ok`+`FINAL uid=0 gid=0`；强制 real_cred miss ⇒ `RT_CRED_FAIL` holding、无 keyprep/keyctl、无 cred618 |
| `2026-12-28-round25-stress` | 新二进制基线 30 样本 **29/30（96.7%）**、0 panic（唯一失败 `capture hit=0`）；cgroup 迁移 10 样本 **10/10**；`write_miss=0`、`cred_oracle_fail=0` |
| `2026-12-28-round25-soak` | soak s1/s2（各 10 min + USB 对抗）**2/2 PASS**：心跳 9/9 ok、`offline_events=0`、`session_lost=0`、`migrate result=ok`、clean reboot |
| `2026-12-28-round25-fopsstage0` | Route D Stage 0 只读 gate **FAIL（D1）**：dmesg 1 MB 环满仍无 layout 行（D2 `/proc/iomem`、D3 pagemap 均 PASS）⇒ Stage 1 按 fail-closed 未执行 |
| `2026-12-28-round26-clean-soak-s1`、`s2-attempt2`、`2026-12-29-round26-clean-soak-s3-60m-attempt2` | clean soak **30+30+60 min** 三场全 PASS：0 离线/0 扰动/0 panic、boot_id 不变、`migrate_cgroup=ok`、clean reboot；S3 60 min 心跳 59/59 |
| `2026-12-29-round26-clean-baseline-10` | 新二进制 clean 基线 10 样本 **9/10（90.0%）**、0 panic，唯一失败仍为 `capture hit=0`（code 13 `RT_FAIL capture`）；`write_miss=0`、`cred_oracle_fail=0` |
| `2026-12-29-round26-m3-timer-ab-r2` | timer A/B 因果链直证：A 型（pre-root）`svc usb setFunctions rndis,adb` → adbd 重启 → ghost 消失、0 panic；B 型（root 后）⇒ idle-task panic 自愈（bootreason=abnormal） |
| `2026-12-28-round26-stage0-d1` | Stage 0 提前到 boot 后 ~28 s launch 仍 FAIL（dmesg 环已满、`layout=0`）；Route D 未复活 |
| `2026-12-28-round26-ion-b1`、`2026-12-29-round26-ion-b1-attempt2` | ION B1 两次均 SLOW（`enter->ret` 120/145 ms 远超 4 ms 门限）⇒ 未到 marker 写回，**H1 未证实**、未进方案 B |
| `2026-12-29-round26-ionfull-clean1` | ionfull 一次未进入 walk（泄漏页 S 位于 order-4 上半，前置对齐闸门放弃 EXIT=9）⇒ 未判定，不再服务可行路线 |
| `2026-12-29-round26-s9-closure` | S9（clear-map 失败 + holding + host reboot）闭环：设备侧 `ghost_out` 补齐，host reboot → idle-task panic 自愈，不变量 PASS |
| `2026-12-29-round26-t42-clean20` | r22 旧版二进制（无 `cred_oracle` 闸门）20 样本抽检：success 17/20、fail-rootphases 2、panic-cred618 1；旧版样本不与 r25/r24w 新样本混算 |
| `2026-12-29-round26-r19-clean4` | round19 抽检 6 样本：4/4 success（`dev=1 diffs=18`、trigger 23–36 µs），2 例真 baseline 失败复现旧根因（leak REJECT / 慢 abort `diffs=0`） |
| `2026-12-29-round26-r14-control4` | timer inactive 下 r14 对照 4 样本：1 success + 3 慢 trigger 安全 abort、0 panic ⇒ 历史 timeout 归因 timer 杀进程 |
| `2026-12-29-round26-r16-noop` | same-config no-op 对照：预切 `rndis,adb` 后重复 `svc usb setFunctions rndis,adb` 2 次，adbd pid 不变、ghost 存活、broker `T uid=0`、0 panic |
| `2026-12-29-round27-m2-1`~`m2-3` | M2 自迁移 cgroup PASS（2/2 有效样本）：`CRED_ORACLE ok` → churn → `[rt] migrate_cgroup verify=ok` 早于 `FINAL`，host 读 `3:cpuacct:/uid_0`，broker 通、clean reboot |
| `2026-12-29-round27-capture-fix-skip2`、`-clean10` | Fix-1（nice 状态机）修 Mode A：注入 `GHOST_FORCE_SKIP_AT=2` retry 后 `capture hit=1`；clean **10/10 success**、`hit=1` 10/10、0 panic、无 `retry capture` |
| `2026-12-29-round27-d1b` | D1b 只读探针 FAIL（`old_us≈25.4 s`、`layout=0`、`NO_K`）⇒ 时机路线封存，Route D 不排期 |
| `2026-12-29-round28-m2-fix1`、`-r2` | M2+Fix-1 合跑两批合计有效成功 **5/5**（1+4）：`migrate_cgroup verify=ok` 早于 `FINAL`、broker `T uid=0`、cleanexit `bootreason=reboot`、0 panic |
| `2026-12-29-round28-clean-diag`、`-r2` | r28 clean 诊断批合并 **20 样本 = 18/20 success（90.0%）**，2 例已知 `+0x140` stamp-loss panic 自愈；进入 capture 的 19 样本 `hit=1` 18/19，`capture-miss` none 18 / **reader-miss 1（Mode B 直证：`polls=32,10 cpu_us=155,0`，reader 被抢占）** / no-walk 0；`[cap] polls` 38 读数 min 10 / median 95.5 / max 223 |
| `2026-12-29-round28-offline`、`2026-12-29-round28-p2-fix` | 离线：r28 加 capture 诊断行 + `g_phased` 死线程门控 + acquire/release（评审 PASS-with-notes）；P2 F1/F2 诊断精度修复构建 r28b（评审 PASS-with-notes，**尚未上机**） |
| `2026-12-29-round29-r28b-confirm` | r28b 上机确认 2/2 success、0 panic；`hit=1`/`capture-miss none` 2/2、`polls/cpu_us` 无 0 |
| `2026-12-30-round30-r28b-m2` | r28b + M2 自迁移 clean 基线 **20 样本 = 18/20（90.0%）**；M2 `verify=ok` 18/18 早于 FINAL；`hit=1` 19/19；1 例 `+0x140` rtmutex 自愈 panic、1 例慢 trigger code31 安全失败 |
| `2026-12-30-round30-clean-soak-60m` | 60 min clean soak 完整通过：心跳 59/59、0 离线、pstore clean、`boot_id` 不变；screen×2/USB×1 扰动下 adbd 重启后 ghost 存活 |
| `2026-12-30-round31-offline`、`2026-12-30-round31-abort-reboot` | safe-abort→clean reboot（`r31`）：离线评审 PASS-with-notes；注入 boot PASS（code31 → clean reboot `bootreason=reboot`、pstore clean；code13 → `-EPERM` fail-closed holding） |
| `2026-12-30-round32-r31-clean` | `r31` clean 回归 **20 样本 = 17/20（85.0%）**；3 例均为已知类（rtmutex 1、Mode B code13 1、慢 trigger code11 1）；`hit=1` 17/18、`bad-G` 0、M2 `verify=ok` 17/17 |
| 离线调研（round20/21 前后） | A″ 全 type：280 共 2775 type、单 ebitmap_node 上限 384 位，全 type 需 8 节点且现有写原语/页空间不支持 ⇒ 降级；A′ 假 fops 任意读：结构+CFI 成立但载体页 slide 时序未解（ION alias 0/300+）；CVE-2022-42703 离线标定 No-Go（x86 stack attack 不可迁 arm64）；CVE 扫描无更稳替代 ⇒ GhostLock 仍基线 |
| `2026-12-31-round33-hlk-lane4` | 单 boot：lane4 只读 25/25（含 `/proc/iomem` 6 段，broker 短读截断高区）、G4 oracle 18/18 PASS；HLK 服务栈 Phase 2.5–6 PASS（`glsrv uid/gid=0`、`gl-su -c id -u=0`、未授权拒绝 rc=126）；App 安装+`gl_allow` uid=10216（人工界面/终端复核未做）；亮灭屏 PASS；USB 扰动两次 idle-task panic 自愈（后由 round34 归因为 wrapper 缺陷） |
| `2026-12-31-round34-usb-isolation` | USB 扰动归因：`setsid nohup sh -c "..."` wrapper 使 ghost 非会话首进程，adbd 重启时被进程组 SIGKILL 连带杀 pid=0 的 T ⇒ idle-task panic；wrapper 4/4 panic vs 直启 `setsid` 4/4 场景（r31-alone、r28b-hlk、r31-hlk、r31-hlk-app）USB 扰动 PASS；round33 USB 结论更正 |
| `2026-12-31-round35-jitbreak-p1` | JITBreak P1 首步无害验证 PASS（adb shell 域）：`Seccomp=0`、`/dev/mali0` VERSION_CHECK magic `0x80`→11.16 rc=0、SET_FLAGS(0) rc=0、OpenCL 加载、`libGLES_mali.so` GOT 页 `mprotect(RW)` 可写并恢复；无内核写/无 panic、`boot_id`/pstore 不变 |
| `2026-12-31-round36-ram-calib` | G2-6 RAM 校准完成：r31 broker 分块 `hex /proc/iomem` 重组 6516 B/167 行，8 段 System RAM（含 64 位高区）、MemTotal 7606416 kB；采集前后 clean/pstore clean |
| `2026-12-31-round36-jitbreak-root` | JITBreak P1 全链尝试（7 attempts，未收口）：JIT race/PTE-page 回收/任意物理 R/W/扫描 cred 置零 `getuid()==0` 直证；attempt4 找到本进程 task/cred 并打印 `*** ROOT: getuid=0 ... ***`，受 HKIP `UID root escalation!` 与 PTE 窗口重映射问题退出；attempt6 race 早失败；批末设备干净 |
| `2026-12-31-round37-jitbreak-p1` | JITBreak P1 后续（未收口）：cred 识别改只读（不写 uid=0/哨兵，避免 HKIP；shield-free 路线未到达）；证伪 CPU self-map，回归 GPU fill+mprotect+churn_big 窗口并 GPU 清窗（pstore 干净无 Bad page map）；JIT race 早失败同 boot 重试/档位/commit 绑 CPU1；最终 attempt18 `pidcand=25`/`comm=0`/`pairok=1/uidok=0`，task/cred 定位未命中，未进入 verify_root |
