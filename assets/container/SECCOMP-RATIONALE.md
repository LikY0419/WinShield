# WinShield 容器档 seccomp 策略说明、误判更正与双向对比

- 对应资产：`assets/container/seccomp.json`（默认策略 `SCMP_ACT_ERRNO`，白名单共 **327** 条）
- 参照基线：Docker / Moby 官方默认 seccomp profile（`moby/profiles/main/seccomp/default.json`，x86_64 无额外 Capabilities 无条件放行集合共 **364** 条）
- 绝不使用 `seccomp=unconfined`、`--no-sandbox` 或 `CAP_SYS_ADMIN`。

## 1. 历史误判更正与受影响范围（v1.2.6–v1.2.8 坏 322 条 profile）

> **受影响版本范围：v1.2.6 / v1.2.7 / v1.2.8**（自 v1.2.6 起随包分发同一份 322 条 `seccomp.json`）。凡在 v1.2.6–v1.2.8 期间新建容器或运行过 `recreate-with-share.ps1` 的用户，升级至热修版后均需重建一次应用容器（登录卷保留）以套用 327 条 profile；v1.2.5 及更早容器缺少 `restart_syscall` 与 `copy_file_range`，同样建议重建。热修发布前勿在 v1.2.6–v1.2.8 上运行 `recreate-with-share.ps1`。

此前在 v1.2.6–v1.2.8 及初版 326 条审查中存在三处重大遗漏/误判，现全部正式更正：

1. **Bun / Claude Code CLI `futex_wait() ... EPERM` 根因是缺 `restart_syscall (219)`，不是 `futex_wait (455)` 也不是旧版 libseccomp**：
   - Bun 线程池调用的是带超时的 `futex(202, FUTEX_WAIT_PRIVATE, ...)`；
   - CLI 启动时会派生 `git` 等子进程，子进程退出产生 `SIGCHLD`（无用户处理函数）打断该线程的超时等待；
   - 内核自动改由 **`restart_syscall`（x86_64 编号 219）** 续接剩余超时；
   - 旧 322 条与宿主机 325 条混合 profile 均漏掉了 `restart_syscall`，导致内核返回 `EPERM`，表象为 `futex_wait() return code: -1 - EPERM`（同样影响 glibc `pthread_cond_timedwait`、`poll`、`nanosleep`）；
   - 此前单次探针只测立即返回的 `futex (202)` / `futex_waitv (449)` / `futex_wake (454)` / `futex_wait (455)` / `futex_requeue (456)`（其中 `futex_waitv (449)` 在 322 条时已补齐并继续保留），无法触发 `SIGSTOP`/`SIGCONT` 或 `SIGCHLD` 打断后的 `219` 续接路径。
   - **修复**：加入 `restart_syscall`（Docker 默认 profile 本身无条件放行，不扩大攻击面）。

2. **误删 `unshare` / `setns` / `chroot` 导致 Chromium / Electron 沙箱 EPERM**：
   - 旧 322 条 profile 为收紧命名空间移除了 `unshare`、`setns`、`chroot`，但未在随包 profile 下实启真实的 Claude Desktop 与 Chrome；
   - 实测在 322 条下启动 `claude-desktop` 直接报 `Failed to move to new namespace ... errno = Operation not permitted` / `Zygote process exited prematurely`；
   - **修复**：补回 `unshare`、`setns`、`chroot`（与现役宿主机可运行容器对齐），使 Chromium/Electron 保持原生用户命名空间沙箱开启，避免回退 `--no-sandbox` 或授予 `CAP_SYS_ADMIN`。

3. **缺 `copy_file_range` 导致 Node.js / Bun 文件复制直接报 `EPERM`（更正 326 条版“标准降级路径”误判）**：
   - 上一版 326 条文档曾误称 `copy_file_range` 等调用在收到 `EPERM` 时运行时具备标准降级路径。**真容器实测证实该说法对 Node.js 与 Bun 不成立**：在 326 条下，Node `fs.copyFileSync` / `fs.promises.copyFile` 以及 Bun `copyFileSync` / `cpSync` / `Bun.write(file)` 直接抛出 `EPERM`（不会自动回退到 `read/write`）；Claude Desktop（Electron/Node）与 Claude Code CLI（Bun）均依赖此类运行时。
   - **修复**：加入 `copy_file_range`（共 **327** 条；Docker 默认 profile 本身无条件放行，不扩大攻击面），并将 `os.copy_file_range` 纳入冒烟系统调用探针。

### 补回 `unshare` / `setns` / `chroot` 的隔离代价声明

- 放行 `unshare`、`setns`、`chroot` 允许容器内普通用户在非特权用户命名空间内新建隔离上下文，**内核攻击面收紧程度弱于此前 v1.2.8 文档宣称的“完全禁止命名空间创建”**。
- 在桌面容器场景下，这是**启用 Chromium/Electron 多进程沙箱的必要权衡**，安全性仍明显优于 `--no-sandbox`、`CAP_SYS_ADMIN` 或 `seccomp=unconfined`；同时高危逃逸/宿主机操控调用（`open_by_handle_at`、`name_to_handle_at`、`mount`、`ptrace`、`bpf`、`process_vm_readv/writev`、`fanotify_mark` 等）继续严格拦截。
- 后续实测中可进一步评估是否仅保留 `unshare` + `chroot` 并收窄 `setns`（本次热修先按已验证可运行的三条补齐）。

## 2. 实测运行时环境

- **Docker Desktop**：`4.103.0 (249122)` / Docker Engine `29.10.2` / containerd `v2.4.2` / runc `1.5.3` / libseccomp `2.5.4`
- **WSL2 Linux 内核**：`6.18.58.1-microsoft-standard-WSL2`

## 3. 与 Docker 默认 profile 的双向完整对比（327 vs 364）

### 3.1 WinShield 327 放行、但 Docker 默认无条件集合未放行（12 条）

| Syscall | Docker 默认状态 | WinShield 放行理由与边界 |
| --- | --- | --- |
| `unshare` | 需 `CAP_SYS_ADMIN` | Chromium/Electron 用户命名空间沙箱必需（替代 `--no-sandbox` / `CAP_SYS_ADMIN`）；已明示隔离代价 |
| `setns` | 需 `CAP_SYS_ADMIN` | 与现役容器一致，供沙箱命名空间切换使用；后续可评估单独收窄 |
| `chroot` | 需 `CAP_SYS_CHROOT` | Chromium zygote 沙箱在新 userns 内执行 `chroot` 必需 |
| `clone` | 按参数过滤 `CLONE_NEWUSER` | Chromium/Electron 多进程与用户命名空间沙箱必需 |
| `clone3` | 需 `CAP_SYS_ADMIN` | 现代 glibc / Chromium 线程与命名空间创建必需 |
| `socket` | 按参数过滤非常见协议族 | 桌面应用 IPC/Unix/IPv4 套接字必需；外网隔离由 `--internal` 内部网络与 sidecar `iptables DROP` 强制保障 |
| `socketpair` | 按参数过滤非常见协议族 | Electron/Chromium 多进程 IPC 管道必需 |
| `process_madvise` | 需 `CAP_SYS_PTRACE` | 现代 glibc/Chromium 内存回收提示；无跨容器权限 |
| `file_getattr` | 未收录（Linux 6.17+ 新调用） | 6.18 内核只读文件系统属性查询，风险低 |
| `file_setattr` | 未收录（Linux 6.17+ 新调用） | 6.18 内核文件系统属性设置，受容器内 UID 权限约束 |
| `lsm_get_self_attr` | 需 `CAP_SYS_ADMIN` | 只读查询进程自身 LSM 属性（写调用 `lsm_set_self_attr` 继续拦截） |
| `lsm_list_modules` | 需 `CAP_SYS_ADMIN` | 只读列举内核 LSM 模块列表，无修改能力 |

### 3.2 Docker 默认无条件放行、但 WinShield 327 刻意拦截（49 条）

| 分组 | 数量 | Syscalls | 拦截理由与已知代价 |
| --- | --- | --- | --- |
| 调试、跨进程内存读写与句柄/监控面 | 6 | `ptrace`, `process_vm_readv`, `process_vm_writev`, `process_mrelease`, `name_to_handle_at`, `fanotify_mark` | 收紧容器内进程注入、凭据内存窥探与文件系统监控面；已知代价：容器内无法运行 `strace` / `gdb` |
| 挂载信息、时钟调频、机密内存与低层探针 | 9 | `listmount`, `statmount`, `adjtimex`, `clock_adjtime`, `clock_adjtime64`, `memfd_secret`, `modify_ldt`, `mlock2`, `uretprobe` | 桌面应用不需要挂载表枚举、内核时钟调节或 LDT/uprobe，继续按最小权限拦截 |
| 32 位遗留 / time64 ABI（x86_64 桌面运行时不走） | 26 | `clock_getres_time64`, `clock_gettime64`, `clock_nanosleep_time64`, `futex_time64`, `io_pgetevents`, `io_pgetevents_time64`, `ipc`, `mq_timedreceive_time64`, `mq_timedsend_time64`, `ppoll_time64`, `pselect6_time64`, `recv`, `recvmmsg_time64`, `rt_sigtimedwait_time64`, `sched_rr_get_interval_time64`, `semtimedop_time64`, `send`, `sigprocmask`, `sigreturn`, `socketcall`, `timer_gettime64`, `timer_settime64`, `timerfd_gettime64`, `timerfd_settime64`, `utimensat_time64`, `waitpid` | 容器仅运行 `linux/amd64` 64 位二进制，不依赖 32 位 time64/legacy ABI |
| 可选现代性能/扩展调用（暂不放行，待实测按需补齐） | 8 | `rseq`, `membarrier`, `preadv2`, `pwritev2`, `pkey_alloc`, `pkey_free`, `pkey_mprotect`, `pidfd_send_signal` | 目前实测未见阻断；不再假设所有运行时遇到 `EPERM` 都会自动降级，若未来实体机或新版运行时依赖则评审追加（`copy_file_range` 已因 Node/Bun 实测报 `EPERM` 而补回放行） |

### 3.3 明确持续拦截的高危调用（双方均拦截或 WinShield 明确阻断）

`open_by_handle_at`、`mount`、`mount_setattr`、`open_tree_attr`、`bpf`、`quotactl_fd`、`fanotify_init`、`setdomainname`、`sethostname`、`syslog`、`vhangup`、`pidfd_getfd`、`lsm_set_self_attr` 等全部保持 `SCMP_ACT_ERRNO` 默认阻断。
