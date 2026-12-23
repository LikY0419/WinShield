# WinShield 容器档 seccomp 收紧说明与 R5 futex 验证记录

## 1. 实测运行时环境（一次性无网不登录容器 `docker run --rm --network none python:3.12-slim`）

- **Docker Desktop**：`4.103.0 (249122)`
- **Docker Engine**：`29.10.2`（API `1.57`，Linux/amd64）
- **containerd**：`v2.4.2`
- **runc**：`1.5.3`（`v1.5.3-0-g46365c62`）
- **libseccomp**：`2.5.4`（`io.github.seccomp.libseccomp.version`）
- **WSL2 Linux 内核**：`6.18.58.1-microsoft-standard-WSL2`

> 本次验证仅在一次性无网不登录容器执行，未改动宿主机任何现有主号容器。

## 2. R5 `futex_wait` 崩溃假设三组对比实测

| Syscall (x86_64) | A: Docker 默认 seccomp | B: 旧版自定义 `seccomp.json` | C: 收紧后 `assets/container/seccomp.json` |
| --- | --- | --- | --- |
| `futex (202)` | `EFAULT (14)`（放行） | `EFAULT (14)`（放行） | `EFAULT (14)`（放行） |
| `futex_waitv (449)` | `EINVAL (22)`（放行） | **`EPERM (1)`（被拦截）** | **`EINVAL (22)`（已放行）** |
| `futex_wait (454)` | `EINVAL (22)`（放行） | `EINVAL (22)`（放行） | `EINVAL (22)`（放行） |
| `futex_wake (455)` | `EINVAL (22)`（放行） | `EINVAL (22)`（放行） | `EINVAL (22)`（放行） |
| `futex_requeue (456)` | `EINVAL (22)`（放行） | `EINVAL (22)`（放行） | `EINVAL (22)`（放行） |
| `unshare (272)` | `EPERM (1)`（拦截） | **`0`（成功，过宽）** | **`EPERM (1)`（已拦截）** |
| `setns (308)` | `EPERM (1)`（拦截） | **`EINVAL (22)`（过宽）** | **`EPERM (1)`（已拦截）** |
| `chroot (161)` | `EFAULT (14)` | `EFAULT (14)` | **`EPERM (1)`（已拦截）** |
| `open_by_handle_at (304)` | `EPERM (1)`（拦截） | **`EFAULT (14)`（过宽）** | **`EPERM (1)`（已拦截）** |

**结论**：
1. 在当前内核 `6.18.58` + `runc 1.5.3` + `libseccomp 2.5.4` 下，`futex_wait (454)` / `futex_wake (455)` / `futex_requeue (456)` 均已放行，但旧版自定义 `seccomp.json` **漏掉了 `futex_waitv (449)`** 导致返回 `EPERM`；
2. 旧版自定义 `seccomp.json` 无条件放行了 `unshare`、`setns`、`chroot`、`open_by_handle_at` 等高危系统调用，显著宽于 Docker 默认配置；
3. 收紧后的 `assets/container/seccomp.json` 仍以 `SCMP_ACT_ERRNO` 为默认拒绝策略（绝不使用 `seccomp=unconfined`），移除了 18 条高危调用并补上 `futex_waitv`。

## 3. R4 收紧变更与逐条理由

### 已移除的 18 条高危系统调用（默认 `SCMP_ACT_ERRNO` 拦截）
- 命名空间与容器逃逸面：`unshare`、`setns`、`chroot`、`open_by_handle_at`、`name_to_handle_at`、`pidfd_getfd`
- 挂载与文件系统管理：`mount_setattr`、`listmount`、`statmount`、`open_tree_attr`、`quotactl_fd`
- 宿主机/系统级全局状态与监控：`fanotify_init`、`fanotify_mark`、`setdomainname`、`sethostname`、`syslog`、`vhangup`、`lsm_set_self_attr`

### 新增与保留的关键必需调用理由
- **`futex_waitv`（新增）**：Linux 5.16+ 多 futex 同步等待，Docker 默认配置已放行，现代运行时/线程库必需。
- **`futex` / `futex_wait` / `futex_wake` / `futex_requeue`**：用户态锁与线程同步必需。
- **`clone` / `clone3` / `fork` / `vfork` / `execve`**：Electron/Chromium 多进程渲染器与子进程创建必需（同时已移除 `unshare`/`setns`/`chroot` 限制命名空间逃逸）。
- **`memfd_create` / `shmget` / `shmat` / `shmctl` / `shmdt`**：WSLg X11 与 Chromium 共享内存渲染必需。
- **`seccomp` / `landlock_*`**：允许应用内部进一步自降权沙箱。
