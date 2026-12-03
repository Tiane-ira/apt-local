# `apt-local` 无 Root 用户态 DEB 包管理器 — 技术架构与方案设计

## 1. 问题定义与核心技术挑战

在无 `root` 权限的 Linux 环境下实现可安装、运行与管理 `.deb` 软件包的包管理器，本质上需要解决 Debian/Ubuntu 包生态对**系统全局特权**与**固定根路径**的强假设：

| 挑战维度 | 传统 `apt`/`dpkg` 的强假设 | 无 Root 用户态下的实际矛盾 |
| :--- | :--- | :--- |
| **路径耦合** | 安装到 `/usr`, `/lib`, `/etc`, `/var` | 普通用户无写权限；ELF `PT_INTERP`、RPATH、编译期硬编码路径（如 `/usr/share/...`、`/etc/ssl`）、绝对符号链接指向根路径 |
| **维护脚本** | `DEBIAN/{preinst,postinst,prerm,postrm}` 以 `uid=0` 执行 | 脚本内大量调用 `chown`、`adduser`、`ldconfig`、`update-alternatives`、`glib-compile-schemas`、`systemctl` |
| **ABI 与 glibc** | 全系统共享单一 `/lib/x86_64-linux-gnu/libc.so.6` | 宿主机内核/glibc 较老时，新版本 `.deb` 要求更高 `GLIBC_2.xx`；混用宿主机与客体基础库极易发生符号冲突与段错误 |
| **Daemon 服务** | 依赖 PID 1 `systemd` 托管、写 `/run` 与 `/var/log` | 用户态无系统级 PID 1；无权限绑定 `<1024` 特权端口 |
| **GUI 桌面应用** | 读写 `/usr/share/applications`、`/dev/dri`、`chrome-sandbox` (SUID) | 无法在系统目录注册桌面入口；无 SUID 权限；需安全透传 X11/Wayland/D-Bus/GPU 设备 |

---

## 2. 技术路线对比与适用边界（A1 选型分析）

针对用户态如何承载 `.deb` 文件系统与运行环境，业界主要有四条技术路线。结合你提出的**复杂 `postinst`、Daemon、GUI 桌面软件**以及**宿主复用/完全隔离双模式**需求，对比如下：

| 维度 | 路线 A：纯前缀重定位 (`patchelf` + Wrapper) | 路线 B：`LD_PRELOAD` 拦截 (`fakechroot` + `fakeroot`) | 路线 C：Linux Namespace 虚拟根 (`userns` + `overlayfs`/`bwrap`) | 路线 D：`ptrace` 系统调用虚拟化 (`PRoot`) |
| :--- | :--- | :--- | :--- | :--- |
| **内核/权限依赖** | **零内核特性要求**（任何 Linux 均可） | **零内核特性要求**（依赖动态链接器） | 需非特权 User Namespace (`CLONE_NEWUSER`)；OverlayFS 需内核 `>=5.11` 或 `fuse-overlayfs` | 需允许 `ptrace`（部分严格容器/Yama 会拦截） |
| **运行时性能** | 原生性能（无额外开销） | 接近原生（libc 函数拦截微弱开销） | **原生性能**（内核级挂载与命名空间映射） | 中等偏慢（每次系统调用触发上下文切换，I/O 密集型明显） |
| **静态编译程序 (Go/Rust)** | 可运行，但硬编码路径失效 | **失效**（不走动态 libc，`LD_PRELOAD` 无效） | **完全支持** | **完全支持** |
| **复杂 `postinst` 脚本** | **极差**（脚本硬编码 `/etc`、`/var`，基本无法直接运行） | 中等（静态工具、`glibc` 内部 `_dl_open`、脚本跨版本 libc 会崩溃） | **极佳**（可运行完整真实 `dpkg` 与维护脚本，仅拦截 `systemd`/硬件操作） | **极佳**（可运行完整真实 `dpkg` 与维护脚本） |
| **GUI 与 Daemon** | 差（大量 GSettings/XDG/字体/DBus 硬编码路径失败） | 较差（跨进程/Fork/多架构二进制拦截脆弱） | **极佳**（精准透传 X11/Wayland/D-Bus/`/dev/dri`，`uid=0` 映射友好） | 良好（可透传设备与 socket，但视频/图形高频 syscall 有一定卡顿） |
| **自带隔离 `glibc`** | 极难（需改写所有二进制 `PT_INTERP` 与 RPATH） | 极难（预加载 `.so` 自身依赖宿主机 libc，易与目标 libc 冲突） | **完美支持**（完整根切换，宿主机与容器内 libc 完全解耦） | **完美支持** |
| **典型失效场景** | 大型软件、复杂脚本、GUI | Go/Rust 工具、跨发行版二进制 | 禁用了 `userns` 的受限 Docker/HPC、Ubuntu 24.04 AppArmor 默认拦截部分场景 | 禁用了 `CAP_SYS_PTRACE` 的 K8s Pod、大项目编译慢 |

### 结论与路线建议

纯前缀方案（路线 A）与 `LD_PRELOAD`（路线 B）**无法可靠支撑复杂的 `postinst` 脚本、Daemon 及大型 GUI 应用**。因此，推荐采用**“Go 主控 + 多后端虚拟根引擎”的混合架构**：

1. **首选执行后端 — UserNS 虚拟根引擎（路线 C）**：在支持非特权 User Namespace 的常规桌面、WSL2、多数虚拟机及云服务器中，提供接近原生的运行性能与近乎 100% 的 `dpkg`/`postinst`/GUI 兼容性。
2. **自动降级后端 — PRoot 引擎（路线 D）**：当检测到宿主机内核关闭了 `unprivileged_userns_clone` 或受 AppArmor 限制时，无缝降级到 `proot` 后端，保证相同根文件系统目录结构依然可用。
3. **极简受限兜底 — Prefix + Shim 轻量提取模式（路线 A 裁剪版）**：当处于既无 UserNS 又禁用了 `ptrace` 的极端受限容器时，退化为仅解包简单 CLI/开发库（明确提示跳过复杂 `postinst`）。

---

## 3. 总体系统架构设计

整个系统分为 **控制面（Pure Go 单二进制）**、**存储与状态层** 和 **运行与虚拟化后端** 三大层次：

```mermaid
flowchart TD
    User["用户 CLI: apt-local install / run / service / env"] --> CLI["Go 控制面 (单静态二进制)"]

    subgraph ControlPlane ["Go 控制面引擎"]
        CLI --> Repo["仓库索引与校验 (Release/PGP/Packages)"]
        CLI --> Solver["依赖求解器 (PubGrub + Multi-Arch)"]
        CLI --> DebEngine["DEB 解析与解包 (ar + tar + gz/xz/zst)"]
        CLI --> StateMgr["双模式状态管理 (Host-Aware / Isolated)"]
        CLI --> Integrator["桌面与环境集成 (Shims / .desktop / Service)"]
    end

    subgraph Storage ["XDG 用户态存储 (~/.local/share/apt-local)"]
        StateMgr --> DB["包状态库 (status / host-baseline / files.list)"]
        DebEngine --> RootFS["用户态 RootFS 层 (usr / etc / var / opt)"]
        Repo --> Cache["仓库缓存 (Packages / .deb 归档)"]
    end

    subgraph Runtime ["可插拔运行时虚拟化后端"]
        Integrator --> Detector["内核能力探测器 (UserNS / Overlay / PRoot)"]
        Detector -->|优先| UserNS["UserNS + Mount/Overlay 后端 (原生性能)"]
        Detector -->|降级| PRoot["PRoot 后端 (无 UserNS 兜底)"]
        Detector -->|极端受限| Prefix["Prefix + Patchelf 轻量后端"]
    end

    RootFS --> UserNS
    RootFS --> PRoot
    RootFS --> Prefix
```

### 技术栈选型（Go 生态）

- **命令行框架**：`cobra`（提供类 `apt` + `apt-local` 扩展子命令）。
- **压缩与归档解析**：标准库 `archive/tar` + `compress/gzip`、`github.com/klauspost/compress/zstd`（现代 Ubuntu `.deb` 默认 `zstd`）、`github.com/ulikunitz/xz`、`github.com/blakesmith/ar`（或自研轻量 `ar` 解析，仅几十行代码）。
- **GPG 签名校验**：`github.com/ProtonMail/go-crypto/openpgp`（纯 Go 验证 APT 仓库 `InRelease` / `Release.gpg`，避免依赖宿主机 `gpgv`）。
- **依赖求解算法**：实现 **PubGrub** 算法（或基于 SAT/CDCL 的状态机），支持 Debian 版本比较规则（`epoch:upstream-debian`、`~` 预发布号排序）、`Depends`/`Pre-Depends`/`Provides`/`Conflicts`/`Breaks`/`Replaces`、虚拟包与 `Multi-Arch`。
- **ELF 元数据检查**：标准库 `debug/elf`（直接读取 `.dynamic`、`PT_INTERP` 与 `.gnu.version_r`，用于检测宿主机 `glibc` 兼容性与缺失动态库）。

---

## 4. 混合模式核心机制：宿主复用 vs 完全隔离（A3 设计）

为了同时支持**“轻量复用宿主机基础库”**和**“自带 `glibc` 完全隔离”**两种模式，我们引入**分层文件系统（Layered RootFS）**与**双态依赖基线**设计：

### 4.1 两种模式的架构差异

```mermaid
flowchart LR
    subgraph HostAware ["模式 1: Host-Aware 宿主复用模式 (默认)"]
        H1["宿主机只读层: /usr, /lib, /lib64, /etc (部分)"] --> M1["合并视图 / Overlay"]
        U1["用户态读写层: ~/.local/share/apt-local/envs/default/rootfs"] --> M1
        HStatus["宿主机 /var/lib/dpkg/status (只读基线)"] --> Solver1["求解器: 跳过已满足且 ABI 兼容的基础包"]
    end

    subgraph Isolated ["模式 2: Isolated 完全隔离模式"]
        Base["用户态基础 RootFS (libc6, bash, dpkg, base-files)"] --> M2["纯用户态独立 /"]
        U2["用户态包层: ~/.local/share/apt-local/envs/ubuntu24/rootfs"] --> M2
        IStatus["独立 status 数据库"] --> Solver2["求解器: 从零解析完整依赖树"]
    end
```

### 4.2 宿主复用模式（Host-Aware）的关键技术细节

1. **宿主包基线识别（Debian 系 `amd64`）**：
   - 直接解析宿主机只读文件 `/var/lib/dpkg/status`，提取已安装的 `Package`、`Version`、`Provides` 及 `Architecture`（仅需支持 `amd64` / `all`）。
   - 同时支持通过 `apt-local snapshot export` 导出宿主状态快照供外网打包端做差量计算。
2. **ABI / `glibc` 兼容性守护（防炸核心）**：
   - 在决定“复用宿主机 `libc6`”前，Go 控制面通过 `debug/elf` 扫描待安装 `.deb` 或仓库 `Depends: libc6 (>= X.YY)`，与宿主机 `libc.so.6` 提供的最高 `GLIBC_2.xx` 符号对比。
   - **冲突策略**：一旦发现待装软件包所需的 `glibc`（或 `libstdc++6`）版本高于宿主机，自动阻止混用，并提示用户切换到或新建一个 `Isolated` 环境（`apt-local env create --isolated --distro noble`）。
3. **虚拟根目录的宿主融合挂载（避免“挂载空 `/` 后找不到宿主机 `/usr`”的问题）**：
   - **方案首选（Linux >= 5.11 UserNS 原生 OverlayFS）**：在 UserNS 内执行 `mount -t overlay`，以宿主机 `/usr`、`/lib`、`/lib64`、`/bin`、`/sbin`、`/etc` 为 `lowerdir`，用户层对应目录为 `upperdir`，`workdir` 放在用户态，实现“写时复制、零文件复制、对宿主机透明合并”。
   - **兼容性备选（无内核 UserNS Overlay 时）**：优先使用内嵌释放的静态 `fuse-overlayfs`；若 `/dev/fuse` 也不可用，则在用户态挂载点下逐级创建**合并视图（Symlink/Bind Tree）**——对宿主机 `/usr/bin`、`/usr/lib` 等目录通过只读 bind mount + 用户态覆盖目录映射。

### 4.3 Go 语言实现 UserNS 虚拟根的关键工程陷阱

> [!IMPORTANT]
> **Go 运行时多线程与 `unshare` 限制**：Go 程序启动时即包含调度器与 GC 多个 OS 线程，直接在主进程调用 Linux `unshare(CLONE_NEWUSER)` 会稳定报错 `EINVAL`。
> **正确架构**：采用类似 `runc` / Docker 的 **Self-Reexec（自重入）架构**——主进程通过 `exec.Command("/proc/self/exe", "__internal-exec", ...)` 启动子进程，并在 `SysProcAttr` 中一次性注入：
> - `Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS`
> - `UidMappings` / `GidMappings`（将当前真实 `uid/gid` 映射为容器内 `0:0`）
> 子进程在进入 Go 多线程运行时之前（或作为单线程 init stub，必要时借助轻薄 C `cgo` constructor 或直接由主进程配置好 `newuidmap` / 映射后在子进程内完成 `mount` 与 `pivot_root`）完成挂载切换，再 `execve` 目标命令。

---

## 5. 重点难点专项方案（A2 场景覆盖）

### 5.1 复杂 `postinst` / `preinst` 脚本与 `dpkg` 兼容性

大型软件（数据库、桌面套件、字体、语言运行时）的 `postinst` 往往极其复杂，纯 Go 模拟执行脚本几乎不可能穷尽。**正确策略是：在虚拟根环境内运行真实的维护脚本，同时对不可行的内核/系统操作进行隔离拦截**。

1. **脚本执行环境构建**：
   - 在 `UserNS` 或 `PRoot` 虚拟根内执行 `/var/lib/dpkg/info/<pkg>.{preinst,postinst,prerm,postrm}`，并传入标准参数（如 `configure <old-version>`）。
   - 注入环境变量：`DEBIAN_FRONTEND=noninteractive`、`DPKG_MAINTSCRIPT_PACKAGE`、`DPKG_MAINTSCRIPT_NAME`、`PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`。
2. **`uid=0` 与权限操作处理**：
   - 在 UserNS 内，单用户映射下当前用户即 `uid=0`、`gid=0`，`chmod`/`mkdir` 正常成功；但 `chown 1000:1000` 或 `chown _apt:root`（切换为非 0 用户）在单 UID 映射下会返回 `EINVAL`。
   - **对策**：若宿主机配置了 `/etc/subuid` 与 `newuidmap`，支持多 UID 映射；若无 `subuid`（最常见无 root 场景），在注入层提供轻量化 `chown`/`adduser` shim（或拦截 `chown` 返回成功并记录元数据到虚拟属性表），避免脚本因 `chown messagebus:messagebus` 报错退出。
3. **`systemctl` / `invoke-rc.d` / `policy-rc.d` 拦截**：
   - 宿主机 `systemd` 不受用户态控制。在用户态根文件系统预置 `/usr/sbin/policy-rc.d`（返回码 `101`，Debian 官方约定含义为“禁止自动启动服务”），并放置轻量 `systemctl` 垫片脚本，将 `systemctl enable/daemon-reload` 转换为向 `apt-local` 服务注册表登记，而非报错退出。
4. **Trigger 与 Alternatives**：
   - 内置常用触发器处理器（如 `ldconfig` 更新用户态 `/etc/ld.so.cache`、`update-alternatives` 维护 `/etc/alternatives` 软链、`glib-compile-schemas`、`update-desktop-database`），在有对应工具时于虚拟根内直接调用执行。

### 5.2 Daemon 后台服务管理（`apt-local service`）

由于用户态缺少系统级 `systemd` PID 1，包管理器自身承担轻量进程托管器的角色：

1. **服务定义自动提取**：
   - 安装阶段自动扫描包内的 `/lib/systemd/system/*.service`、`/usr/lib/systemd/system/*.service` 与 `/etc/init.d/*`。
   - Go 解析器提取 INI 风格的 `[Service]` 关键字段：`ExecStart`、`ExecStop`、`Environment`、`EnvironmentFile`、`WorkingDirectory`、`Restart`、`User`（忽略并统一以当前用户态虚拟 root 运行）。
2. **目录与权限适配**：
   - 虚拟根内将 `/run`、`/var/run`、`/var/log`、`/var/lib` 全部重定向到用户可写目录（`~/.local/state/apt-local/envs/<name>/...`）。
   - 当服务配置试图绑定特权端口（`<1024`，如 Nginx `:80`）时，启动前检查并提示用户修改配置端口或通过无特权端口映射。
3. **生命周期管理（两种托管模式）**：
   - **默认：内置轻量 Supervisor 守护进程**（`apt-local service start <name>`），支持后台拉起、崩溃重启（`Restart=always`）、日志归档（`~/.local/state/apt-local/logs/<name>.log`）、`status`/`stop`/`logs` 查询。
   - **可选联动：宿主机 `systemd --user`**（若宿主机支持用户级 systemd），生成 `~/.config/systemd/user/apt-local-<name>.service` 包装单元，实现开机自启与标准 `journalctl --user` 管理。

### 5.3 GUI 桌面软件全链路支持

桌面 `.deb` 包（如 VS Code、GIMP、VLC、Firefox、Chrome）能否正常弹出窗口与调用硬件加速，取决于以下四个通道的透传与修复：

1. **显示与通信通道透传（Mount & Env Passthrough）**：
   - **X11**：只读/读写绑定 `/tmp/.X11-unix` 与 `$XAUTHORITY`，透传 `DISPLAY`。
   - **Wayland / PipeWire / PulseAudio**：绑定 `$XDG_RUNTIME_DIR` 下的 `wayland-*`、`pipewire-*`、`pulse/native` socket。
   - **D-Bus**：绑定用户会话总线（解析 `$DBUS_SESSION_BUS_ADDRESS` 中的 `unix:path=...`），保证桌面通知、文件选择器（Portal）、剪贴板正常。
   - **GPU / 音视频硬件**：默认透传绑定 `/dev/dri`（OpenGL/Vulkan/VA-API）、`/dev/snd`、`/dev/shm`（共享内存，Electron/Chromium 必需！）。
   - **宿主用户家目录**：透传绑定 `$HOME`，确保打开/保存文件与日常工作目录一致。
2. **自动导出桌面快捷方式与图标**：
   - 安装/卸载时扫描虚拟根内 `/usr/share/applications/*.desktop` 与 `/usr/share/icons/`。
   - 自动转换并写入宿主机 `~/.local/share/applications/apt-local-<pkg>.desktop`：
     - 改写 `Exec=<cmd> %U` 为 `Exec=/path/to/apt-local run <cmd> -- %U`。
     - 同步图标到 `~/.local/share/icons/hicolor/...` 或改写 `Icon=` 为用户态绝对路径。
   - 如此一来，用户可以直接从 GNOME / KDE / XFCE 应用启动器中点击启动，无感知进入虚拟根环境。
3. **Chromium / Electron SUID Sandbox 兼容**：
   - 在 UserNS 模式下，若嵌套启用了用户命名空间，Chromium 内核自带 sandbox 通常可直接运行；若宿主机内核/容器禁止嵌套 UserNS 或检测 `chrome-sandbox` 属主非真 root 4755 导致启动崩溃，`apt-local` 可针对已知 Electron/Chromium 入口自动或按配置注入 `--no-sandbox` 兼容标记（并提示安全风险）。

### 5.4 无感日常使用：`Shim` 垫片与开发环境导出

- **命令垫片（`~/.local/share/apt-local/bin`）**：
  - 安装带有可执行文件（位于 `/usr/bin`、`/usr/local/bin`）的包时，在用户 `PATH` 目录生成轻量硬链接/软链接或指向 `apt-local` 的多态二进制符号链接（借鉴 BusyBox `argv[0]` 机制）：当用户直接终端敲入 `ffmpeg` 时，`apt-local` 通过 `os.Args[0]` 识别为 `ffmpeg`，自动拉起对应环境的虚拟根执行 `/usr/bin/ffmpeg` 并透传当前 `cwd`、环境变量与标准输入输出。
- **开发编译支持（`apt-local shell` / `apt-local env`）**：
  - 直接进入虚拟根交互式 Shell：`apt-local shell`（在此 Shell 内编译 C/C++ 项目，所有 `/usr/include`、`/usr/lib/pkgconfig`、`cmake` 路径天然正确，无需手动拼接长串 `CPATH` 和 `PKG_CONFIG_PATH`）。

### 5.5 完全物理隔离（Air-Gapped）与 Debian `amd64` 专项设计

根据已确认的目标约束——**完全物理隔离（内网无任何源）**、**仅支持 Debian 系 `amd64`**、**内嵌静态工具**——系统将采用“**外网准备离线包 + 内网零网络安装**”的双机闭环设计：

1. **双机物理隔离工作流（Snapshot + Bundle Pack/Install）**：
   - **Host-Aware 增量同步（避免重复搬运海量基础包）**：
     1. **内网机导出基线快照**：在内网目标机执行 `apt-local snapshot export host.snap`（采集 `/var/lib/dpkg/status`、宿主 `libc6` 版本及已安装 `apt-local` 包清单，生成几百 KB 的快照文件）。
     2. **外网机计算差量闭包并打包**：将 `host.snap` 拷至有网机，执行 `apt-local bundle pack --against host.snap vlc nginx -o app.bundle.tar.zst`。Go 求解器在本地模拟内网机状态，验证 `GLIBC` ABI 兼容性后仅拉取差量依赖 `.deb`、校验 SHA256 与 GPG 签名，并连同离线 `Packages` 索引打包成单一归档。
     3. **内网机一键安装**：拷入内网执行 `apt-local install --bundle app.bundle.tar.zst`（或直接 `apt-local install ./pkg1.deb ./lib2.deb` 安装零散 `.deb` 包），全过程零网络请求。
   - **Isolated 跨版本隔离打包**：当外网打包检测到目标包所需 `glibc` 高于 `host.snap` 时，自动提示并支持 `--isolated --distro noble` 一键打入含 `Essential` 基础根包（`libc6`, `bash`, `dpkg`, `base-files` 等）的完整自包含离线包。
2. **单文件内嵌辅助引擎（`//go:embed` + 懒加载释放）**：
   - 构建期仅针对 `linux/amd64`，将静态编译并经 `zstd` 压缩的 `proot` 与 `fuse-overlayfs` 二进制直接内嵌进 `apt-local` 单可执行文件（增量体积仅约 2–3 MB）。
   - 仅当运行时探测器发现需要降级使用对应引擎时，按版本哈希校验并懒加载释放到 `~/.local/share/apt-local/libexec/<version>/`，赋权 `0755` 后直接调用。
3. **Debian 系 `amd64` 老内核与受限策略适配**：
   - 针对内网可能存在的旧版 Debian/Ubuntu（内核 `<5.11` 不支持 UserNS 原生 OverlayFS）或 Ubuntu 24.04 AppArmor 限制非特权 UserNS 的情况，后端按以下优先级自动探测切换：
     - `UserNS + Kernel OverlayFS`（Linux `>=5.11` 且允许 UserNS，零额外进程开销）
     - `UserNS + 内嵌 fuse-overlayfs`（内核 `<5.11` 或禁用原生 Overlay，但 `/dev/fuse` 可用）
     - `UserNS + Bind/Symlink 合并视图`（无 FUSE 权限时由 Go 构造只读宿主机 bind + 用户读写覆盖树）
     - `内嵌 PRoot`（UserNS 被内核或 AppArmor 禁用时的透明兜底）
     - `Prefix 轻量模式`（极端容器环境既禁 UserNS 又禁 `ptrace` 时的最终兜底）

---

## 6. Go 工程目录与数据存储设计

### 6.1 Go 源码模块划分

```text
apt-local/
├── cmd/
│   └── apt-local/
│       └── main.go              # CLI 入口 + argv[0] 多态 Shim 路由 + __internal-exec Re-exec 入口
├── internal/
│   ├── config/                  # XDG 路径配置、环境 profile 管理 (host-aware / isolated)
│   ├── repo/                    # APT 源解析 (仅用于外网打包端或可选 file:// 本地源)、PGP 验签
│   ├── bundle/                  # 离线快照 (snapshot) + 依赖闭包打包 (pack) + 离线导入 (import)
│   ├── solver/                  # Debian amd64 版本号比较、PubGrub 依赖求解、宿主 status 基线合并
│   ├── deb/                     # ar/tar/gz/xz/zst 纯 Go 解包、ELF GLIBC 兼容性检查、conffiles 处理
│   ├── db/                      # 用户态 dpkg status / files.list / triggers / alternatives 状态存储
│   ├── runtime/                 # 虚拟化运行引擎接口
│   │   ├── detector.go          # 探测 UserNS / OverlayFS / fuse-overlayfs / PRoot 可用性
│   │   ├── userns_linux.go      # Go self-reexec + mount/overlay/bind-merge + pivot_root 实现
│   │   ├── proot.go             # 内嵌 PRoot 后端参数组装与调用
│   │   └── prefix.go            # 极端受限环境的纯前缀 fallback
│   ├── maintainer/              # preinst/postinst 执行编排、policy-rc.d、systemctl/chown 垫片
│   ├── service/                 # systemd unit 解析、用户态 daemon supervisor 与日志托管
│   ├── desktop/                 # .desktop 与 icon 导出、X11/Wayland/DBus/GPU 透传规则
│   └── shim/                    # PATH 命令垫片生成与清理
├── assets/
│   ├── amd64/                   # //go:embed zstd 压缩的静态 proot 与 fuse-overlayfs
│   └── scripts/                 # //go:embed 辅助垫片脚本 (policy-rc.d, systemctl-shim 等)
└── go.mod
```

### 6.2 本地存储布局（遵循 XDG 规范）

```text
~/.config/apt-local/
  └── config.yaml                # 全局配置（默认后端偏好、GUI 透传策略、环境默认配置）
~/.cache/apt-local/
  ├── lists/                     # 外网打包端索引缓存 / 离线导入临时索引
  └── archives/                  # 已解包或导入的 .deb 本地缓存
~/.local/share/apt-local/
  ├── bin/                       # 用户 PATH 垫片入口 (symlink -> apt-local)
  ├── libexec/<ver>/             # 首次降级时自解压释放的静态 proot / fuse-overlayfs
  └── envs/
      └── <env-name>/            # 支持多环境（默认 "default"）
          ├── env.json           # 模式 (host-aware / isolated)、发行版代号、后端配置
          ├── db/                # status, info/*.list, info/*.postinst, alternatives/
          └── rootfs/            # 用户态安装的文件树 (usr/, etc/, var/, opt/)
~/.local/state/apt-local/
  └── envs/<env-name>/
      ├── run/                   # Daemon PID / socket (/run 映射)
      └── logs/                  # 安装日志与 Daemon 日志
```

---

## 7. 已确认架构定稿与阶段化实施蓝图

所有核心技术选型与边界条件均已明确：

| 决策项 | 最终定稿 |
| :--- | :--- |
| **实现语言与形态** | Go 语言单静态二进制（`linux/amd64` 目标运行；外网打包 CLI 可同时支持 Windows/macOS/Linux） |
| **目标平台与架构** | 仅支持 **Debian / Ubuntu `amd64`** 宿主机与软件包 |
| **网络与源模型** | **完全物理隔离（无任何内网源）**：外网机 `snapshot` 差量 / `bundle pack` 打包 + 内网机离线 `install` / 本地 `.deb` 安装 |
| **宿主与隔离策略** | **混合双模式**：默认 `Host-Aware`（读取 `/var/lib/dpkg/status` 复用兼容基础库）+ 可选 `Isolated`（自带完整 `glibc` 与独立 rootfs） |
| **运行与降级引擎** | `UserNS + OverlayFS` 为首选，`//go:embed` **内嵌静态 `proot` 与 `fuse-overlayfs`** 实现无感自动降级，极端环境兜底 `Prefix` |
| **复杂包生态支持** | 在虚拟根内编排真实 `postinst`/`prerm` + `policy-rc.d`/`systemctl` 垫片 + 内置 Daemon Supervisor + X11/Wayland/D-Bus/GPU 桌面集成 |

### 阶段化实施路径 (Roadmap)

- **Phase 1 — 核心控制面与 MVP 闭环**：
  - 初始化 Go 工程骨架与 XDG 存储/环境管理（`env create/list`）。
  - 实现纯 Go `.deb` 解析解包（`ar` + `tar` + `gz/xz/zst`）、ELF `GLIBC` 版本探测、`Host-Aware` 宿主 `/var/lib/dpkg/status` 读取与用户态 `db/status` 写入。
  - 实现 Debian `amd64` 版本比较与基础依赖求解器，打通**本地 `.deb` 安装**与 **`UserNS`（self-reexec）运行后端** + `bin/` Shim 透传。
- **Phase 2 — 物理隔离打包流与复杂 `postinst` 兼容**：
  - 实现外网打包端 `repo` 索引拉取 + `snapshot export` + `bundle pack/install` 双机离线工作流及 `Isolated` 基础自举引导。
  - 完善维护脚本编排（`preinst`/`postinst`/`prerm`/`postrm`、`policy-rc.d`、`systemctl`/`chown` 垫片、`triggers`/`alternatives`）。
  - 集成内嵌 `amd64` 静态 `proot` 与 `fuse-overlayfs` 懒加载释放与自动探测降级。
- **Phase 3 — Daemon 托管与 GUI 桌面集成**：
  - 实现 `systemd .service` 解析与用户态进程托管（`apt-local service start/stop/status/logs`），`/run` 与 `/var/log` 重定向。
  - 实现 X11/Wayland/D-Bus/`/dev/dri`/`/dev/shm` 透传，自动导出改写 `.desktop` 与图标到宿主机桌面。
- **Phase 4 — 卸载清理、极端兜底与自动化验证**：
  - 完善 `remove`/`purge` 文件与状态回滚清理、`Prefix` 极端受限兜底模式，并构建基于容器的端到端测试套件（覆盖 CLI、开发库、Daemon 与 GUI 示例包）。
