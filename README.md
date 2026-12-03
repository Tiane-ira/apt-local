# apt-local

面向**完全物理隔离（无内网源）Debian / Ubuntu (`amd64`)** 的无 Root 用户态 `.deb` 包管理器。所有软件安装、依赖状态、后台服务、桌面入口均完全运行并管理在用户目录（XDG Base Directory）下，无需 `sudo` 或修改系统根目录。

完整技术路线与架构设计见 [docs/architecture.md](docs/architecture.md)。

---

## 1. 编译与静态组件内嵌

```bash
# 1. 开发态交叉编译（Linux amd64）
GOOS=linux GOARCH=amd64 go build -o apt-local ./cmd/apt-local

# 2. 发布态单二进制编译（内嵌静态 proot 与 fuse-overlayfs，需在有网 Linux amd64 机器执行一次）
./scripts/fetch-static-tools.sh
GOOS=linux GOARCH=amd64 go build -o apt-local ./cmd/apt-local
```

将编译好的单个 `apt-local` 二进制拷贝至内网目标机（如 `~/.local/bin/apt-local`）并加执行权限：

```bash
chmod +x ~/.local/bin/apt-local
export PATH="$HOME/.local/bin:$HOME/.local/share/apt-local/bin:$PATH"
```

安装前建议执行一次自检，确认宿主机内核能力（`UserNS`、`OverlayFS`、`/dev/fuse`、宿主机 `GLIBC` 版本）及 `PATH`：

```bash
apt-local doctor
```

---

## 2. 一个 `.deb` App 包如何安装与使用（完整指南）

下面以安装一个真实的 `.deb` 应用包（例如离线下载的 `myapp_1.0-1_amd64.deb` 及其依赖库 `libfoo1_1.0-1_amd64.deb`，或者从外网打好的离线依赖包 `myapp.bundle.tar.zst`）为例，说明从**准备 -> 安装 -> 使用 -> 升级 -> 卸载**的完整流程。

### 场景 A：直接安装手头的本地 `.deb` 文件

如果你已经把 `.deb` 包（及其缺省依赖包）拷贝到了内网机器：

```bash
# 安装单个或多个本地 .deb（自动按拓扑顺序解包，复用宿主机兼容基础库，执行 preinst/postinst）
apt-local install ./libfoo1_1.0-1_amd64.deb ./myapp_1.0-1_amd64.deb

# 查看已安装的用户态包（加 --all 可同时看到复用的宿主机包）
apt-local list
apt-local info myapp
apt-local files myapp
```

### 场景 B：物理隔离双机打包安装（推荐用于复杂依赖 App）

当目标 App 依赖几十上百个库且内网无任何 APT 源时，采用“**内网导出快照 -> 外网差量打包 -> 内网离线安装**”：

```bash
# [Step 1: 内网目标机] 导出宿主机已安装包与 GLIBC 基线快照（仅几百 KB）
apt-local snapshot export host.snap

# [Step 2: 外网有网机] 对照 host.snap 计算差量依赖并打包成单文件离线包
apt-local bundle pack myapp --distro bookworm --against host.snap -o myapp.bundle.tar.zst

# 若目标 App 需要比宿主机更新的 glibc（例如在 Debian 11 上装 Ubuntu 24.04 的软件），改用 isolated 模式打包：
apt-local bundle pack myapp --distro noble --mode isolated -o myapp-isolated.bundle.tar.zst

# [Step 3: 内网目标机] 检验并离线安装
apt-local bundle inspect myapp.bundle.tar.zst

# 若为 host-aware 离线包，直接安装到默认环境：
apt-local bundle install myapp.bundle.tar.zst

# 若为 isolated 离线包，先引导创建独立隔离环境并安装：
apt-local env bootstrap myapp-isolated.bundle.tar.zst --env ubuntu24 --distro noble
apt-local env use ubuntu24
```

### 场景 C：宿主机 GLIBC 较老（如 `GLIBC 2.30` 装要求 `GLIBC 2.34+` 的包）

由于 GLIBC 向下兼容，只需在有网机单独打包一次高版本共享 Runtime 并在离线机导入；之后日常安装时：
- **系统 GLIBC 够用**：自动安装到默认 `default` (`host-aware`) 环境，零额外开销；
- **系统 GLIBC 不够用**：`apt-local install` 自动分流到共享高版本 Runtime，且 `PATH` 命令垫片自动路由执行（受限无 UserNS/PRoot 环境自动通过 `ld-linux --library-path` 拉起）。

```bash
# Runtime 依赖配置位于项目 config/ 目录（纯文本包名列表，支持 # 注释与 a|b 互斥首选组）：
#   - config/runtime-default.list ：默认基础 + 桌面（[desktop]）Runtime 依赖包
#   - config/runtime-delta.list   ：增量补充包（可含可选 [expose_shims] 声明导入时按需暴露的命令）

# [Step 1: 外网有网机] 全量打包：同时打包默认配置 + 增量配置（默认优先清华源，只需一次）
apt-local runtime pack --distro noble -o glibc-noble.runtime.tar.zst
# 如需切换官方源、自定义配置路径或自定义镜像，可加：--mirror official / --config / --delta-config

# [Step 2: 内网目标机] 离线导入为共享 Runtime（仅支持 .runtime.tar.zst 或 .runtime-delta.tar.zst 归档）
apt-local runtime import glibc-noble.runtime.tar.zst
apt-local runtime list

# [Step 3: 正常安装任意高版本 .deb，自动检测并分流（加 -v 可输出详细诊断日志）
apt-local install ./myapp_requiring_glibc234.deb

# （可选）增量打包与增量导入：直接以默认配置为基线，只打包 config/runtime-delta.list 中的增量包（无需 --against）
apt-local runtime pack --delta --distro noble -o extra.runtime-delta.tar.zst
# 也可继续使用 --against 指定已有归档作为精确基线，或通过命令行追加额外包名：
# apt-local runtime pack --against glibc-noble.runtime.tar.zst python3 ffmpeg -o extra.runtime-delta.tar.zst
# 内网增量导入补丁（默认不暴露包内命令行工具到 PATH；可用 --expose-manifest-shims 或 runtime expose 按需暴露）：
apt-local runtime import extra.runtime-delta.tar.zst
apt-local runtime import extra.runtime-delta.tar.zst --expose-manifest-shims
apt-local runtime expose python3
apt-local runtime unexpose python3

# （可选）若后续需针对共享 Runtime 在外网按差量打包复杂依赖 App，无需重复打入 libc6：
apt-local snapshot export --env runtime-noble runtime.snap
apt-local bundle pack myapp --distro noble --mode isolated --against runtime.snap -o myapp.bundle.tar.zst
apt-local bundle install myapp.bundle.tar.zst
```

---

### 安装后如何使用这个 App？

安装完成后，`apt-local` 会自动完成 4 类集成，按你的使用场景任选其一即可：

#### 1) 命令行 CLI 工具（直接敲命令 / `run` / `shell`）

- **方式一（推荐，无感直呼）**：安装时会在 `~/.local/share/apt-local/bin/` 自动生成同名垫片，只要将该目录加入 `PATH`，直接在终端像原生软件一样调用：
  ```bash
  export PATH="$HOME/.local/share/apt-local/bin:$PATH"
  myapp --version
  ```
- **方式二（显式运行）**：不改 `PATH`，或需要指定特定隔离环境运行时：
  ```bash
  apt-local run myapp --help
  apt-local run --env ubuntu24 myapp --help
  ```
- **方式三（进入交互式虚拟环境 Shell）**：适合编译 C/C++ 项目或连续使用多个用户态工具，环境内 `/usr/include`、`/usr/lib`、`/etc` 自动合并/切换：
  ```bash
  apt-local shell
  ```

#### 2) 开发库与头文件（`-dev` 包）

若运行环境处于 `UserNS` 或 `PRoot`，直接 `apt-local shell` 后正常执行 `gcc` / `cmake` / `pkg-config` 即可；若处于无命名空间兜底模式或需在宿主机 Shell 直接链接用户态库，可执行：

```bash
eval "$(apt-local env vars --dev)"
```

#### 3) 带后台 Daemon 的服务型 App（如 `nginx`、`redis-server`）

安装包含 `/lib/systemd/system/*.service` 的 `.deb` 包时，`apt-local` 会自动拦截宿主机 `systemctl` 并将服务定义注册到用户态：

```bash
# 查看已注册服务及状态
apt-local service list

# 启动 / 查看日志 / 停止 / 重启（/run 与 /var/log 自动重定向到用户态可写目录）
apt-local service start nginx
apt-local service logs nginx -n 100
apt-local service restart nginx
apt-local service stop nginx

# 可选：若宿主机启用了用户级 systemd，可导出开机自启单元
apt-local service export-systemd nginx
```

> **提示**：无 root 环境下无法绑定 `<1024` 特权端口（如 `80`/`443`），请将服务配置修改为非特权端口（如 `8080`）。

#### 4) GUI 桌面应用（如 VS Code、GIMP、VLC）

安装包含 `/usr/share/applications/*.desktop` 与图标的 `.deb` 包时，`apt-local` 会自动改写 `Exec=` 并导出到宿主机 `~/.local/share/applications/` 与 `~/.local/share/icons/`：

```bash
# 1. 可直接在桌面应用菜单（GNOME/KDE/XFCE）点击图标启动，或命令行透传显示与硬件通道启动：
apt-local run --gui myapp

# 2. 管理或重新同步已导出的桌面快捷方式
apt-local desktop list
apt-local desktop sync
```

`--gui` 会自动透传 X11 (`/tmp/.X11-unix`, `$XAUTHORITY`)、Wayland/PipeWire/PulseAudio (`$XDG_RUNTIME_DIR`)、D-Bus Session 总线、GPU (`/dev/dri`)、音频 (`/dev/snd`) 及 `/dev/shm`。

---

## 3. 升级、卸载与彻底清理

```bash
# 升级/重装（自动保留用户修改过的 conffile，新配置存为 .dpkg-dist，清理旧版残留文件）
apt-local install ./myapp_2.0-1_amd64.deb

# 卸载软件包（检查反向依赖，保留配置文件 conffiles）
apt-local remove myapp

# 彻底清除软件包及其配置文件、服务单元、桌面入口
apt-local purge myapp

# 清理不再被任何手动安装包依赖的孤立依赖包
apt-local autoremove --purge
```

---

## 4. 本地验证

```bash
# 运行 Go 全量单元测试
go test -count=1 ./...

# 在本地 WSL2 Debian 中运行端到端实机验证脚本（Windows/WSL 环境）
GOOS=linux GOARCH=amd64 go build -o apt-local ./cmd/apt-local
wsl bash ./scripts/verify-wsl.sh
```
