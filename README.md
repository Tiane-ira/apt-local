# apt-local

面向**完全物理隔离（无内网源）Debian / Ubuntu (`amd64`)** 的无 Root 用户态 `.deb` 包管理器。所有软件安装、依赖状态、桌面入口均管理在用户目录（XDG Base Directory）下，无需 `sudo` 或修改系统根目录。

系统固定仅使用**两个环境**：
1. **本地环境（`default`，`host-aware`）**：复用宿主机 `/var/lib/dpkg/status` 兼容基础库，安装与宿主机 `GLIBC` 兼容的 `.deb` 包。
2. **共享高版本 Runtime 环境（`runtime`，`isolated`）**：当待装 `.deb` 要求的 `GLIBC` 高于宿主机时，`apt-local install` 自动分流到此环境运行。

运行后端仅保留 **UserNS（Kernel OverlayFS）**，在不支持非特权 UserNS 的受限环境中自动兜底使用 **Prefix + `ld-linux --library-path`**。

---

## 1. 编译与安装

```bash
# 交叉编译（Linux amd64）
GOOS=linux GOARCH=amd64 go build -o apt-local ./cmd/apt-local
```

将编译好的 `apt-local` 二进制拷贝至目标机（如 `~/.local/bin/apt-local`）并加执行权限：

```bash
chmod +x ~/.local/bin/apt-local
export PATH="$HOME/.local/bin:$HOME/.local/share/apt-local/bin:$PATH"
```

安装前建议执行一次自检，确认宿主机内核能力（`UserNS`、`OverlayFS`、宿主机 `GLIBC` 版本）、`PATH` 与补全状态：

```bash
apt-local doctor

# 一键安装 Shell 自动补全（支持 bash / zsh / fish，默认自动识别 $SHELL）
apt-local completion install
# bash 当前会话立即生效：
source ~/.local/share/bash-completion/completions/apt-local
```

若需手动导出补全脚本，也可使用 `apt-local completion <bash|zsh|fish|powershell>`。

---

## 2. 使用流程

### 场景 A：直接安装本地 `.deb` 文件

```bash
# 安装单个或多个本地 .deb（自动按拓扑顺序解包，复用宿主机兼容基础库，执行 preinst/postinst）
apt-local install ./libfoo1_1.0-1_amd64.deb ./myapp_1.0-1_amd64.deb

# 安装本地 Type 2 AppImage（自动解包 SquashFS 至 /opt/apt-local-appimages/，无需 libfuse2）
# 会自动扫描内部 ELF 的 GLIBC 需求并在需要时分流到共享 runtime，同时导出 .desktop、图标与 PATH 垫片
apt-local install ./MyApp-1.0.0-x86_64.AppImage
apt-local install --name myapp ./MyApp-1.0.0-x86_64.AppImage

# 查看已安装的用户态包（加 --all 可同时看到复用的宿主机包；加 --runtime 查看高版本 runtime 环境）
apt-local list
apt-local list --all
apt-local info myapp
apt-local files myapp
```

### 场景 B：宿主机 GLIBC 较老时使用共享高版本 Runtime

当宿主机 `GLIBC` 较老（如 `GLIBC 2.30` 安装要求 `GLIBC 2.34+` 的包）时，只需在有网机打包一次高版本共享 Runtime 并在离线机导入：

```bash
# Runtime 依赖配置位于项目 config/ 目录（纯文本包名列表，支持 # 注释与 a|b 互斥首选组）：
#   - config/runtime-default.list ：默认 Runtime 基础与桌面依赖包清单
#   - config/runtime-delta.list   ：增量补充包（可含可选 [expose_shims] 声明导入时按需暴露的命令）

# [Step 1: 外网有网机] 全量打包：默认 noble、清华源、读取 config/runtime-default.list + config/runtime-delta.list，输出 glibc-noble.runtime.tar.zst
# （可用 -d/--distro、-m/--mirror、-b/--base-config、-c/--delta-config、-o/--output 覆盖默认值）
apt-local runtime pack

# [Step 2: 内网目标机] 离线导入：无参数时自动识别当前目录唯一 .runtime.tar.zst
apt-local runtime import
apt-local runtime list

# [Step 3: 正常安装任意高版本 .deb，自动检测并分流到 runtime（加 -v 可输出详细诊断日志）
apt-local install ./myapp_requiring_glibc234.deb

# 如需显式安装到 runtime 环境，可加 -r / --runtime
apt-local install -r ./myapp.deb

# （可选）增量打包与增量导入：-D 默认读取 config/runtime-delta.list 并输出 glibc-noble.runtime-delta.tar.zst
apt-local runtime pack -D
# 也可使用 -a / --against 指定已有归档作为精确基线，或通过命令行追加额外包名：
# apt-local runtime pack -a glibc-noble.runtime.tar.zst python3 ffmpeg
apt-local runtime import -D
apt-local runtime import -D -E
apt-local runtime expose python3
apt-local runtime unexpose python3
```

---

### 安装后如何使用 App

#### 1) 命令行 CLI 工具（直接敲命令 / `run` / `shell`）

- **方式一（无感直呼）**：安装时会在 `~/.local/share/apt-local/bin/` 自动生成同名垫片，将该目录加入 `PATH` 后直接调用（自动路由至对应环境）：
  ```bash
  export PATH="$HOME/.local/share/apt-local/bin:$PATH"
  myapp --version
  ```
- **方式二（显式运行）**：
  ```bash
  apt-local run myapp --help
  apt-local run --runtime myapp --help
  ```
- **方式三（进入交互式 Shell）**：
  ```bash
  apt-local shell
  apt-local shell --runtime
  ```

#### 2) GUI 桌面应用

安装包含 `/usr/share/applications/*.desktop` 与图标的 `.deb` 包时，`apt-local` 会自动改写 `Exec=`（剥离 `TryExec=` 与 `DBusActivatable=`）并导出到宿主机 `~/.local/share/applications/` 与 `~/.local/share/icons/`，同时自动透传 X11/Wayland、会话与系统 D-Bus、字体配置、输入法（`fcitx5`/`ibus`）及用户态 `org.freedesktop.secrets` 凭据服务兜底：

```bash
apt-local run --gui myapp
apt-local desktop list
apt-local desktop sync
apt-local desktop clean
```

#### 3) 开机自启动（`autostart`）

对于需要开机自动后台启动的应用，建议使用 `apt-local autostart` 写入 `~/.config/autostart/`（自动生成带 `--gui` 与登录延迟保护 `--delay` 的 `.desktop` 启动器并赋予 `0755` 权限，避免登录初期与会话总线/桌面门户竞态，且卸载软件包时自动清理）：

```bash
# 为已安装应用开启自启动（自动识别 default / runtime 环境，默认登录后延迟 5 秒启动）
apt-local autostart enable utools

# 透传应用自身后台启动参数（如 mark-shot 的 --background）
apt-local autostart enable mark-shot -- --background

# 查看与关闭由 apt-local 管理的自启动项
apt-local autostart list
apt-local autostart disable mark-shot
```

> 也可直接使用 `apt-local run --gui --delay 5 -- <cmd>` 在启动前等待指定秒数并检查显示与会话 D-Bus 就绪。

---

## 3. 升级、卸载与清理

```bash
# 升级/重装（自动保留用户修改过的 conffile，新配置存为 .dpkg-dist，清理旧版残留文件）
apt-local install ./myapp_2.0-1_amd64.deb

# 卸载软件包（检查反向依赖，保留配置文件 conffiles；操作 runtime 加 --runtime）
apt-local remove myapp

# 彻底清除软件包及其配置文件、桌面入口与自启动项
apt-local purge myapp

# 清理不再被任何手动安装包依赖的孤立依赖包
apt-local autoremove --purge
```

---

## 4. 本地验证

```bash
# 运行 Go 全量单元测试
go test -count=1 ./...

# 在本地 WSL2 Debian 中运行端到端实机验证脚本
GOOS=linux GOARCH=amd64 go build -o apt-local ./cmd/apt-local
wsl bash ./scripts/verify-wsl.sh
```
