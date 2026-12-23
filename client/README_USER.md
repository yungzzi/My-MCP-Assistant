# MCP 本地助手使用说明

本工具让你通过网页版 **Gemini** 或 **ChatGPT** 直接操作自己电脑上的本地文件和终端。不用的时候按 **`Ctrl+C`** 关闭窗口即可立即断开。

## 1. 首次准备（只需 1 次）
- 如果你下载的是 **Windows 免 Python 版**（压缩包里有 `mcp_client.exe`）：**跳过这一步**，直接看第 2 步！
- 如果你下载的是 **Python 源码版**（Windows / Ubuntu / macOS，需要 Python 3.9+），先安装依赖：
```bash
pip install websockets certifi
```

## 2. 网页端绑定 MCP（只需 1 次）
- **Gemini 网页版**：左下角设置 → 关联应用 → `+ 自定义` → 填入 `https://20-24-114-78.sslip.io/mcp`（其他设置留空）→ 在弹出的页面输入管理员给你的**用户名和密码**并点「登录并授权」。
- **ChatGPT 网页版**：插件 → 添加 → 添加自定义 MCP 服务器 → 填入 `https://20-24-114-78.sslip.io/mcp`（身份验证选 `OAuth`，高级设置留空）→ 弹窗登录并授权。

## 3. 每次使用时启动客户端
- **Windows**：用记事本或 VS Code 打开 `start_windows.ps1`，填入你的 `$DeviceName`、`$DeviceToken` 和工作目录 `$WorkDir`（支持中文路径），保存后**直接双击 `start_windows.bat`** 即可运行。
- **Ubuntu / macOS**：修改 `start_linux.sh` 里的同名配置，运行 `bash start_linux.sh`。
- 看到 `Connected to wss://...` 后即可在网页版 AI 对话里使用。
- **不用时直接按 `Ctrl+C` 关闭窗口**，AI 立即无法再访问你的电脑。

## 安全提示
- 默认只允许读取 `--workdir` 目录下的文件；`--allow-write` 允许写入，`--allow-shell` 允许执行命令行（内置对 `rm -rf /`、`rd /s /q C:\`、`format`、`diskpart`、`shutdown` 等毁灭性命令的硬拦截）。
- 如果希望 AI 每次执行 Shell 命令前先由你在终端敲 `y` 确认，在启动参数里加上 `--confirm-shell`。
- 流量会经由中转服务器内存转发（服务器不记录文件内容和命令输出）。
