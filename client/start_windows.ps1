# ==============================================================================
# MCPAssistant Windows 启动配置（改完保存后，请双击同目录的 start_windows.bat 运行）
# 注意：带 "#" 开头的行都是说明注释，不会执行；你只需要改不带 "#" 的那几行。
# ==============================================================================

# 1. 服务器地址（一般不用改）
$HubUrl = "wss://20-24-114-78.sslip.io/ws/terminal"

# 2. 管理员给你的设备名和设备 Token（把双引号里的内容替换掉）
$DeviceName  = "your-device-name"
$DeviceToken = "REPLACE_WITH_YOUR_DEVICE_TOKEN"

# 3. 【工作区目录】：允许 AI 读写文件的文件夹（支持任意中文路径，不存在会自动创建）
#    想换文件夹？直接把下面这行双引号里的路径改成你自己的文件夹即可，例如：
#      $WorkDir = "D:\我的作业\实验代码"
#      $WorkDir = "C:\Users\你的用户名\Desktop\ai_work"
#    默认下面这行表示“当前用户主目录下的 mcp_work 文件夹”：
$WorkDir = "$env:USERPROFILE\mcp_work"

# 4. 【权限开关】：决定允许 AI 做什么（按需直接复制下面四行里的一行替换即可）
#    - 只读文件（最保守）：               $ExtraArgs = @()
#    - 允许读写文件，禁止执行命令：        $ExtraArgs = @("--allow-write")
#    - 允许读写 + 执行命令（推荐，默认）： $ExtraArgs = @("--allow-write", "--allow-shell")
#    - 允许读写 + 每条命令本机敲 y 确认：  $ExtraArgs = @("--allow-write", "--allow-shell", "--confirm-shell")
#    （说明：即使开了 --allow-shell，也已内置对 rm -rf /、rd /s /q C:\、format 等毁灭命令的硬拦截）
$ExtraArgs = @("--allow-write", "--allow-shell")

# ==================== 以下为启动逻辑，普通用户无需修改 ====================
# 若使用 Python 源码版，首次运行前请安装依赖：pip install websockets certifi
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:PYTHONUTF8 = "1"
$env:BACKWIRE_URL     = $HubUrl
$env:BACKWIRE_NAME    = $DeviceName
$env:BACKWIRE_TOKEN   = $DeviceToken
$env:BACKWIRE_WORKDIR = $WorkDir

$ExePath      = Join-Path $PSScriptRoot "mcp_client.exe"
$ClientScript = Join-Path $PSScriptRoot "mcp_client.py"
if (Test-Path $ExePath) {
    & $ExePath @ExtraArgs @args
} else {
    & python $ClientScript @ExtraArgs @args
}
Read-Host "按回车键退出"
