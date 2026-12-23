# ===== 填写管理员给你的配置（支持中文路径） =====
$HubUrl      = "wss://20-24-114-78.sslip.io/ws/terminal"
$DeviceName  = "your-device-name"
$DeviceToken = "REPLACE_WITH_YOUR_DEVICE_TOKEN"
$WorkDir     = Join-Path $env:USERPROFILE "mcp_work"

# 权限开关（可按需增删）：
#   --allow-write   允许写/改工作目录内文件
#   --allow-shell   允许执行命令（已内置高危毁灭命令硬拦截）
#   --confirm-shell 如需每条命令都手动敲 y 确认，可加上此项
$ExtraArgs   = @("--allow-write", "--allow-shell")
# =================================================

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
