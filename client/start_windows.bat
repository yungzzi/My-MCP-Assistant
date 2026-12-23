@echo off
setlocal
chcp 65001 >nul
REM ===== Edit the settings below =====
set "BACKWIRE_URL=wss://20.24.114.78/ws/terminal"
set "BACKWIRE_NAME=your-device-name"
set "BACKWIRE_TOKEN=REPLACE_WITH_YOUR_DEVICE_TOKEN"
set "BACKWIRE_WORKDIR=%USERPROFILE%\mcp_work"
REM ===================================
REM First time: pip install websockets
REM Optional: add --confirm-shell to prompt before every command
python "%~dp0mcp_client.py" --allow-write --allow-shell %*
pause
