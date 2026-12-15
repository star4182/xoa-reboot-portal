@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo [*] 正在启动 XOA 虚拟机应急重启台...
python app.py
pause
