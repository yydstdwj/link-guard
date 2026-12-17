@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title 反诈链接体检
rem 反诈链接体检 · Windows 一键启动（不需要 Docker，只需要 Python 3.8+）
rem 双击运行；关闭这个黑色窗口即停止服务。

set "PY="
where py >nul 2>nul && py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>nul && set "PY=py -3"
if not defined PY (
  where python >nul 2>nul && python -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)" >nul 2>nul && set "PY=python"
)
if not defined PY (
  echo.
  echo  没有找到 Python 3.8 或更高版本。
  echo  请到 https://www.python.org/downloads/windows/ 下载安装，
  echo  安装时务必勾选 "Add python.exe to PATH"，装好后重新双击本文件。
  echo  （Windows 7 最高只能装 Python 3.8）
  echo.
  pause
  exit /b 1
)
set PYTHONIOENCODING=utf-8
echo.
echo  本机局域网 IP（手机连同一网络后，用 http://IP:8080/ 访问）：
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /c:"IPv4"') do echo    %%a
echo.
echo  第一次运行如果弹出 Windows 防火墙提示，请选择“允许访问”。
echo.
%PY% server\app.py %*
echo.
echo  服务已停止。
pause
