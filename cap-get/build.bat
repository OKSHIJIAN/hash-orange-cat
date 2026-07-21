@echo off
chcp 65001 >nul
title 哈希橘猫 · 握手包捕获工具 打包脚本

echo ============================================
echo   哈希橘猫 · 握手包捕获工具
echo   PyInstaller 打包脚本
echo ============================================
echo.

REM 检查 PyInstaller 是否安装
pip show pyinstaller >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] 未检测到 PyInstaller，正在安装...
    pip install pyinstaller
)

echo [*] 正在安装依赖...
pip install -r requirements.txt

echo [*] 开始打包...
pyinstaller --onefile --windowed --name "CapGet" --icon=NUL ^
    --add-data "tools;tools" ^
    --hidden-import=ttkbootstrap ^
    --hidden-import=queue ^
    --noconfirm ^
    cap_get.py

echo.
echo ============================================
echo   打包完成!
echo   输出文件: dist\CapGet.exe
echo ============================================
echo.
pause
