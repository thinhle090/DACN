@echo off
chcp 65001 >nul
title Malware Checker Web Server
echo ========================================
echo 🛡️  Hệ thống đa phương thức phát hiện mã độc
echo ========================================
echo.
echo Đang khởi động web server...
echo.
echo Mở trình duyệt tại: http://localhost:5000
echo Nhấn Ctrl+C để dừng server
echo.
echo ========================================
echo.

C:\Users\nhath\AppData\Local\Programs\Python\Python312\python.exe app.py

pause


