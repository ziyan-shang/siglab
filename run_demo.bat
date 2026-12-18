@echo off
title SigLab - Digital Signature Demo
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
    echo Python 3.8+ not found. Please install Python and add it to PATH.
    pause
    exit /b 1
)
python siglab_cli.py
pause
