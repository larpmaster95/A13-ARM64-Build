@echo off
cd /d "%~dp0"
python -u apply-selinux-dsu-patch.py
if errorlevel 1 echo Patch failed. Original DSU ZIP was not modified.
pause
