@echo off
setlocal DisableDelayedExpansion
if not "%~1"=="" set "NB_PROFILE=%~1"
if not "%~2"=="" set "NB_SSH_HOST=%~2"
"%~dp0NetBridge.exe" --publish-domains
exit /b %errorlevel%
