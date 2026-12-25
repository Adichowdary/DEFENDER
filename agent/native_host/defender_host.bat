@echo off
setlocal
set "AGENT_ROOT=%~dp0.."
set "PYTHONPATH=%AGENT_ROOT%"
python -u -m defender_agent.main
