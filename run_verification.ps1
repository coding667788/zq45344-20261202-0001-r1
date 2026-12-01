# 一键验证：单元测试 + 端到端演示（含 4 事件夹具暴力枚举交叉验证）。
# 用法：在仓库根目录执行  powershell -ExecutionPolicy Bypass -File .\run_verification.ps1
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$env:PYTHONIOENCODING = "utf-8"

Write-Host "=== 1/2 单元测试 ===" -ForegroundColor Cyan
python -B -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { throw "单元测试失败" }

Write-Host "=== 2/2 端到端演示与枚举交叉验证 ===" -ForegroundColor Cyan
python -B scripts/run_demo.py
if ($LASTEXITCODE -ne 0) { throw "演示/交叉验证失败" }

Write-Host "全部验证通过。报告见 output/。" -ForegroundColor Green
