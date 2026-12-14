param(
    [string]$Python = "python"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $Root

& $Python -m compileall -q bitshare
if (-not $?) { exit 1 }
& $Python -m unittest discover tests -v
if (-not $?) { exit 1 }

if (Test-Path -LiteralPath "dist") {
    Remove-Item -LiteralPath "dist" -Recurse -Force
}

& $Python -m build
if (-not $?) { exit 1 }

& $Python -m PyInstaller --noconfirm --clean --onefile --name BitShare --collect-all cryptography --paths . scripts/entrypoint.py
if (-not $?) { exit 1 }

$lines = Get-ChildItem -LiteralPath "dist" -File |
    Where-Object { $_.Extension -in ".whl", ".exe" } |
    Sort-Object Name |
    ForEach-Object {
        $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLower()
        "$hash  $($_.Name)"
    }
$lines | Set-Content -LiteralPath "dist\SHA256SUMS.txt" -Encoding ascii
Write-Host "Release artifacts:"
Get-ChildItem -LiteralPath "dist" -File | ForEach-Object { Write-Host "  $($_.FullName)" }
