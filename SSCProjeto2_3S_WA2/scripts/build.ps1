# Compiles everything into ./out (JDK 17+, BouncyCastle in lib/)
# Usage: powershell -ExecutionPolicy Bypass -File scripts\build.ps1
Set-Location (Join-Path $PSScriptRoot "..")
Remove-Item out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory out | Out-Null
$src = Get-ChildItem common, streamserver, streamproxy, authserver, tools -Filter *.java -Recurse | ForEach-Object { $_.FullName }
javac -cp "lib/*" -d out $src
if ($LASTEXITCODE -eq 0) { Write-Host "built into ./out" } else { exit $LASTEXITCODE }
