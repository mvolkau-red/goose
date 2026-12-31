# Thin fail-open forwarder to pure-Goose `gmem sdlc hook` (utf-8 no-BOM safe on PS 5.1)
$ErrorActionPreference = 'SilentlyContinue'
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding  = $utf8NoBom
[Console]::OutputEncoding = $utf8NoBom
$OutputEncoding           = $utf8NoBom
$raw = [Console]::In.ReadToEnd()
$gmem = $null
if (Test-Path "$PSScriptRoot\..\..\build_win\gmem.exe") { $gmem = "$PSScriptRoot\..\..\build_win\gmem.exe" }
elseif ($cmd = Get-Command gmem -ErrorAction SilentlyContinue) { $gmem = $cmd.Source }
if (-not $gmem -or [string]::IsNullOrWhiteSpace($raw)) { Write-Output '{}'; exit 0 }
$out = $raw | & $gmem sdlc hook 2>$null
if ([string]::IsNullOrWhiteSpace($out)) { Write-Output '{}' } else { Write-Output $out }
exit 0
