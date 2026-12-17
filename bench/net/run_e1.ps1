# E1 on Windows (not run yet): builds the client and the two Goose servers, runs each for N in 100, 1000, 10000.
# usage: powershell -File bench\net\run_e1.ps1 -Goose C:\path\goose.exe [-Reps 3] [-Updates 50] [-Cc gcc]
# The epoll server is Linux only, so Windows compares hub and perstream (and hub_n once it exists).
# The client reads the server's CPU and working set through the process handle (GetProcessTimes,
# GetProcessMemoryInfo); VmRSS in its output means working set here, VmHWM the peak. tcp_mem_pages is -1.
# Servers are started and stopped by their own process id only.
param(
    [Parameter(Mandatory = $true)][string]$Goose,
    [int]$Reps = 3,
    [int]$Updates = 50,
    [int[]]$Sizes = @(100, 1000, 10000),
    [string]$Cc = "gcc"          # any C compiler that takes gcc options (MinGW gcc, clang)
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$out = Join-Path $env:TEMP "e1-bin"
New-Item -ItemType Directory -Force $out | Out-Null
$env:GOOSE_HOME = Join-Path $env:TEMP "goose-home-e1"

& $Cc -O2 -o "$out\e1_client.exe" "$here\e1_client.c" -lws2_32 -lpsapi
& $Goose build "$here\hub.goose" --offline -o "$out\e1_hub.exe" | Out-Null
& $Goose build "$here\perstream.goose" --offline -o "$out\e1_per.exe" | Out-Null
$servers = @{ hub = "$out\e1_hub.exe"; perstream = "$out\e1_per.exe" }
if (Test-Path "$here\hub_n.goose") {
    & $Goose build "$here\hub_n.goose" --offline -o "$out\e1_hubn.exe" | Out-Null
    $servers["hub_n"] = "$out\e1_hubn.exe"
}

$port = 19000
foreach ($n in $Sizes) {
    foreach ($rep in 1..$Reps) {
        foreach ($name in ($servers.Keys | Sort-Object)) {
            $port++
            $srv = Start-Process -FilePath $servers[$name] -ArgumentList "$port", "100" -PassThru -WindowStyle Hidden
            try {
                Start-Sleep -Seconds 1
                $line = & "$out\e1_client.exe" 127.0.0.1 $port $n $Updates $srv.Id 2>&1 | Select-Object -Last 1
                "$name $line"
            } finally {
                Stop-Process -Id $srv.Id -Force
            }
        }
    }
}
