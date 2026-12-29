# Antigravity Lifecycle Hook (`SessionStart` + `PreInvocation`)
# Auto-injects `gmem wake` on session start, after any manual/auto compaction (`"type":"CHECKPOINT"`),
# or when `CHARTER rev` bumps. Zero external deps; strictly fail-open (`{}`).
$ErrorActionPreference = 'SilentlyContinue'

function Emit-Empty {
    [Console]::Out.Write("{}`n")
    exit 0
}

try {
    $raw = [Console]::In.ReadToEnd()
    if ([string]::IsNullOrWhiteSpace($raw)) { Emit-Empty }
    $inp = $raw | ConvertFrom-Json
} catch {
    Emit-Empty
}

$ev = [string]$inp.hookEventName
$invNum = 0
if ($null -ne $inp.invocationNum) { $invNum = [int]$inp.invocationNum }
if ($ev -eq 'PreInvocation' -and $invNum -gt 0) { Emit-Empty }

# Resolve repo root (prefer payload cwd, fall back to parent of .agents/)
$repoRoot = [string]$inp.cwd
if ([string]::IsNullOrWhiteSpace($repoRoot) -or -not (Test-Path $repoRoot)) {
    $repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
}
if (-not (Test-Path (Join-Path $repoRoot '.gfork\sdlc.jsonl'))) { Emit-Empty }

# Find gmem binary (local staged build first, then PATH)
$gmem = Join-Path $repoRoot 'build_win\gmem.exe'
if (-not (Test-Path $gmem)) {
    $cmd = Get-Command gmem -ErrorAction SilentlyContinue
    if ($null -ne $cmd) { $gmem = $cmd.Source } else { Emit-Empty }
}

# Detect current compaction checkpoint count in transcript.jsonl
$ckptCount = 0
$tp = [string]$inp.transcriptPath
if (-not [string]::IsNullOrWhiteSpace($tp) -and (Test-Path $tp)) {
    try {
        $text = [System.IO.File]::ReadAllText($tp, [System.Text.Encoding]::UTF8)
        $ckptCount = ([regex]::Matches($text, '"type"\s*:\s*"CHECKPOINT"')).Count
    } catch {}
}

# Detect current CHARTER revision cheaply from .gfork/sdlc.jsonl
$charterRev = 0
try {
    $sdlcLines = [System.IO.File]::ReadAllLines((Join-Path $repoRoot '.gfork\sdlc.jsonl'), [System.Text.Encoding]::UTF8)
    for ($i = $sdlcLines.Length - 1; $i -ge 0; $i--) {
        if ($sdlcLines[$i] -match '"kind":"CHARTER"' -and $sdlcLines[$i] -match '"rev":(\d+)') {
            $charterRev = [int]$matches[1]
            break
        }
    }
} catch {}

# Load per-conversation hook state under artifactDirectoryPath/scratch/
$convId = [string]$inp.conversationId
if ([string]::IsNullOrWhiteSpace($convId)) { $convId = 'default' }
$artDir = [string]$inp.artifactDirectoryPath
$statePath = $null
$prevCkpt = -1
$prevRev = -1
if (-not [string]::IsNullOrWhiteSpace($artDir)) {
    $scratchDir = Join-Path $artDir 'scratch'
    $statePath = Join-Path $scratchDir ".gmem_wake_$convId.json"
    if (Test-Path $statePath) {
        try {
            $st = Get-Content $statePath -Raw | ConvertFrom-Json
            if ($null -ne $st.ckpt) { $prevCkpt = [int]$st.ckpt }
            if ($null -ne $st.rev)  { $prevRev  = [int]$st.rev }
        } catch {}
    }
}

$lastInput = [string]$inp.lastUserInput
$isCompactCmd = ($lastInput -match '^\s*/compact\b')
$reason = ''
if ($ev -eq 'SessionStart') {
    $reason = 'session_start'
} elseif ($ckptCount -gt $prevCkpt -and $prevCkpt -ge 0) {
    $reason = 'post_compaction'
} elseif ($isCompactCmd) {
    $reason = 'compact_command'
} elseif ($prevRev -ge 0 -and $charterRev -gt $prevRev) {
    $reason = 'charter_updated'
} elseif ($prevCkpt -lt 0 -and $ckptCount -gt 0) {
    # First turn we ever saw in an already-compacted conversation
    $reason = 'post_compaction'
}

# Persist state even on no-op first turn so baseline is recorded
if ($null -ne $statePath) {
    try {
        $sd = Split-Path -Parent $statePath
        if (-not (Test-Path $sd)) { New-Item -ItemType Directory -Force -Path $sd | Out-Null }
        $obj = @{ ckpt = $ckptCount; rev = $charterRev } | ConvertTo-Json -Compress
        [System.IO.File]::WriteAllText($statePath, $obj, [System.Text.Encoding]::UTF8)
    } catch {}
}

if ([string]::IsNullOrEmpty($reason)) { Emit-Empty }

# Pick role cleanly from user input
$isResearch = ($lastInput -match '(?i)^\s*(/btw\b|btw\b|research\b)')
$role = if ($isResearch) { 'researcher' } else { 'implementor' }

$wakeOut = ''
try {
    if ($role -eq 'researcher') {
        $w1 = (& $gmem wake --role=researcher --dir $repoRoot 2>$null) -join "`n"
        $w2 = (& $gmem sdlc status --dir $repoRoot 2>$null) -join "`n"
        $wakeOut = "$w1`n$w2"
    } else {
        $wakeOut = (& $gmem wake --role=implementor --next --dir $repoRoot 2>$null) -join "`n"
    }
} catch {
    Emit-Empty
}
if ([string]::IsNullOrWhiteSpace($wakeOut)) { Emit-Empty }

$footer = if ($role -eq 'implementor') {
    "Resume cleanly from this live gmem wake state and continue working through the active CONTRACTED queue continuously."
} else {
    "Aligned with live CHARTER, active queue, and Dropped-For-Now ideas."
}
$msg = "[Auto gmem wake ($reason, role=$role)]`n$wakeOut`n$footer"

$payload = @{
    injectSteps = @(
        @{
            systemMessage = @{
                systemMessage = $msg
            }
        }
    )
}
$jsonOut = $payload | ConvertTo-Json -Depth 6 -Compress
[Console]::Out.Write("$jsonOut`n")
exit 0
