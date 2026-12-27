# Windows Server 2022, PowerShell 7. Passive, local, volume-wide observations.
param([Parameter(Mandatory)][string]$Directory)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$clock = [Diagnostics.Stopwatch]::StartNew()
$timeoutMs = 16 * 60 * 1000

function Read-VolumeSample([string]$Drive) {
    $rows = @(Get-CimInstance -ClassName Win32_PerfRawData_PerfDisk_LogicalDisk -Filter "Name='$Drive'" -OperationTimeoutSec 5)
    if ($rows.Count -ne 1 -or $rows[0].Name -ne $Drive) { throw 'volume' }
    $raw = $rows[0]
    $values = @{ at = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
    foreach ($field in @(
        'DiskWritesPerSec', 'DiskWriteBytesPerSec', 'AvgDiskSecPerWrite', 'AvgDiskSecPerWrite_Base',
        'Frequency_PerfTime', 'Timestamp_Sys100NS', 'AvgDiskQueueLength', 'AvgDiskWriteQueueLength'
    )) {
        if ($null -eq $raw.$field) { throw 'counter' }
        # Preserve the low bits of cumulative uint64 counters through subtraction.
        $values[$field] = [decimal]$raw.$field
    }
    if ($values.Frequency_PerfTime -le 0 -or $values.Timestamp_Sys100NS -le 0) { throw 'clock' }
    return $values
}

function Get-DwordDelta([decimal]$Current, [decimal]$Previous) {
    # PERF_AVERAGE_TIMER and its base are DWORDs. At most one wrap per sample.
    $delta = $Current - $Previous
    if ($delta -lt 0) { $delta += 4294967296 }
    return $delta
}

function Measure-VolumeInterval($Before, $After) {
    # https://learn.microsoft.com/en-us/windows/win32/perfctrs/calculating-counter-values
    # https://learn.microsoft.com/en-us/windows/win32/wmisdk/queue-length-algorithm-counter-types
    $ticks = $After.Timestamp_Sys100NS - $Before.Timestamp_Sys100NS
    $total = $After.AvgDiskQueueLength - $Before.AvgDiskQueueLength
    $queued = $After.AvgDiskWriteQueueLength - $Before.AvgDiskWriteQueueLength
    $bytes = $After.DiskWriteBytesPerSec - $Before.DiskWriteBytesPerSec
    $writes = Get-DwordDelta $After.DiskWritesPerSec $Before.DiskWritesPerSec
    $operations = Get-DwordDelta $After.AvgDiskSecPerWrite_Base $Before.AvgDiskSecPerWrite_Base
    $timer = Get-DwordDelta $After.AvgDiskSecPerWrite $Before.AvgDiskSecPerWrite
    if ($ticks -le 0 -or $After.at -le $Before.at -or $After.Frequency_PerfTime -ne $Before.Frequency_PerfTime -or
        $total -lt 0 -or $queued -lt 0 -or $bytes -lt 0 -or $writes -ne $operations) { throw 'discontinuity' }

    $writeMs = $null
    if ($writes -gt 0) {
        $writeMs = [double]($timer * 1000 / $After.Frequency_PerfTime / $operations)
    }
    # Report deltas, not rates. Queue lengths are time averages over the actual sample.
    return [ordered]@{
        at = $After.at
        writes = [long]$writes
        bytes = [long]$bytes
        writeMs = $writeMs
        queue = [double]($total / $ticks)
        writeQueue = [double]($queued / $ticks)
        intervalMs = [double]($ticks / 10000)
    }
}

$stage = 'directory'
try {
    $folder = Get-Item -LiteralPath $Directory -Force
    if (-not $IsWindows -or $folder -isnot [IO.DirectoryInfo]) { throw 'directory' }
    # Do not silently measure a junction's parent drive or fall back to _Total.
    for ($parent = $folder; $null -ne $parent; $parent = $parent.Parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'mount' }
    }
    $drive = $folder.Root.FullName.TrimEnd('\')
    if ($drive -notmatch '^[A-Za-z]:$') { throw 'drive' }
    $ready = [IO.Path]::Combine($folder.FullName, 'disk.ready')
    $stop = [IO.Path]::Combine($folder.FullName, 'disk.stop')
    $output = [IO.Path]::Combine($folder.FullName, 'disk.ndjson')
    if ([IO.File]::Exists($stop)) { exit 0 }
    if ([IO.File]::Exists($ready)) { throw 'stale' }

    $stage = 'baseline'
    $before = Read-VolumeSample $drive
    $next = $clock.ElapsedMilliseconds + 1000
    $stage = 'output'
    $stream = [IO.File]::Open($output, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    try {
        $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
        try {
            $writer.AutoFlush = $true
            [IO.File]::Open($ready, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read).Dispose()
            while (-not [IO.File]::Exists($stop)) {
                $now = $clock.ElapsedMilliseconds
                if ($now -ge $timeoutMs) { $stage = 'timeout'; throw 'timeout' }
                if ($now -lt $next) {
                    [Threading.Thread]::Sleep([int][Math]::Min([long]100, ($next - $now)))
                    continue
                }
                $stage = 'counters'
                $after = Read-VolumeSample $drive
                if ($after.Timestamp_Sys100NS -eq $before.Timestamp_Sys100NS) {
                    # A cached sample has no interval. Wait for a new timestamp.
                    [Threading.Thread]::Sleep(100)
                    continue
                }
                $stage = 'interval'
                $row = Measure-VolumeInterval $before $after
                $stage = 'output'
                $writer.WriteLine((ConvertTo-Json -InputObject $row -Compress))
                $before = $after
                # Monotonic schedule. Do not invent missing observations after a stall.
                do { $next += 1000 } while ($next -le $clock.ElapsedMilliseconds)
            }
        } finally { $writer.Dispose() }
    } finally { $stream.Dispose() }
} catch {
    [Console]::Error.WriteLine("disk_$stage")
    exit 1
}
