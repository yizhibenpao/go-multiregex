[CmdletBinding()]
param(
  [ValidateRange(1, 1000000)]
  [int]$Iterations = 1000,
  [ValidateRange(1, 1000000)]
  [int]$BinaryIterations = 20,
  [string]$OutputDir = '',
  [string]$GoExecutable = 'go',
  [ValidateRange(1, 1000)]
  [int]$RssSampleMilliseconds = 10
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$scriptRoot = (Resolve-Path $PSScriptRoot).Path
$moduleRoot = (Resolve-Path (Join-Path $scriptRoot '..')).Path
$repoRoot = $moduleRoot

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $OutputDir = Join-Path ([IO.Path]::GetTempPath()) "acregexp-real-corpus-$stamp-$([guid]::NewGuid().ToString('N'))"
} else {
  $OutputDir = [IO.Path]::GetFullPath($OutputDir)
}

if (Test-Path -LiteralPath $OutputDir) {
  if (Get-ChildItem -LiteralPath $OutputDir -Force | Select-Object -First 1) {
    throw "OutputDir must not already contain files: $OutputDir"
  }
} else {
  New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

function Write-Utf8NoBom {
  param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][string]$Text
  )
  [IO.File]::WriteAllText($Path, $Text, [Text.UTF8Encoding]::new($false))
}

function Invoke-Go {
  param(
    [Parameter(Mandatory = $true)][string[]]$Arguments
  )
  & $GoExecutable @Arguments
  if ($LASTEXITCODE -ne 0) {
    throw "go command failed with exit code ${LASTEXITCODE}: go $($Arguments -join ' ')"
  }
}

function Get-Sha256 {
  param([Parameter(Mandatory = $true)][string]$Path)
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Invoke-Benchmark {
  param(
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][string[]]$Arguments,
    [Parameter(Mandatory = $true)][int]$SampleMilliseconds
  )
  $stdoutPath = Join-Path $OutputDir "$Name.json"
  $stderrPath = Join-Path $OutputDir "$Name.stderr"
  # Start-Process is used instead of piping a foreground invocation so the
  # benchmark harness can observe process-level resident memory without
  # adding allocations or timing work to the Go scanner.
  $argumentString = ($Arguments | ForEach-Object { '"' + ([string]$_).Replace('"', '\"') + '"' }) -join ' '
  $process = Start-Process -FilePath $cliPath -ArgumentList $argumentString `
    -WorkingDirectory $moduleRoot -RedirectStandardOutput $stdoutPath `
    -RedirectStandardError $stderrPath -PassThru
  [int64]$rssPeak = 0
  [int64]$privatePeak = 0
  while (-not $process.HasExited) {
    $process.Refresh()
    if ($process.WorkingSet64 -gt $rssPeak) {
      $rssPeak = $process.WorkingSet64
    }
    if ($process.PrivateMemorySize64 -gt $privatePeak) {
      $privatePeak = $process.PrivateMemorySize64
    }
    Start-Sleep -Milliseconds $SampleMilliseconds
  }
  $process.WaitForExit()
  $process.Refresh()
  if ($process.WorkingSet64 -gt $rssPeak) {
    $rssPeak = $process.WorkingSet64
  }
  if ($process.PrivateMemorySize64 -gt $privatePeak) {
    $privatePeak = $process.PrivateMemorySize64
  }
  $exitCode = [int]$process.ExitCode
  $process.Dispose()
  if ($exitCode -ne 0) {
    $diagnostic = Get-Content -LiteralPath $stderrPath -Raw -ErrorAction SilentlyContinue
    throw "$Name benchmark failed with exit code $exitCode`: $diagnostic"
  }
  if ((Get-Item -LiteralPath $stderrPath).Length -ne 0) {
    throw "$Name benchmark wrote diagnostics to stderr: $stderrPath"
  }
  try {
    $report = Get-Content -LiteralPath $stdoutPath -Raw | ConvertFrom-Json
    $report | Add-Member -NotePropertyName process_rss_peak_bytes `
      -NotePropertyValue $rssPeak -Force
    $report | Add-Member -NotePropertyName process_private_peak_bytes `
      -NotePropertyValue $privatePeak -Force
    $report | Add-Member -NotePropertyName process_rss_sample_ms `
      -NotePropertyValue $SampleMilliseconds -Force
    Write-Utf8NoBom -Path $stdoutPath -Text ($report | ConvertTo-Json -Depth 50)
    return $report
  } catch {
    throw "$Name benchmark did not produce valid JSON: $stdoutPath; $($_.Exception.Message)"
  }
}

function Assert-Report {
  param(
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)]$Report,
    [Parameter(Mandatory = $true)][string]$InputPath,
    [Parameter(Mandatory = $true)][int]$ExpectedIterations,
    [Parameter(Mandatory = $true)][string]$ExpectedScanPhase
  )
  if ($Report.schema -ne 1) {
    throw "$Name report schema=$($Report.schema), want 1"
  }
  if ($Report.input_bytes -ne (Get-Item -LiteralPath $InputPath).Length) {
    throw "$Name input byte count does not match the generated input"
  }
  if ($Report.input_sha256.ToLowerInvariant() -ne (Get-Sha256 $InputPath)) {
    throw "$Name input SHA-256 does not match the generated input"
  }
  if ($Report.rule_count -ne 8) {
    throw "$Name rule_count=$($Report.rule_count), want 8"
  }
  $measurements = @($Report.measurements)
  if (@($measurements | Where-Object { $_.phase -eq 'compile' }).Count -ne 1) {
    throw "$Name report does not contain exactly one compile measurement"
  }
  $scan = $measurements | Where-Object { $_.phase -eq $ExpectedScanPhase } | Select-Object -First 1
  if ($null -eq $scan) {
    throw "$Name report has no $ExpectedScanPhase measurement"
  }
  foreach ($measurement in $measurements) {
    if ($measurement.heap_alloc_peak_bytes -le 0 -or
        $measurement.heap_inuse_peak_bytes -le 0 -or
        $measurement.sys_peak_bytes -le 0) {
      throw "$Name report is missing observed heap/runtime peaks for phase $($measurement.phase)"
    }
  }
  if ($Report.process_rss_peak_bytes -le 0 -or $Report.process_private_peak_bytes -le 0) {
    throw "$Name report is missing process RSS/private-memory peaks"
  }
  if ($scan.iterations -ne $ExpectedIterations) {
    throw "$Name scan iterations=$($scan.iterations), want $ExpectedIterations"
  }
  return $scan
}

$sourceInput = Join-Path $OutputDir 'source-corpus.txt'
$binaryInput = Join-Path $OutputDir 'binary-corpus.bin'
$rulesPath = Join-Path $OutputDir 'rules.json'
$cliPath = Join-Path $OutputDir 'acregexp.exe'
$testBinaryPath = Join-Path $OutputDir 'acregexp.test.exe'

$sourceFiles = @(
  'runtime.go',
  'compile.go',
  'plan_api.go',
  'README.md'
)
$sourceBytes = [Collections.Generic.List[byte]]::new()
foreach ($relative in $sourceFiles) {
  $fullPath = Join-Path $repoRoot $relative
  if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
    throw "source corpus file does not exist: $fullPath"
  }
  $sourceBytes.AddRange([IO.File]::ReadAllBytes($fullPath))
  $separator = [Text.Encoding]::UTF8.GetBytes("`r`n--- $relative ---`r`n")
  $sourceBytes.AddRange($separator)
}
[IO.File]::WriteAllBytes($sourceInput, $sourceBytes.ToArray())

$rules = [ordered]@{
  rules = @(
    [ordered]@{ ID = 1; Name = 'go-declaration'; Expr = 'func [A-Za-z_][A-Za-z0-9_]*'; Priority = 0 },
    [ordered]@{ ID = 2; Name = 'resource-error'; Expr = 'ErrResourceLimit'; Priority = 1 },
    [ordered]@{ ID = 3; Name = 'vectored-api'; Expr = 'ScanVectored'; Priority = 2 },
    [ordered]@{ ID = 4; Name = 'comment'; Expr = '(?m)^//'; Priority = 3 },
    [ordered]@{ ID = 5; Name = 'go-test'; Expr = 'go test'; Priority = 4 },
    [ordered]@{ ID = 6; Name = 'byte-mz'; Expr = '\x4d\x5a'; Priority = 5 },
    [ordered]@{ ID = 7; Name = 'byte-pe'; Expr = '\x50\x45\x00\x00'; Priority = 6 },
    [ordered]@{ ID = 8; Name = 'nul'; Expr = '\x00'; Priority = 7 }
  )
  options = [ordered]@{ MatchMode = 1; EnableDFA = $true; EnableWM = $true }
}
Write-Utf8NoBom -Path $rulesPath -Text ($rules | ConvertTo-Json -Depth 8)

$oldCgoPresent = Test-Path Env:CGO_ENABLED
$oldCgo = $env:CGO_ENABLED
$location = Get-Location
try {
  $env:CGO_ENABLED = '0'
  Set-Location $moduleRoot
  Invoke-Go @('build', '-buildvcs=false', '-o', $cliPath, './cmd/acregexp')
  Invoke-Go @('test', '-buildvcs=false', '-c', '-o', $testBinaryPath, '.')
} finally {
  Set-Location $location
  if ($oldCgoPresent) {
    $env:CGO_ENABLED = $oldCgo
  } else {
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
  }
}

Copy-Item -LiteralPath $testBinaryPath -Destination $binaryInput -Force
$sourceCold = Invoke-Benchmark -Name 'source-cold' -SampleMilliseconds $RssSampleMilliseconds -Arguments @('-rules', $rulesPath, '-bench', "$Iterations", $sourceInput)
$sourceWarm = Invoke-Benchmark -Name 'source-warm' -SampleMilliseconds $RssSampleMilliseconds -Arguments @('-rules', $rulesPath, '-bench', "$Iterations", '-bench-stream', $sourceInput)
$binaryCold = Invoke-Benchmark -Name 'binary-cold' -SampleMilliseconds $RssSampleMilliseconds -Arguments @('-rules', $rulesPath, '-bench', "$BinaryIterations", $binaryInput)

$sourceColdScan = Assert-Report -Name 'source-cold' -Report $sourceCold -InputPath $sourceInput -ExpectedIterations $Iterations -ExpectedScanPhase 'cold-scan'
$sourceWarmScan = Assert-Report -Name 'source-warm' -Report $sourceWarm -InputPath $sourceInput -ExpectedIterations $Iterations -ExpectedScanPhase 'warm-stream'
$binaryColdScan = Assert-Report -Name 'binary-cold' -Report $binaryCold -InputPath $binaryInput -ExpectedIterations $BinaryIterations -ExpectedScanPhase 'cold-scan'
if ($sourceWarmScan.bytes_per_op -ne 0 -or $sourceWarmScan.allocs_per_op -ne 0) {
  throw "source warm-stream allocated: bytes_per_op=$($sourceWarmScan.bytes_per_op), allocs_per_op=$($sourceWarmScan.allocs_per_op)"
}
if ($binaryColdScan.scan.matches -le 0) {
  throw 'binary cold scan produced no matches; the high-density binary pressure fixture is invalid'
}

$ruleSetHashes = @($sourceCold.rule_set_sha256, $sourceWarm.rule_set_sha256, $binaryCold.rule_set_sha256 | Sort-Object -Unique)
if ($ruleSetHashes.Count -ne 1) {
  throw "benchmark reports disagree on rule_set_sha256: $($ruleSetHashes -join ', ')"
}
$cpu = $null
try {
  $cpu = Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1 -ExpandProperty Name
} catch {
  $cpu = 'unavailable'
}
$manifest = [ordered]@{
  schema = 1
  generated_at_utc = [DateTime]::UtcNow.ToString('o')
  go_version = (& $GoExecutable version).Trim()
  cgo_enabled = '0'
  goos = $sourceWarm.goos
  goarch = $sourceWarm.goarch
  gomaxprocs = $sourceWarm.gomaxprocs
  num_cpu = $sourceWarm.num_cpu
  cpu = $cpu
  iterations = $Iterations
  binary_iterations = $BinaryIterations
  source_input_bytes = (Get-Item -LiteralPath $sourceInput).Length
  source_input_sha256 = Get-Sha256 $sourceInput
  binary_input_bytes = (Get-Item -LiteralPath $binaryInput).Length
  binary_input_sha256 = Get-Sha256 $binaryInput
  rules_sha256 = Get-Sha256 $rulesPath
  rule_set_sha256 = $ruleSetHashes[0]
  reports = @('source-cold.json', 'source-warm.json', 'binary-cold.json')
}
Write-Utf8NoBom -Path (Join-Path $OutputDir 'manifest.json') -Text ($manifest | ConvertTo-Json -Depth 8)

Write-Output "real-corpus benchmark passed"
Write-Output "output_dir=$OutputDir"
Write-Output "source_bytes=$($manifest.source_input_bytes) source_sha256=$($manifest.source_input_sha256)"
Write-Output "binary_bytes=$($manifest.binary_input_bytes) binary_sha256=$($manifest.binary_input_sha256)"
Write-Output "source_cold_p50_ns=$($sourceColdScan.p50_ns) source_cold_p99_ns=$($sourceColdScan.p99_ns)"
Write-Output "source_warm_p50_ns=$($sourceWarmScan.p50_ns) source_warm_p99_ns=$($sourceWarmScan.p99_ns)"
Write-Output "binary_cold_p50_ns=$($binaryColdScan.p50_ns) binary_cold_p99_ns=$($binaryColdScan.p99_ns)"
$sourceColdCompile = @($sourceCold.measurements | Where-Object { $_.phase -eq 'compile' })[0]
$sourceWarmCompile = @($sourceWarm.measurements | Where-Object { $_.phase -eq 'compile' })[0]
$binaryColdCompile = @($binaryCold.measurements | Where-Object { $_.phase -eq 'compile' })[0]
Write-Output "source_cold_heap_peak_bytes=$($sourceColdCompile.heap_alloc_peak_bytes)"
Write-Output "source_warm_heap_peak_bytes=$($sourceWarmCompile.heap_alloc_peak_bytes)"
Write-Output "binary_cold_heap_peak_bytes=$($binaryColdCompile.heap_alloc_peak_bytes)"
Write-Output "source_warm_scan_heap_peak_bytes=$($sourceWarmScan.heap_alloc_peak_bytes)"
Write-Output "source_cold_process_rss_peak_bytes=$($sourceCold.process_rss_peak_bytes)"
Write-Output "source_warm_process_rss_peak_bytes=$($sourceWarm.process_rss_peak_bytes)"
Write-Output "binary_cold_process_rss_peak_bytes=$($binaryCold.process_rss_peak_bytes)"
