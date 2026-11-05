[CmdletBinding()]
param(
  [string]$Counts = '1000,10000,20000',
  [ValidateRange(1, 1000000)]
  [int]$Iterations = 20,
  [string]$Modes = 'byte,utf8',
  [string]$OutputDir = '',
  [string]$GoExecutable = 'go',
  [ValidateRange(1, 1000)]
  [int]$RssSampleMilliseconds = 10
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$countList = [Collections.Generic.List[int]]::new()
foreach ($rawCount in $Counts.Split(',')) {
    $value = 0
    if (-not [int]::TryParse($rawCount.Trim(), [Globalization.NumberStyles]::Integer,
        [Globalization.CultureInfo]::InvariantCulture, [ref]$value)) {
      throw "Counts must be comma-separated integers: $rawCount"
    }
    [void]$countList.Add($value)
}
if ($countList.Count -eq 0) {
  throw 'Counts must contain at least one rule count'
}
foreach ($count in $countList) {
  if ($count -lt 1 -or $count -gt 20000) {
    throw "Counts must be in the range 1..20000: $count"
  }
}
$modeList = [Collections.Generic.List[string]]::new()
foreach ($rawMode in $Modes.Split(',')) {
  $mode = $rawMode.Trim()
  if ($mode) {
    [void]$modeList.Add($mode)
  }
}
if ($modeList.Count -eq 0) {
  throw 'Modes must contain at least one comma-separated mode'
}
foreach ($mode in $modeList) {
  if ($mode -notin @('byte', 'utf8')) {
    throw "Modes must contain only byte or utf8: $mode"
  }
}

$scriptRoot = (Resolve-Path $PSScriptRoot).Path
$moduleRoot = (Resolve-Path (Join-Path $scriptRoot '..')).Path

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
  $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
  $OutputDir = Join-Path ([IO.Path]::GetTempPath()) `
    "acregexp-p9-scale-$stamp-$([guid]::NewGuid().ToString('N'))"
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

function Get-Sha256 {
  param([Parameter(Mandatory = $true)][string]$Path)
  (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function New-MixedRules {
  param(
    [Parameter(Mandatory = $true)][int]$Count,
    [Parameter(Mandatory = $true)][bool]$Utf8
  )
  $rules = [Collections.Generic.List[object]]::new()
  for ($index = 0; $index -lt $Count; $index++) {
    $token = $index.ToString('D5')
    $prefix = if ($Utf8) { '字' } else { '' }
    $expr = switch ($index % 5) {
      0 { "${prefix}lit${token}" }
      1 { "${prefix}pre${token}[ab]" }
      2 { "(?:${prefix}alt${token}[ab]|${prefix}alt${token}[cd])" }
      3 { "[0-9]{0,3}${prefix}rep${token}[a-z]+" }
      default { "${prefix}dot${token}.*?[ab]" }
    }
    $rules.Add([ordered]@{
        ID       = [uint32]($index + 1)
        Name     = "mixed-$index"
        Expr     = $expr
        Priority = -$index
      })
  }
  $inputMode = if ($Utf8) { 1 } else { 0 }
  [ordered]@{
    rules   = $rules
    options = [ordered]@{
      InputMode = $inputMode
      MatchMode = 1
      EnableWM  = $true
      EnableDFA = $true
      Limits    = [ordered]@{
        MaxACBytes    = 8MB
        MaxDFAStates  = 128
        MaxDFABytes   = 256KB
      }
    }
  }
}

function New-MixedInput {
  param([Parameter(Mandatory = $true)][bool]$Utf8)
  if ($Utf8) {
    $block = 'xxx 字lit00000 xxx 字pre00001a xxx 字alt00002d ' +
      '12字rep00003tail xxx 字dot00004--b xxx' + "`n"
  } else {
    $block = 'xxx lit00000 xxx pre00001a xxx alt00002d ' +
      '12rep00003tail xxx dot00004--b xxx' + "`n"
  }
  $builder = [Text.StringBuilder]::new()
  while ($builder.Length -lt 65536) {
    [void]$builder.Append($block)
  }
  $builder.ToString()
}

function Invoke-Go {
  param([Parameter(Mandatory = $true)][string[]]$Arguments)
  Push-Location -LiteralPath $moduleRoot
  try {
    & $GoExecutable @Arguments
    if ($LASTEXITCODE -ne 0) {
      throw "go command failed with exit code ${LASTEXITCODE}: go $($Arguments -join ' ')"
    }
  } finally {
    Pop-Location
  }
}

function Invoke-ScaleBenchmark {
  param(
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][string]$RulesPath,
    [Parameter(Mandatory = $true)][string]$InputPath
  )
  $stdoutPath = Join-Path $OutputDir "$Name.json"
  $stderrPath = Join-Path $OutputDir "$Name.stderr"
  $arguments = @('-rules', $RulesPath, '-bench', "$Iterations", $InputPath)
  $argumentString = ($arguments | ForEach-Object {
      '"' + ([string]$_).Replace('"', '\"') + '"'
    }) -join ' '
  $process = Start-Process -FilePath $cliPath -ArgumentList $argumentString `
    -WorkingDirectory $moduleRoot -WindowStyle Hidden `
    -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath -PassThru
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
    Start-Sleep -Milliseconds $RssSampleMilliseconds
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
    throw "$Name benchmark wrote diagnostics to stderr"
  }
  $report = Get-Content -LiteralPath $stdoutPath -Raw | ConvertFrom-Json
  $report | Add-Member -NotePropertyName process_rss_peak_bytes `
    -NotePropertyValue $rssPeak -Force
  $report | Add-Member -NotePropertyName process_private_peak_bytes `
    -NotePropertyValue $privatePeak -Force
  $report | Add-Member -NotePropertyName process_rss_sample_ms `
    -NotePropertyValue $RssSampleMilliseconds -Force
  Write-Utf8NoBom -Path $stdoutPath -Text ($report | ConvertTo-Json -Depth 50)
  $report
}

$cliPath = Join-Path $OutputDir 'acregexp.exe'
$oldCgoPresent = Test-Path Env:CGO_ENABLED
$oldCgo = $env:CGO_ENABLED
try {
  $env:CGO_ENABLED = '0'
  Invoke-Go @('build', '-buildvcs=false', '-o', $cliPath, './cmd/acregexp')
} finally {
  if ($oldCgoPresent) {
    $env:CGO_ENABLED = $oldCgo
  } else {
    Remove-Item Env:CGO_ENABLED -ErrorAction SilentlyContinue
  }
}

$entries = [Collections.Generic.List[object]]::new()
foreach ($mode in $modeList) {
  $utf8 = $mode -eq 'utf8'
  foreach ($count in $countList) {
    $name = "mixed-$mode-$count"
    $rulesPath = Join-Path $OutputDir "$name.rules.json"
    $inputPath = Join-Path $OutputDir "$name.input"
    $rules = New-MixedRules -Count $count -Utf8 $utf8
    Write-Utf8NoBom -Path $rulesPath -Text ($rules | ConvertTo-Json -Depth 8)
    Write-Utf8NoBom -Path $inputPath -Text (New-MixedInput -Utf8 $utf8)
    $report = Invoke-ScaleBenchmark -Name $name -RulesPath $rulesPath -InputPath $inputPath
    if ($report.schema -ne 1 -or $report.rule_count -ne $count) {
      throw "$name report schema/rule count mismatch"
    }
    if ($report.input_sha256.ToLowerInvariant() -ne (Get-Sha256 $inputPath)) {
      throw "$name input SHA-256 mismatch"
    }
    $expectedInputMode = if ($utf8) { 1 } else { 0 }
    if ($report.options.InputMode -ne $expectedInputMode) {
      throw "$name input mode mismatch: got $($report.options.InputMode), want $expectedInputMode"
    }
    $measurements = @($report.measurements)
    $coldScan = $measurements | Where-Object { $_.phase -eq 'cold-scan' } | Select-Object -First 1
    if ($null -eq $coldScan.scan -or $coldScan.scan.matches -le 0) {
      throw "$name produced no matches in the deterministic mixed-input fixture"
    }
    foreach ($phase in @('compile', 'cold-scan')) {
      $measurement = $measurements | Where-Object { $_.phase -eq $phase } | Select-Object -First 1
      if ($null -eq $measurement -or $measurement.p50_ns -le 0 -or
          $measurement.p95_ns -le 0 -or $measurement.p99_ns -le 0) {
        throw "$name missing p50/p95/p99 for $phase"
      }
    }
    if ($report.process_rss_peak_bytes -le 0 -or $report.process_private_peak_bytes -le 0) {
      throw "$name missing process memory peak"
    }
    $entries.Add([ordered]@{
        name                   = $name
        mode                   = $mode
        rule_count             = $count
        rules_sha256            = Get-Sha256 $rulesPath
        input_sha256            = Get-Sha256 $inputPath
        report                 = "$name.json"
        process_rss_peak_bytes  = $report.process_rss_peak_bytes
        process_private_peak_bytes = $report.process_private_peak_bytes
      })
  }
}

$manifest = [ordered]@{
  schema             = 1
  generated_at_utc   = [DateTime]::UtcNow.ToString('o')
  go_version         = (& $GoExecutable version).Trim()
  cgo_enabled        = '0'
  goos               = (& $GoExecutable env GOOS)
  goarch              = (& $GoExecutable env GOARCH)
  iterations         = $Iterations
  rss_sample_ms      = $RssSampleMilliseconds
  counts             = @($countList)
  modes              = @($modeList)
  entries            = $entries
}
Write-Utf8NoBom -Path (Join-Path $OutputDir 'manifest.json') `
  -Text ($manifest | ConvertTo-Json -Depth 12)

Write-Output 'P9 scale benchmark passed'
Write-Output "output_dir=$OutputDir"
Write-Output "counts=$($countList -join ',') modes=$($modeList -join ',') iterations=$Iterations"
