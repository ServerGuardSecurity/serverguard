<#
.SYNOPSIS
    Runs the Python tests of ServerGuard and keeps the reports of every run.

.DESCRIPTION
    Each run gets test-reports\<date_time>_tests\ with:
      test-run.log   detailed log (DEBUG), including full tracebacks of failures
      junit.xml      JUnit XML report
      report.html    HTML report
      summary.txt    passed / failed / skipped / errors, duration, tracebacks
      summary.json   the same for programs

    Integration tests need SERVERGUARD_TEST_DSN (a PostgreSQL server where test
    databases may be created); agent tests need Linux. Without them they are
    reported as skipped, with the reason.

.EXAMPLE
    .\run_tests.ps1
    .\run_tests.ps1 -Marker unit
    .\run_tests.ps1 -Marker "security and not integration"
    .\run_tests.ps1 -- -k invitation -x
#>
param(
    [string]$Marker = '',
    [switch]$SkipInstall,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$PytestArgs = @()
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'tools\dev_env.ps1')

try {
    $python = Get-DevPython -SkipInstall:$SkipInstall
} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 3
}

$reports = New-ReportFolder -Kind 'tests'
$arguments = @(
    '-m', 'pytest',
    "--junitxml=$reports\junit.xml", '-o', 'junit_family=xunit2',
    "--log-file=$reports\test-run.log", '--log-file-level=DEBUG',
    "--sg-report-dir=$reports"
)
if ($Marker) { $arguments += @('-m', $Marker) }
$arguments += ($PytestArgs | Where-Object { $_ -ne '--' })

Push-Location $PSScriptRoot
try {
    & $python @arguments
    $code = $LASTEXITCODE
} finally {
    Pop-Location
}

$summary = Join-Path $reports 'summary.txt'
if (Test-Path $summary) {
    Write-Host ''
    Get-Content $summary -TotalCount 9 | ForEach-Object { Write-Host "  $_" }
}
Write-Host "Reports: $reports"
# pytest: 0 passed, 1 tests failed, 2 interrupted, 3 internal error, 4 usage error, 5 no tests collected
exit $code
