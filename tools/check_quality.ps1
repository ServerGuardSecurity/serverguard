<#
.SYNOPSIS
    Quality checks of ServerGuard; started by check_quality.bat in the project root.

.DESCRIPTION
    Python: Ruff lint, Ruff format check, dependency consistency, pip check,
    mypy (informational: reported, does not fail the run).
    C++: builds the Desktop client and the tests in build\quality with
    -Wall -Wextra; any compiler warning fails the check. Runs the Qt Test
    programs that need no server (sshidentity_test).
    Tests: run_tests.ps1.

    Exit code 0 when every blocking check passed, 1 otherwise, 3 when the
    Python environment could not be prepared.

    The Qt toolchain is looked up in SERVERGUARD_QT_DIR (default
    C:\Qt\6.12.0\mingw_64) and C:\Qt\Tools; without it the C++ check is skipped.
#>
param(
    [switch]$SkipCpp,
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'dev_env.ps1')

try {
    $python = Get-DevPython
} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    exit 3
}

$reports = New-ReportFolder -Kind 'quality'
$results = New-Object System.Collections.Generic.List[object]

function Invoke-Check {
    param([string]$Name, [scriptblock]$Command, [switch]$Informational)

    Write-Host ''
    Write-Host "=== $Name" -ForegroundColor Cyan
    $log = Join-Path $reports (($Name -replace '[^A-Za-z0-9]+', '_').Trim('_') + '.log')
    $started = Get-Date
    $output = & $Command 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $output | Set-Content -Path $log -Encoding utf8
    $output | Select-Object -Last 25 | ForEach-Object { Write-Host "  $_" }
    $status = if ($code -eq 0) { 'PASSED' } elseif ($Informational) { 'REPORTED' } else { 'FAILED' }
    $results.Add([pscustomobject]@{
        Check = $Name; Status = $status; Seconds = [math]::Round(((Get-Date) - $started).TotalSeconds, 1); Log = $log
    })
}

function Add-Skipped {
    param([string]$Name, [string]$Reason)
    Write-Host ''
    Write-Host "=== $Name : SKIPPED ($Reason)" -ForegroundColor Yellow
    $results.Add([pscustomobject]@{ Check = $Name; Status = 'SKIPPED'; Seconds = 0; Log = $Reason })
}

Push-Location $ProjectRoot
try {
    Invoke-Check 'Ruff lint' { & $python -m ruff check installer tools }
    Invoke-Check 'Ruff format' { & $python -m ruff format --check installer tools }
    Invoke-Check 'Dependency consistency' { & $python tools\check_dependencies.py }
    Invoke-Check 'Installed packages (pip check)' { & $python -m pip check }
    Invoke-Check 'Type check (mypy)' { & $python -m mypy } -Informational

    $qt = if ($env:SERVERGUARD_QT_DIR) { $env:SERVERGUARD_QT_DIR } else { 'C:\Qt\6.12.0\mingw_64' }
    $tools = 'C:\Qt\Tools'
    $mingw = Join-Path $tools 'mingw1310_64\bin'
    if ($SkipCpp) {
        Add-Skipped 'C++ build and warnings' 'SkipCpp was given'
    } elseif (-not (Test-Path (Join-Path $qt 'lib\cmake\Qt6')) -or -not (Test-Path $mingw)) {
        Add-Skipped 'C++ build and warnings' "Qt MinGW toolchain not found ($qt, $mingw)"
    } else {
        $env:PATH = "$mingw;$(Join-Path $tools 'Ninja');$(Join-Path $tools 'CMake_64\bin');$env:PATH"
        Invoke-Check 'C++ configure' {
            cmake -S . -B build\quality -G Ninja -DCMAKE_BUILD_TYPE=Release "-DCMAKE_PREFIX_PATH=$qt" -DSERVERGUARD_TESTS=ON
        }
        # A clean build, or warnings of unchanged files would not be shown again.
        Invoke-Check 'C++ build and warnings' { cmake --build build\quality --clean-first -j $env:NUMBER_OF_PROCESSORS }
        # Qt Test programs that need no server (the window tests need a test Central).
        $vcpkgBin = Join-Path $ProjectRoot 'vcpkg\installed\x64-mingw-dynamic\bin'
        $env:PATH = "$vcpkgBin;$(Join-Path $qt 'bin');$env:PATH"
        Invoke-Check 'C++ tests (Qt Test)' {
            $failed = 0
            foreach ($test in 'sshidentity_test', 'secureconfig_test') {
                $result = Join-Path $reports "$test.txt"
                $process = Start-Process -FilePath "build\quality\$test.exe" -NoNewWindow -Wait -PassThru `
                    -ArgumentList @('-o', "$result,txt", '-o', "$(Join-Path $reports "$test.xml"),junitxml")
                Get-Content $result
                if ($process.ExitCode -ne 0) { $failed = $process.ExitCode }
            }
            $global:LASTEXITCODE = $failed
        }

        $buildLog = Join-Path $reports 'C_build_and_warnings.log'
        $warnings = @(Select-String -Path $buildLog -Pattern 'warning:' -SimpleMatch -ErrorAction SilentlyContinue)
        $build = $results | Where-Object { $_.Check -eq 'C++ build and warnings' } | Select-Object -First 1
        if ($build.Status -eq 'PASSED' -and $warnings.Count -gt 0) {
            $build.Status = 'FAILED'
            Write-Host "  $($warnings.Count) compiler warnings, see $buildLog" -ForegroundColor Red
        }
    }

    if ($SkipTests) {
        Add-Skipped 'Tests' 'SkipTests was given'
    } else {
        Invoke-Check 'Tests' { powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $ProjectRoot 'run_tests.ps1') -SkipInstall }
    }
} finally {
    Pop-Location
}

Write-Host ''
$results | Format-Table Check, Status, Seconds -AutoSize | Out-String | Write-Host
$results | ConvertTo-Json | Set-Content -Path (Join-Path $reports 'summary.json') -Encoding utf8
Write-Host "Logs: $reports"
$failed = @($results | Where-Object { $_.Status -eq 'FAILED' })
exit ([int]($failed.Count -gt 0))
