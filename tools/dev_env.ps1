# Shared by run_tests.ps1 and tools\check_quality.ps1: the Python environment for tests and checks.
# .venv in the project root, created on first use; packages are reinstalled only when
# requirements-dev.txt changes. Works with Windows PowerShell 5.1 and PowerShell 7.

$ProjectRoot = Split-Path -Parent $PSScriptRoot

function Get-DevPython {
    param([switch]$SkipInstall)

    $venv = Join-Path $ProjectRoot '.venv'
    $python = Join-Path $venv 'Scripts\python.exe'
    $requirements = Join-Path $ProjectRoot 'requirements-dev.txt'
    $stamp = Join-Path $venv 'requirements.sha256'

    if (-not (Test-Path $python)) {
        $launcher = Get-Command py -ErrorAction SilentlyContinue
        Write-Host "Creating the virtual environment $venv"
        if ($launcher) { & py -3 -m venv $venv } else { & python -m venv $venv }
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $python)) {
            throw 'Could not create .venv: install Python 3.12 or newer (python.org or the py launcher).'
        }
    }

    $hash = (Get-FileHash $requirements -Algorithm SHA256).Hash
    $installed = if (Test-Path $stamp) { (Get-Content $stamp -Raw).Trim() } else { '' }
    if (-not $SkipInstall -and $hash -ne $installed) {
        Write-Host 'Installing requirements-dev.txt'
        & $python -m pip install --disable-pip-version-check -q -r $requirements
        if ($LASTEXITCODE -ne 0) { throw 'pip install -r requirements-dev.txt failed.' }
        Set-Content -Path $stamp -Value $hash -Encoding ascii
    }
    return $python
}

function New-ReportFolder {
    param([string]$Kind)

    $base = Join-Path $ProjectRoot (Join-Path 'test-reports' (Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'))
    $folder = "$base`_$Kind"
    $number = 1
    while (Test-Path $folder) {
        $folder = "$base`_$Kind`_$number"
        $number++
    }
    New-Item -ItemType Directory -Path $folder | Out-Null
    return $folder
}
