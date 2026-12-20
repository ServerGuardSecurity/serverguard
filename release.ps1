# Выпускает новую версию ServerGuard: программа, Central и агент одним архивом и с одним номером.
#
#     .\release.cmd "Что нового"            номер увеличится сам
#     .\release.cmd 1.9.0 "Что нового"      или укажите свой
#
# Архив попадает в GitHub Releases закрытого репозитория. Нужен вход: gh auth login
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.Encoding]::UTF8

$Qt = 'C:\Qt\6.12.0\mingw_64'
$MinGW = 'C:\Qt\Tools\mingw1310_64'

$Root = $PSScriptRoot
$Build = Join-Path $Root 'build\release'
$Files = Join-Path $Root 'build\release-files'
$Archive = Join-Path $Root 'build\ServerGuard.zip'
$Utf8 = New-Object Text.UTF8Encoding $false

# Один номер стоит в трёх местах. Меняет их только эта программа.
$Places = @(
    @{ File = 'CMakeLists.txt'; Pattern = '(project\(Server VERSION )([0-9.]+)' },
    @{ File = 'installer\fastapi\auth_api.py'; Pattern = '(\r?\n    version=")([0-9.]+)' },
    @{ File = 'installer\sg_agent\__init__.py'; Pattern = '(VERSION = ")([0-9.]+)' }
)

function Stop-Release([string]$Text) {
    Write-Host "`nОстановлено: $Text" -ForegroundColor Red
    exit 1
}

# Программа пишет сообщения и в поток ошибок, поэтому успех виден только по коду.
function Invoke-Program([string]$What, [string]$Program, [string[]]$List) {
    $before = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $output = & $Program @List 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $before
    if ($code -ne 0) {
        throw "${What}:`n" + (($output | Select-Object -Last 25) -join "`n")
    }
    return $output
}

$Arguments = @($Arguments | Where-Object { $_ })
$wanted = $null
if ($Arguments.Count -and $Arguments[0] -match '^\d+\.\d+\.\d+$') {
    $wanted = [version]$Arguments[0]
    $Arguments = @($Arguments | Select-Object -Skip 1)
}
$note = ($Arguments -join ' ').Trim()
if (-not $note) { Stop-Release 'Напишите, что нового: .\release.cmd "Исправлен вход"' }

$original = @{}
$newest = [version]'0.0.0'
foreach ($place in $Places) {
    $path = Join-Path $Root $place.File
    $original[$path] = [IO.File]::ReadAllText($path)
    if ($original[$path] -notmatch $place.Pattern) { Stop-Release "В $($place.File) не найден номер версии." }
    if ([version]$Matches[2] -gt $newest) { $newest = [version]$Matches[2] }
}
if (-not $wanted) { $wanted = [version]::new($newest.Major, $newest.Minor, $newest.Build + 1) }
if ($wanted -le $newest) { Stop-Release "Номер должен быть больше нынешнего $newest." }

$cmakeText = $original[(Join-Path $Root 'CMakeLists.txt')]
if ($cmakeText -notmatch 'set\(SERVERGUARD_RELEASES "([^"]+)"\)') { Stop-Release 'В CMakeLists.txt не указан репозиторий SERVERGUARD_RELEASES.' }
$repository = $Matches[1]
$tag = "v$wanted"

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { Stop-Release 'Установите GitHub CLI: https://cli.github.com' }
try { $tags = Invoke-Program 'GitHub' 'gh' @('release', 'list', '-R', $repository, '--limit', '200', '--json', 'tagName', '--jq', '.[].tagName') }
catch { Stop-Release "Нет доступа к $repository. Выполните: gh auth login`n$_" }
if ($tags -contains $tag) { Stop-Release "Версия $wanted уже выпущена. Укажите следующий номер." }

Write-Host "Версия $wanted -> https://github.com/$repository/releases"
$notes = [IO.Path]::GetTempFileName()
try {
    foreach ($place in $Places) {
        $path = Join-Path $Root $place.File
        $text = [regex]::Replace($original[$path], $place.Pattern, { param($found) $found.Groups[1].Value + "$wanted" })
        [IO.File]::WriteAllText($path, $text, $Utf8)
    }

    Write-Host '[1/3] Сборка (первый раз несколько минут)'
    $env:Path = "$MinGW\bin;$Qt\bin;$env:Path"
    Invoke-Program 'CMake' 'cmake' @('-S', $Root, '-B', $Build, '-G', 'MinGW Makefiles', '-DCMAKE_BUILD_TYPE=Release', "-DCMAKE_PREFIX_PATH=$Qt",
        "-DCMAKE_CXX_COMPILER=$MinGW\bin\g++.exe", "-DCMAKE_MAKE_PROGRAM=$MinGW\bin\mingw32-make.exe") | Out-Null
    Invoke-Program 'Сборка' 'cmake' @('--build', $Build, '--parallel', "$env:NUMBER_OF_PROCESSORS") | Out-Null

    Write-Host '[2/3] Архив'
    foreach ($path in $Files, $Archive) { if (Test-Path $path) { Remove-Item $path -Recurse -Force } }
    Invoke-Program 'Подготовка файлов' 'cmake' @('--install', $Build, '--prefix', $Files) | Out-Null
    foreach ($needed in 'bin\Server.exe', 'bin\installer\fastapi\auth_api.py', 'bin\installer\sg_agent\__init__.py', 'plugins\platforms\qwindows.dll') {
        if (-not (Test-Path (Join-Path $Files $needed))) { throw "В архиве нет $needed." }
    }
    # Не '.': архив с именами вида ./bin Проводник Windows не открывает.
    $names = @(Get-ChildItem $Files -Name)
    Invoke-Program 'Архив' "$env:SystemRoot\System32\tar.exe" (@('-a', '-cf', $Archive, '-C', $Files) + $names) | Out-Null

    Write-Host ('[3/3] Загрузка на GitHub, {0:N0} МБ' -f ((Get-Item $Archive).Length / 1MB))
    [IO.File]::WriteAllText($notes, $note, $Utf8)
    Invoke-Program 'Загрузка' 'gh' @('release', 'create', $tag, $Archive, '-R', $repository, '--title', "ServerGuard $wanted", '--notes-file', $notes, '--latest') | Out-Null
}
catch {
    # Номер возвращается: ту же команду можно просто повторить.
    foreach ($path in $original.Keys) { [IO.File]::WriteAllText($path, $original[$path], $Utf8) }
    Stop-Release "$_"
}
finally {
    Remove-Item $notes -ErrorAction SilentlyContinue
}

Write-Host "`nГотово. Версия $wanted выпущена." -ForegroundColor Green
Write-Host 'Откройте ServerGuard, кнопка Updates.'
