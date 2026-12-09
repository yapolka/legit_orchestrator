# provision_benign3_extra.ps1
# ДОБАВОЧНЫЙ провижининг (четвёртый заход): fio, Duplicati, Borg, FastCopy, SQLite,
# DuckDB, qemu-img, VeraCrypt Format, diskpart. Не заменяет прежние скрипты:
# читает C:\clean_tools\tools_manifest.json, ДОПИСЫВАЕТ новые инструменты и
# сохраняет обратно (старый файл -> tools_manifest.json.bak). Повторный запуск безопасен.
#
# Что скачанное лежит где -- неважно: ищется РЕКУРСИВНО в папках из $SearchRoots
# (по умолчанию: Рабочий стол, Загрузки и benign_archive). Лучше сложить всё в одну папку,
# например  C:\Users\admin_ansible\Desktop\benign_archive\archive_benign_3
#
# Запускать от АДМИНИСТРАТОРА (msi и установщик qemu требуют прав):
#   powershell -ExecutionPolicy Bypass -File .\provision_benign3_extra.ps1
#
# После запуска смотрите [OK]/[MISS], затем СНИМИТЕ НОВЫЙ СНАПШОТ VM и впишите его имя
# в configs\vmware_config_a.json (clean_snapshot) -- иначе при следующем прогоне всё откатится.

param(
    [string[]]$SearchRoots = @(
        "C:\Users\admin_ansible\Desktop\benign_archive\archive_benign_3",
        "C:\Users\admin_ansible\Desktop\benign_archive",
        "C:\Users\admin_ansible\Desktop",
        "C:\Users\admin_ansible\Downloads"
    )
)
$ErrorActionPreference = "Stop"
$ToolsRoot    = "C:\BenignTools"
$ManifestDir  = "C:\clean_tools"
$ManifestPath = Join-Path $ManifestDir "tools_manifest.json"
$ProgramFiles = $env:ProgramFiles

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Host "[WARN] Скрипт запущен НЕ от администратора -- установка fio/qemu может не сработать" }

$SearchRoots = @($SearchRoots | Where-Object { Test-Path -LiteralPath $_ })
if ($SearchRoots.Count -eq 0) { Write-Host "[STOP] ни одна из папок поиска не существует"; exit 1 }
Write-Host "Ищу скачанное в: $($SearchRoots -join '; ')"

New-Item -ItemType Directory -Force -Path $ToolsRoot   | Out-Null
New-Item -ItemType Directory -Force -Path $ManifestDir | Out-Null

# --- читаем существующий манифест ---
$tools = @{}
$generatedAt = (Get-Date).ToUniversalTime().ToString("o")
if (Test-Path -LiteralPath $ManifestPath) {
    Copy-Item -LiteralPath $ManifestPath -Destination ($ManifestPath + ".bak") -Force
    $old = Get-Content -Raw -LiteralPath $ManifestPath | ConvertFrom-Json
    if ($old.generated_at) { $generatedAt = $old.generated_at }
    if ($old.tools) {
        foreach ($p in $old.tools.PSObject.Properties) {
            $tools[$p.Name] = @{ path = $p.Value.path; note = $p.Value.note; found = $p.Value.found }
        }
    }
    Write-Host "[OK]   прочитан существующий манифест: $($tools.Count) записей (бэкап: $ManifestPath.bak)"
} else {
    Write-Host "[WARN] $ManifestPath не найден -- создаю новый (старые инструменты в него НЕ попадут)"
}

function Add-ToolEntry {
    param($Key, $Path, $Note = "")
    if (Test-Path -LiteralPath $Path) {
        $script:tools[$Key] = @{ path = $Path; note = $Note; found = $true }
        Write-Host "[OK]   $Key -> $Path"
    } else {
        $script:tools[$Key] = @{ path = $null; note = "не найден: $Path"; found = $false }
        Write-Host "[MISS] $Key -> ожидался $Path, не найден"
    }
}

function Select-Preferred {
    param($Items, $PreferRegex)
    $arr = @($Items)
    if ($arr.Count -eq 0) { return $null }
    if ($PreferRegex) {
        $pref = @($arr | Where-Object { $_.FullName -match $PreferRegex })
        if ($pref.Count -gt 0) { return $pref[0] }
    }
    return $arr[0]
}

function Find-Download {
    param([string]$Mask, [string]$PreferRegex = "")
    Select-Preferred (Get-ChildItem -Path $SearchRoots -Recurse -File -Filter $Mask -ErrorAction SilentlyContinue) $PreferRegex
}

# Ищет готовый exe или zip с ним, раскладывает в C:\BenignTools\<Key>\ под фиксированным именем.
# -CopyDir копирует каталог с exe целиком (нужно, если рядом лежат DLL/_internal и т.п.).
function Install-NewTool {
    param(
        [string]$Key,
        [string]$ExeFilter,
        [string]$TargetName,
        [string[]]$ArchiveMasks = @(),
        [string]$PreferRegex = "",
        [switch]$CopyDir
    )
    $dest = Join-Path $ToolsRoot $Key
    $hit = $null
    foreach ($mask in $ArchiveMasks) {
        $arc = Find-Download $mask $PreferRegex
        if ($arc) {
            $tmp = Join-Path $dest "_extract"
            if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
            New-Item -ItemType Directory -Force -Path $tmp | Out-Null
            Expand-Archive -LiteralPath $arc.FullName -DestinationPath $tmp -Force
            Write-Host "[OK]   распаковано: $($arc.Name) -> $tmp"
            $hit = Select-Preferred (Get-ChildItem -Path $tmp -Recurse -File -Filter $ExeFilter -ErrorAction SilentlyContinue) $PreferRegex
            if ($hit) { break }
        }
    }
    if (-not $hit) { $hit = Find-Download $ExeFilter $PreferRegex }

    if ($hit) {
        New-Item -ItemType Directory -Force -Path $dest | Out-Null
        $srcDir = $hit.DirectoryName
        # каталог целиком копируем только если exe лежит в распакованном архиве (внутри $dest\_extract),
        # иначе утащили бы Рабочий стол/Загрузки
        if ($CopyDir -and $srcDir.StartsWith($dest, [System.StringComparison]::OrdinalIgnoreCase)) {
            Copy-Item -Path (Join-Path $srcDir '*') -Destination $dest -Recurse -Force -Exclude "_extract"
        } else {
            Copy-Item -LiteralPath $hit.FullName -Destination $dest -Force
            Get-ChildItem -Path $srcDir -Filter *.dll -File -ErrorAction SilentlyContinue |
                ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $dest -Force }
        }
        $targetPath = Join-Path $dest $TargetName
        if ($hit.Name -ne $TargetName) { Copy-Item -LiteralPath $hit.FullName -Destination $targetPath -Force }
        Add-ToolEntry -Key $Key -Path $targetPath -Note "archive_benign_3: $($hit.Name)"
    } else {
        Write-Host "[MISS] $Key -> не найден ни '$ExeFilter', ни архив ($($ArchiveMasks -join ', '))"
        Add-ToolEntry -Key $Key -Path (Join-Path $dest $TargetName)
    }
}

# --- portable-инструменты ---
Install-NewTool -Key "sqlite"   -ExeFilter "sqlite3.exe"  -TargetName "sqlite3.exe"  -ArchiveMasks @("sqlite-tools-win-x64-*.zip")
Install-NewTool -Key "duckdb"   -ExeFilter "duckdb.exe"   -TargetName "duckdb.exe"   -ArchiveMasks @("duckdb_cli-windows-amd64.zip")
Install-NewTool -Key "borg"     -ExeFilter "borg.exe"     -TargetName "borg.exe"     -ArchiveMasks @("borg-windows*.zip") -CopyDir
Install-NewTool -Key "duplicati" -ExeFilter "Duplicati.CommandLine.exe" -TargetName "Duplicati.CommandLine.exe" -ArchiveMasks @("duplicati-*win-x64-gui.zip", "duplicati-*win*.zip") -CopyDir
# manifest использует ключи duckdb/sqlite3 -- дублируем под именем, которое ищет clean_workload.py
if ($tools.ContainsKey("sqlite")) { $tools["sqlite3"] = $tools["sqlite"]; $tools.Remove("sqlite") }

# --- FastCopy: zip (portable) либо установщик ---
Install-NewTool -Key "fastcopy" -ExeFilter "fcp.exe" -TargetName "fcp.exe" -ArchiveMasks @("FastCopy*.zip") -CopyDir
if (-not $tools["fastcopy"].found) {
    $fcInst = Find-Download "FastCopy*.exe"
    if ($fcInst) {
        Write-Host "Устанавливаю FastCopy: $($fcInst.Name)"
        Start-Process -FilePath $fcInst.FullName -ArgumentList "/SILENT", "/AGREE_LICENSE", "/NODESK", "/DIR=`"$ToolsRoot\fastcopy`"" -Wait
        $fcp = Get-ChildItem -Path "$ToolsRoot\fastcopy", "$ProgramFiles\FastCopy" -Recurse -Filter fcp.exe -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($fcp) { Add-ToolEntry -Key "fastcopy" -Path $fcp.FullName -Note "установщик" }
        else { Write-Host "[MISS] fastcopy: установщик отработал, но fcp.exe не найден -- установите FastCopy вручную и перезапустите скрипт" }
    }
}

# --- fio (msi) ---
$fioExe = Join-Path $ProgramFiles "fio\fio.exe"
if (-not (Test-Path -LiteralPath $fioExe)) {
    $msi = Find-Download "fio-*.msi"
    if ($msi) {
        Write-Host "Устанавливаю fio: $($msi.Name)"
        Start-Process -FilePath "msiexec.exe" -ArgumentList "/i", "`"$($msi.FullName)`"", "/qn", "/norestart" -Wait
    }
}
Add-ToolEntry -Key "fio" -Path $fioExe

# --- qemu-img (установщик QEMU, NSIS: /S) ---
$qemuImg = Join-Path $ProgramFiles "qemu\qemu-img.exe"
if (-not (Test-Path -LiteralPath $qemuImg)) {
    $qi = Find-Download "qemu-w64-setup-*.exe"
    if ($qi) {
        Write-Host "Устанавливаю QEMU (займёт минуту): $($qi.Name)"
        Start-Process -FilePath $qi.FullName -ArgumentList "/S" -Wait
    }
}
Add-ToolEntry -Key "qemu_img" -Path $qemuImg

# --- встроенное / уже установленное ---
Add-ToolEntry -Key "diskpart" -Path (Join-Path $env:SystemRoot "System32\diskpart.exe")
Add-ToolEntry -Key "veracrypt_format" -Path (Join-Path $ProgramFiles "VeraCrypt\VeraCrypt Format.exe")

# --- проверка запуска (версии) ---
Write-Host ""
Write-Host "Проверка запуска:"
foreach ($chk in @(@("sqlite3", "--version"), @("duckdb", "--version"), @("qemu_img", "--version"), @("fio", "--version"), @("borg", "--version"))) {
    $e = $tools[$chk[0]]
    if ($e -and $e.found -and $e.path) {
        try { $v = (& $e.path $chk[1] 2>&1 | Select-Object -First 1); Write-Host ("  {0}: {1}" -f $chk[0], $v) }
        catch { Write-Host ("  {0}: не запустился ({1})" -f $chk[0], $_.Exception.Message) }
    }
}

# --- сохраняем манифест ---
$out = @{ tools = $tools; generated_at = $generatedAt; extended_at = (Get-Date).ToUniversalTime().ToString("o") }
$out | ConvertTo-Json -Depth 6 | Out-File -FilePath $ManifestPath -Encoding utf8
Write-Host ""
Write-Host "Манифест обновлён: $ManifestPath"
Write-Host "Найдено: $(@($tools.GetEnumerator() | Where-Object { $_.Value.found }).Count) из $($tools.Count) записей"
Write-Host "Дальше: снимите НОВЫЙ снапшот VM и обновите clean_snapshot в configs\vmware_config_a.json"
