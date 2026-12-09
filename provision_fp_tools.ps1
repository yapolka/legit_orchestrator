# provision_fp_tools.ps1  -- v8: инструменты для дообучения против ложных срабатываний
# pdfcpu, Ghostscript, Exiv2, ImageMagick (portable). Запускается ВНУТРИ ВМ скриптом
# install_fp_tools.sh с хоста (вручную в ВМ ничего вводить не нужно).
# Ждёт скачанные файлы в C:\fp_tools\ . Дописывает пути в C:\clean_tools\tools_manifest.json
# (старые записи сохраняются, бэкап -> tools_manifest.json.bak). Повторный запуск безопасен.
$ErrorActionPreference = "Continue"
$Src = "C:\fp_tools"
$ToolsRoot = "C:\BenignTools"
$ManifestPath = "C:\clean_tools\tools_manifest.json"
New-Item -ItemType Directory -Force -Path $ToolsRoot, "C:\clean_tools" | Out-Null

# --- манифест ---
$tools = @{}; $generatedAt = (Get-Date).ToUniversalTime().ToString("o")
if (Test-Path -LiteralPath $ManifestPath) {
    Copy-Item -LiteralPath $ManifestPath -Destination ($ManifestPath + ".bak") -Force
    $old = Get-Content -Raw -LiteralPath $ManifestPath | ConvertFrom-Json
    if ($old.generated_at) { $generatedAt = $old.generated_at }
    if ($old.tools) { foreach ($p in $old.tools.PSObject.Properties) { $tools[$p.Name] = @{ path = $p.Value.path; note = $p.Value.note; found = $p.Value.found } } }
    Write-Host "[OK]   манифест прочитан: $($tools.Count) записей"
} else { Write-Host "[WARN] манифест не найден -- создаю новый" }

function Add-Tool($Key, $Path, $Note) {
    if ($Path -and (Test-Path -LiteralPath $Path)) { $script:tools[$Key] = @{ path = $Path; note = $Note; found = $true }; Write-Host "[OK]   $Key -> $Path" }
    else { $script:tools[$Key] = @{ path = $null; note = "не найден"; found = $false }; Write-Host "[MISS] $Key" }
}
function Unzip-To($zip, $dest) {
    if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Expand-Archive -LiteralPath $zip -DestinationPath $dest -Force
}
function Find-Exe($root, $name) { Get-ChildItem -Path $root -Recurse -File -Filter $name -ErrorAction SilentlyContinue | Select-Object -First 1 }

# --- pdfcpu (zip) ---
$z = Get-ChildItem $Src -Filter "pdfcpu_*Windows_x86_64.zip" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($z) {
    Unzip-To $z.FullName "$ToolsRoot\pdfcpu"
    $e = Find-Exe "$ToolsRoot\pdfcpu" "pdfcpu.exe"
    if ($e -and $e.DirectoryName -ne "$ToolsRoot\pdfcpu") { Copy-Item "$($e.DirectoryName)\*" "$ToolsRoot\pdfcpu" -Recurse -Force }
}
Add-Tool "pdfcpu" "$ToolsRoot\pdfcpu\pdfcpu.exe" "v8"

# --- Exiv2 (zip, exe + dll в bin\) ---
$z = Get-ChildItem $Src -Filter "exiv2-*.zip" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($z) { Unzip-To $z.FullName "$ToolsRoot\_exiv2_tmp"
    $e = Find-Exe "$ToolsRoot\_exiv2_tmp" "exiv2.exe"
    if ($e) {
        $top = Split-Path $e.DirectoryName -Parent   # корень архива (над bin\)
        if (Test-Path "$ToolsRoot\exiv2") { Remove-Item "$ToolsRoot\exiv2" -Recurse -Force }
        Copy-Item $top "$ToolsRoot\exiv2" -Recurse -Force
    }
    Remove-Item "$ToolsRoot\_exiv2_tmp" -Recurse -Force -ErrorAction SilentlyContinue
}
$e = Find-Exe "$ToolsRoot\exiv2" "exiv2.exe"
Add-Tool "exiv2" ($(if ($e) { $e.FullName } else { $null })) "v8"

# --- 7-Zip нужен для Ghostscript и ImageMagick (оба распаковываем без установки) ---
$sz = $null
if ($tools.ContainsKey("7zip") -and $tools["7zip"].path -and (Test-Path $tools["7zip"].path)) { $sz = $tools["7zip"].path }
elseif (Test-Path "$env:ProgramFiles\7-Zip\7z.exe") { $sz = "$env:ProgramFiles\7-Zip\7z.exe" }
Write-Host "7-Zip: $sz"

# --- Ghostscript: установщик NSIS НЕ запускаем (в ВМ он зависает), а распаковываем 7-Zip ---
$inst = Get-ChildItem $Src -Filter "gs*w64.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
$gs = Find-Exe "$ToolsRoot\ghostscript" "gswin64c.exe"
if ($inst -and $sz -and -not $gs) {
    Write-Host "Распаковываю Ghostscript (без установки)..."
    if (Test-Path "$ToolsRoot\ghostscript") { Remove-Item "$ToolsRoot\ghostscript" -Recurse -Force }
    New-Item -ItemType Directory -Force "$ToolsRoot\ghostscript" | Out-Null
    & $sz x -y "-o$ToolsRoot\ghostscript" $inst.FullName | Out-Null
    Remove-Item "$ToolsRoot\ghostscript\`$PLUGINSDIR" -Recurse -Force -ErrorAction SilentlyContinue
    $gs = Find-Exe "$ToolsRoot\ghostscript" "gswin64c.exe"
}
Add-Tool "ghostscript" ($(if ($gs) { $gs.FullName } else { $null })) "v8"

# --- ImageMagick portable (.7z -> нужен 7-Zip из манифеста) ---
$arc = Get-ChildItem $Src -Filter "ImageMagick-*portable*.7z" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($arc -and $sz -and -not (Find-Exe "$ToolsRoot\imagemagick" "magick.exe")) {
    New-Item -ItemType Directory -Force "$ToolsRoot\imagemagick" | Out-Null
    & $sz x -y "-o$ToolsRoot\imagemagick" $arc.FullName | Out-Null
}
$m = Find-Exe "$ToolsRoot\imagemagick" "magick.exe"
Add-Tool "magick_portable" ($(if ($m) { $m.FullName } else { $null })) "v8"

# --- версии ---
Write-Host ""; Write-Host "Версии:"
foreach ($c in @(@("pdfcpu", "version"), @("ghostscript", "-v"), @("exiv2", "--version"), @("magick_portable", "-version"))) {
    $t = $tools[$c[0]]
    if ($t -and $t.found) { try { Write-Host ("  {0}: {1}" -f $c[0], (& $t.path $c[1] 2>&1 | Select-Object -First 1)) } catch { Write-Host "  $($c[0]): не запустился" } }
}

# --- манифест: сохраняем ---
@{ tools = $tools; generated_at = $generatedAt; extended_at = (Get-Date).ToUniversalTime().ToString("o") } |
    ConvertTo-Json -Depth 6 | Out-File -FilePath $ManifestPath -Encoding utf8

# --- дымовой тест на реальных файлах из payload ---
Write-Host ""; Write-Host "=== дымовой тест ==="
$pl = Get-ChildItem "C:\Users\admin_ansible\Documents\snapshot_payload_100x30" -Recurse -File -ErrorAction SilentlyContinue
$pdf = $pl | Where-Object { $_.Extension -eq ".pdf" } | Select-Object -First 1
$jpg = $pl | Where-Object { $_.Extension -eq ".jpg" } | Select-Object -First 1
$png = $pl | Where-Object { $_.Extension -eq ".png" } | Select-Object -First 1
$sm = "C:\fp_smoke"; if (Test-Path $sm) { Remove-Item $sm -Recurse -Force }; New-Item -ItemType Directory -Force $sm | Out-Null
$pw = "b3n1gn-crypto-payload-2026"
function IsEnc($f) { $b = [System.IO.File]::ReadAllBytes($f); [System.Text.Encoding]::GetEncoding(28591).GetString($b).Contains("/Encrypt") }
function Sha($f) { (Get-FileHash $f -Algorithm SHA256).Hash }
if ($pdf -and $tools.pdfcpu.found) {
    Copy-Item $pdf.FullName "$sm\a.pdf"; $h = Sha "$sm\a.pdf"
    & $tools.pdfcpu.path encrypt -m aes -k 256 --upw $pw --opw $pw "$sm\a.pdf" 2>&1 | Out-Null
    Write-Host ("pdfcpu: exit={0} изменён={1} /Encrypt={2}" -f $LASTEXITCODE, ((Sha "$sm\a.pdf") -ne $h), (IsEnc "$sm\a.pdf"))
}
if ($pdf -and $tools.ghostscript.found) {
    Copy-Item $pdf.FullName "$sm\b.pdf"; $h = Sha "$sm\b.pdf"
    & $tools.ghostscript.path -q -dNOPAUSE -dBATCH -dSAFER -sDEVICE=pdfwrite "-sOwnerPassword=$pw" "-sUserPassword=$pw" -dEncryptionR=3 -dKeyLength=128 "-sOutputFile=$sm\b.tmp" "$sm\b.pdf" 2>&1 | Out-Null
    $ec = $LASTEXITCODE; if ($ec -eq 0) { Move-Item "$sm\b.tmp" "$sm\b.pdf" -Force }
    Write-Host ("ghostscript encrypt: exit={0} изменён={1} /Encrypt={2}" -f $ec, ((Sha "$sm\b.pdf") -ne $h), (IsEnc "$sm\b.pdf"))
    Copy-Item $pdf.FullName "$sm\c.pdf"
    & $tools.ghostscript.path -q -dNOPAUSE -dBATCH -dSAFER -sDEVICE=pdfwrite -dPDFSETTINGS=/ebook "-sOutputFile=$sm\c.tmp" "$sm\c.pdf" 2>&1 | Out-Null
    Write-Host ("ghostscript optimize: exit={0} tmp={1}" -f $LASTEXITCODE, (Test-Path "$sm\c.tmp"))
}
if ($jpg -and $tools.exiv2.found) {
    Copy-Item $jpg.FullName "$sm\a.jpg"; $h = Sha "$sm\a.jpg"
    & $tools.exiv2.path -M "set Exif.Image.Artist benign_clean_run" -M "set Xmp.dc.title benign_clean_run" "$sm\a.jpg" 2>&1 | Out-Null
    Write-Host ("exiv2 set: exit={0} изменён={1}" -f $LASTEXITCODE, ((Sha "$sm\a.jpg") -ne $h))
}
if ($png -and $tools.exiv2.found) {
    Copy-Item $png.FullName "$sm\a.png"; $h = Sha "$sm\a.png"
    & $tools.exiv2.path -M "set Exif.Image.Artist benign_clean_run" "$sm\a.png" 2>&1 | Out-Null
    Write-Host ("exiv2 set (png): exit={0} изменён={1}" -f $LASTEXITCODE, ((Sha "$sm\a.png") -ne $h))
}
if ($jpg -and $tools.magick_portable.found) {
    Copy-Item $jpg.FullName "$sm\m.jpg"; $h = Sha "$sm\m.jpg"
    & $tools.magick_portable.path mogrify -strip -set comment benign_clean_run "$sm\m.jpg" 2>&1 | Out-Null
    Write-Host ("magick mogrify: exit={0} изменён={1}" -f $LASTEXITCODE, ((Sha "$sm\m.jpg") -ne $h))
    & $tools.magick_portable.path mogrify -quality 80 "$sm\m.jpg" "$sm\a.jpg" 2>&1 | Out-Null
    Write-Host ("magick mogrify (несколько файлов): exit={0}" -f $LASTEXITCODE)
}
# встроенные варианты архивации
try {
    New-Item -ItemType Directory -Force "$sm\arc" | Out-Null; Copy-Item $pdf.FullName "$sm\arc\1.pdf"; Copy-Item $jpg.FullName "$sm\arc\2.jpg"
    Compress-Archive -Path "$sm\arc\*" -DestinationPath "$sm\p1.zip" -CompressionLevel Fastest -Force
    Compress-Archive -LiteralPath "$sm\arc\1.pdf" -DestinationPath "$sm\p2.zip" -Force
    Compress-Archive -LiteralPath "$sm\arc\2.jpg" -DestinationPath "$sm\p2.zip" -Update
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory("$sm\arc", "$sm\p3.zip", [System.IO.Compression.CompressionLevel]::Optimal, $false)
    & "$env:SystemRoot\System32\tar.exe" -a -c -f "$sm\p4.zip" -C "$sm\arc" .
    Write-Host ("архивация: compress={0} update={1} dotnet={2} tar={3}" -f (Test-Path "$sm\p1.zip"), (Test-Path "$sm\p2.zip"), (Test-Path "$sm\p3.zip"), (Test-Path "$sm\p4.zip"))
} catch { Write-Host "архивация: ОШИБКА $($_.Exception.Message)" }
Write-Host ""; Write-Host "Готово. Смотрите [OK]/[MISS] и дымовой тест выше; затем снимите НОВЫЙ снапшот ВМ."
