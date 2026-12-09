#!/usr/bin/env bash
# Показывает, почему не шифруются PDF: запускает pdfcpu и Ghostscript в ВМ с выводом ошибок.
# Запуск:  bash fp_pdf_diag.sh      (ВМ включена). Ничего не устанавливает.
set -u
CFG="${CFG:-$HOME/Vm_Orcestr_clean/configs/vmware_config_a.json}"
J() { python3 -c "import json;print(json.load(open('$CFG')).get('$1','$2'))"; }
VMX=$(J vmx_path ""); GU=$(J guest_user ""); GP=$(J guest_password ""); VMRUN=$(J vmrun vmrun)
vm() { "$VMRUN" -T ws -gu "$GU" -gp "$GP" "$@" 2> >(grep -v -e AppLoader -e libaio >&2); }
T=$(mktemp -d)
cat > "$T/d.ps1" <<'PS'
$ErrorActionPreference = 'Continue'
$pdf = Get-ChildItem "C:\Users\admin_ansible\Documents\snapshot_payload_100x30" -Recurse -Filter *.pdf | Select-Object -First 1
$d = "C:\fp_smoke3"; if (Test-Path $d) { Remove-Item $d -Recurse -Force }; New-Item -ItemType Directory $d | Out-Null
$pc = "C:\BenignTools\pdfcpu\pdfcpu.exe"; $gs = "C:\BenignTools\ghostscript\bin\gswin64c.exe"; $pw = "b3n1gn-crypto-payload-2026"
function Fresh($n) { Copy-Item $pdf.FullName "$d\$n"; "$d\$n" }
function IsEnc($f) { $s = [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($f)); $s.Contains("/Encrypt") }
"=== pdfcpu encrypt help ==="; & $pc encrypt --help 2>&1 | Out-String
$cases = @(
 @("A: -m aes -k 256 --upw --opw", @("encrypt","-m","aes","-k","256","--upw",$pw,"--opw",$pw)),
 @("B: --mode aes --key 256 --upw --opw", @("encrypt","--mode","aes","--key","256","--upw",$pw,"--opw",$pw)),
 @("C: --mode aes --key 256 --upw=.. --opw=..", @("encrypt","--mode","aes","--key","256","--upw=$pw","--opw=$pw")),
 @("D: -m rc4 -k 128 --upw --opw", @("encrypt","-m","rc4","-k","128","--upw",$pw,"--opw",$pw)),
 @("E: -m aes -k 128 --upw --opw", @("encrypt","-m","aes","-k","128","--upw",$pw,"--opw",$pw))
)
$i = 0
foreach ($c in $cases) { $i++; "`n=== pdfcpu $($c[0]) ==="; $f = Fresh "p$i.pdf"; $a = @($c[1]) + $f; & $pc @a 2>&1 | Out-String; "exit=$LASTEXITCODE enc=" + (IsEnc $f) }
"`n=== gs R=3 128 ==="; $f = Fresh "g1.pdf"; & $gs -q -dNOPAUSE -dBATCH -dSAFER -sDEVICE=pdfwrite "-sOwnerPassword=$pw" "-sUserPassword=$pw" -dEncryptionR=3 -dKeyLength=128 "-sOutputFile=$d\g1o.pdf" $f 2>&1 | Out-String; "exit=$LASTEXITCODE enc=" + (IsEnc "$d\g1o.pdf")
"`n=== gs R=3 40 ==="; $f = Fresh "g2.pdf"; & $gs -q -dNOPAUSE -dBATCH -dSAFER -sDEVICE=pdfwrite "-sOwnerPassword=$pw" "-sUserPassword=$pw" -dEncryptionR=3 -dKeyLength=40 "-sOutputFile=$d\g2o.pdf" $f 2>&1 | Out-String; "exit=$LASTEXITCODE enc=" + (IsEnc "$d\g2o.pdf")
PS
cat > "$T/w.ps1" <<'PS'
'started' | Out-File -Encoding ascii C:\fp_tools\diag_start.txt
try { & 'C:\fp_tools\diag2_run.ps1' *>&1 | Out-File -Encoding utf8 C:\fp_tools\diag2.log } catch { ($_ | Out-String) | Out-File -Encoding utf8 C:\fp_tools\diag2.log }
'done' | Out-File -Encoding ascii C:\fp_tools\diag_done.txt
PS
PSX='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
echo "[1/4] папка в ВМ"; vm runProgramInGuest "$VMX" "$PSX" -NoProfile -Command "New-Item -ItemType Directory -Force C:\\fp_tools | Out-Null" || { echo "ВМ недоступна"; exit 1; }
echo "[2/4] копирование скриптов"
vm copyFileFromHostToGuest "$VMX" "$T/d.ps1" 'C:\fp_tools\diag2_run.ps1' || exit 1
vm copyFileFromHostToGuest "$VMX" "$T/w.ps1" 'C:\fp_tools\diag2_w.ps1' || exit 1
echo "[3/4] запуск (до минуты)"
vm runProgramInGuest "$VMX" "$PSX" -NoProfile -ExecutionPolicy Bypass -File 'C:\fp_tools\diag2_w.ps1'
echo "[4/4] результат"
for m in diag_start.txt diag_done.txt; do
  vm copyFileFromGuestToHost "$VMX" "C:\\fp_tools\\$m" "$T/$m" >/dev/null 2>&1 && echo "  $m: есть" || echo "  $m: НЕТ"
done
vm copyFileFromGuestToHost "$VMX" 'C:\fp_tools\diag2.log' "$T/diag2.log" && tr -d '\000' < "$T/diag2.log" | sed 's/^\xef\xbb\xbf//'
