#!/usr/bin/env bash
# Скачивает 4 программы на ХОСТЕ, кладёт в ВМ через vmrun, ставит и проверяет.
# Запуск (из папки, где лежат эти файлы):   bash install_fp_tools.sh
# Нужно: ВМ запущена (VMware Tools работают), на хосте есть интернет и curl.
set -u
CFG="${CFG:-$HOME/Vm_Orcestr_clean/configs/vmware_config_a.json}"
[ -f "$CFG" ] || { echo "Нет конфига: $CFG (задайте CFG=путь)"; exit 1; }
J() { python3 -c "import json;print(json.load(open('$CFG')).get('$1','$2'))"; }
VMX=$(J vmx_path ""); GU=$(J guest_user ""); GP=$(J guest_password ""); VMRUN=$(J vmrun vmrun)
vm() { "$VMRUN" -T ws -gu "$GU" -gp "$GP" "$@" 2> >(grep -v -e AppLoader -e libaio >&2); }
HERE="$(cd "$(dirname "$0")" && pwd)"
PROV="$HERE/provision_fp_tools.ps1"; [ -f "$PROV" ] || { echo "Нет $PROV"; exit 1; }
D="${FPDIR:-$HOME/fp_tools}"; mkdir -p "$D"
declare -A URL=(
 [pdfcpu_0.16.3_Windows_x86_64.zip]="https://github.com/pdfcpu/pdfcpu/releases/download/v0.16.3/pdfcpu_0.16.3_Windows_x86_64.zip"
 [exiv2-0.28.9-2022msvc-AMD64.zip]="https://github.com/Exiv2/exiv2/releases/download/v0.28.9/exiv2-0.28.9-2022msvc-AMD64.zip"
 [gs10080w64.exe]="https://github.com/ArtifexSoftware/ghostpdl-downloads/releases/download/gs10080/gs10080w64.exe"
 [ImageMagick-7.1.2-34-portable-Q16-HDRI-x64.7z]="https://github.com/ImageMagick/ImageMagick/releases/download/7.1.2-34/ImageMagick-7.1.2-34-portable-Q16-HDRI-x64.7z"
)
echo "== 1/3 скачивание на хост ($D) =="
for f in "${!URL[@]}"; do
  if [ -s "$D/$f" ]; then echo "  уже есть: $f"; continue; fi
  for alt in "$HOME/Загрузки/$f" "$HOME/Downloads/$f"; do [ -s "$alt" ] && cp "$alt" "$D/$f" && break; done
  [ -s "$D/$f" ] || curl -fL --retry 3 -o "$D/$f" "${URL[$f]}" || { echo "  ОШИБКА скачивания $f -- скачайте вручную по ссылке и положите в $D"; }
  [ -s "$D/$f" ] && echo "  ok: $f ($(du -h "$D/$f" | cut -f1))"
done
echo "== 2/3 копирование в ВМ (C:\\fp_tools) =="
PSX='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
vm runProgramInGuest "$VMX" "$PSX" -NoProfile -Command "New-Item -ItemType Directory -Force C:\\fp_tools | Out-Null" || exit 1
for f in "${!URL[@]}"; do [ -s "$D/$f" ] && vm copyFileFromHostToGuest "$VMX" "$D/$f" "C:\\fp_tools\\$f"; done
echo "== 3/3 установка и дымовой тест в ВМ =="
T=$(mktemp -d)
echo "& 'C:\\fp_tools\\provision_fp_tools.ps1' *>&1 | Out-File -Encoding utf8 C:\\fp_tools\\prov.log" > "$T/run.ps1"
vm copyFileFromHostToGuest "$VMX" "$PROV" 'C:\fp_tools\provision_fp_tools.ps1' || exit 1
vm copyFileFromHostToGuest "$VMX" "$T/run.ps1" 'C:\fp_tools\run.ps1' || exit 1
vm runProgramInGuest "$VMX" "$PSX" -NoProfile -ExecutionPolicy Bypass -File 'C:\fp_tools\run.ps1'
vm copyFileFromGuestToHost "$VMX" 'C:\fp_tools\prov.log' "$T/prov.log" && sed 's/^\xef\xbb\xbf//' "$T/prov.log"
echo; echo "Лог: $T/prov.log"
