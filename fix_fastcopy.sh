#!/usr/bin/env bash
# Ставит FastCopy на ВМ и дописывает его в манифест -- всё с хоста через vmrun,
# вводить команды внутри ВМ не нужно.
# Запуск:  bash fix_fastcopy.sh [путь/к/provision_benign3_extra.ps1]
# Нужно: ВМ запущена, в ней стоит VMware Tools, установщик FastCopy лежит на
# рабочем столе или в Загрузках ВМ (FastCopy5.12.0_installer.exe).
set -u
CFG="${CFG:-$HOME/Vm_Orcestr_clean/configs/vmware_config_a.json}"
[ -f "$CFG" ] || { echo "Нет конфига: $CFG (задайте CFG=путь)"; exit 1; }
# параметры ВМ из конфига оркестратора
VMX=$(python3 -c "import json;print(json.load(open('$CFG'))['vmx_path'])")
GU=$(python3 -c "import json;print(json.load(open('$CFG'))['guest_user'])")
GP=$(python3 -c "import json;print(json.load(open('$CFG'))['guest_password'])")
VMRUN=$(python3 -c "import json;print(json.load(open('$CFG')).get('vmrun','vmrun'))")
vm() { "$VMRUN" -T ws -gu "$GU" -gp "$GP" "$@"; }

PROV="${1:-}"
if [ -z "$PROV" ]; then
  for d in "$(dirname "$0")" "$PWD" "$HOME/Загрузки" "$HOME/Downloads" "$HOME/Vm_Orcestr_clean" "$HOME"; do
    [ -f "$d/provision_benign3_extra.ps1" ] && PROV="$d/provision_benign3_extra.ps1" && break
  done
fi
[ -f "$PROV" ] || { echo "Не найден provision_benign3_extra.ps1 -- передайте путь аргументом"; exit 1; }
echo "provision: $PROV"

T=$(mktemp -d)
cat > "$T/fc_install.ps1" <<'PS'
$ErrorActionPreference='Continue'
Start-Transcript -Path C:\fc_install.log -Force | Out-Null
$roots=@('C:\Users\admin_ansible\Desktop','C:\Users\admin_ansible\Downloads') | Where-Object { Test-Path $_ }
$inst=Get-ChildItem $roots -Recurse -Filter 'FastCopy*installer*.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
if(-not $inst){ 'INSTALLER NOT FOUND'; Stop-Transcript; exit 2 }
"installer: $($inst.FullName)"
New-Item -ItemType Directory -Force C:\BenignTools\fastcopy | Out-Null
Start-Process $inst.FullName -ArgumentList '/SILENT','/AGREE_LICENSE','/NODESK','/DIR="C:\BenignTools\fastcopy"' -Wait
$fcp=Get-ChildItem 'C:\BenignTools\fastcopy','C:\Program Files\FastCopy' -Recurse -Filter fcp.exe -ErrorAction SilentlyContinue | Select-Object -First 1
if($fcp){ "FCP: $($fcp.FullName)" } else { 'FCP NOT FOUND' }
New-Item -ItemType Directory -Force C:\fc_src,C:\fc_dst | Out-Null
if(-not (Test-Path C:\fc_src\a.bin)){ fsutil file createnew C:\fc_src\a.bin 10485760 | Out-Null }
if($fcp){ & $fcp.FullName /cmd=Diff /auto_close /force_close /no_ui /to=C:\fc_dst\ C:\fc_src\ ; Start-Sleep 3; 'dst:'; Get-ChildItem C:\fc_dst | Select-Object Name,Length }
Stop-Transcript
PS
cat > "$T/run_prov.ps1" <<'PS'
& 'C:\prov_run\provision_benign3_extra.ps1' *> C:\prov.log 2>&1
PS
PSX='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
vm runProgramInGuest "$VMX" "$PSX" -NoProfile -Command "New-Item -ItemType Directory -Force C:\\prov_run | Out-Null" || exit 1
vm copyFileFromHostToGuest "$VMX" "$T/fc_install.ps1" 'C:\prov_run\fc_install.ps1' || exit 1
vm copyFileFromHostToGuest "$VMX" "$PROV" 'C:\prov_run\provision_benign3_extra.ps1' || exit 1
vm copyFileFromHostToGuest "$VMX" "$T/run_prov.ps1" 'C:\prov_run\run_prov.ps1' || exit 1
echo "== 1/2 установка FastCopy =="
vm runProgramInGuest "$VMX" "$PSX" -NoProfile -ExecutionPolicy Bypass -File 'C:\prov_run\fc_install.ps1'
vm copyFileFromGuestToHost "$VMX" 'C:\fc_install.log' "$T/fc_install.log" && cat "$T/fc_install.log"
echo "== 2/2 провижн (дописывает FastCopy в манифест) =="
vm runProgramInGuest "$VMX" "$PSX" -NoProfile -ExecutionPolicy Bypass -File 'C:\prov_run\run_prov.ps1'
vm copyFileFromGuestToHost "$VMX" 'C:\prov.log' "$T/prov.log" && cat "$T/prov.log"
echo "Готово. Логи: $T"
