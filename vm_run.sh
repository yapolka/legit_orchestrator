#!/usr/bin/env bash
# Запускает PowerShell-скрипт ВНУТРИ ВМ с хоста (через vmrun) и печатает его вывод.
# Использование:  bash vm_run.sh скрипт.ps1
set -u
CFG="${CFG:-$HOME/Vm_Orcestr_clean/configs/vmware_config_a.json}"
[ -f "$CFG" ] || { echo "Нет конфига: $CFG (задайте CFG=путь)"; exit 1; }
S="${1:-}"; [ -f "$S" ] || { echo "Использование: bash vm_run.sh скрипт.ps1"; exit 1; }
J() { python3 -c "import json;print(json.load(open('$CFG')).get('$1','$2'))"; }
VMX=$(J vmx_path ""); GU=$(J guest_user ""); GP=$(J guest_password ""); VMRUN=$(J vmrun vmrun)
vm() { "$VMRUN" -T ws -gu "$GU" -gp "$GP" "$@" 2> >(grep -v -e AppLoader -e libaio >&2); }
PSX='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
T=$(mktemp -d)
cat > "$T/wrap.ps1" <<'PS'
& 'C:\vm_run_dir\task.ps1' *>&1 | Out-File -Encoding utf8 C:\vm_run_dir\out.log
PS
vm runProgramInGuest "$VMX" "$PSX" -NoProfile -Command "New-Item -ItemType Directory -Force C:\\vm_run_dir | Out-Null" || exit 1
vm copyFileFromHostToGuest "$VMX" "$S" 'C:\vm_run_dir\task.ps1' || exit 1
vm copyFileFromHostToGuest "$VMX" "$T/wrap.ps1" 'C:\vm_run_dir\wrap.ps1' || exit 1
vm runProgramInGuest "$VMX" "$PSX" -NoProfile -ExecutionPolicy Bypass -File 'C:\vm_run_dir\wrap.ps1'
vm copyFileFromGuestToHost "$VMX" 'C:\vm_run_dir\out.log' "$T/out.log" && sed 's/^\xef\xbb\xbf//' "$T/out.log"
