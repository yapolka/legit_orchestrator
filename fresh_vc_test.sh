#!/usr/bin/env bash
# 1) выключает ВМ, 2) снимает НОВЫЙ снапшот (с установленным FastCopy) и вписывает
# его имя в конфиг, 3) откатывает ВМ на него и запускает как оркестратор (nogui),
# 4) прогоняет vc_check.ps1 и fc_check.ps1 на "свежей" ВМ, 5) выключает ВМ.
# Использование:  bash fresh_vc_test.sh [имя_снапшота]
# Нужны vm_run.sh, vc_check.ps1, fc_check.ps1 в этой же папке.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
CFG="${CFG:-$HOME/Vm_Orcestr_clean/configs/vmware_config_a.json}"
[ -f "$CFG" ] || { echo "Нет конфига: $CFG"; exit 1; }
J() { python3 -c "import json;print(json.load(open('$CFG')).get('$1','$2'))"; }
VMX=$(J vmx_path ""); GU=$(J guest_user ""); GP=$(J guest_password ""); VMRUN=$(J vmrun vmrun)
NAME="${1:-clean_fc_$(date +%Y%m%d_%H%M)}"
vm() { "$VMRUN" -T ws -gu "$GU" -gp "$GP" "$@" 2> >(grep -v -e AppLoader -e libaio >&2); }
echo "== выключаю ВМ =="; vm stop "$VMX" soft; sleep 8
echo "== снапшот '$NAME' =="; vm snapshot "$VMX" "$NAME" || { echo "снапшот не создан"; exit 1; }
cp "$CFG" "$CFG.bak"
python3 - "$CFG" "$NAME" <<'PY'
import json,sys
p,n=sys.argv[1],sys.argv[2]
c=json.load(open(p)); c["clean_snapshot"]=n
json.dump(c,open(p,"w"),ensure_ascii=False,indent=2)
PY
echo "в конфиге clean_snapshot = $NAME (старый файл: $CFG.bak)"
echo "== откат и запуск как у оркестратора =="
vm revertToSnapshot "$VMX" "$NAME" || exit 1
vm start "$VMX" nogui || exit 1
sleep 40
for i in $(seq 1 60); do
  st=$(vm checkToolsState "$VMX" 2>/dev/null | tail -1); [ "$st" = "running" ] && break; sleep 10
done
echo "VMware Tools: $st"; sleep 5
echo "== VeraCrypt на свежей ВМ =="; bash "$HERE/vm_run.sh" "$HERE/vc_check.ps1"
echo "== FastCopy на свежей ВМ =="; bash "$HERE/vm_run.sh" "$HERE/fc_check.ps1"
echo "== выключаю ВМ =="; vm stop "$VMX" hard
echo "Готово."
