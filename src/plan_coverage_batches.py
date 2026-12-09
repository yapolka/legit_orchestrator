#!/usr/bin/env python3
"""
Разбивает УЖЕ СУЩЕСТВУЮЩИЙ payload на VM (например snapshot_payload_100x30) на
батчи по [--min-batch..--max-batch] файлов БЕЗ ПЕРЕСЕЧЕНИЙ -- то есть за один
проход по сгенерированному test_plan весь payload будет пройден ровно по
разу, кусками случайного (но не меньше --min-batch) размера.

Работает целиком на ХОСТЕ, без загрузки VM с трассировкой: монтирует диск VM
read-only тем же способом, что и disk-rescue в host_orchestrator_poc.py
(`sudo vmware-mount`) -- см. `_disk_mount_rescue()` там же для сравнения.

ТРЕБОВАНИЯ:
  - VM должна быть ВЫКЛЮЧЕНА перед запуском этого скрипта (иначе vmware-mount
    не сможет смонтировать диск -- получите понятную ошибку).
  - Тот же passwordless sudo для vmware-mount, что у вас уже настроен и
    работает (это видно по успешным "disk-rescue: диск смонтирован..." в
    ваших логах).
  - Список файлов читается с диска СНАПШОТА, на который стоит cfg["clean_snapshot"]
    в момент выключения VM -- если payload лежит на другом снапшоте, откатите
    VM на нужный снапшот и выключите её перед запуском этого скрипта.

ПРИМЕР:
  python3 src/plan_coverage_batches.py \\
      --config configs/vmware_config_a.json \\
      --payload-subpath "Users\\admin_ansible\\Documents\\snapshot_payload_100x30" \\
      --scenario tar_extract --family tar_builtin_batch \\
      --sample-prefix benign_tar_batch \\
      --min-batch 20 --max-batch 150 \\
      --out test_plans/test_plan_tar_batches.json

Дальше -- как обычно:
  ./run_a.sh test_plan_tar_batches.json

Один вызов скрипта = один scenario = один test_plan-файл. Хотите батчами
пройти несколько разных инструментов по одному и тому же payload -- вызовите
скрипт несколько раз с разными --scenario/--family/--sample-prefix/--out
(разбиение на батчи каждый раз новое, если не задать --seed).
"""
import argparse
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SKIP_DIR_NAMES = {"$recycle.bin", "system volume information"}


def find_vmdk(vmx_path: Path) -> Path:
    text = vmx_path.read_text(errors="replace")
    m = re.search(r'scsi0:0\.fileName\s*=\s*"([^"]+)"', text)
    if not m:
        sys.exit(f"Не нашёл scsi0:0.fileName в {vmx_path}")
    return vmx_path.parent / m.group(1)


def mount_disk_readonly(vmdk_path: Path) -> str:
    r = subprocess.run(["sudo", "vmware-mount", "-p", str(vmdk_path)],
                        capture_output=True, text=True, timeout=60)
    part_num, best_size = None, -1
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 6 and parts[0].isdigit():
            try:
                size = int(parts[2])
            except ValueError:
                continue
            if size > best_size:
                best_size, part_num = size, int(parts[0])
    if part_num is None:
        sys.exit(
            "Не нашёл раздел на диске -- либо VM ещё запущена (выключите её "
            f"перед запуском этого скрипта), либо путь диска неверный.\n"
            f"vmdk: {vmdk_path}\nвывод vmware-mount -p:\n{r.stdout}\n{r.stderr}"
        )

    mount_point = tempfile.mkdtemp(prefix="vm_coverage_plan_")
    r = subprocess.run(
        ["sudo", "vmware-mount", "-r", str(vmdk_path), str(part_num), mount_point],
        capture_output=True, text=True, timeout=120,
    )
    if r.returncode != 0:
        os.rmdir(mount_point)
        sys.exit(f"Монтирование (read-only) не удалось: {(r.stderr or '').strip()[:400]}")
    return mount_point


def unmount_disk(mount_point: str) -> None:
    subprocess.run(["sudo", "vmware-mount", "-d", mount_point], capture_output=True, timeout=60)
    try:
        os.rmdir(mount_point)
    except OSError:
        pass


def enumerate_payload(mount_point: str, payload_subpath: str, max_file_bytes: int) -> list[str]:
    rel_windows = payload_subpath.replace("\\", "/").strip("/")
    root = Path(mount_point) / rel_windows
    if not root.is_dir():
        sys.exit(
            f"Не нашёл {root} на смонтированном диске -- проверь --payload-subpath "
            f"(указывать путь относительно C:\\, без буквы диска)."
        )
    files: list[str] = []
    for p in root.rglob("*"):
        try:
            if not p.is_file() or p.is_symlink():
                continue
            size = p.stat().st_size
        except OSError:
            continue
        if size <= 0 or size > max_file_bytes:
            continue
        rel = p.relative_to(root)
        if len(str(rel)) > 180:
            continue
        if any(part.lower() in SKIP_DIR_NAMES for part in rel.parts):
            continue
        # Windows-style относительный путь -- ровно то, что source_root / rel
        # ожидает внутри clean_workload.py на стороне гостя.
        files.append(str(rel).replace("/", "\\"))
    return files


def make_batches(files: list[str], min_batch: int, max_batch: int, rng: random.Random) -> list[list[str]]:
    if min_batch < 1 or max_batch < min_batch:
        sys.exit("--min-batch/--max-batch: нужно 1 <= min_batch <= max_batch")
    pool = files[:]
    rng.shuffle(pool)
    batches: list[list[str]] = []
    i, n = 0, len(pool)
    while i < n:
        remaining = n - i
        if remaining < min_batch:
            # Хвост меньше минимального батча -- присоединяем к предыдущему,
            # чтобы не создавать батч с нарушением min_batch. Если это вообще
            # первый батч (файлов в payload меньше min_batch) -- один неполный.
            if batches:
                batches[-1].extend(pool[i:])
            else:
                batches.append(pool[i:])
            break
        size = rng.randint(min_batch, min(max_batch, remaining))
        batches.append(pool[i:i + size])
        i += size
    return batches


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--config", required=True, help="configs/vmware_config_a.json")
    ap.add_argument("--payload-subpath", required=True,
                     help=r'Путь относительно C:\, например Users\admin_ansible\Documents\snapshot_payload_100x30')
    ap.add_argument("--scenario", required=True, help="Например: tar_extract, 7zip_create_7z_encrypted, ...")
    ap.add_argument("--family", required=True)
    ap.add_argument("--sample-prefix", required=True, help="Например: benign_tar_batch")
    ap.add_argument("--min-batch", type=int, default=20)
    ap.add_argument("--max-batch", type=int, default=150)
    ap.add_argument("--max-file-bytes", type=int, default=16 * 1024 * 1024)
    ap.add_argument("--duration-sec", type=int, default=900)
    ap.add_argument("--post-kill-wait-sec", type=int, default=30)
    ap.add_argument("--seed", type=int, default=None, help="Для воспроизводимого разбиения на батчи")
    ap.add_argument("--out", required=True, help="Куда записать сгенерированный test_plan JSON")
    args = ap.parse_args()

    cfg = json.loads(Path(args.config).read_text(encoding="utf-8"))
    vmx_path = Path(cfg["vmx_path"])
    if not vmx_path.is_file():
        sys.exit(f".vmx не найден: {vmx_path}")

    vmdk_path = find_vmdk(vmx_path)
    print(f"Монтирую {vmdk_path} (read-only) -- VM должна быть выключена...")
    mount_point = mount_disk_readonly(vmdk_path)
    try:
        files = enumerate_payload(mount_point, args.payload_subpath, args.max_file_bytes)
    finally:
        unmount_disk(mount_point)

    print(f"Найдено {len(files)} подходящих файлов в {args.payload_subpath}")
    if not files:
        sys.exit("Список файлов пуст -- нечего разбивать на батчи.")

    rng = random.Random(args.seed) if args.seed is not None else random.Random()
    batches = make_batches(files, args.min_batch, args.max_batch, rng)
    sizes = [len(b) for b in batches]
    print(f"Разбито на {len(batches)} батч(ей), размеры: {sizes}")

    detonation_cwd = "C:\\" + args.payload_subpath.strip("\\")
    samples = []
    for idx, batch in enumerate(batches, start=1):
        samples.append({
            "sample_id": f"{args.sample_prefix}_{idx:03d}",
            "name": f"{args.sample_prefix}_{idx:03d}",
            "label": "benign",
            "family": args.family,
            "duration_sec": args.duration_sec,
            "post_kill_wait_sec": args.post_kill_wait_sec,
            "detonation_cwd": detonation_cwd,
            "workload": {
                "scenario": args.scenario,
                "selection": {
                    "include_files": batch,
                    "max_file_bytes": args.max_file_bytes,
                },
            },
        })

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(samples, ensure_ascii=False, indent=2), encoding="utf-8")

    covered = sum(sizes)
    print(f"Записано {len(samples)} сэмплов в {out_path}")
    print(f"Покрытие: {covered}/{len(files)} файлов "
          f"({'100% -- каждый файл ровно в одном батче' if covered == len(files) else 'ЧАСТИЧНО, проверь логику'})")


if __name__ == "__main__":
    main()
