#!/usr/bin/env python3
"""Prepare reproducible benign file-I/O workloads inside a Windows guest.

The module is imported by ``guest_runner_poc.py`` before SnTrace markers are
written.  All dataset selection and input preparation therefore happen outside
of the measured interval.  The returned command is the *single process* that
must be started under CREATE_SUSPENDED and traced by the existing runner.

Safety/clean-class constraints:
- source files are never modified; a random subset is copied to an isolated
  per-run workspace;
- no workload deletes originals;
- every random choice and selected file is recorded in workload_manifest.json.

Note on encryption scenarios: archive/file encryption (7zip/winrar with a
password, age/gpg, rclone crypt) IS supported as of the "hard negative"
scenarios -- these are intentional, to give the classifier legitimate
high-entropy-write examples so it doesn't equate "encryption" with
"ransomware". See BENIGN_CRYPTO_PASSWORD and the relevant scenario branches
in _make_command().

Note on multi_batch_random: for this one meta-scenario the traced process is
a generated PowerShell wrapper that runs several independent batches of the
underlying base_scenario sequentially, with randomized pauses between them --
see _prepare_multi_batch(). This is the one case where "the single process"
above is itself an orchestrator of several real tool invocations, not the
real tool directly.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import random
import re
import secrets
import shutil
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger("guest_runner.clean_workload")

DEFAULT_TOOL_MANIFEST = Path(r"C:\clean_tools\tools_manifest.json")
DEFAULT_WORKSPACE_ROOT = Path(r"C:\clean_runs")
BENIGN_TOOLS_ROOT = Path(r"C:\BenignTools")

SUPPORTED_SCENARIOS = {
    "7zip_create_7z",
    "7zip_extract_7z",
    "winrar_create_rar",
    "winrar_extract_rar",
    "bandizip_create_zip",
    "bandizip_extract_zip",
    "peazip_create_zip",
    "peazip_extract_zip",
    "nanazip_create_7z",
    "tar_create",
    "tar_extract",
    "makecab_create",
    "expand_extract",
    "robocopy_mirror",
    "xcopy_tree",
    "powershell_bulk_rename",
    "rclone_copy_local",
    "restic_backup",
    "kopia_snapshot",
    "ffmpeg_transcode_synthetic",
    "handbrake_transcode",
    "git_init_commit",
    # --- "hard negative" сценарии: легитимное шифрование пользовательских
    # файлов -- см. комментарий у _candidate_paths() про "age"/"gpg".
    "7zip_create_7z_encrypted",
    "winrar_create_rar_encrypted",   # только если winrar реально установлен
    "rclone_crypt_copy",             # экспериментально, см. README про синтаксис
    "age_encrypt_files",
    "gpg_encrypt_files",
    "pandoc_convert_docs",
    "sdelete_secure_wipe",
    "openssl_encrypt_files",
    "veracrypt_create_container",
    "imagemagick_convert",
    # --- третий заход (archive_benign_2): компрессоры с удалением оригинала,
    # in-place перезапись, шифрование PDF/файлов, зашифрованный бэкап, дисковая
    # нагрузка, шредер, антивирусный скан и встроенные в Windows cipher/compact.
    "zstd_compress_rm",
    "xz_compress_files",
    "lz4_compress_rm",
    "qpdf_encrypt_pdfs",
    "rage_encrypt_files",
    "duplicacy_backup_encrypted",
    "exiftool_modify_inplace",
    "oxipng_optimize_inplace",
    "diskspd_random_write",
    "bleachbit_shred",
    "clamav_scan",
    "cipher_efs_encrypt",
    "compact_ntfs_compress",
    "powershell_compress_archive",
    # --- четвёртый заход (archive_benign_3): дисковые бенчмарки с параметрами,
    # бэкапы (Duplicati, Borg), быстрые копировщики, базы данных и образы дисков.
    # Параметры сценария берутся из workload.<имя> (см. _make_command), чтобы
    # один сценарий давал много разных по нагрузке прогонов.
    "fio_benchmark",
    "diskspd_variant",
    "duplicati_backup",
    "borg_backup",
    "fastcopy_diff",
    "sqlite_generate_db",
    "sqlite_vacuum_backup",
    "duckdb_generate_parquet",
    "qemu_img_convert",
    "vhdx_diskpart_copy",
    # --- мета-сценарий: несколько батчей ВНУТРИ одного прогона/одной трассы,
    # с паузами между ними -- см. _prepare_multi_batch() ниже. base_scenario
    # в workload задаёт, какой из сценариев выше повторяется.
    "multi_batch_random",
    # --- FP-дообучение (v8): аналоги qpdf / ExifTool / PowerShell Compress-Archive
    "pdfcpu_encrypt_pdfs",
    "ghostscript_pdf_inplace",
    "exiv2_modify_inplace",
    "imagemagick_mogrify_inplace",
    "ps_archive_variants",
}

# Фиксированный, заведомо не секретный пароль для некорректно-интерактивных
# (batch) прогонов шифрующих benign-инструментов. Он не должен быть секретом:
# единственная задача -- убрать интерактивный промпт, а не защитить данные.
BENIGN_CRYPTO_PASSWORD = "b3n1gn-crypto-payload-2026"


def _sha256(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _read_tool_manifest(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        # utf-8-sig, не utf-8: Windows PowerShell 5.1 -- Out-File -Encoding utf8
        # ВСЕГДА пишет BOM (в отличие от PowerShell Core с utf8NoBOM), а json.loads
        # с чистым utf-8 считает BOM недопустимым символом и падает.
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise RuntimeError(f"Не удалось прочитать manifest инструментов {path}: {exc}") from exc


def _candidate_paths(tool: str) -> list[Path]:
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
    program_files_x86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
    local_appdata = Path(os.environ.get("LOCALAPPDATA", r"C:\Users\Default\AppData\Local"))

    candidates: dict[str, list[Path]] = {
        "7zip": [
            program_files / "7-Zip" / "7z.exe",
            program_files_x86 / "7-Zip" / "7z.exe",
        ],
        "winrar_rar": [
            program_files / "WinRAR" / "Rar.exe",
            program_files_x86 / "WinRAR" / "Rar.exe",
        ],
        "winrar_unrar": [
            program_files / "WinRAR" / "UnRAR.exe",
            program_files_x86 / "WinRAR" / "UnRAR.exe",
        ],
        "bandizip": [
            program_files / "Bandizip" / "bz.exe",
            program_files_x86 / "Bandizip" / "bz.exe",
            local_appdata / "Bandizip" / "bz.exe",
        ],
        "peazip": [
            program_files / "PeaZip" / "peazip.exe",
            program_files_x86 / "PeaZip" / "peazip.exe",
            local_appdata / "PeaZip" / "peazip.exe",
        ],
        "tar": [system_root / "System32" / "tar.exe"],
        "makecab": [system_root / "System32" / "makecab.exe"],
        "expand": [system_root / "System32" / "expand.exe"],
        "robocopy": [system_root / "System32" / "robocopy.exe"],
        "xcopy": [system_root / "System32" / "xcopy.exe"],
        "powershell": [
            system_root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        ],
        # Portable-инструменты -- provision_clean.ps1 раскладывает их в
        # C:\BenignTools\<name>\<name>.exe независимо от того, как именно
        # был устроен исходный zip (плоско или во вложенной версионной папке).
        "rclone":       [BENIGN_TOOLS_ROOT / "rclone" / "rclone.exe"],
        "restic":       [BENIGN_TOOLS_ROOT / "restic" / "restic.exe"],
        "kopia":        [BENIGN_TOOLS_ROOT / "kopia" / "kopia.exe"],
        "ffmpeg":       [BENIGN_TOOLS_ROOT / "ffmpeg" / "ffmpeg.exe"],
        "handbrakecli": [BENIGN_TOOLS_ROOT / "HandBrakeCLI" / "HandBrakeCLI.exe"],
        "nanazip":      [BENIGN_TOOLS_ROOT / "NanaZip" / "NanaZipC.exe"],
        # --- "hard negative" crypto-инструменты: легитимное ПО, которое само
        # шифрует пользовательские данные (высокая энтропия записи на диск) --
        # нужны, чтобы модель не путала "высокая энтропия" с "шифровальщик".
        "age": [BENIGN_TOOLS_ROOT / "age" / "age.exe"],
        # Gpg4win -- обычный GUI-инсталлятор, путь может отличаться версии от
        # версии; проверь фактический путь после установки и при необходимости
        # поправь тут или пропиши напрямую в tools_manifest.json.
        "gpg": [
            program_files / "GnuPG" / "bin" / "gpg.exe",
            program_files_x86 / "GnuPG" / "bin" / "gpg.exe",
        ],
        # --- второй заход на hard negative: реальные бинарники (pandoc,
        # SDelete -- portable; openssl/veracrypt/imagemagick -- инсталляторы)
        "pandoc":     [BENIGN_TOOLS_ROOT / "pandoc" / "pandoc.exe"],
        "sdelete":    [BENIGN_TOOLS_ROOT / "SDelete" / "sdelete64.exe"],
        "openssl": [
            program_files / "OpenSSL-Win64" / "bin" / "openssl.exe"],
        "veracrypt": [
            program_files / "VeraCrypt" / "VeraCrypt.exe"],
        "imagemagick": [
            program_files / "ImageMagick-7.1.2-Q16-HDRI" / "magick.exe"],
        "git": [
            program_files / "Git" / "cmd" / "git.exe",
            program_files_x86 / "Git" / "cmd" / "git.exe",
        ],
        # --- третий заход (archive_benign_2): provision_clean.ps1 (секция 8)
        # копирует каталог с exe целиком в C:\BenignTools\<name>\ (рядом
        # лежат DLL / exiftool_files и т.п.) и пишет путь в tools_manifest.json.
        "zstd":      [BENIGN_TOOLS_ROOT / "zstd" / "zstd.exe"],
        "xz":        [BENIGN_TOOLS_ROOT / "xz" / "xz.exe"],
        "lz4":       [BENIGN_TOOLS_ROOT / "lz4" / "lz4.exe"],
        "qpdf":      [BENIGN_TOOLS_ROOT / "qpdf" / "qpdf.exe"],
        "rage":      [BENIGN_TOOLS_ROOT / "rage" / "rage.exe"],
        "duplicacy": [BENIGN_TOOLS_ROOT / "duplicacy" / "duplicacy.exe"],
        "exiftool":  [BENIGN_TOOLS_ROOT / "exiftool" / "exiftool.exe"],
        "oxipng":    [BENIGN_TOOLS_ROOT / "oxipng" / "oxipng.exe"],
        "diskspd":   [BENIGN_TOOLS_ROOT / "diskspd" / "diskspd.exe"],
        "bleachbit": [BENIGN_TOOLS_ROOT / "BleachBit" / "bleachbit_console.exe"],
        "clamscan":  [BENIGN_TOOLS_ROOT / "clamav" / "clamscan.exe"],
        # встроенные в Windows
        "cipher":    [system_root / "System32" / "cipher.exe"],
        "compact":   [system_root / "System32" / "compact.exe"],
        # --- дополнительные инструменты из манифеста подготовленного снапшота
        "fio": [
            program_files / "fio" / "fio.exe",
            BENIGN_TOOLS_ROOT / "fio" / "fio.exe",
        ],
        "duplicati": [BENIGN_TOOLS_ROOT / "duplicati" / "Duplicati.CommandLine.exe"],
        "borg":      [BENIGN_TOOLS_ROOT / "borg" / "borg.exe"],
        "fastcopy": [
            BENIGN_TOOLS_ROOT / "fastcopy" / "fcp.exe",
            BENIGN_TOOLS_ROOT / "fastcopy" / "FastCopy.exe",
            program_files / "FastCopy" / "fcp.exe",
            program_files / "FastCopy" / "FastCopy.exe",
        ],
        "sqlite3":   [BENIGN_TOOLS_ROOT / "sqlite" / "sqlite3.exe"],
        "duckdb":    [BENIGN_TOOLS_ROOT / "duckdb" / "duckdb.exe"],
        "qemu_img": [
            program_files / "qemu" / "qemu-img.exe",
            BENIGN_TOOLS_ROOT / "qemu" / "qemu-img.exe",
        ],
        "diskpart":  [system_root / "System32" / "diskpart.exe"],
        # --- инструменты обработки документов и изображений
        "pdfcpu":    [BENIGN_TOOLS_ROOT / "pdfcpu" / "pdfcpu.exe"],
        "ghostscript": [
            BENIGN_TOOLS_ROOT / "ghostscript" / "gswin64c.exe",
            program_files / "gs" / "gs10.08.0" / "bin" / "gswin64c.exe",
        ],
        "exiv2":     [BENIGN_TOOLS_ROOT / "exiv2" / "bin" / "exiv2.exe",
                      BENIGN_TOOLS_ROOT / "exiv2" / "exiv2.exe"],
        "magick_portable": [BENIGN_TOOLS_ROOT / "imagemagick" / "magick.exe"],
        # VeraCrypt создаёт тома НЕ через VeraCrypt.exe, а через отдельный
        # "VeraCrypt Format.exe" (ключ /create у VeraCrypt.exe не работает).
        "veracrypt_format": [program_files / "VeraCrypt" / "VeraCrypt Format.exe"],
    }
    return candidates.get(tool, [])


def resolve_tool(tool: str, manifest_path: Path = DEFAULT_TOOL_MANIFEST) -> Path:
    """Resolve a tool from provision manifest and conservative fallback paths."""
    manifest = _read_tool_manifest(manifest_path)
    entry = (manifest.get("tools") or {}).get(tool) or {}
    recorded = entry.get("path") if isinstance(entry, dict) else None
    if recorded:
        p = Path(recorded)
        if p.exists():
            return p

    for p in _candidate_paths(tool):
        if p.exists():
            return p

    # Last fallback: PATH resolution for installers that register a command.
    executable_names = {
        "7zip": "7z.exe",
        "winrar_rar": "Rar.exe",
        "winrar_unrar": "UnRAR.exe",
        "bandizip": "bz.exe",
        "peazip": "peazip.exe",
        "tar": "tar.exe",
        "makecab": "makecab.exe",
        "expand": "expand.exe",
        "robocopy": "robocopy.exe",
        "xcopy": "xcopy.exe",
        "powershell": "powershell.exe",
        "rclone": "rclone.exe",
        "restic": "restic.exe",
        "kopia": "kopia.exe",
        "ffmpeg": "ffmpeg.exe",
        "handbrakecli": "HandBrakeCLI.exe",
        "nanazip": "NanaZipC.exe",
        "git": "git.exe",
        "age": "age.exe",
        "gpg": "gpg.exe",
        "pandoc": "pandoc.exe",
        "sdelete": "sdelete64.exe",
        "openssl": "openssl.exe",
        "veracrypt": "VeraCrypt.exe",
        "imagemagick": "magick.exe",
        "zstd": "zstd.exe",
        "xz": "xz.exe",
        "lz4": "lz4.exe",
        "qpdf": "qpdf.exe",
        "rage": "rage.exe",
        "duplicacy": "duplicacy.exe",
        "exiftool": "exiftool.exe",
        "oxipng": "oxipng.exe",
        "diskspd": "diskspd.exe",
        "bleachbit": "bleachbit_console.exe",
        "clamscan": "clamscan.exe",
        "cipher": "cipher.exe",
        "compact": "compact.exe",
        "fio": "fio.exe",
        "duplicati": "Duplicati.CommandLine.exe",
        "borg": "borg.exe",
        "fastcopy": "fcp.exe",
        "sqlite3": "sqlite3.exe",
        "duckdb": "duckdb.exe",
        "qemu_img": "qemu-img.exe",
        "diskpart": "diskpart.exe",
        "veracrypt_format": "VeraCrypt Format.exe",
        "pdfcpu": "pdfcpu.exe",
        "ghostscript": "gswin64c.exe",
        "exiv2": "exiv2.exe",
        "magick_portable": "magick.exe",
    }
    found = shutil.which(executable_names.get(tool, tool))
    if found:
        return Path(found)

    raise FileNotFoundError(
        f"Инструмент '{tool}' не найден. Запусти provision_clean.sh и создай "
        f"snapshot с benign-инструментами. Проверен manifest: {manifest_path}"
    )


def _iter_candidate_files(source_root: Path, max_file_bytes: int) -> list[Path]:
    files: list[Path] = []
    for p in source_root.rglob("*"):
        try:
            if not p.is_file() or p.is_symlink():
                continue
            size = p.stat().st_size
        except OSError:
            continue
        if size <= 0 or size > max_file_bytes:
            continue
        rel = p.relative_to(source_root)
        # Avoid pathological path-length failures in the staged Windows tree.
        if len(str(rel)) > 180:
            continue
        # Cache/system artefacts are poor representatives of user payload.
        if any(part.lower() in {"$recycle.bin", "system volume information"}
               for part in rel.parts):
            continue
        files.append(p)
    return files


def _select_files(
    source_root: Path,
    selection: dict[str, Any],
    rng: random.Random,
) -> list[Path]:
    # --- Явный список файлов (батчи без пересечений, посчитанные заранее на
    # хосте -- см. host-скрипт plan_coverage_batches.py) -- в обход обычного
    # случайного отбора ниже. Нужен, чтобы весь payload можно было пройти
    # батчами без повторов, не добавляя новые файлы на VM.
    include_files = selection.get("include_files")
    if include_files:
        max_file_bytes = int(selection.get("max_file_bytes", 16 * 1024 * 1024))
        selected: list[Path] = []
        missing: list[str] = []
        for rel in include_files:
            p = source_root / str(rel)
            try:
                ok = p.is_file() and 0 < p.stat().st_size <= max_file_bytes
            except OSError:
                ok = False
            if ok:
                selected.append(p)
            else:
                missing.append(str(rel))
        if missing:
            preview = missing[:5]
            more = f" (+{len(missing) - 5} ещё)" if len(missing) > 5 else ""
            raise FileNotFoundError(
                f"{len(missing)} файлов из selection.include_files не найдено "
                f"(или не проходят max_file_bytes) под {source_root}: {preview}{more}"
            )
        if not selected:
            raise RuntimeError("selection.include_files пуст после проверки -- нечего обрабатывать")
        return selected

    min_files = int(selection.get("min_files", 25))
    max_files = int(selection.get("max_files", 90))
    max_total_bytes = int(selection.get("max_total_bytes", 96 * 1024 * 1024))
    max_file_bytes = int(selection.get("max_file_bytes", 16 * 1024 * 1024))

    if min_files < 1 or max_files < min_files:
        raise ValueError("selection: требуется 1 <= min_files <= max_files")

    candidates = _iter_candidate_files(source_root, max_file_bytes)
    if selection.get("ascii_paths_only", False):
        candidates = [
            p for p in candidates
            if str(p.relative_to(source_root)).isascii()
        ]
    # Необязательный фильтр по расширениям (для сценариев, которым нужны файлы
    # конкретного типа: qpdf -- .pdf, oxipng -- .png, exiftool -- .jpg и т.д.).
    # Без ключа "extensions" поведение отбора не меняется.
    ext_filter = selection.get("extensions")
    if ext_filter:
        wanted_exts = {
            (e if str(e).startswith(".") else "." + str(e)).lower() for e in ext_filter
        }
        candidates = [p for p in candidates if p.suffix.lower() in wanted_exts]
    if len(candidates) < min_files:
        raise RuntimeError(
            f"В {source_root} найдено только {len(candidates)} подходящих файлов, "
            f"а min_files={min_files}"
        )

    rng.shuffle(candidates)
    target_count = rng.randint(min_files, min(max_files, len(candidates)))

    selected: list[Path] = []
    total = 0
    for p in candidates:
        size = p.stat().st_size
        if total + size > max_total_bytes:
            continue
        selected.append(p)
        total += size
        if len(selected) >= target_count:
            break

    if len(selected) < min_files:
        raise RuntimeError(
            f"Ограничение max_total_bytes={max_total_bytes} не позволило выбрать "
            f"min_files={min_files}; выбрано {len(selected)}"
        )
    return selected


def _partition_into_batches(
    source_root: Path,
    selection: dict[str, Any],
    requested_batches: int,
    rng: random.Random,
    full_coverage: bool = False,
) -> tuple[list[list[Path]], dict[str, Any]]:
    """Разбить payload на до `requested_batches` батчей БЕЗ ПЕРЕСЕЧЕНИЙ файлов
    (тот же принцип, что и в host-скрипте plan_coverage_batches.py, но здесь
    выполняется на госте в момент подготовки одного прогона, а не заранее на
    хосте для целого test_plan). Размер каждого батча -- случайный в
    [min_files, max_files], с учётом max_total_bytes/max_file_bytes.

    full_coverage=True: игнорирует requested_batches как жёсткий потолок и
    режет пул ДО ПОЛНОГО ИСЧЕРПАНИЯ -- то есть обрабатываются ВСЕ подходящие
    файлы payload, а не случайная подвыборка. Хвост меньше min_files не
    отбрасывается, а присоединяется к последнему батчу (как в
    plan_coverage_batches.py) -- гарантия, что ни один файл не останется
    необработанным.

    full_coverage=False (по умолчанию, прежнее поведение): если пул файлов
    заканчивается раньше, чем набрано requested_batches -- возвращает меньше
    батчей, не ошибка."""
    min_files = int(selection.get("min_files", 15))
    max_files = int(selection.get("max_files", 40))
    max_total_bytes = int(selection.get("max_total_bytes", 64 * 1024 * 1024))
    max_file_bytes = int(selection.get("max_file_bytes", 16 * 1024 * 1024))
    if min_files < 1 or max_files < min_files:
        raise ValueError("selection: требуется 1 <= min_files <= max_files")
    if requested_batches < 1:
        raise ValueError("workload.batches: нужно хотя бы 1 батч")

    remaining = _iter_candidate_files(source_root, max_file_bytes)
    if selection.get("ascii_paths_only", False):
        remaining = [p for p in remaining if str(p.relative_to(source_root)).isascii()]
    rng.shuffle(remaining)

    total_candidates = len(remaining)
    if total_candidates < min_files:
        raise RuntimeError(
            f"В {source_root} найдено только {total_candidates} подходящих файлов, "
            f"а min_files={min_files} нужно хотя бы на один батч"
        )

    batches: list[list[Path]] = []
    batch_count_cap = requested_batches if not full_coverage else 100_000
    for _ in range(batch_count_cap):
        if len(remaining) < min_files:
            break  # пул исчерпан -- отдаём меньше батчей, чем просили
        target_count = rng.randint(min_files, min(max_files, len(remaining)))
        batch: list[Path] = []
        batch_bytes = 0
        leftover: list[Path] = []
        for p in remaining:
            size = p.stat().st_size
            if len(batch) < target_count and batch_bytes + size <= max_total_bytes:
                batch.append(p)
                batch_bytes += size
            else:
                leftover.append(p)
        if len(batch) < min_files:
            # max_total_bytes не дал набрать даже минимум на этот батч --
            # дальше пробовать бессмысленно, отдаём то, что уже собрали.
            break
        batches.append(batch)
        remaining = leftover

    tail_merged = 0
    if full_coverage and remaining:
        tail_merged = len(remaining)
        if batches:
            batches[-1] = batches[-1] + remaining
        else:
            batches.append(remaining)
        remaining = []

    info = {
        "full_coverage": full_coverage,
        "total_candidates": total_candidates,
        "requested_batches": None if full_coverage else requested_batches,
        "actual_batches": len(batches),
        "files_used": sum(len(b) for b in batches),
        "files_left_unused": len(remaining),
        "tail_files_merged_into_last_batch": tail_merged,
    }
    if not full_coverage and len(batches) < requested_batches:
        log.warning(
            "multi_batch_random: запрошено %d батчей, реально собрано %d "
            "(пул файлов/лимит max_total_bytes исчерпан раньше)",
            requested_batches, len(batches),
        )
    return batches, info


def _stage_files(source_root: Path, selected: list[Path], input_dir: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for src in selected:
        rel = src.relative_to(source_root)
        dst = input_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        records.append({
            "relative_path": str(rel),
            "size_bytes": dst.stat().st_size,
            "sha256": _sha256(dst),
        })
    return records


def _run_prepare(
    executable: Path,
    args: list[str],
    cwd: Path,
    prep_log: list[dict[str, Any]],
    timeout: int = 600,
    accepted_exit_codes: set[int] | None = None,
) -> subprocess.CompletedProcess[str]:
    accepted_exit_codes = accepted_exit_codes or {0}
    cmd = [str(executable), *[str(x) for x in args]]
    log.info("Pre-trace preparation: %s", subprocess.list2cmdline(cmd))
    started = time.monotonic()
    result = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        errors="replace",
        timeout=timeout,
    )
    prep_log.append({
        "command": cmd,
        "returncode": result.returncode,
        "elapsed_sec": round(time.monotonic() - started, 3),
        "stdout_tail": (result.stdout or "")[-4000:],
        "stderr_tail": (result.stderr or "")[-4000:],
    })
    if result.returncode not in accepted_exit_codes:
        raise RuntimeError(
            f"Подготовительная команда завершилась с exit={result.returncode}: "
            f"{subprocess.list2cmdline(cmd)}\n{(result.stderr or result.stdout)[-1000:]}"
        )
    return result


def _wait_for_file(path: Path, timeout: int = 90) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and path.stat().st_size > 0:
            return
        time.sleep(1)
    raise TimeoutError(f"Ожидаемый файл не появился за {timeout}s: {path}")


def _cab_ddf(input_dir: Path, output_dir: Path, cab_name: str, ddf_path: Path) -> Path:
    lines = [
        ".OPTION EXPLICIT",
        f'.Set CabinetNameTemplate="{cab_name}"',
        f'.Set DiskDirectoryTemplate="{output_dir}"',
        ".Set Cabinet=on",
        ".Set Compress=on",
        ".Set CompressionType=MSZIP",
        ".Set MaxDiskSize=0",
    ]
    for p in sorted(x for x in input_dir.rglob("*") if x.is_file()):
        rel = str(p.relative_to(input_dir)).replace("/", "\\")
        lines.append(f'"{p}" "{rel}"')
    ddf_path.write_text("\r\n".join(lines) + "\r\n", encoding="utf-8")
    return output_dir / cab_name


def _ps_quote(value: Any) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def _write_per_file_ps(
    workspace: Path,
    script_name: str,
    input_dir: Path,
    per_file: str,
    pre: str = "",
    file_filter: str | None = None,
) -> dict[str, Any]:
    """PowerShell-обёртка: инструмент вызывается ОТДЕЛЬНЫМ процессом на каждый
    файл (как делает настоящий шифровальщик/шредер). В ``per_file`` доступна
    переменная ``$f`` (FileInfo). Список файлов снимается ДО начала обработки --
    иначе in-place сценарии (сжатие с удалением оригинала) подхватывали бы
    собственные результаты. Обёртка возвращает exit 0, если хотя бы один файл
    обработан с кодом 0, иначе 3 -- чтобы полный отказ инструмента не
    маскировался нулевым кодом PowerShell."""
    flt = f" -Filter {_ps_quote(file_filter)}" if file_filter else ""
    script = workspace / script_name
    script.write_text(
        "$ErrorActionPreference = 'Continue'\r\n"
        f"$root = {_ps_quote(input_dir)}\r\n"
        "$ok = 0; $bad = 0\r\n"
        f"{pre}\r\n"
        f"$files = @(Get-ChildItem -LiteralPath $root -File -Recurse{flt})\r\n"
        "foreach ($f in $files) {\r\n"
        f"  {per_file}\r\n"
        "  if ($LASTEXITCODE -eq 0) { $ok++ } else { $bad++ }\r\n"
        "}\r\n"
        "Write-Host \"files=$($files.Count) ok=$ok bad=$bad\"\r\n"
        "if ($ok -gt 0) { exit 0 } else { exit 3 }\r\n",
        encoding="utf-8-sig",
    )
    return {"script": script}


def _wl_params(workload_extra: dict[str, Any] | None, key: str) -> dict[str, Any]:
    """Необязательный блок параметров сценария: workload.<key> = {...}."""
    value = (workload_extra or {}).get(key) or {}
    if not isinstance(value, dict):
        raise ValueError(f"workload.{key} должен быть объектом (словарём)")
    return value


def _choice(value: Any, allowed: set[str], name: str) -> str:
    value = str(value)
    if value not in allowed:
        raise ValueError(f"{name}={value!r} не поддерживается; допустимо: {sorted(allowed)}")
    return value


def _size_token(value: Any, name: str) -> str:
    value = str(value)
    if not re.fullmatch(r"\d+[KkMmGg]?", value):
        raise ValueError(f"{name}={value!r}: ожидается число с необязательным суффиксом K/M/G")
    return value


def _posix(path: Path) -> str:
    """Путь с прямыми слэшами -- для SQL/dot-команд sqlite3 и DuckDB."""
    return str(path).replace("\\", "/")


def _ps_cmd(script: Path, manifest_path: Path, workspace: Path, **extra: Any) -> dict[str, Any]:
    ps = resolve_tool("powershell", manifest_path)
    cmd: dict[str, Any] = {
        "exe": ps,
        "args": ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        "cwd": workspace,
    }
    cmd.update(extra)
    return cmd


def _make_command(
    scenario: str,
    input_dir: Path,
    output_dir: Path,
    workspace: Path,
    manifest_path: Path,
    prep_log: list[dict[str, Any]],
    workload_extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the one traced command, preparing extraction inputs beforehand."""
    output_dir.mkdir(parents=True, exist_ok=True)
    extract_dir = workspace / "extracted"
    extract_dir.mkdir(parents=True, exist_ok=True)

    if scenario == "7zip_create_7z":
        exe = resolve_tool("7zip", manifest_path)
        return {"exe": exe, "args": ["a", "-t7z", "-mx=3", "-mmt=2", str(output_dir / "payload.7z"), str(input_dir / "*")], "cwd": workspace}

    if scenario == "7zip_extract_7z":
        exe = resolve_tool("7zip", manifest_path)
        archive = output_dir / "prepared.7z"
        _run_prepare(exe, ["a", "-t7z", "-mx=3", str(archive), str(input_dir / "*")], workspace, prep_log)
        return {"exe": exe, "args": ["x", "-y", f"-o{extract_dir}", str(archive)], "cwd": workspace}

    if scenario == "winrar_create_rar":
        exe = resolve_tool("winrar_rar", manifest_path)
        return {"exe": exe, "args": ["a", "-idq", "-m3", "-r", "-ep1", str(output_dir / "payload.rar"), str(input_dir / "*")], "cwd": workspace}

    if scenario == "winrar_extract_rar":
        rar = resolve_tool("winrar_rar", manifest_path)
        unrar = resolve_tool("winrar_unrar", manifest_path)
        archive = output_dir / "prepared.rar"
        _run_prepare(rar, ["a", "-idq", "-m3", "-r", "-ep1", str(archive), str(input_dir / "*")], workspace, prep_log)
        return {"exe": unrar, "args": ["x", "-idq", "-o+", str(archive), str(extract_dir) + "\\"], "cwd": workspace}

    if scenario == "bandizip_create_zip":
        exe = resolve_tool("bandizip", manifest_path)
        return {"exe": exe, "args": ["c", "-y", "-l:5", "-r", "-storeroot:no", str(output_dir / "payload.zip"), str(input_dir)], "cwd": workspace}

    if scenario == "bandizip_extract_zip":
        exe = resolve_tool("bandizip", manifest_path)
        archive = output_dir / "prepared.zip"
        _run_prepare(exe, ["c", "-y", "-l:5", "-r", "-storeroot:no", str(archive), str(input_dir)], workspace, prep_log)
        return {"exe": exe, "args": ["x", "-y", "-aoa", f"-o:{extract_dir}", str(archive)], "cwd": workspace}

    if scenario == "peazip_create_zip":
        exe = resolve_tool("peazip", manifest_path)
        # PeaZip names the output after the first input object (payload.zip).
        return {"exe": exe, "args": ["-add2zipi", str(input_dir)], "cwd": workspace}

    if scenario == "peazip_extract_zip":
        seven = resolve_tool("7zip", manifest_path)
        pea = resolve_tool("peazip", manifest_path)
        archive = output_dir / "prepared.zip"
        _run_prepare(seven, ["a", "-tzip", "-mx=3", str(archive), str(input_dir / "*")], workspace, prep_log)
        return {"exe": pea, "args": ["-ext2simplei", str(archive), str(extract_dir)], "cwd": workspace}

    if scenario == "nanazip_create_7z":
        # Консольный компонент NanaZip совместим по синтаксису с 7-Zip (тот же движок)
        exe = resolve_tool("nanazip", manifest_path)
        return {"exe": exe, "args": ["a", "-t7z", "-mx=3", "-mmt=2", str(output_dir / "payload.7z"), str(input_dir / "*")], "cwd": workspace}

    if scenario == "7zip_create_7z_encrypted":
        # Тот же 7z.exe, что и у 7zip_create_7z -- новый бинарник не нужен.
        # -mhe=on шифрует ещё и заголовки (имена файлов), -p<pwd> задаёт пароль
        # прямо в командной строке, чтобы не было интерактивного промпта.
        # Итог: 7z.exe сам, в user-mode, формирует AES-256 шифротекст и передаёт
        # его в WriteFile -- в трассе будет настоящая высокая энтропия записи,
        # а не просто "архив" низкой/средней энтропии.
        exe = resolve_tool("7zip", manifest_path)
        return {
            "exe": exe,
            "args": [
                "a", "-t7z", "-mx=3", "-mmt=2", "-mhe=on",
                f"-p{BENIGN_CRYPTO_PASSWORD}",
                str(output_dir / "payload_enc.7z"), str(input_dir / "*"),
            ],
            "cwd": workspace,
        }

    if scenario == "winrar_create_rar_encrypted":
        # Требует реально установленного WinRAR (см. provision_clean.ps1,
        # секция 3 -- по умолчанию WinRAR туда сам не кладётся).
        # -hp шифрует и данные, и заголовки/имена файлов.
        exe = resolve_tool("winrar_rar", manifest_path)
        return {
            "exe": exe,
            "args": [
                "a", "-idq", "-m3", "-r", "-ep1",
                f"-hp{BENIGN_CRYPTO_PASSWORD}",
                str(output_dir / "payload_enc.rar"), str(input_dir / "*"),
            ],
            "cwd": workspace,
        }

    if scenario == "rclone_crypt_copy":
        # ЭКСПЕРИМЕНТАЛЬНО: rclone уже установлен (см. rclone_copy_local), новый
        # бинарник не нужен. Оборачиваем локальную копию в crypt-бэкенд "на
        # лету" (без записи в rclone.conf) через connection-string синтаксис
        # ":crypt,remote=...,password=...:". Пароль должен быть "obscured"
        # (rclone obscure), поэтому сначала отдельным pre-trace шагом получаем
        # obscured-значение -- сам этот шаг НЕ трассируется (см. _run_prepare).
        # ВАЖНО: синтаксис connection string и точные имена параметров могут
        # отличаться между версиями rclone -- перед массовым прогоном проверь
        # вручную (`rclone help flags crypt`, тестовый прогон с --dry-run).
        exe = resolve_tool("rclone", manifest_path)
        crypt_target = output_dir / "rclone_crypt"
        crypt_target.mkdir(parents=True, exist_ok=True)
        obscure_result = subprocess.run(
            [str(exe), "obscure", BENIGN_CRYPTO_PASSWORD],
            capture_output=True, text=True, errors="replace", timeout=60,
        )
        obscured = (obscure_result.stdout or "").strip()
        if obscure_result.returncode != 0 or not obscured:
            raise RuntimeError(
                f"rclone obscure не вернул значение (returncode={obscure_result.returncode}): "
                f"{obscure_result.stderr}"
            )
        remote_spec = f":crypt,remote={crypt_target},password={obscured}:"
        return {
            "exe": exe,
            "args": ["copy", str(input_dir), remote_spec,
                     "--local-no-check-updated", "--transfers=4"],
            "cwd": workspace,
        }

    if scenario == "rclone_copy_local":
        # local-to-local copy -- тот же паттерн файлового I/O, что и синхронизация
        # с облаком/сетевым диском, но без внешних зависимостей на реальный сервис
        exe = resolve_tool("rclone", manifest_path)
        return {
            "exe": exe,
            "args": ["copy", str(input_dir), str(output_dir / "rclone_copy"),
                     "--local-no-check-updated", "--transfers=4"],
            "cwd": workspace,
        }

    if scenario == "restic_backup":
        exe = resolve_tool("restic", manifest_path)
        repo_dir = workspace / "restic_repo"
        pw_file = workspace / "restic_pw.txt"
        pw_file.write_text("benign-workload-password-2026\n", encoding="utf-8")
        _run_prepare(
            exe, ["init", "--repo", str(repo_dir), "--password-file", str(pw_file)],
            workspace, prep_log,
        )
        return {
            "exe": exe,
            "args": ["backup", str(input_dir), "--repo", str(repo_dir),
                     "--password-file", str(pw_file), "--no-cache"],
            "cwd": workspace,
        }

    if scenario == "kopia_snapshot":
        exe = resolve_tool("kopia", manifest_path)
        repo_dir = workspace / "kopia_repo"
        repo_dir.mkdir(parents=True, exist_ok=True)
        password = "benign-kopia-pw-2026"
        # ИСПРАВЛЕНО: без --no-persist-credentials Kopia пишет пароль в системное
        # хранилище Windows (keyring) и падает в сессии без интерактивного входа:
        # "error saving password in OS keyring: A specified logon session does not
        # exist". Свой --config-file в workspace -- чтобы не трогать профиль.
        cfg = workspace / "kopia.config"
        cache = workspace / "kopia_cache"
        cache.mkdir(parents=True, exist_ok=True)
        _run_prepare(
            exe, ["--config-file", str(cfg), "repository", "create", "filesystem",
                  "--path", str(repo_dir), "--password", password,
                  "--no-persist-credentials", "--cache-directory", str(cache)],
            workspace, prep_log,
        )
        return {
            "exe": exe,
            "args": ["--config-file", str(cfg), "snapshot", "create", str(input_dir),
                     "--password", password],
            "cwd": workspace,
        }

    if scenario == "ffmpeg_transcode_synthetic":
        # Синтетический источник (lavfi testsrc/sine) -- не нужен реальный
        # медиафайл во входных данных, генерируем его сами на шаге подготовки.
        # ВАЖНО: длительность транскода определяется НЕ selection/файлами
        # payload, а synthetic_duration_sec -- если сценарию нужно 2-3+
        # секунды активности, крутить нужно этот параметр, не min/max_files.
        exe = resolve_tool("ffmpeg", manifest_path)
        duration = int(workload_extra.get("synthetic_duration_sec", 4)) if workload_extra else 4
        src = output_dir / "source.mp4"
        _run_prepare(
            exe, ["-y", "-f", "lavfi", "-i", f"testsrc=duration={duration}:size=640x480:rate=25",
                  "-f", "lavfi", "-i", f"sine=frequency=1000:duration={duration}",
                  "-c:v", "libx264", "-c:a", "aac", "-shortest", str(src)],
            workspace, prep_log,
        )
        return {
            "exe": exe,
            "args": ["-y", "-i", str(src), "-c:v", "libx264", "-preset", "fast",
                      "-vf", "scale=320:240", str(output_dir / "transcoded.mp4")],
            "cwd": workspace,
        }

    if scenario == "handbrake_transcode":
        ffmpeg_exe = resolve_tool("ffmpeg", manifest_path)
        handbrake_exe = resolve_tool("handbrakecli", manifest_path)
        duration = int(workload_extra.get("synthetic_duration_sec", 4)) if workload_extra else 4
        src = output_dir / "source.mp4"
        _run_prepare(
            ffmpeg_exe, ["-y", "-f", "lavfi", "-i", f"testsrc=duration={duration}:size=640x480:rate=25",
                          "-f", "lavfi", "-i", f"sine=frequency=1000:duration={duration}",
                          "-c:v", "libx264", "-c:a", "aac", "-shortest", str(src)],
            workspace, prep_log,
        )
        return {
            "exe": handbrake_exe,
            "args": ["-i", str(src), "-o", str(output_dir / "handbrake_out.mp4"),
                      "--preset", "Fast 480p30"],
            "cwd": workspace,
        }

    if scenario == "git_init_commit":
        # Нужно несколько последовательных вызовов git (init/config/add/commit) --
        # оборачиваем в PowerShell-скрипт как ОДИН трассируемый процесс; сам git
        # породится его дочерними процессами, что уже штатно ловится деревом
        # процессов образца (та же механика, что и для ransomware-потомков).
        git_exe = resolve_tool("git", manifest_path)
        ps_exe = resolve_tool("powershell", manifest_path)
        script = workspace / "git_workflow.ps1"
        git_str = str(git_exe).replace("'", "''")
        input_dir_str = str(input_dir).replace("'", "''")
        script.write_text(
            "$ErrorActionPreference = 'Stop'\r\n"
            f"Set-Location -LiteralPath '{input_dir_str}'\r\n"
            f"& '{git_str}' init -q\r\n"
            f"& '{git_str}' config user.email 'benign@example.com'\r\n"
            f"& '{git_str}' config user.name 'benign-workload'\r\n"
            f"& '{git_str}' add -A\r\n"
            f"& '{git_str}' commit -q -m 'benign snapshot'\r\n",
            encoding="utf-8-sig",
        )
        return {
            "exe": ps_exe,
            "args": ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
            "cwd": workspace,
        }

    if scenario == "tar_create":
        exe = resolve_tool("tar", manifest_path)
        return {"exe": exe, "args": ["-cf", str(output_dir / "payload.tar"), "-C", str(input_dir), "."], "cwd": workspace}

    if scenario == "tar_extract":
        exe = resolve_tool("tar", manifest_path)
        archive = output_dir / "prepared.tar"
        _run_prepare(exe, ["-cf", str(archive), "-C", str(input_dir), "."], workspace, prep_log)
        return {"exe": exe, "args": ["-xf", str(archive), "-C", str(extract_dir)], "cwd": workspace}

    if scenario == "makecab_create":
        exe = resolve_tool("makecab", manifest_path)
        ddf = workspace / "create.ddf"
        _cab_ddf(input_dir, output_dir, "payload.cab", ddf)
        return {"exe": exe, "args": ["/F", str(ddf)], "cwd": workspace}

    if scenario == "expand_extract":
        makecab = resolve_tool("makecab", manifest_path)
        expand = resolve_tool("expand", manifest_path)
        ddf = workspace / "prepare.ddf"
        archive = _cab_ddf(input_dir, output_dir, "prepared.cab", ddf)
        _run_prepare(makecab, ["/F", str(ddf)], workspace, prep_log)
        _wait_for_file(archive)
        return {"exe": expand, "args": ["-F:*", str(archive), str(extract_dir)], "cwd": workspace}

    if scenario == "robocopy_mirror":
        exe = resolve_tool("robocopy", manifest_path)
        return {
            "exe": exe,
            "args": [str(input_dir), str(output_dir / "mirror"), "/E", "/COPY:DAT", "/DCOPY:T", "/R:0", "/W:0", "/MT:2", "/NFL", "/NDL", "/NP"],
            "cwd": workspace,
            "accepted_exit_codes": list(range(0, 8)),
        }

    if scenario == "xcopy_tree":
        exe = resolve_tool("xcopy", manifest_path)
        return {
            "exe": exe,
            "args": [str(input_dir / "*"), str(output_dir / "xcopy") + "\\", "/E", "/I", "/H", "/K", "/Y", "/Q"],
            "cwd": workspace,
            "accepted_exit_codes": [0],
        }

    if scenario == "age_encrypt_files":
        # age -- современный, маленький (~5 МБ) portable-бинарник, ставится как
        # rclone/restic: просто распаковать в C:\BenignTools\age\. Шифрование
        # по получателю (age-keygen один раз при provision), без пароля и без
        # интерактивных промптов -- полностью batch-friendly.
        # ВАЖНО про объём: age вызывается ОТДЕЛЬНЫМ процессом на каждый файл
        # (у age нет встроенного batch-режима по каталогу). Это сознательно:
        # только так каждый файл получает свою собственную высокоэнтропийную
        # запись через WriteFile, как и делает настоящий шифровальщик на
        # каждом файле. Но overhead создания процесса на файл означает, что
        # при тысячах файлов время прогона начнёт отражать не столько скорость
        # шифрования, сколько скорость Windows на CreateProcess -- поэтому для
        # этого сценария в test_plan сознательно стоит умеренный max_files
        # (см. README), а не все 3000.
        exe = resolve_tool("age", manifest_path)
        recipient_file = BENIGN_TOOLS_ROOT / "age" / "recipient.txt"
        if not recipient_file.exists():
            raise FileNotFoundError(
                f"Не найден age recipient: {recipient_file}. "
                f"Проверь шаг age-keygen в provision_clean.ps1."
            )
        recipient = recipient_file.read_text(encoding="utf-8").strip()
        out_dir = output_dir / "age_encrypted"
        out_dir.mkdir(parents=True, exist_ok=True)
        script = workspace / "age_encrypt.ps1"
        input_dir_str = str(input_dir).replace("'", "''")
        out_dir_str = str(out_dir).replace("'", "''")
        exe_str = str(exe).replace("'", "''")
        recipient_esc = recipient.replace("'", "''")
        script.write_text(
            "$ErrorActionPreference = 'Stop'\r\n"
            f"$root = '{input_dir_str}'\r\n"
            f"$out  = '{out_dir_str}'\r\n"
            "Get-ChildItem -LiteralPath $root -File -Recurse | ForEach-Object {\r\n"
            f"  $dst = Join-Path $out ($_.Name + '.age')\r\n"
            f"  & '{exe_str}' -r '{recipient_esc}' -o $dst $_.FullName\r\n"
            "}\r\n",
            encoding="utf-8-sig",
        )
        ps = resolve_tool("powershell", manifest_path)
        return {"exe": ps, "args": ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)], "cwd": workspace}

    if scenario == "gpg_encrypt_files":
        # Gpg4win/GnuPG -- обычный инсталлятор (не portable). Симметричное
        # шифрование с паролем через --batch --pinentry-mode loopback --
        # убирает и GUI pinentry, и интерактивный промпт.
        # Тот же комментарий про per-file overhead, что и у age_encrypt_files.
        exe = resolve_tool("gpg", manifest_path)
        out_dir = output_dir / "gpg_encrypted"
        out_dir.mkdir(parents=True, exist_ok=True)
        script = workspace / "gpg_encrypt.ps1"
        input_dir_str = str(input_dir).replace("'", "''")
        out_dir_str = str(out_dir).replace("'", "''")
        exe_str = str(exe).replace("'", "''")
        pwd_esc = BENIGN_CRYPTO_PASSWORD.replace("'", "''")
        script.write_text(
            "$ErrorActionPreference = 'Stop'\r\n"
            f"$root = '{input_dir_str}'\r\n"
            f"$out  = '{out_dir_str}'\r\n"
            "Get-ChildItem -LiteralPath $root -File -Recurse | ForEach-Object {\r\n"
            f"  $dst = Join-Path $out ($_.Name + '.gpg')\r\n"
            f"  & '{exe_str}' --batch --yes --pinentry-mode loopback "
            f"--passphrase '{pwd_esc}' --cipher-algo AES256 -c -o $dst $_.FullName\r\n"
            "}\r\n",
            encoding="utf-8-sig",
        )
        ps = resolve_tool("powershell", manifest_path)
        return {"exe": ps, "args": ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)], "cwd": workspace}

    if scenario == "pandoc_convert_docs":
        # Best-effort: пробуем сконвертировать каждый выбранный файл в HTML.
        # Пандок сам детектит входной формат по расширению/содержимому;
        # на бинарных не-документах (картинки, архивы) будет падать по одному
        # файлу -- это нормально и не останавливает остальные (Continue).
        exe = resolve_tool("pandoc", manifest_path)
        out_dir = output_dir / "pandoc_out"
        out_dir.mkdir(parents=True, exist_ok=True)
        script = workspace / "pandoc_convert.ps1"
        input_dir_str = str(input_dir).replace("'", "''")
        out_dir_str = str(out_dir).replace("'", "''")
        exe_str = str(exe).replace("'", "''")
        script.write_text(
            "$ErrorActionPreference = 'Continue'\r\n"
            f"$root = '{input_dir_str}'\r\n"
            f"$out  = '{out_dir_str}'\r\n"
            "Get-ChildItem -LiteralPath $root -File -Recurse | ForEach-Object {\r\n"
            f"  $dst = Join-Path $out ($_.Name + '.html')\r\n"
            f"  & '{exe_str}' -o $dst $_.FullName 2>$null\r\n"
            "}\r\n",
            encoding="utf-8-sig",
        )
        ps = resolve_tool("powershell", manifest_path)
        return {"exe": ps, "args": ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)], "cwd": workspace}

    if scenario == "sdelete_secure_wipe":
        # ВАЖНО про безопасность: работает ИСКЛЮЧИТЕЛЬНО на input_dir -- это
        # уже отдельная копия payload, сделанная _stage_files() специально для
        # этого прогона, а не оригиналы. sdelete их перезапишет и удалит -- это
        # ожидаемо и безопасно именно потому, что это одноразовая копия.
        # -accepteula ОБЯЗАТЕЛЕН -- без него первый запуск покажет EULA-диалог
        # и зависнет в headless-сессии (тот же класс бага, что был у peazip
        # extract). -p 1 -- один проход перезаписи (быстро, для behavioral-
        # трассировки числа проходов не важно, важен сам факт overwrite+delete).
        exe = resolve_tool("sdelete", manifest_path)
        return {
            "exe": exe,
            "args": ["-accepteula", "-nobanner", "-p", "1", "-s", str(input_dir)],
            "cwd": workspace,
            "accepted_exit_codes": [0, 1],  # sdelete код 1 на некоторых файлах (напр. открытый handle) - не критично
        }

    if scenario == "openssl_encrypt_files":
        # Симметричное шифрование каждого файла в userspace через openssl.exe
        # -- буфер шифротекста реально формирует и пишет сам openssl.exe, а не
        # ОС "под капотом", поэтому энтропия видна в трассе (см. комментарий
        # у 7zip_create_7z_encrypted про то же самое различие).
        exe = resolve_tool("openssl", manifest_path)
        out_dir = output_dir / "openssl_encrypted"
        out_dir.mkdir(parents=True, exist_ok=True)
        script = workspace / "openssl_encrypt.ps1"
        input_dir_str = str(input_dir).replace("'", "''")
        out_dir_str = str(out_dir).replace("'", "''")
        exe_str = str(exe).replace("'", "''")
        pwd_esc = BENIGN_CRYPTO_PASSWORD.replace("'", "''")
        script.write_text(
            "$ErrorActionPreference = 'Continue'\r\n"
            f"$root = '{input_dir_str}'\r\n"
            f"$out  = '{out_dir_str}'\r\n"
            "Get-ChildItem -LiteralPath $root -File -Recurse | ForEach-Object {\r\n"
            f"  $dst = Join-Path $out ($_.Name + '.enc')\r\n"
            f"  & '{exe_str}' enc -aes-256-cbc -salt -pbkdf2 -pass 'pass:{pwd_esc}' "
            f"-in $_.FullName -out $dst\r\n"
            "}\r\n",
            encoding="utf-8-sig",
        )
        ps = resolve_tool("powershell", manifest_path)
        return {"exe": ps, "args": ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)], "cwd": workspace}

    if scenario == "veracrypt_create_container":
        # ОГРАНИЧЕНИЕ (сознательное упрощение): создаёт зашифрованный контейнер
        # НУЖНОГО ОБЪЁМА (по max_total_bytes из selection), но НЕ переносит
        # внутрь выбранные payload-файлы -- монтирование тома под букву диска
        # добавляет хрупкости (свободная буква, возможный первый-запуск-
        # промпт), а именно с зависанием на промпте мы уже обжигались на
        # peazip extract. Как есть -- уже даёт то, что нужно для hard negative:
        # реальный VeraCrypt.exe в userspace пишет высокоэнтропийный контейнер
        # на диск. Донести реальные файлы внутрь -- возможное расширение
        # позже, если понадобится (нужен /mount + copy + /dismount).
        # ФЛАГИ: /S -- задокументированный silent-флаг VeraCrypt, но точный
        # синтаксис /create проверяй на своей версии (`VeraCrypt.exe /?`)
        # перед массовым прогоном -- аналогичная оговорка, что и у rclone_crypt.
        # ИСПРАВЛЕНО (archive_benign_3): том создаёт "VeraCrypt Format.exe", а не
        # VeraCrypt.exe -- прежний вариант с VeraCrypt.exe /create не создавал
        # контейнер. Параметры (необязательно) -- workload.veracrypt:
        # size_mb, encryption, hash, quick.
        exe = resolve_tool("veracrypt_format", manifest_path)
        vp = _wl_params(workload_extra, "veracrypt")
        total_bytes = sum(f.stat().st_size for f in input_dir.rglob("*") if f.is_file())
        if vp.get("size_mb"):
            container_size = int(vp["size_mb"]) * 1024 * 1024
        else:
            container_size = max(int(total_bytes * 1.2), 8 * 1024 * 1024)  # NTFS-том < ~3 МБ не создаётся
        encryption = _choice(vp.get("encryption", "AES"),
                             {"AES", "Serpent", "Twofish", "Camellia", "Kuznyechik"}, "veracrypt.encryption")
        vhash = _choice(vp.get("hash", "sha512"),
                        {"sha512", "sha256", "whirlpool", "blake2s"}, "veracrypt.hash")
        container_path = output_dir / "container.hc"
        args = [
            "/create", str(container_path),
            # размер с суффиксом M (как в ручном запуске, который работает);
            # число без суффикса VeraCrypt может понимать в другой единице
            "/size", f"{max(1, -(-container_size // (1024 * 1024)))}M",
            "/password", BENIGN_CRYPTO_PASSWORD,
            "/hash", vhash, "/encryption", encryption,
            "/filesystem", _choice(vp.get("filesystem", "NTFS"), {"NTFS", "FAT", "exFAT"}, "veracrypt.filesystem"),
            "/silent", "/force",
        ]
        if vp.get("quick", True):
            args.append("/quick")
        # launch: "direct" (по умолчанию) -- Format.exe как трассируемый процесс;
        # "powershell" -- PowerShell запускает Format.exe как дочерний процесс
        # (Start-Process, как при ручном запуске) с таймаутом 240 с. Нужен, если
        # прямой запуск из раннера зависает (в ручном запуске Format.exe работает).
        if _choice(vp.get("launch", "direct"), {"direct", "powershell"}, "veracrypt.launch") == "powershell":
            exe_str = str(exe).replace("'", "''")
            arg_str = " ".join(str(a) for a in args).replace("'", "''")
            script = workspace / "veracrypt_create.ps1"
            script.write_text(
                "$ErrorActionPreference = 'Continue'\r\n"
                f"$p = Start-Process -FilePath '{exe_str}' -ArgumentList '{arg_str}' -PassThru\r\n"
                "if (-not $p.WaitForExit(240000)) { try { $p.Kill() } catch {}; exit 1 }\r\n"
                "exit $p.ExitCode\r\n",
                encoding="utf-8-sig",
            )
            return _ps_cmd(script, manifest_path, workspace, accepted_exit_codes=[0])
        return {"exe": exe, "args": args, "cwd": workspace}

    if scenario == "imagemagick_convert":
        # Best-effort, как pandoc_convert_docs -- на файлах, которые ImageMagick
        # не распознаёт как изображение, просто упадёт по одному файлу.
        exe = resolve_tool("imagemagick", manifest_path)
        out_dir = output_dir / "imagemagick_out"
        out_dir.mkdir(parents=True, exist_ok=True)
        script = workspace / "imagemagick_convert.ps1"
        input_dir_str = str(input_dir).replace("'", "''")
        out_dir_str = str(out_dir).replace("'", "''")
        exe_str = str(exe).replace("'", "''")
        script.write_text(
            "$ErrorActionPreference = 'Continue'\r\n"
            f"$root = '{input_dir_str}'\r\n"
            f"$out  = '{out_dir_str}'\r\n"
            "Get-ChildItem -LiteralPath $root -File -Recurse | ForEach-Object {\r\n"
            f"  $dst = Join-Path $out ($_.Name + '.png')\r\n"
            f"  & '{exe_str}' convert $_.FullName $dst 2>$null\r\n"
            "}\r\n",
            encoding="utf-8-sig",
        )
        ps = resolve_tool("powershell", manifest_path)
        return {"exe": ps, "args": ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)], "cwd": workspace}

    if scenario == "powershell_bulk_rename":
        exe = resolve_tool("powershell", manifest_path)
        script = workspace / "bulk_rename.ps1"
        input_dir_str = str(input_dir).replace("'", "''")
        script.write_text(
            "$ErrorActionPreference = 'Stop'\r\n"
            f"$root = '{input_dir_str}'\r\n"
            "$i = 0\r\n"
            "Get-ChildItem -LiteralPath $root -File -Recurse | Sort-Object FullName | ForEach-Object {\r\n"
            "  $i++\r\n"
            "  $newName = ('clean_{0:D4}_{1}' -f $i, $_.Name)\r\n"
            "  Rename-Item -LiteralPath $_.FullName -NewName $newName -ErrorAction Stop\r\n"
            "}\r\n",
            encoding="utf-8-sig",
        )
        return {"exe": exe, "args": ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)], "cwd": workspace}


    # =====================================================================
    # Третий заход (archive_benign_2). ВАЖНО: CLI-синтаксис ниже написан по
    # документации инструментов, но на реальной VM не прогонялся -- перед
    # массовым прогоном сделайте по одному пробному запуску каждого сценария
    # и посмотрите workload_manifest.json / pre_trace_commands (так же, как
    # советует README для rclone_crypt_copy и veracrypt_create_container).
    # Все сценарии работают ТОЛЬКО на input_dir -- одноразовой копии payload
    # из _stage_files(); оригиналы не трогаются, поэтому --rm / shred / in-place
    # перезапись безопасны.
    # =====================================================================

    if scenario == "zstd_compress_rm":
        # zstd -r --rm: каждый файл -> file.zst, оригинал удаляется. Паттерн
        # "создал новый файл с новым расширением + удалил оригинал" -- один из
        # самых близких к шифровальщику, при этом полностью легитимный.
        exe = resolve_tool("zstd", manifest_path)
        return {"exe": exe, "args": ["-q", "-r", "--rm", "-3", "-T2", str(input_dir)], "cwd": workspace}

    if scenario == "xz_compress_files":
        # У xz нет -r: вызываем отдельным процессом на файл. Без -k xz сам
        # удаляет оригинал после успешного сжатия (file -> file.xz).
        exe = resolve_tool("xz", manifest_path)
        w = _write_per_file_ps(
            workspace, "xz_compress.ps1", input_dir,
            per_file=f"& {_ps_quote(exe)} -3 -T2 -q -- $f.FullName",
        )
        return _ps_cmd(w["script"], manifest_path, workspace)

    if scenario == "lz4_compress_rm":
        exe = resolve_tool("lz4", manifest_path)
        return {"exe": exe, "args": ["-q", "-r", "--rm", "-3", str(input_dir)], "cwd": workspace}

    if scenario == "qpdf_encrypt_pdfs":
        # Шифрование PDF (AES-256) НА МЕСТЕ: --replace-input пишет результат
        # поверх исходного файла. Нужны .pdf в payload -- в плане задайте
        # selection.extensions=[".pdf"]; без PDF обёртка вернёт exit 3.
        exe = resolve_tool("qpdf", manifest_path)
        pwd = BENIGN_CRYPTO_PASSWORD
        w = _write_per_file_ps(
            workspace, "qpdf_encrypt.ps1", input_dir,
            per_file=(
                f"& {_ps_quote(exe)} --replace-input --encrypt {_ps_quote(pwd)} {_ps_quote(pwd)} 256 -- $f.FullName"
            ),
            file_filter="*.pdf",
        )
        # qpdf: 0 -- успех, 3 -- успех с предупреждениями (на уровне файла
        # обёртка считает успехом только 0; предупреждения не фатальны).
        return _ps_cmd(w["script"], manifest_path, workspace)

    if scenario == "rage_encrypt_files":
        # rage -- реализация формата age на Rust, CLI совместим с age.
        # Пара ключей генерируется один раз при provision (rage-keygen).
        exe = resolve_tool("rage", manifest_path)
        recipient_file = BENIGN_TOOLS_ROOT / "rage" / "recipient.txt"
        if not recipient_file.exists():
            raise FileNotFoundError(
                f"Не найден rage recipient: {recipient_file}. "
                f"Проверь шаг rage-keygen в provision_clean.ps1."
            )
        recipient = recipient_file.read_text(encoding="utf-8").strip()
        out_dir = output_dir / "rage_encrypted"
        out_dir.mkdir(parents=True, exist_ok=True)
        w = _write_per_file_ps(
            workspace, "rage_encrypt.ps1", input_dir,
            pre=f"$out = {_ps_quote(out_dir)}",
            per_file=(
                f"& {_ps_quote(exe)} -r {_ps_quote(recipient)} "
                "-o (Join-Path $out ($f.Name + '.age')) $f.FullName"
            ),
        )
        return _ps_cmd(w["script"], manifest_path, workspace)

    if scenario == "duplicacy_backup_encrypted":
        # Зашифрованный бэкап (-e): репозиторий = input_dir, storage = локальная
        # папка. Пароль берём из переменной окружения DUPLICACY_PASSWORD, чтобы
        # не было интерактивного промпта. init выполняется внутри трассируемого
        # интервала (он мгновенный) -- вместе с backup это один процесс-обёртка.
        exe = resolve_tool("duplicacy", manifest_path)
        storage = workspace / "duplicacy_storage"
        storage.mkdir(parents=True, exist_ok=True)
        script = workspace / "duplicacy_backup.ps1"
        script.write_text(
            "$ErrorActionPreference = 'Continue'\r\n"
            f"$env:DUPLICACY_PASSWORD = {_ps_quote(BENIGN_CRYPTO_PASSWORD)}\r\n"
            f"Set-Location -LiteralPath {_ps_quote(input_dir)}\r\n"
            f"& {_ps_quote(exe)} init -e benign_snapshot {_ps_quote(storage)}\r\n"
            "if ($LASTEXITCODE -ne 0) { exit 4 }\r\n"
            f"& {_ps_quote(exe)} backup -threads 2\r\n"
            "exit $LASTEXITCODE\r\n",
            encoding="utf-8-sig",
        )
        return _ps_cmd(script, manifest_path, workspace)

    if scenario == "exiftool_modify_inplace":
        # ExifTool переписывает каждый файл и оставляет резервную копию
        # file_original (rename оригинала + запись нового) -- массовые
        # rename+write на пользовательских данных. Код 1/2 -- ошибки/предупреж.
        # на неподдерживаемых типах, не фатально.
        exe = resolve_tool("exiftool", manifest_path)
        return {
            "exe": exe,
            "args": ["-r", "-q", "-m", "-Comment=benign_clean_run", str(input_dir)],
            "cwd": workspace,
            "accepted_exit_codes": [0, 1, 2],
        }

    if scenario == "oxipng_optimize_inplace":
        # Перезапись PNG на месте. В плане: selection.extensions=[".png"].
        exe = resolve_tool("oxipng", manifest_path)
        return {
            "exe": exe,
            "args": ["-o", "1", "-r", "-q", str(input_dir)],
            "cwd": workspace,
            "accepted_exit_codes": [0, 1],
        }

    if scenario == "diskspd_random_write":
        # Бенчмарк диска: 100% запись блоками 64K в один большой файл, источник
        # данных -- случайный буфер (-Z1M), т.е. высокоэнтропийная запись.
        # Payload-файлы не используются (в плане min_files=1, max_files=1).
        exe = resolve_tool("diskspd", manifest_path)
        return {
            "exe": exe,
            "args": [
                "-c256M", "-d20", "-w100", "-Z1M", "-b64K", "-t2", "-o2",
                str(output_dir / "diskspd_test.dat"),
            ],
            "cwd": workspace,
        }

    if scenario == "bleachbit_shred":
        # BleachBit --shred: перезапись и удаление файла. По файлу на процесс.
        exe = resolve_tool("bleachbit", manifest_path)
        w = _write_per_file_ps(
            workspace, "bleachbit_shred.ps1", input_dir,
            per_file=f"& {_ps_quote(exe)} --shred $f.FullName",
        )
        return _ps_cmd(w["script"], manifest_path, workspace)

    if scenario == "clamav_scan":
        # Массовое ЧТЕНИЕ без записи. Нужна база сигнатур (.cvd/.cld) --
        # положите её в C:\BenignTools\clamav\db (без интернета freshclam
        # внутри VM не сработает).
        exe = resolve_tool("clamscan", manifest_path)
        db_dir = BENIGN_TOOLS_ROOT / "clamav" / "db"
        if not db_dir.is_dir() or not any(db_dir.glob("*.c[vl]d")):
            raise FileNotFoundError(
                f"Нет базы сигнатур ClamAV в {db_dir} (ожидаются main.cvd/daily.cvd/...)."
            )
        return {
            "exe": exe,
            "args": ["-r", f"--database={db_dir}", "--max-filesize=64M", str(input_dir)],
            "cwd": workspace,
            "accepted_exit_codes": [0, 1],  # 1 -- найден "вирус" (на payload возможны срабатывания)
        }

    if scenario == "cipher_efs_encrypt":
        # Встроенное шифрование NTFS (EFS) каталога payload. Шифрует ядро ОС,
        # поэтому в трассе пользовательского режима картина отличается от
        # userspace-шифровальщиков -- но это штатная утилита Windows, и
        # именно такие вызовы легко спутать с вымогателем.
        exe = resolve_tool("cipher", manifest_path)
        return {
            "exe": exe,
            "args": ["/E", "/A", f"/S:{input_dir}", "/I", "/Q"],
            "cwd": workspace,
            "accepted_exit_codes": [0, 1],
        }

    if scenario == "compact_ntfs_compress":
        exe = resolve_tool("compact", manifest_path)
        return {
            "exe": exe,
            "args": ["/C", f"/S:{input_dir}", "/I", "/Q"],
            "cwd": workspace,
            "accepted_exit_codes": [0, 1],
        }

    if scenario == "powershell_compress_archive":
        script = workspace / "compress_archive.ps1"
        script.write_text(
            "$ErrorActionPreference = 'Stop'\r\n"
            f"$root = {_ps_quote(input_dir)}\r\n"
            f"$dst  = {_ps_quote(output_dir / 'payload.zip')}\r\n"
            "Compress-Archive -Path (Join-Path $root '*') -DestinationPath $dst -Force\r\n",
            encoding="utf-8-sig",
        )
        return _ps_cmd(script, manifest_path, workspace)

    # ======================================================================
    # Пятый заход (v8, дообучение против FP). Три класса из статистики FP:
    #   PDF-шифрование (qpdf)         -> pdfcpu, Ghostscript
    #   метаданные in-place (ExifTool) -> Exiv2, ImageMagick mogrify
    #   архивация PowerShell          -> варианты Compress-Archive/.NET/tar
    # ======================================================================
    if scenario == "pdfcpu_encrypt_pdfs":
        # pdfcpu encrypt без outFile переписывает файл НА МЕСТЕ.
        # workload.pdfcpu: mode (aes|rc4), key (256|128|40)
        exe = resolve_tool("pdfcpu", manifest_path)
        pp = _wl_params(workload_extra, "pdfcpu")
        mode = _choice(pp.get("mode", "aes"), {"aes", "rc4"}, "pdfcpu.mode")
        key = _choice(pp.get("key", "256" if mode == "aes" else "128"), {"256", "128", "40"}, "pdfcpu.key")
        if mode == "aes" and key == "40":
            key = "256"
        pwd = BENIGN_CRYPTO_PASSWORD
        w = _write_per_file_ps(
            workspace, "pdfcpu_encrypt.ps1", input_dir,
            per_file=(f"& {_ps_quote(exe)} encrypt -m {mode} -k {key} "
                      f"--upw {_ps_quote(pwd)} --opw {_ps_quote(pwd)} $f.FullName | Out-Null"),
            file_filter="*.pdf",
        )
        return _ps_cmd(w["script"], manifest_path, workspace)

    if scenario == "ghostscript_pdf_inplace":
        # Ghostscript pdfwrite: перезапись PDF через временный файл + подмена
        # оригинала (rename/replace). workload.ghostscript: action
        # (encrypt|optimize), preset (ebook|screen|printer) для optimize.
        exe = resolve_tool("ghostscript", manifest_path)
        gp = _wl_params(workload_extra, "ghostscript")
        action = _choice(gp.get("action", "encrypt"), {"encrypt", "optimize"}, "ghostscript.action")
        preset = _choice(gp.get("preset", "ebook"), {"ebook", "screen", "printer"}, "ghostscript.preset")
        pwd = BENIGN_CRYPTO_PASSWORD
        if action == "encrypt":
            # Ghostscript 10.x pdfwrite умеет только R=2/3 (RC4 40/128 бит), AES-256 нет
            klen = _choice(gp.get("key_length", "128"), {"40", "128"}, "ghostscript.key_length")
            extra = (f"-sOwnerPassword={pwd} -sUserPassword={pwd} -dEncryptionR=3 -dKeyLength={klen} ")
        else:
            extra = f"-dPDFSETTINGS=/{preset} "
        per_file = (
            "$tmp = $f.FullName + '.gs.tmp'; "
            f"& {_ps_quote(exe)} -q -dNOPAUSE -dBATCH -dSAFER -sDEVICE=pdfwrite {extra}"
            "('-sOutputFile=' + $tmp) $f.FullName | Out-Null; "
            "if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $tmp)) "
            "{ Move-Item -LiteralPath $tmp -Destination $f.FullName -Force } "
            "else { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue; $global:LASTEXITCODE = 1 }"
        )
        w = _write_per_file_ps(workspace, "gs_pdf.ps1", input_dir, per_file=per_file, file_filter="*.pdf")
        return _ps_cmd(w["script"], manifest_path, workspace)

    if scenario == "exiv2_modify_inplace":
        # Exiv2: правка/удаление метаданных изображений на месте (отдельный
        # процесс на файл). workload.exiv2: action (set|strip), files_per_call.
        # Подходят .jpg/.png (BMP не поддерживается -- exit!=0, не фатально).
        exe = resolve_tool("exiv2", manifest_path)
        xp = _wl_params(workload_extra, "exiv2")
        action = _choice(xp.get("action", "set"), {"set", "strip"}, "exiv2.action")
        if action == "set":
            per_file = (f"& {_ps_quote(exe)} -M 'set Exif.Image.Artist benign_clean_run' "
                        "-M 'set Exif.Image.Copyright benign_clean_run' "
                        "-M 'set Xmp.dc.title benign_clean_run' $f.FullName | Out-Null")
        else:
            per_file = f"& {_ps_quote(exe)} rm $f.FullName | Out-Null"
        w = _write_per_file_ps(workspace, "exiv2_modify.ps1", input_dir, per_file=per_file)
        return _ps_cmd(w["script"], manifest_path, workspace)

    if scenario == "imagemagick_mogrify_inplace":
        # magick mogrify переписывает изображения на месте. workload.mogrify:
        # op (strip|comment|quality|resize), invocation (per_file|single).
        try:
            exe = resolve_tool("magick_portable", manifest_path)
        except FileNotFoundError:
            exe = resolve_tool("imagemagick", manifest_path)
        mp = _wl_params(workload_extra, "mogrify")
        op = _choice(mp.get("op", "strip"), {"strip", "comment", "quality", "resize"}, "mogrify.op")
        invocation = _choice(mp.get("invocation", "per_file"), {"per_file", "single"}, "mogrify.invocation")
        ops = {
            "strip": "-strip",
            "comment": "-set comment benign_clean_run",
            "quality": "-quality 80",
            "resize": "-resize 90%",
        }[op]
        if invocation == "per_file":
            w = _write_per_file_ps(
                workspace, "mogrify.ps1", input_dir,
                per_file=f"& {_ps_quote(exe)} mogrify {ops} $f.FullName | Out-Null",
            )
            return _ps_cmd(w["script"], manifest_path, workspace)
        script = workspace / "mogrify_single.ps1"
        script.write_text(
            "$ErrorActionPreference = 'Continue'\r\n"
            f"$root = {_ps_quote(input_dir)}\r\n"
            "$files = @(Get-ChildItem -LiteralPath $root -File -Recurse | "
            "Where-Object { $_.Extension -match '^\\.(jpg|jpeg|png|bmp|gif|tif|tiff)$' } | "
            "ForEach-Object { $_.FullName })\r\n"
            "if ($files.Count -eq 0) { exit 3 }\r\n"
            # ImageMagick по умолчанию запрещает @list (policy.xml), поэтому файлы
            # передаём пачками по 40 -- и лимит длины командной строки не страшен
            "$rc = 0\r\n"
            "for ($i = 0; $i -lt $files.Count; $i += 40) {\r\n"
            "  $chunk = @($files[$i..([Math]::Min($i + 39, $files.Count - 1))])\r\n"
            f"  & {_ps_quote(exe)} mogrify {ops} $chunk\r\n"
            "  if ($LASTEXITCODE -ne 0) { $rc = $LASTEXITCODE }\r\n"
            "}\r\n"
            "exit $rc\r\n",
            encoding="utf-8-sig",
        )
        return _ps_cmd(script, manifest_path, workspace)

    if scenario == "ps_archive_variants":
        # Встроенные средства Windows (ничего не скачиваем). workload.ps_archive:
        # variant = compress_fastest | compress_optimal | compress_store |
        #           compress_perfile | compress_update | dotnet_zip | tar_zip
        pa = _wl_params(workload_extra, "ps_archive")
        variant = _choice(
            pa.get("variant", "compress_optimal"),
            {"compress_fastest", "compress_optimal", "compress_store",
             "compress_perfile", "compress_update", "dotnet_zip", "tar_zip"},
            "ps_archive.variant",
        )
        dst = output_dir / "payload.zip"
        head = ("$ErrorActionPreference = 'Stop'\r\n"
                f"$root = {_ps_quote(input_dir)}\r\n"
                f"$dst  = {_ps_quote(dst)}\r\n")
        if variant in {"compress_fastest", "compress_optimal", "compress_store"}:
            lvl = {"compress_fastest": "Fastest", "compress_optimal": "Optimal",
                   "compress_store": "NoCompression"}[variant]
            body = (f"Compress-Archive -Path (Join-Path $root '*') -DestinationPath $dst "
                    f"-CompressionLevel {lvl} -Force\r\n")
        elif variant == "compress_perfile":
            body = (f"$od = {_ps_quote(output_dir)}\r\n"
                    "Get-ChildItem -LiteralPath $root -File -Recurse | ForEach-Object {\r\n"
                    "  Compress-Archive -LiteralPath $_.FullName -DestinationPath "
                    "(Join-Path $od ($_.BaseName + '_' + $_.Extension.TrimStart('.') + '.zip')) -Force\r\n"
                    "}\r\n")
        elif variant == "compress_update":
            body = ("$files = @(Get-ChildItem -LiteralPath $root -File -Recurse)\r\n"
                    "$i = 0\r\n"
                    "foreach ($f in $files) {\r\n"
                    "  if ($i -eq 0) { Compress-Archive -LiteralPath $f.FullName -DestinationPath $dst -Force }\r\n"
                    "  else { Compress-Archive -LiteralPath $f.FullName -DestinationPath $dst -Update }\r\n"
                    "  $i++\r\n"
                    "}\r\n")
        elif variant == "dotnet_zip":
            body = ("Add-Type -AssemblyName System.IO.Compression.FileSystem\r\n"
                    "[System.IO.Compression.ZipFile]::CreateFromDirectory($root, $dst, "
                    "[System.IO.Compression.CompressionLevel]::Optimal, $false)\r\n")
        else:  # tar_zip
            tar = resolve_tool("tar", manifest_path)
            body = f"& {_ps_quote(tar)} -a -c -f $dst -C $root .\r\n" \
                   "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\r\n"
        script = workspace / "ps_archive_variant.ps1"
        script.write_text(head + body, encoding="utf-8-sig")
        return _ps_cmd(script, manifest_path, workspace)

    # ======================================================================
    # Четвёртый заход (archive_benign_3). Параметры -- workload.<имя блока>.
    # ======================================================================
    if scenario == "fio_benchmark":
        # fio: настраиваемая нагрузка на диск. Имя файла -- относительное
        # (cwd = output_dir): в fio под Windows двоеточие в абсолютном пути
        # ("C:\...") надо экранировать, относительное имя этого избегает.
        # workload.fio: rw, bs, size_mb, runtime_sec, iodepth, numjobs, rwmixread
        exe = resolve_tool("fio", manifest_path)
        fp = _wl_params(workload_extra, "fio")
        rw = _choice(fp.get("rw", "randwrite"),
                     {"write", "randwrite", "read", "randread", "rw", "randrw"}, "fio.rw")
        bs = _size_token(fp.get("bs", "64k"), "fio.bs")
        args = [
            "--name=bench", "--filename=fio_test.dat",
            f"--size={int(fp.get('size_mb', 256))}M",
            f"--rw={rw}", f"--bs={bs}",
            f"--iodepth={int(fp.get('iodepth', 4))}",
            f"--numjobs={int(fp.get('numjobs', 1))}",
            "--ioengine=windowsaio", "--direct=0",
            "--refill_buffers", "--randrepeat=0", "--group_reporting",
            f"--runtime={int(fp.get('runtime_sec', 20))}", "--time_based",
        ]
        if rw in {"rw", "randrw"}:
            args.append(f"--rwmixread={int(fp.get('rwmixread', 50))}")
        return {"exe": exe, "args": args, "cwd": output_dir}

    if scenario == "diskspd_variant":
        # DiskSpd с параметрами (в отличие от diskspd_random_write).
        # workload.diskspd: size, duration_sec, write_pct, block, threads,
        # outstanding, pattern (random|sequential), random_data (true|false)
        exe = resolve_tool("diskspd", manifest_path)
        dp = _wl_params(workload_extra, "diskspd")
        pattern = _choice(dp.get("pattern", "random"), {"random", "sequential"}, "diskspd.pattern")
        args = [
            f"-c{_size_token(dp.get('size', '256M'), 'diskspd.size')}",
            f"-d{int(dp.get('duration_sec', 20))}",
            f"-w{int(dp.get('write_pct', 100))}",
            f"-b{_size_token(dp.get('block', '64K'), 'diskspd.block')}",
            f"-t{int(dp.get('threads', 2))}",
            f"-o{int(dp.get('outstanding', 2))}",
            "-r" if pattern == "random" else "-s",
        ]
        if dp.get("random_data", True):
            args.append("-Z1M")
        args.append(str(output_dir / "diskspd_test.dat"))
        return {"exe": exe, "args": args, "cwd": workspace}

    if scenario == "duplicati_backup":
        # Duplicati CLI: бэкап input_dir в локальное хранилище, по умолчанию
        # с шифрованием (AES). Теневые копии/USN отключены -- не нужны и
        # требуют лишних привилегий. workload.duplicati: encrypt, dblock_size_mb
        # Коды: 0 -- успех, 1 -- успех с предупреждениями, 2 -- нефатальные ошибки.
        exe = resolve_tool("duplicati", manifest_path)
        up = _wl_params(workload_extra, "duplicati")
        storage = workspace / "duplicati_storage"
        storage.mkdir(parents=True, exist_ok=True)
        args = [
            "backup", f"file://{storage}", str(input_dir),
            f"--dbpath={workspace / 'duplicati.sqlite'}",
            f"--dblock-size={int(up.get('dblock_size_mb', 50))}MB",
            "--snapshot-policy=off", "--usn-policy=off", "--no-auto-compact=true",
            "--disable-module=console-password-input",
        ]
        if up.get("encrypt", True):
            args.append(f"--passphrase={BENIGN_CRYPTO_PASSWORD}")
        else:
            args.append("--no-encryption=true")
        return {"exe": exe, "args": args, "cwd": workspace, "accepted_exit_codes": [0, 1, 2]}

    if scenario == "borg_backup":
        # BorgBackup (неофициальная Windows-сборка): init + create в одной
        # PowerShell-обёртке. workload.borg: compression (lz4|zstd,3|zlib,6|none|auto,lzma)
        exe = resolve_tool("borg", manifest_path)
        bp = _wl_params(workload_extra, "borg")
        comp = str(bp.get("compression", "lz4"))
        if not re.fullmatch(r"(none|lz4|zstd(,\d{1,2})?|zlib(,\d)?|lzma(,\d)?|auto,[a-z0-9,]+)", comp):
            raise ValueError(f"borg.compression={comp!r} не поддерживается")
        repo = workspace / "borg_repo"
        script = workspace / "borg_backup.ps1"
        script.write_text(
            "$ErrorActionPreference = 'Continue'\r\n"
            f"$env:BORG_PASSPHRASE = {_ps_quote(BENIGN_CRYPTO_PASSWORD)}\r\n"
            "$env:BORG_UNKNOWN_UNENCRYPTED_REPO_ACCESS_IS_OK = 'yes'\r\n"
            "$env:BORG_RELOCATED_REPO_ACCESS_IS_OK = 'yes'\r\n"
            f"$env:BORG_BASE_DIR = {_ps_quote(workspace / 'borg_base')}\r\n"
            f"& {_ps_quote(exe)} init --encryption=repokey {_ps_quote(repo)}\r\n"
            "if ($LASTEXITCODE -ne 0) { exit 4 }\r\n"
            f"& {_ps_quote(exe)} create --compression {comp} --stats "
            f"{_ps_quote(str(repo) + '::arch1')} {_ps_quote(input_dir)}\r\n"
            "if ($LASTEXITCODE -le 1) { exit 0 } else { exit $LASTEXITCODE }\r\n",
            encoding="utf-8-sig",
        )
        return _ps_cmd(script, manifest_path, workspace)

    if scenario == "fastcopy_diff":
        # FastCopy (fcp.exe -- консольная версия): быстрое копирование каталога.
        # Опции FastCopy зависят от версии -- при необходимости поправьте через
        # workload.fastcopy.extra_args (список строк). workload.fastcopy: mode (Diff|Sync), extra_args
        exe = resolve_tool("fastcopy", manifest_path)
        fp = _wl_params(workload_extra, "fastcopy")
        mode = _choice(fp.get("mode", "Diff"), {"Diff", "Sync"}, "fastcopy.mode")
        dst = output_dir / "fastcopy_dst"
        dst.mkdir(parents=True, exist_ok=True)
        extra = [str(x) for x in (fp.get("extra_args") or [])]
        return {
            "exe": exe,
            "args": [f"/cmd={mode}", "/auto_close", "/force_close", "/no_ui", *extra,
                     f"/to={dst}\\", f"{input_dir}\\"],
            "cwd": workspace,
        }

    if scenario == "sqlite_generate_db":
        # SQLite: создание БД, массовая вставка, индексы, UPDATE/DELETE, VACUUM,
        # плюс импорт csv из payload. SQL подаётся через stdin из PowerShell.
        # workload.sqlite: rows, blob_bytes, journal (DELETE|WAL|TRUNCATE),
        # synchronous (FULL|NORMAL|OFF), vacuum, import_csv
        exe = resolve_tool("sqlite3", manifest_path)
        sp = _wl_params(workload_extra, "sqlite")
        rows = int(sp.get("rows", 100000))
        blob = int(sp.get("blob_bytes", 128))
        journal = _choice(sp.get("journal", "DELETE"), {"DELETE", "WAL", "TRUNCATE"}, "sqlite.journal")
        sync = _choice(sp.get("synchronous", "FULL"), {"FULL", "NORMAL", "OFF"}, "sqlite.synchronous")
        if not (1 <= rows <= 5_000_000 and 0 <= blob <= 65536):
            raise ValueError("sqlite.rows/blob_bytes вне допустимых пределов")
        db_path = output_dir / "test.db"
        lines = [
            f"PRAGMA journal_mode={journal};", f"PRAGMA synchronous={sync};", "BEGIN;",
            "CREATE TABLE events(id INTEGER PRIMARY KEY, ts INTEGER, usr TEXT, payload BLOB, note TEXT);",
            f"WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<{rows}) "
            f"INSERT INTO events SELECT x, 1700000000+x, 'user_'||(x%977), randomblob({blob}), "
            "hex(randomblob(16)) FROM c;",
            "COMMIT;",
            "CREATE INDEX idx_events_usr ON events(usr);",
            "CREATE INDEX idx_events_ts ON events(ts);",
            "UPDATE events SET note=hex(randomblob(24)) WHERE id%5=0;",
            "DELETE FROM events WHERE id%11=0;",
        ]
        if sp.get("import_csv", True):
            for i, csv_file in enumerate(sorted(input_dir.rglob("*.csv"))[:25]):
                lines.append(f'.import --csv "{_posix(csv_file)}" csv_{i}')
        if sp.get("vacuum", True):
            lines.append("VACUUM;")
        sql = workspace / "sqlite_script.sql"
        sql.write_text("\n".join(lines) + "\n", encoding="ascii", errors="replace")
        script = workspace / "sqlite_generate.ps1"
        script.write_text(
            "$ErrorActionPreference = 'Continue'\r\n"
            f"Get-Content -Raw -LiteralPath {_ps_quote(sql)} | & {_ps_quote(exe)} {_ps_quote(db_path)}\r\n"
            f"if ((Test-Path -LiteralPath {_ps_quote(db_path)}) -and "
            f"((Get-Item -LiteralPath {_ps_quote(db_path)}).Length -gt 0)) {{ exit 0 }} else {{ exit 3 }}\r\n",
            encoding="utf-8-sig",
        )
        return _ps_cmd(script, manifest_path, workspace)

    if scenario == "sqlite_vacuum_backup":
        # Для каждой БД из payload (selection.extensions=[.db,.sqlite,.sqlite3]):
        # integrity_check + REINDEX + смена page_size + VACUUM (полная перезапись
        # файла) и .backup рядом. workload.sqlite: page_size (4096|8192|16384)
        exe = resolve_tool("sqlite3", manifest_path)
        sp = _wl_params(workload_extra, "sqlite")
        page = _choice(sp.get("page_size", 4096), {"1024", "2048", "4096", "8192", "16384"}, "sqlite.page_size")
        q = _ps_quote(exe)
        w = _write_per_file_ps(
            workspace, "sqlite_vacuum.ps1", input_dir,
            per_file=(
                f"& {q} $f.FullName \"PRAGMA integrity_check; REINDEX; PRAGMA page_size={page}; VACUUM;\"; "
                f"if ($LASTEXITCODE -eq 0) {{ & {q} $f.FullName \".backup '$($f.FullName).bak'\" }}"
            ),
        )
        return _ps_cmd(w["script"], manifest_path, workspace)

    if scenario == "duckdb_generate_parquet":
        # DuckDB: генерация таблицы, выгрузка в parquet/csv и EXPORT DATABASE.
        # workload.duckdb: rows, codec (zstd|snappy|gzip|uncompressed)
        exe = resolve_tool("duckdb", manifest_path)
        dp = _wl_params(workload_extra, "duckdb")
        rows = int(dp.get("rows", 1000000))
        codec = _choice(dp.get("codec", "zstd"), {"zstd", "snappy", "gzip", "uncompressed"}, "duckdb.codec")
        if not (1000 <= rows <= 20_000_000):
            raise ValueError("duckdb.rows вне допустимых пределов")
        out = _posix(output_dir)
        db_path = output_dir / "test.duckdb"
        sql = workspace / "duckdb_script.sql"
        sql.write_text(
            "CREATE TABLE t AS SELECT i AS id, md5(i::VARCHAR) AS h, random() AS v, "
            "(i%977)::INTEGER AS g, repeat('x', (i%50)::INTEGER) AS s "
            f"FROM range({rows}) r(i);\n"
            f"COPY t TO '{out}/t.parquet' (FORMAT PARQUET, COMPRESSION {codec});\n"
            f"COPY t TO '{out}/t.csv' (HEADER, DELIMITER ',');\n"
            f"EXPORT DATABASE '{out}/export' (FORMAT PARQUET);\n",
            encoding="ascii", errors="replace",
        )
        script = workspace / "duckdb_generate.ps1"
        script.write_text(
            "$ErrorActionPreference = 'Continue'\r\n"
            f"Get-Content -Raw -LiteralPath {_ps_quote(sql)} | & {_ps_quote(exe)} {_ps_quote(db_path)}\r\n"
            f"if ((Test-Path -LiteralPath {_ps_quote(output_dir / 't.parquet')}) -and "
            f"((Get-Item -LiteralPath {_ps_quote(output_dir / 't.parquet')}).Length -gt 0)) "
            "{ exit 0 } else { exit 3 }\r\n",
            encoding="utf-8-sig",
        )
        return _ps_cmd(script, manifest_path, workspace)

    if scenario == "qemu_img_convert":
        # qemu-img: конвертация большого "образа диска" (selection.extensions=
        # [.img,.bin]) в другой формат. Исходник читаем как raw (в payload это
        # случайные данные). workload.qemu: format (qcow2|vhdx|vmdk|vpc), compress
        exe = resolve_tool("qemu_img", manifest_path)
        qp = _wl_params(workload_extra, "qemu")
        fmt = _choice(qp.get("format", "qcow2"), {"qcow2", "vhdx", "vmdk", "vpc"}, "qemu.format")
        files = sorted((f for f in input_dir.rglob("*") if f.is_file()),
                       key=lambda f: f.stat().st_size, reverse=True)
        if not files:
            raise RuntimeError("qemu_img_convert: во входном каталоге нет файлов")
        args = ["convert", "-f", "raw", "-O", fmt]
        if qp.get("compress") and fmt == "qcow2":
            args.append("-c")
        args += [str(files[0]), str(output_dir / f"converted.{fmt}")]
        return {"exe": exe, "args": args, "cwd": workspace}

    if scenario == "vhdx_diskpart_copy":
        # Виртуальный диск средствами Windows (diskpart): create vdisk -> attach
        # -> раздел NTFS -> монтирование В ПАПКУ -> robocopy payload -> detach.
        # Без Hyper-V и без букв дисков. Требуются права администратора.
        # workload.vhdx: type (expandable|fixed), size_mb
        dp_exe = resolve_tool("diskpart", manifest_path)
        rc_exe = resolve_tool("robocopy", manifest_path)
        vp = _wl_params(workload_extra, "vhdx")
        vtype = _choice(vp.get("type", "expandable"), {"expandable", "fixed"}, "vhdx.type")
        total_bytes = sum(f.stat().st_size for f in input_dir.rglob("*") if f.is_file())
        size_mb = int(vp.get("size_mb") or max(64, int(total_bytes * 1.4 / 1048576) + 48))
        vhd = output_dir / "disk.vhdx"
        mnt = output_dir / "mnt"
        attach_txt = workspace / "dp_attach.txt"
        detach_txt = workspace / "dp_detach.txt"
        attach_txt.write_text(
            f'create vdisk file="{vhd}" maximum={size_mb} type={vtype}\r\n'
            f'select vdisk file="{vhd}"\r\nattach vdisk\r\n'
            "create partition primary\r\nformat fs=ntfs quick label=BENIGN\r\n"
            f'assign mount="{mnt}"\r\nexit\r\n', encoding="ascii")
        detach_txt.write_text(
            f'select vdisk file="{vhd}"\r\ndetach vdisk\r\nexit\r\n', encoding="ascii")
        script = workspace / "vhdx_copy.ps1"
        script.write_text(
            "$ErrorActionPreference = 'Continue'\r\n"
            f"New-Item -ItemType Directory -Force -Path {_ps_quote(mnt)} | Out-Null\r\n"
            f"& {_ps_quote(dp_exe)} /s {_ps_quote(attach_txt)}\r\n"
            f"if (-not (Test-Path -LiteralPath {_ps_quote(vhd)})) {{ exit 4 }}\r\n"
            "$rc = 8\r\n"
            "try {\r\n"
            f"  & {_ps_quote(rc_exe)} {_ps_quote(input_dir)} {_ps_quote(mnt)} /E /R:1 /W:1 /NFL /NDL /NJH /NJS /NP\r\n"
            "  $rc = $LASTEXITCODE\r\n"
            "} finally {\r\n"
            f"  & {_ps_quote(dp_exe)} /s {_ps_quote(detach_txt)}\r\n"
            "}\r\n"
            "if ($rc -lt 8) { exit 0 } else { exit $rc }\r\n",
            encoding="utf-8-sig",
        )
        return _ps_cmd(script, manifest_path, workspace)

    raise ValueError(f"Неизвестный benign workload scenario: {scenario}")


def _prepare_multi_batch(
    workload: dict[str, Any],
    source_root: Path,
    workspace: Path,
    manifest_path: Path,
    rng: random.Random,
    work_dir: Path,
) -> dict[str, Any]:
    """Мета-сценарий "multi_batch_random": несколько НЕЗАВИСИМЫХ, не
    пересекающихся по файлам батчей base_scenario подряд, ВНУТРИ ОДНОГО
    прогона/одной трассы, с рандомными паузами между ними. Цель -- получить
    в trace.xml несколько отдельных окон активности (всплеск-пауза-всплеск),
    а не один мгновенный всплеск, без необходимости увеличивать сам payload.

    Технически traced-процессом становится обёрточный PowerShell-скрипт,
    который сам вызывает реальный инструмент (7z/tar/robocopy/...) как
    дочерний процесс на каждый батч -- поэтому каждый батч даёт свою
    собственную пачку файловых событий, а Start-Sleep между ними -- честную
    паузу в трассе, а не искусственную задержку на уровне Python."""
    base_scenario = str(workload.get("base_scenario") or "").strip()
    if not base_scenario:
        raise ValueError("multi_batch_random: workload.base_scenario обязателен")
    if base_scenario == "multi_batch_random":
        raise ValueError("multi_batch_random: base_scenario не может сам быть multi_batch_random")
    if base_scenario not in SUPPORTED_SCENARIOS:
        raise ValueError(f"multi_batch_random: неизвестный base_scenario: {base_scenario}")

    full_coverage = bool(workload.get("full_coverage", False))
    batches_spec = workload.get("batches", 4)
    if isinstance(batches_spec, (list, tuple)):
        if len(batches_spec) != 2:
            raise ValueError("workload.batches как список должен быть [min, max]")
        requested_batches = rng.randint(int(batches_spec[0]), int(batches_spec[1]))
    else:
        requested_batches = int(batches_spec)

    # full_coverage по умолчанию без искусственных пауз -- натуральный оверхед
    # старта процесса на каждый маленький батч (3-15 файлов) сам по себе даёт
    # секунды длительности, без риска поймать фоновый шум в длинном окне сна
    # (см. историю с multi_batch_random и буфером SnTrace).
    default_gap = [0, 0] if full_coverage else [3, 15]
    gap_spec = workload.get("batch_gap_sec", default_gap)
    gap_min, gap_max = float(gap_spec[0]), float(gap_spec[1])
    if gap_min < 0 or gap_max < gap_min:
        raise ValueError("workload.batch_gap_sec: нужно 0 <= min <= max")

    selection = workload.get("selection") or {}
    file_batches, partition_info = _partition_into_batches(
        source_root, selection, requested_batches, rng, full_coverage=full_coverage,
    )

    def _q(s: Any) -> str:
        return "'" + str(s).replace("'", "''") + "'"

    ps_lines: list[str] = [
        "$ErrorActionPreference = 'Continue'",
        "$anySuccess = $false",
        "$results = New-Object System.Collections.Generic.List[string]",
        "",
    ]
    batch_manifests: list[dict[str, Any]] = []

    for idx, files in enumerate(file_batches, start=1):
        batch_workspace = workspace / f"batch_{idx}"
        input_dir = batch_workspace / "payload"
        output_dir = batch_workspace / "output"
        input_dir.mkdir(parents=True, exist_ok=True)
        output_dir.mkdir(parents=True, exist_ok=True)

        selected_records = _stage_files(source_root, files, input_dir)
        prep_log: list[dict[str, Any]] = []
        # Изолированный batch_workspace на каждый батч -- принципиально:
        # некоторые сценарии (makecab_create/age_encrypt_files/...) пишут
        # временные файлы по фиксированным именам прямо в workspace, при
        # общем workspace на все батчи они бы затирали друг друга.
        cmd = _make_command(
            scenario=base_scenario,
            input_dir=input_dir,
            output_dir=output_dir,
            workspace=batch_workspace,
            manifest_path=manifest_path,
            prep_log=prep_log,
            workload_extra=workload,
        )
        accepted = list(cmd.get("accepted_exit_codes", [0]))
        exe_str = str(cmd["exe"])
        args = [str(x) for x in cmd.get("args", [])]
        cwd = str(cmd.get("cwd") or batch_workspace)

        ps_lines.append(f"# --- Батч {idx}/{len(file_batches)}: {base_scenario}, "
                         f"{len(selected_records)} файлов ---")
        ps_lines.append(f"Set-Location -LiteralPath {_q(cwd)}")
        arg_str = " ".join(_q(a) for a in args)
        ps_lines.append(f"& {_q(exe_str)} {arg_str}".rstrip())
        ps_lines.append("$ec = $LASTEXITCODE")
        accepted_ps = "@(" + ",".join(str(int(c)) for c in accepted) + ")"
        ps_lines.append(f"if ({accepted_ps} -contains $ec) {{ $anySuccess = $true }}")
        ps_lines.append(f"$results.Add(\"batch{idx} exit=$ec\")")
        if idx < len(file_batches):
            gap = round(rng.uniform(gap_min, gap_max), 1)
            ps_lines.append(f"Start-Sleep -Seconds {gap}")
        ps_lines.append("")

        batch_manifests.append({
            "batch_index": idx,
            "selected_file_count": len(selected_records),
            "selected_total_bytes": sum(x["size_bytes"] for x in selected_records),
            "selected_files": selected_records,
            "traced_command": [exe_str, *args],
            "accepted_exit_codes": accepted,
            "pre_trace_commands": prep_log,
        })

    if not batch_manifests:
        raise RuntimeError("multi_batch_random: не удалось собрать ни одного батча")

    results_path = work_dir / "multi_batch_results.txt"
    ps_lines.append(f"$results | Out-File -FilePath {_q(results_path)} -Encoding utf8")
    ps_lines.append("if (-not $anySuccess) { exit 1 } else { exit 0 }")

    script = workspace / "multi_batch_driver.ps1"
    script.write_text("\r\n".join(ps_lines) + "\r\n", encoding="utf-8-sig")

    ps = resolve_tool("powershell", manifest_path)
    cmd = {
        "exe": ps,
        "args": ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        "cwd": str(workspace),
        # Обёртка сама транслирует "хотя бы один батч успешен" в exit 0/1 --
        # поэтому здесь принимаем только 0, а не accepted_exit_codes отдельных
        # батчей (те уже учтены внутри скрипта).
        "accepted_exit_codes": [0],
    }
    extra_manifest = {
        "mode": "multi_batch_random",
        "base_scenario": base_scenario,
        "batch_gap_sec": [gap_min, gap_max],
        "partition_info": partition_info,
        "batches": batch_manifests,
    }
    return {"cmd": cmd, "extra_manifest": extra_manifest}


def prepare_workload(config: dict[str, Any], work_dir: Path) -> dict[str, Any]:
    """Prepare files and return a resolved command for the traced interval."""
    workload = config.get("workload")
    if not isinstance(workload, dict):
        raise ValueError("Поле workload отсутствует или не является объектом")

    scenario = str(workload.get("scenario") or "").strip()
    if not scenario:
        raise ValueError("workload.scenario обязателен")
    if scenario not in SUPPORTED_SCENARIOS:
        raise ValueError(f"Неизвестный benign workload scenario: {scenario}")

    source_root = Path(workload.get("source_root") or config.get("detonation_cwd") or "")
    if not source_root.is_dir():
        raise FileNotFoundError(f"source_root не существует или не является директорией: {source_root}")

    workspace_root = Path(workload.get("workspace_root") or DEFAULT_WORKSPACE_ROOT)
    workspace = workspace_root / config["run_id"]
    if workspace.exists():
        shutil.rmtree(workspace, ignore_errors=True)
    workspace.mkdir(parents=True, exist_ok=True)

    seed_value = workload.get("seed")
    seed = int(seed_value) if seed_value is not None else secrets.randbits(64)
    rng = random.Random(seed)

    tool_manifest = Path(workload.get("tool_manifest") or DEFAULT_TOOL_MANIFEST)

    if scenario == "multi_batch_random":
        # Несколько батчей ВНУТРИ одного прогона -- см. _prepare_multi_batch().
        # Возвращаемся отсюда сразу, обычная ветка "один батч" ниже её не
        # затрагивает и остаётся как была.
        result = _prepare_multi_batch(workload, source_root, workspace, tool_manifest, rng, work_dir)
        cmd = result["cmd"]
        manifest = {
            "schema_version": 1,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "run_id": config["run_id"],
            "sample_id": config["sample_id"],
            "scenario": scenario,
            "seed": seed,
            "source_root": str(source_root),
            "workspace": str(workspace),
            "traced_command": [str(cmd["exe"]), *[str(x) for x in cmd.get("args", [])]],
            "accepted_exit_codes": cmd.get("accepted_exit_codes", [0]),
            "selected_file_count": result["extra_manifest"]["partition_info"]["files_used"],
            "selected_total_bytes": sum(
                b["selected_total_bytes"] for b in result["extra_manifest"]["batches"]
            ),
            "constraints": {
                "source_files_modified": False,
                "archive_encryption": result["extra_manifest"]["base_scenario"] in {
                    "7zip_create_7z_encrypted", "winrar_create_rar_encrypted",
                    "rclone_crypt_copy", "age_encrypt_files", "gpg_encrypt_files",
                    "qpdf_encrypt_pdfs", "pdfcpu_encrypt_pdfs", "rage_encrypt_files", "duplicacy_backup_encrypted",
                    "duplicati_backup", "borg_backup", "veracrypt_create_container",
                },
                "self_extracting_archive": False,
                "ultra_compression": False,
            },
            **result["extra_manifest"],
        }
        (work_dir / "workload_manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        log.info(
            "Prepared multi_batch_random workload: base=%s batches=%d/%d files=%d bytes=%d",
            manifest["base_scenario"],
            manifest["partition_info"]["actual_batches"],
            manifest["partition_info"]["requested_batches"],
            manifest["selected_file_count"],
            manifest["selected_total_bytes"],
        )
        return {
            "sample_exe": str(cmd["exe"]),
            "sample_args": [str(x) for x in cmd.get("args", [])],
            "detonation_cwd": str(cmd.get("cwd") or workspace),
            "accepted_exit_codes": cmd.get("accepted_exit_codes", [0]),
            "workload_manifest": manifest,
        }

    input_dir = workspace / "payload"
    output_dir = workspace / "output"
    input_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)

    selection = workload.get("selection") or {}
    selected = _select_files(source_root, selection, rng)
    selected_records = _stage_files(source_root, selected, input_dir)

    prep_log: list[dict[str, Any]] = []
    cmd = _make_command(
        scenario=scenario,
        input_dir=input_dir,
        output_dir=output_dir,
        workspace=workspace,
        manifest_path=tool_manifest,
        prep_log=prep_log,
        workload_extra=workload,
    )

    command = [str(cmd["exe"]), *[str(x) for x in cmd.get("args", [])]]
    manifest = {
        "schema_version": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "run_id": config["run_id"],
        "sample_id": config["sample_id"],
        "scenario": scenario,
        "seed": seed,
        "source_root": str(source_root),
        "workspace": str(workspace),
        "input_dir": str(input_dir),
        "output_dir": str(output_dir),
        "selection": selection,
        "selected_file_count": len(selected_records),
        "selected_total_bytes": sum(x["size_bytes"] for x in selected_records),
        "selected_files": selected_records,
        "pre_trace_commands": prep_log,
        "traced_command": command,
        "accepted_exit_codes": cmd.get("accepted_exit_codes", [0]),
        "constraints": {
            "source_files_modified": False,
            "archive_encryption": scenario in {
                "7zip_create_7z_encrypted", "winrar_create_rar_encrypted",
                "rclone_crypt_copy", "age_encrypt_files", "gpg_encrypt_files",
                "qpdf_encrypt_pdfs", "pdfcpu_encrypt_pdfs", "rage_encrypt_files", "duplicacy_backup_encrypted",
                    "duplicati_backup", "borg_backup", "veracrypt_create_container",
            },
            "self_extracting_archive": False,
            "ultra_compression": False,
        },
    }
    (work_dir / "workload_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    log.info(
        "Prepared benign workload '%s': files=%d bytes=%d command=%s",
        scenario,
        manifest["selected_file_count"],
        manifest["selected_total_bytes"],
        subprocess.list2cmdline(command),
    )
    return {
        "sample_exe": str(cmd["exe"]),
        "sample_args": [str(x) for x in cmd.get("args", [])],
        "detonation_cwd": str(cmd.get("cwd") or workspace),
        "accepted_exit_codes": cmd.get("accepted_exit_codes", [0]),
        "workload_manifest": manifest,
    }
