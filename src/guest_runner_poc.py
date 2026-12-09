"""
guest_runner_poc.py  (версия 6)

Pipeline для боевых сэмплов и легитимных программ:

  Для боевых сэмплов (поле "archive" в конфиге):
    1. Читает конфиг (archive, rans_dir, archive_password)
    2. Распаковывает 7z архив через 7z.exe с паролем
    3. Находит исполняемый файл внутри (без расширения), добавляет .exe
    4. marker START
    5. CreateProcess(CREATE_SUSPENDED) → PID
    6. marker PID
    7. ResumeThread → wait/timeout
    8. marker STOP
    9. Копирует сырой ETL → {sample_id}.etl

  Для легитимных (нет поля "archive"):
    Шаги 4-9 сразу, sample_exe берётся из конфига напрямую.

  10. metadata.json, smoke_test.json
  11. READY_FOR_PULL.json
"""

import ctypes
import ctypes.wintypes
import json
import logging
import os
import shutil
import subprocess
import argparse
import threading
from datetime import datetime, timezone
from pathlib import Path

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("guest_runner")

# ---------------------------------------------------------------------------
# Пути
# ---------------------------------------------------------------------------
SNS_MARKER_EXE  = r"C:\tools\sns_trace_marker\sns_trace_marker\sns_trace_marker.exe"
SNS_SESSION     = "SnTrace"
SNTRACE_LOG_DIR = r"C:\ProgramData\Security Code\Secret Net Studio\Logs"
SEVEN_ZIP_EXE   = r"C:\Program Files\7-Zip\7z.exe"
TRACERPT_EXE    = r"C:\Windows\System32\tracerpt.exe"
LOGMAN_EXE      = r"C:\Windows\System32\logman.exe"

# Папка с архивами шифровальщиков
RANS_DIR        = r"C:\Users\admin_ansible\Desktop\rans_real\rans"

# ---------------------------------------------------------------------------
# Windows API
# ---------------------------------------------------------------------------
CREATE_SUSPENDED   = 0x00000004
CREATE_NEW_CONSOLE = 0x00000010
WAIT_TIMEOUT       = 0x00000102

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb",              ctypes.wintypes.DWORD),
        ("lpReserved",      ctypes.wintypes.LPWSTR),
        ("lpDesktop",       ctypes.wintypes.LPWSTR),
        ("lpTitle",         ctypes.wintypes.LPWSTR),
        ("dwX",             ctypes.wintypes.DWORD),
        ("dwY",             ctypes.wintypes.DWORD),
        ("dwXSize",         ctypes.wintypes.DWORD),
        ("dwYSize",         ctypes.wintypes.DWORD),
        ("dwXCountChars",   ctypes.wintypes.DWORD),
        ("dwYCountChars",   ctypes.wintypes.DWORD),
        ("dwFillAttribute", ctypes.wintypes.DWORD),
        ("dwFlags",         ctypes.wintypes.DWORD),
        ("wShowWindow",     ctypes.wintypes.WORD),
        ("cbReserved2",     ctypes.wintypes.WORD),
        ("lpReserved2",     ctypes.wintypes.LPBYTE),
        ("hStdInput",       ctypes.wintypes.HANDLE),
        ("hStdOutput",      ctypes.wintypes.HANDLE),
        ("hStdError",       ctypes.wintypes.HANDLE),
    ]

class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess",    ctypes.wintypes.HANDLE),
        ("hThread",     ctypes.wintypes.HANDLE),
        ("dwProcessId", ctypes.wintypes.DWORD),
        ("dwThreadId",  ctypes.wintypes.DWORD),
    ]

kernel32.CreateProcessW.restype  = ctypes.wintypes.BOOL
kernel32.CreateProcessW.argtypes = [
    ctypes.wintypes.LPCWSTR, ctypes.wintypes.LPWSTR,
    ctypes.c_void_p, ctypes.c_void_p,
    ctypes.wintypes.BOOL, ctypes.wintypes.DWORD,
    ctypes.c_void_p, ctypes.wintypes.LPCWSTR,
    ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
]
kernel32.ResumeThread.restype         = ctypes.wintypes.DWORD
kernel32.ResumeThread.argtypes        = [ctypes.wintypes.HANDLE]
kernel32.WaitForSingleObject.restype  = ctypes.wintypes.DWORD
kernel32.WaitForSingleObject.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.DWORD]
kernel32.GetExitCodeProcess.restype   = ctypes.wintypes.BOOL
kernel32.GetExitCodeProcess.argtypes  = [ctypes.wintypes.HANDLE, ctypes.POINTER(ctypes.wintypes.DWORD)]
kernel32.TerminateProcess.restype     = ctypes.wintypes.BOOL
kernel32.TerminateProcess.argtypes    = [ctypes.wintypes.HANDLE, ctypes.wintypes.UINT]
kernel32.CloseHandle.restype          = ctypes.wintypes.BOOL
kernel32.CloseHandle.argtypes         = [ctypes.wintypes.HANDLE]

# --- Process enumeration (Toolhelp32) --------------------------------------
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = -1  # ctypes сравнит правильно
PROCESS_TERMINATE           = 0x0001
PROCESS_QUERY_LIMITED_INFO  = 0x1000
PROCESS_SYNCHRONIZE         = 0x00100000
STILL_ACTIVE                = 0x103

MAX_PATH = 260

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize",              ctypes.wintypes.DWORD),
        ("cntUsage",            ctypes.wintypes.DWORD),
        ("th32ProcessID",       ctypes.wintypes.DWORD),
        ("th32DefaultHeapID",   ctypes.c_void_p),
        ("th32ModuleID",        ctypes.wintypes.DWORD),
        ("cntThreads",          ctypes.wintypes.DWORD),
        ("th32ParentProcessID", ctypes.wintypes.DWORD),
        ("pcPriClassBase",      ctypes.wintypes.LONG),
        ("dwFlags",             ctypes.wintypes.DWORD),
        ("szExeFile",           ctypes.wintypes.WCHAR * MAX_PATH),
    ]

kernel32.CreateToolhelp32Snapshot.restype  = ctypes.wintypes.HANDLE
kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.DWORD]
kernel32.Process32FirstW.restype  = ctypes.wintypes.BOOL
kernel32.Process32FirstW.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype   = ctypes.wintypes.BOOL
kernel32.Process32NextW.argtypes  = [ctypes.wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.OpenProcess.restype  = ctypes.wintypes.HANDLE
kernel32.OpenProcess.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.DWORD]


def enum_processes() -> list[dict]:
    """Возвращает [{pid, ppid, name}, ...] по всей системе."""
    result = []
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (0, INVALID_HANDLE_VALUE, 0xFFFFFFFF):
        return result
    try:
        pe = PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not kernel32.Process32FirstW(snap, ctypes.byref(pe)):
            return result
        while True:
            result.append({
                "pid":  int(pe.th32ProcessID),
                "ppid": int(pe.th32ParentProcessID),
                "name": pe.szExeFile,
            })
            if not kernel32.Process32NextW(snap, ctypes.byref(pe)):
                break
    finally:
        kernel32.CloseHandle(snap)
    return result


def find_process_tree(root_pid: int, all_procs: list[dict] | None = None) -> list[dict]:
    """
    Возвращает [{pid, ppid, name}, ...] — корневой процесс и все его потомки
    (транзитивно). NB: PID могут переиспользоваться — это snapshot на момент вызова.
    """
    if all_procs is None:
        all_procs = enum_processes()
    by_ppid: dict[int, list[dict]] = {}
    for p in all_procs:
        by_ppid.setdefault(p["ppid"], []).append(p)

    tree: list[dict] = []
    stack = [root_pid]
    seen: set[int] = set()
    while stack:
        pid = stack.pop()
        if pid in seen:
            continue
        seen.add(pid)
        # Сам процесс
        for p in all_procs:
            if p["pid"] == pid:
                tree.append(p)
                break
        # Его дети
        for child in by_ppid.get(pid, []):
            stack.append(child["pid"])
    return tree


def is_process_alive(pid: int) -> bool:
    """Проверка через OpenProcess + GetExitCodeProcess."""
    h = kernel32.OpenProcess(
        PROCESS_QUERY_LIMITED_INFO, False, pid
    )
    if not h:
        return False
    try:
        ec = ctypes.wintypes.DWORD(0)
        if not kernel32.GetExitCodeProcess(h, ctypes.byref(ec)):
            return False
        return ec.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(h)


def terminate_process_tree(root_pid: int) -> int:
    """Убивает дерево процессов root_pid. Возвращает число убитых."""
    tree = find_process_tree(root_pid)
    killed = 0
    # Убиваем в обратном порядке — детей первыми
    for p in reversed(tree):
        pid = p["pid"]
        h = kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
        if not h:
            continue
        try:
            if kernel32.TerminateProcess(h, 1):
                killed += 1
        finally:
            kernel32.CloseHandle(h)
    return killed


# ---------------------------------------------------------------------------
# Распаковка 7z и подготовка exe
# ---------------------------------------------------------------------------
def prepare_sample(config: dict) -> str:
    """
    Распаковывает 7z архив шифровальщика и возвращает путь к .exe.
    Если в конфиге нет поля 'archive' — возвращает sample_exe напрямую.
    """
    archive_name = config.get("archive")
    if not archive_name:
        # Легитимный sample — exe указан напрямую
        return config["sample_exe"]

    rans_dir = config.get("rans_dir") or RANS_DIR
    # ВАЖНО: используем "ключ отсутствует" (default) отдельно от "ключ есть,
    # но пустая строка" (сознательно "без пароля") -- раньше `config.get(...)
    # or "infected"` путал эти два случая: явно заданный "" (для архивов без
    # пароля вообще) тоже подставлял "infected", ломая распаковку архивов,
    # которые в принципе не зашифрованы.
    password = config["archive_password"] if "archive_password" in config else "infected"
    archive_path = str(Path(rans_dir) / archive_name)

    if not os.path.exists(archive_path):
        raise FileNotFoundError(f"Архив не найден: {archive_path}")

    if not os.path.exists(SEVEN_ZIP_EXE):
        raise FileNotFoundError(f"7z.exe не найден: {SEVEN_ZIP_EXE}")

    # Имя папки = имя архива без .7z
    sample_id   = config["sample_id"]
    extract_dir = str(Path(rans_dir) / sample_id)

    log.info("Распаковываем: %s → %s", archive_name, extract_dir)
    r = subprocess.run(
        [
            SEVEN_ZIP_EXE, "x",
            archive_path,
            f"-o{extract_dir}",
            f"-p{password}",
            "-y",           # overwrite all
            "-aoa",         # overwrite mode
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if r.returncode != 0:
        raise RuntimeError(
            f"7z распаковка завершилась с ошибкой {r.returncode}: {r.stdout[-300:]}"
        )
    log.info("Распаковка успешна.")

    # Ищем файл внутри распакованной папки (без расширения или любой файл)
    extract_path = Path(extract_dir)
    candidates = [
        f for f in extract_path.iterdir()
        if f.is_file() and f.suffix.lower() not in (".txt", ".json", ".log")
    ]
    if not candidates:
        raise FileNotFoundError(
            f"Не найден исполняемый файл в {extract_dir}: {list(extract_path.iterdir())}"
        )

    if len(candidates) > 1:
        # В архиве больше одного файла — раньше здесь молча брался
        # candidates[0] (порядок iterdir() ничем не гарантирован), из-за
        # чего иногда выбирался не тот файл (DLL/конфиг/бинарник другой
        # архитектуры) и CreateProcess потом падал с непонятной
        # WinError=216 (ERROR_EXE_MACHINE_TYPE_MISMATCH) уже на этапе
        # запуска. Логируем все варианты, чтобы это было видно сразу.
        log.warning(
            "В архиве %s найдено %d файлов-кандидатов: %s",
            archive_name, len(candidates),
            [f"{f.name} ({f.stat().st_size}b)" for f in candidates],
        )
        # Предпочитаем файл, у которого уже есть расширение .exe
        exe_named = [f for f in candidates if f.suffix.lower() == ".exe"]
        if exe_named:
            candidates = exe_named
        else:
            # иначе — самый большой файл (эвристика: полезная нагрузка
            # обычно крупнее конфигов/лоадеров-заглушек)
            candidates = [max(candidates, key=lambda f: f.stat().st_size)]

    # Берём первый (после фильтрации выше — как правило единственный)
    raw_file = candidates[0]
    log.info("Найден файл: %s", raw_file.name)

    # Добавляем .exe если его нет
    if raw_file.suffix.lower() != ".exe":
        exe_path = raw_file.with_suffix(".exe")
        raw_file.rename(exe_path)
        log.info("Переименован → %s", exe_path.name)
    else:
        exe_path = raw_file
        log.info("Файл уже имеет .exe: %s", exe_path.name)

    # Санити-чек: похож ли файл вообще на валидный PE (MZ + PE-заголовок)?
    # Если нет — лучше упасть здесь с понятным сообщением, чем потом
    # ловить загадочный create_process_error_216/193 в run_sample_suspended.
    _MACHINE_NAMES = {
        0x014c: "I386 (x86-32)",
        0x8664: "AMD64 (x64)",
        0xAA64: "ARM64",
        0x01c4: "ARMNT (32-bit ARM)",
        0x0200: "IA64",
    }
    try:
        with open(exe_path, "rb") as _f:
            _head = _f.read(1024)
        if len(_head) < 64 or _head[:2] != b"MZ":
            log.error(
                "Выбранный файл %s не похож на PE-исполняемый (нет MZ-сигнатуры, "
                "первые байты: %r) — вероятно, в prepare_sample выбран не тот "
                "файл из архива", exe_path.name, _head[:16],
            )
            raise RuntimeError(
                f"{exe_path.name} не является валидным PE-файлом (нет MZ-сигнатуры)"
            )
        # e_lfanew (смещение PE-заголовка) лежит по offset 0x3C, 4 байта LE
        e_lfanew = int.from_bytes(_head[0x3C:0x40], "little")
        if 0 < e_lfanew < len(_head) - 6 and _head[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
            machine = int.from_bytes(_head[e_lfanew + 4:e_lfanew + 6], "little")
            log.info(
                "PE machine type: 0x%04X (%s)",
                machine, _MACHINE_NAMES.get(machine, "неизвестно"),
            )
        else:
            log.warning(
                "MZ-сигнатура есть, но PE-заголовок по e_lfanew=0x%X не найден "
                "(файл может быть повреждён или это не PE32/PE32+)", e_lfanew,
            )
    except OSError as _e:
        log.warning("Не удалось прочитать заголовок %s для проверки: %s", exe_path.name, _e)

    return str(exe_path)


# ---------------------------------------------------------------------------
# sns_marker_tracer
# ---------------------------------------------------------------------------
def _run_marker(args: list, timeout: int = 15) -> bool:
    if not os.path.exists(SNS_MARKER_EXE):
        log.warning("sns_marker_tracer не найден: %s", SNS_MARKER_EXE)
        return False
    cmd = [SNS_MARKER_EXE] + args
    log.info("marker: %s", " ".join(str(x) for x in cmd))
    try:
        r = subprocess.run(cmd, timeout=timeout, capture_output=True, text=True)
        if r.returncode != 0:
            log.warning("marker exit=%d stderr=%s", r.returncode, r.stderr.strip()[:200])
            return False
        return True
    except Exception as e:
        log.warning("marker error: %s", e)
        return False


def marker_start(out: str, config: dict, sample_exe: str) -> bool:
    return _run_marker([
        "start",
        "--session",     SNS_SESSION,
        "--out",         out,
        "--run-id",      config["run_id"],
        "--sample-id",   config["sample_id"],
        "--sample-name", config.get("sample_name", config["sample_id"]),
        "--sample-path", sample_exe,
        "--label",       config.get("label", "unknown"),
        "--family",      config.get("family") or "none",
    ])


def marker_pid(out: str, config: dict, pid: int, parent_pid: int) -> bool:
    return _run_marker([
        "pid",
        "--session",    SNS_SESSION,
        "--out",        out,
        "--run-id",     config["run_id"],
        "--pid",        str(pid),
        "--parent-pid", str(parent_pid),
    ])


def marker_stop(out: str, config: dict, pid: int,
                status: str, reason: str, exit_code: int) -> bool:
    return _run_marker([
        "stop",
        "--session",   SNS_SESSION,
        "--out",       out,
        "--run-id",    config["run_id"],
        "--pid",       str(pid),
        "--status",    status,
        "--reason",    reason,
        "--exit-code", str(exit_code),
    ])


# ---------------------------------------------------------------------------
# CREATE_SUSPENDED launch
# ---------------------------------------------------------------------------
def run_sample_suspended(sample_exe: str, config: dict, markers_path: str) -> dict:
    """
    Запускает образец под CREATE_SUSPENDED.
    После смерти главного процесса ждёт активности потомков ещё
    post_kill_wait_sec секунд (или пока все не умрут — что раньше).

    Конфиг:
      duration_sec           — общий таймаут для главного exe (default 60)
      post_kill_wait_sec     — сколько ждать потомков после смерти главного (default 30)
      kill_tree_on_stop      — убивать всё дерево при финальной остановке (default true)
    """
    import time as _time

    args               = config.get("sample_args", [])
    duration_sec       = config.get("duration_sec", 60)
    post_kill_wait_sec = config.get("post_kill_wait_sec", 30)
    kill_tree_on_stop  = config.get("kill_tree_on_stop", True)
    work_dir_launch    = config.get("detonation_cwd") or None

    if work_dir_launch and not os.path.isdir(work_dir_launch):
        # Несуществующий lpCurrentDirectory — поведение CreateProcessW тут
        # неконсистентно, а сам образец, наткнувшись на отсутствующую
        # рабочую директорию, может повиснуть навсегда (напр. в необработанном
        # WER-диалоге в неинтерактивной сессии). Лучше упасть здесь явно и
        # быстро, чем зависнуть на весь READY_TIMEOUT без единой подсказки.
        log.error(
            "detonation_cwd не существует в госте: %s — используем cwd по "
            "умолчанию вместо зависания. ПРОВЕРЬТЕ снапшот/подготовку VM!",
            work_dir_launch,
        )
        work_dir_launch = None

    cmd_line = f'"{sample_exe}"'
    if args:
        cmd_line += " " + " ".join(
            f'"{a}"' if " " in str(a) else str(a) for a in args
        )

    log.info("CreateProcess(SUSPENDED): %s", cmd_line)
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    pi = PROCESS_INFORMATION()
    start_ts = datetime.now(timezone.utc).isoformat()

    ok = kernel32.CreateProcessW(
        None, cmd_line,
        None, None, False,
        CREATE_SUSPENDED | CREATE_NEW_CONSOLE,
        None, work_dir_launch,
        ctypes.byref(si), ctypes.byref(pi),
    )

    if not ok:
        err = ctypes.get_last_error()
        log.error("CreateProcessW failed, WinError=%d", err)
        return {
            "sample_pid":   None, "exit_code": -1,
            "exit_reason":  f"create_process_error_{err}",
            "start_ts":     start_ts,
            "stop_ts":      datetime.now(timezone.utc).isoformat(),
            "child_pids":   [],
            "process_tree": [],
            "detonation_cwd_used": work_dir_launch,
        }

    sample_pid = pi.dwProcessId
    log.info("Sample SUSPENDED, PID=%d", sample_pid)

    marker_pid(markers_path, config, sample_pid, os.getpid())

    kernel32.ResumeThread(pi.hThread)
    kernel32.CloseHandle(pi.hThread)
    log.info("ResumeThread — sample запущен")

    # 1) Ждём главный exe
    log.info("Ждём главный процесс (duration=%ds) ...", duration_sec)
    wait_res = kernel32.WaitForSingleObject(pi.hProcess, duration_sec * 1000)

    main_timeout = (wait_res == WAIT_TIMEOUT)
    if main_timeout:
        log.info("Timeout главного — убиваю дерево процессов")
        killed = terminate_process_tree(sample_pid)
        log.info("Убито процессов: %d", killed)
        kernel32.WaitForSingleObject(pi.hProcess, 5000)
        exit_reason = "timeout"
    else:
        exit_reason = "completed"
        log.info("Главный exe завершён")

    ec = ctypes.wintypes.DWORD(0)
    kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(ec))
    exit_code = ec.value
    kernel32.CloseHandle(pi.hProcess)

    log.info("main exit_code=%d, reason=%s", exit_code, exit_reason)

    # 2) Post-kill wait: если главный завершился штатно, но остались потомки —
    #    даём им время до post_kill_wait_sec, но выходим досрочно если все умерли.
    all_child_pids: set[int] = set()
    final_tree: list[dict] = []

    if not main_timeout and post_kill_wait_sec > 0:
        log.info("Post-kill wait: до %ds, отслеживаю потомков ...",
                 post_kill_wait_sec)
        deadline    = _time.monotonic() + post_kill_wait_sec
        poll_period = 2.0

        while _time.monotonic() < deadline:
            # Свежий snapshot всех процессов
            all_procs = enum_processes()
            tree = find_process_tree(sample_pid, all_procs)
            # Отсекаем самого корневого — он уже мёртв
            alive_children = [
                p for p in tree
                if p["pid"] != sample_pid and is_process_alive(p["pid"])
            ]
            for p in tree:
                if p["pid"] != sample_pid:
                    all_child_pids.add(p["pid"])

            if not alive_children:
                elapsed = post_kill_wait_sec - max(0, deadline - _time.monotonic())
                log.info("Все потомки умерли через %.1fs — выхожу из wait", elapsed)
                break

            log.info("  Живых потомков: %d (pids=%s)",
                     len(alive_children),
                     [p["pid"] for p in alive_children[:10]])
            _time.sleep(poll_period)
        else:
            log.info("Post-kill wait истёк, %d потомков могут быть ещё живы",
                     sum(1 for pid in all_child_pids if is_process_alive(pid)))

    # 3) Финальный tree snapshot до убийства
    final_tree = find_process_tree(sample_pid)
    for p in final_tree:
        if p["pid"] != sample_pid:
            all_child_pids.add(p["pid"])

    # 4) Убить всё живое из дерева
    if kill_tree_on_stop:
        killed = terminate_process_tree(sample_pid)
        if killed:
            log.info("Финальный kill_tree: убито %d процессов", killed)

    return {
        "sample_pid":   sample_pid,
        "exit_code":    exit_code,
        "exit_reason":  exit_reason,
        "start_ts":     start_ts,
        "stop_ts":      datetime.now(timezone.utc).isoformat(),
        "child_pids":   sorted(all_child_pids),
        "process_tree": final_tree,   # [{pid, ppid, name}, ...]
        "detonation_cwd_used": work_dir_launch,  # реально применённый cwd (None, если запросили несуществующий и откатились на дефолт)
    }


# ---------------------------------------------------------------------------
# ETL → XML: спрашиваем актуальный путь у logman, копируем, конвертируем,
# фильтруем по маркерам TestStart/TestStop с учётом целевого PID.
# ---------------------------------------------------------------------------
def reset_sntrace_session(timeout: int = 30, buffer_mb: int = 128) -> dict:
    """
    ПОЛНЫЙ РЕСЕТ ETW-сессии SnTrace.

    Причина: снапшот VM был сделан во время работы SnTrace. При revert
    получаем ETL с событиями МОМЕНТА СНАПШОТА, новые события не пишутся.
    Единственный способ починить — полностью пересоздать сессию.

    Шаги:
      1. Экспортировать параметры сессии (провайдеры, keywords)
      2. Остановить сессию (logman stop -ets)
      3. Удалить все SnTrace.etl* файлы
      4. Импортировать сессию обратно (logman import -ets)
    """
    result = {"ok": False, "prev_etl": None, "prev_size": 0,
              "action": None, "deleted_files": 0, "deleted_mb": 0}

    import time as _time

    # 1. Узнать текущий путь и размер
    prev = get_active_etl_path()
    if prev and prev.exists():
        result["prev_etl"] = str(prev)
        result["prev_size"] = prev.stat().st_size

    export_xml = r"C:\runner\sntrace_export.xml"

    # 2. Экспорт параметров
    try:
        r = subprocess.run(
            [LOGMAN_EXE, "export", SNS_SESSION, "-ets", "-xml", export_xml],
            capture_output=True, timeout=timeout,
        )
        if r.returncode != 0:
            log.warning("logman export exit=0x%X — параметры не сохранены",
                        r.returncode & 0xFFFFFFFF)
            result["action"] = "export_failed"
            return result
        log.info("SnTrace параметры экспортированы")
    except Exception as e:
        log.warning("logman export error: %s", e)
        result["action"] = "export_error"
        return result

    # 3. Стоп сессии
    try:
        r = subprocess.run(
            [LOGMAN_EXE, "stop", SNS_SESSION, "-ets"],
            capture_output=True, timeout=timeout,
        )
        log.info("SnTrace stop exit=%d", r.returncode)
    except Exception as e:
        log.warning("logman stop error: %s", e)

    # 4. Удаление старых ETL
    sntrace_dir = Path(SNTRACE_LOG_DIR)
    if sntrace_dir.exists():
        for f in sntrace_dir.glob("SnTrace.etl*"):
            try:
                sz = f.stat().st_size
                f.unlink()
                result["deleted_files"] += 1
                result["deleted_mb"] += sz // (1024 * 1024)
            except Exception as e:
                log.warning("Не удалось удалить %s: %s", f.name, e)
    log.info("Удалено ETL: %d файлов, %d MB",
             result["deleted_files"], result["deleted_mb"])

    # Пауза чтобы FS освободила handles
    _time.sleep(1)

    # 5. Импорт сессии обратно
    try:
        r = subprocess.run(
            [LOGMAN_EXE, "import", SNS_SESSION, "-ets", "-xml", export_xml],
            capture_output=True, timeout=timeout,
        )
        if r.returncode == 0:
            result["ok"] = True
            result["action"] = "full_reset"
            log.info("SnTrace ПОЛНЫЙ РЕСЕТ: OK")
            try:
                ru = subprocess.run(
                    [LOGMAN_EXE, "update", SNS_SESSION, "-ets",
                     "-max", str(buffer_mb), "-f", "bincirc"],
                    capture_output=True, timeout=timeout,
                )
                if ru.returncode == 0:
                    log.info("SnTrace буфер ужат: -max %d MB bincirc", buffer_mb)
                    result["buffer_capped_mb"] = buffer_mb
                else:
                    log.warning("logman update (буфер) exit=0x%X: %s",
                                ru.returncode & 0xFFFFFFFF,
                                (ru.stderr or b"").decode("cp866", errors="replace")[:200])
            except Exception as _eu:
                log.warning("logman update (буфер) error: %s", _eu)
        else:
            log.warning("logman import exit=0x%X, stderr=%s",
                        r.returncode & 0xFFFFFFFF,
                        (r.stderr or b"").decode("cp866", errors="replace")[:200])
            result["action"] = "import_failed"
    except Exception as e:
        log.warning("logman import error: %s", e)
        result["action"] = "import_error"

    return result


def get_active_etl_path() -> Path | None:
    """
    Спрашиваем у logman актуальный Output Location сессии SnTrace.
    Это надёжнее, чем угадывать «самый большой SnTrace.etl.*»,
    потому что при ротации имя меняется.
    """
    try:
        r = subprocess.run(
            [LOGMAN_EXE, "query", SNS_SESSION, "-ets"],
            capture_output=True, timeout=30,  # bytes, не text
        )
    except Exception as e:
        log.warning("logman query упал: %s", e)
        return None

    if r.returncode != 0:
        # 0x8004E002 = data collector not found (сессия ещё не создана SNS-ом)
        log.warning("logman query exit=0x%X", r.returncode & 0xFFFFFFFF)
        return None

    # Пробуем декодировать несколькими кодировками
    raw = r.stdout or b""
    text = None
    for enc in ("cp866", "cp1251", "utf-8", "utf-16-le"):
        try:
            text = raw.decode(enc)
            if "Output Location" in text or "Output" in text:
                break
        except Exception:
            continue
    if not text:
        text = raw.decode("cp866", errors="replace")

    for line in text.splitlines():
        line = line.strip()
        # Ищем строку "Output Location: ..." — она английская вне зависимости от локали
        if "Output Location" in line:
            _, _, path = line.partition(":")
            path = path.strip()
            if path and Path(path).exists():
                log.info("logman: %s", path)
                return Path(path)
    return None


def convert_etl_to_xml(etl_path: Path, xml_path: Path, timeout: int = 600) -> bool:
    """
    Запускает tracerpt.exe для декодирования ETL → XML.
    XML умеет показывать BinaryEventData с payload'ами SNS.
    """
    if not os.path.exists(TRACERPT_EXE):
        log.warning("tracerpt.exe не найден: %s", TRACERPT_EXE)
        return False

    log.info("tracerpt: %s (%d bytes) → %s",
             etl_path.name, etl_path.stat().st_size, xml_path.name)
    try:
        r = subprocess.run(
            [TRACERPT_EXE,
             str(etl_path),
             "-o", str(xml_path),
             "-of", "XML",
             "-y"],
            capture_output=True, text=True, timeout=timeout,
            encoding="cp866", errors="replace",
        )
        if r.returncode != 0 or not xml_path.exists() or xml_path.stat().st_size == 0:
            log.warning("tracerpt exit=%d, stderr=%s",
                        r.returncode, (r.stderr or "").strip()[:300])
            return False
        log.info("tracerpt OK: %s (%d bytes)", xml_path.name, xml_path.stat().st_size)
        return True
    except subprocess.TimeoutExpired:
        log.warning("tracerpt таймаут (%ds)", timeout)
        return False
    except Exception as e:
        log.warning("tracerpt error: %s", e)
        return False


def _parse_marker_bounds(markers_path: Path) -> tuple[str | None, str | None, int | None]:
    """
    Читает markers.jsonl и возвращает (start_iso, stop_iso, pid).

    Формат от sns_trace_marker (реальный):
      {"utc_time":"2026-07-07T12:16:36.878Z", "event":"TestStart", ...}
      {"utc_time":"...", "event":"TestPidAnnounce", "main_pid":5400, ...}
      {"utc_time":"...", "event":"TestStop", "main_pid":5400, ...}
    """
    start_iso = stop_iso = None
    pid = None
    try:
        with open(markers_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    continue

                # Событие: TestStart / TestPidAnnounce / TestStop
                event = str(obj.get("event", "")).lower()
                # Время: sns_trace_marker пишет utc_time (ISO с Z-суффиксом)
                ts    = obj.get("utc_time") or obj.get("ts") or obj.get("timestamp")

                if event == "teststart" and ts:
                    start_iso = ts
                elif event == "teststop":
                    if ts:
                        stop_iso = ts
                    if pid is None and obj.get("main_pid"):
                        try:
                            pid = int(obj["main_pid"])
                        except (ValueError, TypeError):
                            pass
                elif event == "testpidannounce":
                    p = obj.get("main_pid") or obj.get("pid")
                    if p:
                        try:
                            pid = int(p)
                        except Exception:
                            pass
    except Exception as e:
        log.warning("Не удалось прочитать markers.jsonl: %s", e)
    return start_iso, stop_iso, pid


def filter_xml_by_markers(
    xml_full: Path,
    xml_out: Path,
    markers_path: Path,
) -> dict:
    """Обрезает трассу по UTC из SNS-пейлоада и проверяет наличие PID.

    Для событий без пейлоада использует SystemTime с поправкой по событиям,
    у которых доступны обе временные отметки.
    """
    import re
    from datetime import datetime, timezone, timedelta

    start_iso, stop_iso, target_pid = _parse_marker_bounds(markers_path)
    log.info("Filter bounds: start=%s stop=%s pid=%s", start_iso, stop_iso, target_pid)

    def _parse_iso_to_utc(s: str) -> "datetime | None":
        """Парсит любую ISO-8601 строку → UTC-aware datetime."""
        if not s:
            return None
        s = s.strip()
        # Обрезаем наносекунды до микросекунд (Python не понимает 7+ цифр)
        # Пример: 14:49:24.844876300 → 14:49:24.844876
        s = re.sub(r'(\.\d{6})\d+', r'\1', s)
        # 'Z' → '+00:00' для fromisoformat
        s = s.replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(s)
        except Exception:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)

    start_dt = _parse_iso_to_utc(start_iso)
    stop_dt  = _parse_iso_to_utc(stop_iso)

    # Сохраняем прежнее окно фильтрации со служебным запасом после старта.
    WINDOW_AFTER_START_SEC = 60  # можно вынести в config при желании
    if start_dt:
        forced_stop = start_dt + timedelta(seconds=WINDOW_AFTER_START_SEC)
        # используем максимум из TestStop и (TestStart + N сек) — чтобы
        # сохранить более длинные наблюдения.
        if stop_dt is None or forced_stop > stop_dt:
            log.info("Расширяю окно: TestStop=%s → forced=%s (start+%ds)",
                     stop_dt, forced_stop, WINDOW_AFTER_START_SEC)
            stop_dt = forced_stop

    pad = timedelta(seconds=5)
    if start_dt: start_dt = start_dt - pad
    if stop_dt:  stop_dt  = stop_dt  + pad
    log.info("Filter UTC (final ±5s pad): %s .. %s", start_dt, stop_dt)

    RE_EVENT_START = re.compile(r"<Event\b", re.IGNORECASE)
    RE_EVENT_END   = re.compile(r"</Event>", re.IGNORECASE)
    RE_SYSTIME     = re.compile(r'SystemTime="([^"]+)"')
    RE_BINDATA     = re.compile(r'<BinaryEventData>([0-9a-fA-F]+)</BinaryEventData>')
    RE_JSON_TS     = re.compile(r'"ts"\s*:\s*([\d.]+)')
    RE_JSON_PID    = re.compile(r'"pid"\s*:\s*(\d+)')

    def _decode_payload(event_str: str) -> "str | None":
        """Декодирует BinaryEventData (hex ASCII) одного <Event> блока."""
        m = RE_BINDATA.search(event_str)
        if not m:
            return None
        try:
            return bytes.fromhex(m.group(1)).decode("utf-8", errors="replace")
        except Exception:
            return None

    def _calibrate_systime_correction(path: Path, max_samples: int = 500) -> timedelta:
        """
        Оценивает систематическое расхождение между XML SystemTime (как его
        парсит Python с учётом заявленного офсета) и авторитетным "ts" из
        JSON-пейлоада. Смотрит первые max_samples событий, у которых есть
        оба источника, берёт медиану разницы. correction = SystemTime_utc -
        ts_utc; при фильтрации фоллбэк-время = SystemTime_utc - correction.
        Если пар не нашлось (напр. совсем нет декодируемых payload'ов в
        начале файла) — возвращает timedelta(0), т.е. доверяем SystemTime
        как есть.
        """
        deltas: list[float] = []
        buf2: list[str] = []
        in_evt = False
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if RE_EVENT_START.search(line):
                        buf2 = [line]
                        in_evt = True
                        continue
                    if in_evt:
                        buf2.append(line)
                        if RE_EVENT_END.search(line):
                            ev = "".join(buf2)
                            in_evt = False
                            buf2 = []
                            m_sys = RE_SYSTIME.search(ev)
                            payload = _decode_payload(ev)
                            if m_sys and payload:
                                m_ts = RE_JSON_TS.search(payload)
                                if m_ts:
                                    sys_dt = _parse_iso_to_utc(m_sys.group(1))
                                    try:
                                        ts_dt = datetime.fromtimestamp(
                                            float(m_ts.group(1)), tz=timezone.utc)
                                    except Exception:
                                        ts_dt = None
                                    if sys_dt is not None and ts_dt is not None:
                                        deltas.append((sys_dt - ts_dt).total_seconds())
                            if len(deltas) >= max_samples:
                                break
        except Exception as e:
            log.warning("Калибровка SystemTime-поправки упала: %s", e)
            return timedelta(0)

        if not deltas:
            return timedelta(0)
        deltas.sort()
        median = deltas[len(deltas) // 2]
        if abs(median) > 0.5:
            log.warning(
                "Обнаружен систематический сдвиг SystemTime относительно "
                "авторитетного ts из payload: %.3fs (по %d образцам). "
                "Использую как поправку для событий без декодируемого "
                "payload (SnCDD/SnSDD события используют ts напрямую и "
                "поправка на них не влияет).",
                median, len(deltas),
            )
        return timedelta(seconds=median)

    systime_correction = _calibrate_systime_correction(xml_full)

    events_total = 0
    events_kept  = 0
    events_no_time = 0
    events_ts_from_payload = 0
    events_ts_from_systime = 0
    found_pids: set[int] = set()
    want_pids = {target_pid} if target_pid else set()

    with open(xml_full, "r", encoding="utf-8", errors="replace") as fin, \
         open(xml_out, "w", encoding="utf-8") as fout:

        fout.write('<?xml version="1.0" encoding="utf-8"?>\n<Events>\n')

        buf: list[str] = []
        in_event = False

        for line in fin:
            if RE_EVENT_START.search(line):
                buf = [line]
                in_event = True
                continue

            if in_event:
                buf.append(line)
                if RE_EVENT_END.search(line):
                    events_total += 1
                    event_str = "".join(buf)
                    keep = True

                    payload = _decode_payload(event_str)
                    evt_dt: "datetime | None" = None
                    evt_pid: "int | None" = None

                    if payload:
                        m_ts = RE_JSON_TS.search(payload)
                        if m_ts:
                            try:
                                evt_dt = datetime.fromtimestamp(
                                    float(m_ts.group(1)), tz=timezone.utc)
                                events_ts_from_payload += 1
                            except Exception:
                                evt_dt = None
                        m_pid = RE_JSON_PID.search(payload)
                        if m_pid:
                            try:
                                evt_pid = int(m_pid.group(1))
                            except Exception:
                                evt_pid = None

                    if evt_dt is None:
                        # Фоллбэк: событие без декодируемого JSON-пейлоада
                        # (другой ETW-провайдер, битый payload и т.п.) —
                        # используем SystemTime + калиброванную поправку.
                        m = RE_SYSTIME.search(event_str)
                        if m:
                            raw_dt = _parse_iso_to_utc(m.group(1))
                            if raw_dt is not None:
                                evt_dt = raw_dt - systime_correction
                                events_ts_from_systime += 1

                    if start_dt or stop_dt:
                        if evt_dt is None:
                            events_no_time += 1
                        else:
                            if start_dt and evt_dt < start_dt:
                                keep = False
                            if keep and stop_dt and evt_dt > stop_dt:
                                keep = False

                    if keep:
                        fout.write(event_str)
                        events_kept += 1
                        if evt_pid is not None and evt_pid in want_pids:
                            found_pids.add(evt_pid)

                    in_event = False
                    buf = []

        fout.write("</Events>\n")

    contamination_warning = None
    if target_pid and target_pid not in found_pids:
        contamination_warning = (
            f"ни один из объявленных pid ([{target_pid}]) не найден среди "
            f"{events_kept} оставленных событий. Сверьте временные маркеры и трассу."
        )
        log.warning("%s", contamination_warning)

    stats = {
        "events_total":           events_total,
        "events_kept":            events_kept,
        "events_no_time":         events_no_time,
        "events_ts_from_payload": events_ts_from_payload,
        "events_ts_from_systime": events_ts_from_systime,
        "systime_correction_sec": systime_correction.total_seconds(),
        "target_pid":             target_pid,
        "found_pids":             sorted(found_pids),
        "start_iso":              start_iso,
        "stop_iso":               stop_iso,
        "start_utc":              start_dt.isoformat() if start_dt else None,
        "stop_utc":               stop_dt.isoformat() if stop_dt else None,
        "contamination_warning":  contamination_warning,
    }
    log.info(
        "Filter: kept %d/%d events (no_time=%d, ts_from_payload=%d, "
        "ts_from_systime=%d, systime_correction=%.3fs)",
        events_kept, events_total, events_no_time,
        events_ts_from_payload, events_ts_from_systime,
        systime_correction.total_seconds(),
    )
    return stats


def collect_and_convert_trace(
    work_dir: Path,
    sample_id: str,
    markers_path: Path,
    tracerpt_timeout: int = 600,
    buffer_mb: int | None = None,
) -> dict:
    """
    Полный конвейер: logman → copy ETL → tracerpt XML → filter XML.
    Возвращает dict с результатами:
      {
        "etl_source": str,        # откуда взяли
        "etl_copied": bool,
        "xml_full_ok": bool,
        "xml_trace_ok": bool,
        "xml_full_size": int,
        "xml_trace_size": int,
        "filter_stats": {...},
      }
    ETL после конвертации удаляется (по требованию: only XML).
    """
    result = {
        "etl_source": None,
        "etl_copied": False,
        "xml_full_ok": False,
        "xml_trace_ok": False,
        "xml_full_size": 0,
        "xml_trace_size": 0,
        "filter_stats": {},
    }

    # 1. Узнаём актуальный путь к ETL через logman
    src = get_active_etl_path()
    if not src:
        # Fallback: любой SnTrace.etl.* с максимальным размером
        sntrace_dir = Path(SNTRACE_LOG_DIR)
        if sntrace_dir.exists():
            files = list(sntrace_dir.glob("SnTrace.etl*"))
            if files:
                # ВАЖНО: берём самый СВЕЖИЙ по времени записи, НЕ самый большой.
                # SNS держит старую преаллоцированную болванку (напр. .001 на
                # сотни МБ), а события текущего прогона пишутся в новый файл
                # меньшего размера. max-по-размеру хватал болванку -> в трассу
                # попадали чужие/старые события.
                src = max(files, key=lambda p: p.stat().st_mtime)
                log.info("Fallback (свежайший по mtime): %s (%d MB)",
                         src, src.stat().st_size // (1024*1024))

    if not src or not src.exists():
        log.warning("ETL не найден ни через logman, ни в fallback")
        return result
    result["etl_source"] = str(src)

    # 1.5. СТОП сессии ПОСЛЕ резолва пути (важно: именно после -- см. большой
    #      комментарий в run_sample()). Раньше .etl копировался, пока SNS
    #      могла продолжать в него писать (сессия -- кольцевой буфер,
    #      "-max 512 -f bincirc"), что на длинных/высокообъёмных прогонах
    #      могло дать несогласованный/укороченный снимок при разборе
    #      tracerpt. Явный stop перед копированием фиксирует файл. ОБЯЗАТЕЛЬНО
    #      перезапускаем сессию сразу после копирования (см. ниже) -- иначе
    #      следующий reset_sntrace_session() (использует "logman export -ets",
    #      которому нужна ЖИВАЯ сессия) не сможет её пересоздать, и ETW
    #      перестанет писать вообще для всех последующих прогонов.
    _session_was_stopped = False
    try:
        _rs = subprocess.run(
            [LOGMAN_EXE, "stop", SNS_SESSION, "-ets"],
            capture_output=True, text=True, timeout=30,
        )
        if _rs.returncode == 0:
            _session_was_stopped = True
            log.info("SnTrace остановлена перед копированием ETL: OK")
        else:
            log.warning("SnTrace stop перед копированием exit=%d: %s",
                        _rs.returncode, (_rs.stderr or "").strip()[:200])
    except Exception as _e:
        log.warning("SnTrace stop перед копированием error: %s", _e)

    try:
        return _collect_and_convert_trace_body(
            src, work_dir, sample_id, markers_path, tracerpt_timeout, result, buffer_mb,
        )
    finally:
        if _session_was_stopped:
            try:
                _ru = subprocess.run(
                    [LOGMAN_EXE, "start", SNS_SESSION, "-ets"],
                    capture_output=True, text=True, timeout=30,
                )
                if _ru.returncode == 0:
                    log.info("SnTrace перезапущена после копирования ETL: OK")
                else:
                    log.error("Не удалось возобновить SnTrace (exit=%d): %s",
                              _ru.returncode, (_ru.stderr or "").strip()[:200])
            except Exception as _e:
                log.error("Не удалось возобновить SnTrace: %s", _e)


def _collect_and_convert_trace_body(
    src: Path,
    work_dir: Path,
    sample_id: str,
    markers_path: Path,
    tracerpt_timeout: int,
    result: dict,
    buffer_mb: int | None,
) -> dict:
    # 2. Копируем ETL локально (сессия уже остановлена вызывающим кодом —
    #    делаем консистентный снимок закрытого файла).
    #    ВАЖНО: shutil.copy2 ничем не ограничен по времени. Если файл в этот
    #    момент активно дозаписывается SNS или сканируется антивирусом,
    #    копирование может зависнуть насмерть и утащит за собой весь прогон
    #    (main() никогда не дойдёт до записи READY_FOR_PULL). Поэтому гоняем
    #    копирование в отдельном потоке с жёстким таймаутом.
    etl_local = work_dir / f"{sample_id}.etl"
    copy_timeout = 180  # сек; при желании вынести в config

    _copy_exc: list[Exception] = []

    def _do_copy():
        try:
            shutil.copy2(str(src), str(etl_local))
        except Exception as _e:
            _copy_exc.append(_e)

    _t = threading.Thread(target=_do_copy, daemon=True)
    _t.start()
    _t.join(copy_timeout)

    if _t.is_alive():
        log.warning(
            "Копирование ETL зависло дольше %ds (файл %s, %s MB) — "
            "похоже на гонку с SNS/антивирусом, пропускаю трассу для этого прогона",
            copy_timeout, src, src.stat().st_size // (1024 * 1024) if src.exists() else "?",
        )
        return result  # поток-зомби останется висеть в фоне, но процесс это переживёт

    if _copy_exc:
        log.warning("Не удалось скопировать ETL: %s", _copy_exc[0])
        return result

    result["etl_copied"] = True
    _etl_size = etl_local.stat().st_size
    result["etl_size_bytes"] = _etl_size
    log.info("ETL скопирован: %d bytes", _etl_size)

    if buffer_mb:
        capacity_ratio = _etl_size / (buffer_mb * 1024 * 1024)
        result["etl_near_buffer_cap"] = capacity_ratio >= 0.9
        if result["etl_near_buffer_cap"]:
            log.warning("Размер ETL достиг %.0f%% лимита буфера (%d МБ).",
                        capacity_ratio * 100, buffer_mb)

    # 3. Полный XML через tracerpt
    xml_full = work_dir / f"{sample_id}_full.xml"
    if convert_etl_to_xml(etl_local, xml_full, timeout=tracerpt_timeout):
        result["xml_full_ok"] = True
        result["xml_full_size"] = xml_full.stat().st_size

        # 4. Обрезанный XML — фильтр по маркерам
        xml_trace = work_dir / f"{sample_id}_trace.xml"
        try:
            stats = filter_xml_by_markers(xml_full, xml_trace, markers_path)
            result["filter_stats"] = stats
            if xml_trace.exists() and xml_trace.stat().st_size > 0:
                result["xml_trace_ok"] = True
                result["xml_trace_size"] = xml_trace.stat().st_size
        except Exception as e:
            log.warning("Фильтрация XML упала: %s", e)

    # 5. Удаляем ETL и _full.xml — на хост только _trace.xml
    try:
        etl_local.unlink(missing_ok=True)
        xml_full_path = work_dir / f"{sample_id}_full.xml"
        xml_full_path.unlink(missing_ok=True)
        log.info("ETL и _full.xml удалены")
    except Exception as e:
        log.warning("Не удалось удалить: %s", e)

    return result


# ---------------------------------------------------------------------------
# Артефакты
# ---------------------------------------------------------------------------
def write_metadata(work_dir: Path, config: dict, run_info: dict,
                   sample_exe: str) -> None:
    (work_dir / "metadata.json").write_text(
        json.dumps({
            "run_id":       config["run_id"],
            "sample_id":    config["sample_id"],
            "sample_name":  config.get("sample_name", ""),
            "sample_exe":   sample_exe,
            "sample_args":  config.get("sample_args", []),
            "archive":      config.get("archive"),
            "label":        config.get("label", "unknown"),
            "family":       config.get("family"),
            "duration_sec": config.get("duration_sec", 60),
            **run_info,
            "status": "completed",
        }, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    log.info("metadata.json записан")


def write_smoke_test(work_dir: Path, config: dict, run_info: dict,
                     markers_ok: bool, etl_copied: bool) -> None:
    exit_reason = run_info.get("exit_reason", "unknown")
    tr = run_info.get("trace_result", {}) or {}
    sample_id = config.get("sample_id", "")
    filter_stats = tr.get("filter_stats") or {}
    sample_ran = exit_reason in ("completed", "timeout")
    if isinstance(config.get("workload"), dict):
        sample_ran = (exit_reason == "completed"
                      and run_info.get("exit_code") in run_info.get("accepted_exit_codes", [0]))
    checks = {
        "sample_ran":          sample_ran,
        "sample_pid_obtained": run_info.get("sample_pid") is not None,
        "markers_jsonl_exists":(work_dir / "markers.jsonl").exists(),
        "marker_sns_ok":       markers_ok,
        "xml_full_ok":         tr.get("xml_full_ok", False),
        "xml_trace_ok":        tr.get("xml_trace_ok", False),
        "xml_full_exists":     (work_dir / f"{sample_id}_full.xml").exists(),
        "xml_trace_exists":    (work_dir / f"{sample_id}_trace.xml").exists(),
        "events_kept":         filter_stats.get("events_kept", 0),
        "trace_not_contaminated": not filter_stats.get("contamination_warning"),
        "exit_reason":         exit_reason,
    }
    all_passed = all(v for k, v in checks.items()
                     if k not in ("exit_reason", "events_kept", "xml_full_exists"))
    # events_kept > 0 добавим отдельно
    if checks["events_kept"] == 0:
        all_passed = False
    (work_dir / "smoke_test.json").write_text(
        json.dumps({
            "run_id":    config["run_id"],
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "passed":    all_passed,
            "checks":    checks,
        }, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    log.info("smoke_test.json: %s", "PASSED" if all_passed else "PARTIAL")


def write_ready_for_pull(work_dir: Path, config: dict) -> None:
    (work_dir / "READY_FOR_PULL.json").write_text(
        json.dumps({
            "run_id":   config["run_id"],
            "ready_at": datetime.now(timezone.utc).isoformat(),
            "message":  "Ready for host pull.",
        }, indent=2),
        encoding="utf-8",
    )
    log.info("READY_FOR_PULL.json создан")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="Guest Runner v6")
    parser.add_argument("--config", required=True)
    args_cli = parser.parse_args()

    with open(args_cli.config, encoding="utf-8") as f:
        config = json.load(f)

    run_id   = config["run_id"]
    work_dir = Path(config["local_work_dir"])
    work_dir.mkdir(parents=True, exist_ok=True)

    fh = logging.FileHandler(str(work_dir / "guest_runner.log"), encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S"
    ))
    log.addHandler(fh)
    log.info("Guest runner v6. run_id=%s", run_id)

    markers_path = str(work_dir / "markers.jsonl")
    sample_id    = config["sample_id"]
    sample_exe   = config.get("sample_exe", "")  # может быть пустым для боевых

    run_info   = {
        "sample_pid": None, "exit_code": -1,
        "exit_reason": "not_started",
        "start_ts": None, "stop_ts": None,
    }
    markers_ok = False
    etl_copied = False
    trace_result: dict = {}
    accepted_exit_codes = {0}
    is_benign = isinstance(config.get("workload"), dict)

    try:
        # 1. Подготовка sample:
        #    - боевой (ransomware) -- 7z-распаковка архива-сэмпла + PE-валидация
        #    - benign -- clean_workload.py готовит ОДНУ измеряемую команду
        #      легитимного инструмента (выбор/копирование файлов и подготовка
        #      архива для "extract"-сценариев уже сделаны ДО этого момента,
        #      под трассировку попадает только сама команда)
        pre_run_info: dict = {"is_benign": is_benign}
        if is_benign:
            import clean_workload
            workload_result = clean_workload.prepare_workload(config, work_dir)
            sample_exe = workload_result["sample_exe"]
            config["sample_args"]    = workload_result["sample_args"]
            config["detonation_cwd"] = workload_result["detonation_cwd"]
            accepted_exit_codes = set(workload_result.get("accepted_exit_codes", [0]))
            pre_run_info["workload_scenario"] = workload_result["workload_manifest"]["scenario"]
            log.info("Benign workload подготовлен: %s %s",
                      sample_exe, " ".join(workload_result["sample_args"]))
        else:
            sample_exe = prepare_sample(config)
            log.info("Sample exe: %s", sample_exe)

        # 1.5. Сброс SnTrace сессии — чтобы в трассу попал ТОЛЬКО период
        #      работы образца, а не 200-500 МБ мусора от загрузки ОС.
        #      Буфер по умолчанию маленький (128 МБ) — этого с запасом
        #      хватает на обычный 1-2-секундный однобатчевый прогон. Но
        #      multi_batch_random растягивает трассу на 30-60+ секунд, и на
        #      таком окне гораздо выше шанс словить постороннюю фоновую
        #      активность ОС (например, вспышку в несколько тысяч событий за
        #      долю секунды) -- при маленьком circular-буфере это может
        #      вытеснить события реальных батчей 2+ ещё до того, как их
        #      прочитает tracerpt. Явный "sntrace_buffer_mb" в конфиге сэмпла
        #      всегда побеждает; иначе multi_batch_random получает больший
        #      буфер по умолчанию, обычные сценарии — прежние 128 МБ.
        default_buffer_mb = 1536 if (is_benign and config.get("workload", {}).get("scenario") == "multi_batch_random") else 128
        buffer_mb = int(config.get("sntrace_buffer_mb", default_buffer_mb))
        if config.get("reset_sntrace_before_test", True):
            reset_info = reset_sntrace_session(buffer_mb=buffer_mb)
            pre_run_info["sntrace_reset"] = reset_info

        # 2. marker START
        markers_ok = marker_start(markers_path, config, sample_exe)

        # 3-5. suspended → marker PID → resume → wait
        # Bug N fix: run_sample_suspended() возвращает НОВЫЙ словарь, который
        # раньше просто затирал всё, что было записано в run_info до этого
        # момента (is_benign/workload_scenario/sntrace_reset пропадали из
        # metadata.json молча). Сохраняем эти поля отдельно и домержим обратно.
        run_info = run_sample_suspended(sample_exe, config, markers_path)
        run_info.update(pre_run_info)

        # 6. marker STOP
        # Боевой: и "completed", и "timeout" -- ожидаемые исходы (мы сами
        # убиваем образец по расписанию, это не сбой).
        # Benign: "timeout" означает, что легитимный инструмент завис и не
        # уложился даже в safety-таймаут -- это реальная проблема, не норма.
        # Плюс проверяем exit_code против accepted_exit_codes (напр. robocopy
        # считает успехом коды 0-7, а не только 0).
        if is_benign:
            exit_code_ok = run_info.get("exit_code") in accepted_exit_codes
            ran = (run_info["exit_reason"] == "completed") and exit_code_ok
            if run_info["exit_reason"] == "completed" and not exit_code_ok:
                log.warning("Benign workload завершился с неожиданным exit_code=%s "
                            "(ожидались: %s)", run_info.get("exit_code"), sorted(accepted_exit_codes))
        else:
            ran = run_info["exit_reason"] in ("completed", "timeout")
        run_info["accepted_exit_codes"] = sorted(accepted_exit_codes)
        marker_stop(
            markers_path, config,
            pid       = run_info.get("sample_pid") or 0,
            status    = "completed" if ran else "failed",
            reason    = run_info["exit_reason"],
            exit_code = run_info.get("exit_code") if run_info.get("exit_code") is not None else -1,
        )

        # 6.5. Даём SNS дописать хвост в буферы + форсируем flush.
        #      Без этого свежие события ransomware сидят в памяти ETW
        #      и не попадают в файл до момента конвертации.
        import time as _t
        _post_wait = int(config.get("post_stop_wait_sec", 5))
        if _post_wait > 0:
            log.info("Жду %ds чтобы SNS дописала буферы...", _post_wait)
            _t.sleep(_post_wait)
        try:
            _flush = reset_sntrace_session.__wrapped__ if hasattr(reset_sntrace_session, "__wrapped__") else None
            # используем прямой logman flush (не полный reset — иначе потеряем предыдущие события)
            _r = subprocess.run(
                [LOGMAN_EXE, "update", SNS_SESSION, "-ets", "-fd"],
                capture_output=True, text=True, timeout=30,
            )
            if _r.returncode == 0:
                log.info("SnTrace flush перед конвертацией: OK")
            else:
                log.warning("SnTrace flush перед конвертацией exit=%d: %s",
                            _r.returncode, (_r.stderr or "").strip()[:200])
        except Exception as _e:
            log.warning("SnTrace flush перед конвертацией error: %s", _e)

        # 7. ETL → XML → фильтр по маркерам
        trace_result = collect_and_convert_trace(
            work_dir, sample_id, Path(markers_path),
            tracerpt_timeout=config.get("tracerpt_timeout", 600),
            buffer_mb=run_info.get("sntrace_reset", {}).get("buffer_capped_mb"),
        )
        etl_copied = trace_result.get("xml_full_ok", False)
        run_info["trace_result"] = trace_result

    except Exception as exc:
        log.error("КРИТИЧЕСКАЯ ОШИБКА: %s", exc, exc_info=True)
        run_info["exit_reason"] = f"runner_error: {exc}"
        try:
            marker_stop(
                markers_path, config,
                pid=run_info.get("sample_pid") or 0,
                status="failed", reason=str(exc), exit_code=-1,
            )
        except Exception:
            pass

    # Артефакты — ВСЕГДА
    for fn, func, fa in [
        ("metadata.json",       write_metadata,       [work_dir, config, run_info, sample_exe]),
        ("smoke_test.json",     write_smoke_test,      [work_dir, config, run_info, markers_ok, etl_copied]),
        ("READY_FOR_PULL.json", write_ready_for_pull,  [work_dir, config]),
    ]:
        try:
            func(*fa)
        except Exception as e:
            log.error("%s: %s", fn, e)
            if fn == "READY_FOR_PULL.json":
                try:
                    (work_dir / fn).write_text(
                        json.dumps({"run_id": run_id, "error": str(e)}),
                        encoding="utf-8",
                    )
                except Exception:
                    pass

    log.info("Guest runner v6 завершил работу. run_id=%s", run_id)


if __name__ == "__main__":
    main()
