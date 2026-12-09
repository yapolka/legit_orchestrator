# Воспроизводит запуск образца раннером (Python + CreateProcess) без трассировки.
$py = @'
import ctypes, ctypes.wintypes as w, os, sys, time
k = ctypes.WinDLL('kernel32', use_last_error=True)
class SI(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("lpReserved", w.LPWSTR), ("lpDesktop", w.LPWSTR), ("lpTitle", w.LPWSTR),
                ("dwX", w.DWORD), ("dwY", w.DWORD), ("dwXSize", w.DWORD), ("dwYSize", w.DWORD),
                ("dwXCountChars", w.DWORD), ("dwYCountChars", w.DWORD), ("dwFillAttribute", w.DWORD),
                ("dwFlags", w.DWORD), ("wShowWindow", w.WORD), ("cbReserved2", w.WORD),
                ("lpReserved2", ctypes.c_void_p), ("hStdInput", w.HANDLE), ("hStdOutput", w.HANDLE), ("hStdError", w.HANDLE)]
class PI(ctypes.Structure):
    _fields_ = [("hProcess", w.HANDLE), ("hThread", w.HANDLE), ("dwProcessId", w.DWORD), ("dwThreadId", w.DWORD)]
k.CreateProcessW.argtypes = [w.LPCWSTR, w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, w.BOOL, w.DWORD,
                             ctypes.c_void_p, w.LPCWSTR, ctypes.POINTER(SI), ctypes.POINTER(PI)]
k.CreateProcessW.restype = w.BOOL
k.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]; k.WaitForSingleObject.restype = w.DWORD
k.TerminateProcess.argtypes = [w.HANDLE, w.UINT]
k.ResumeThread.argtypes = [w.HANDLE]
k.GetExitCodeProcess.argtypes = [w.HANDLE, ctypes.POINTER(w.DWORD)]
EXE = r"C:\Program Files\VeraCrypt\VeraCrypt Format.exe"
PAY = r"C:\Users\admin_ansible\Documents\snapshot_payload_100x30"
def run(label, flags, cwd, fname):
    if os.path.exists(fname):
        os.remove(fname)
    cmd = ctypes.create_unicode_buffer('"%s" /create %s /size 16M /password b3n1gn-crypto-payload-2026 /hash sha512 /encryption AES /filesystem FAT /silent /force /quick' % (EXE, fname))
    si = SI(); si.cb = ctypes.sizeof(SI); pi = PI()
    t0 = time.time()
    ok = k.CreateProcessW(None, cmd, None, None, False, flags, None, cwd, ctypes.byref(si), ctypes.byref(pi))
    if not ok:
        print("%s : CreateProcess FAILED err=%d" % (label, ctypes.get_last_error())); sys.stdout.flush(); return
    if flags & 4:
        k.ResumeThread(pi.hThread)
    r = k.WaitForSingleObject(pi.hProcess, 40000)
    if r == 258:
        k.TerminateProcess(pi.hProcess, 1)
        print("%s : HANG (killed after 40 s) file=%s" % (label, os.path.exists(fname)))
    else:
        code = w.DWORD(); k.GetExitCodeProcess(pi.hProcess, ctypes.byref(code))
        print("%s : OK exit=%d sec=%d file=%s" % (label, code.value, time.time() - t0, os.path.exists(fname)))
    sys.stdout.flush()
SUSP, NEWC = 4, 0x10
run("runner-like (SUSPENDED+NEW_CONSOLE, cwd=payload)", SUSP | NEWC, PAY, r"C:\vc_t1.hc")
run("SUSPENDED+NEW_CONSOLE, cwd=default             ", SUSP | NEWC, None, r"C:\vc_t2.hc")
run("flags=0, cwd=payload                           ", 0, PAY, r"C:\vc_t3.hc")
run("NEW_CONSOLE only, cwd=default                  ", NEWC, None, r"C:\vc_t4.hc")
for n in ("1", "2", "3", "4"):
    try: os.remove(r"C:\vc_t%s.hc" % n)
    except OSError: pass

'@
Set-Content -Path C:\vm_run_dir\vc_cp_run.py -Value $py -Encoding ASCII
& 'C:\Python311\python.exe' 'C:\vm_run_dir\vc_cp_run.py'
