$exe = 'C:\Program Files\VeraCrypt\VeraCrypt Format.exe'
function T($n, $a, $f) {
  $sw = [Diagnostics.Stopwatch]::StartNew()
  $p = Start-Process $exe -ArgumentList $a -PassThru
  if ($p.WaitForExit(60000)) { "$n : OK exit=$($p.ExitCode) sec=$([int]$sw.Elapsed.TotalSeconds) file=$(Test-Path $f)" }
  else { try { $p.Kill() } catch {}; "$n : HANG (killed after 60 s) file=$(Test-Path $f)" }
}
New-Item -ItemType Directory -Force C:\vc_t\output | Out-Null
T "manual-like (16M, test123)" "/create C:\vc_a.hc /size 16M /password test123 /hash sha512 /encryption AES /filesystem FAT /silent /force /quick" C:\vc_a.hc
T "size in bytes"              "/create C:\vc_b.hc /size 16777216 /password test123 /hash sha512 /encryption AES /filesystem FAT /silent /force /quick" C:\vc_b.hc
T "long password"              "/create C:\vc_c.hc /size 16M /password b3n1gn-crypto-payload-2026 /hash sha512 /encryption AES /filesystem FAT /silent /force /quick" C:\vc_c.hc
T "deep path"                  "/create C:\vc_t\output\container.hc /size 16M /password test123 /hash sha512 /encryption AES /filesystem FAT /silent /force /quick" C:\vc_t\output\container.hc
Remove-Item C:\vc_*.hc, C:\vc_t -Recurse -Force -ErrorAction SilentlyContinue
