$fcp = 'C:\BenignTools\fastcopy\fcp.exe'
"fcp exists: " + (Test-Path $fcp)
Remove-Item C:\fc_src, C:\fc_dst -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force C:\fc_src, C:\fc_dst | Out-Null
$b = New-Object byte[] 20971520; (New-Object Random).NextBytes($b); [IO.File]::WriteAllBytes('C:\fc_src\a.bin', $b)
1..30 | ForEach-Object { Set-Content "C:\fc_src\f$_.txt" ("data $_ " * 200) }
"src files: " + (Get-ChildItem C:\fc_src -File).Count
function Run($label, $args2) {
  $p = Start-Process $fcp -ArgumentList $args2 -PassThru -WindowStyle Hidden
  if (-not $p.WaitForExit(60000)) { try { $p.Kill() } catch {}; "$label : TIMEOUT" }
  else { "$label : exit=$($p.ExitCode)" }
  "$label : dst files = " + (Get-ChildItem C:\fc_dst -Recurse -File -ErrorAction SilentlyContinue).Count
}
Run "with /no_ui" @('/cmd=Diff','/auto_close','/force_close','/no_ui','/to=C:\fc_dst\','C:\fc_src\')
if (-not (Get-ChildItem C:\fc_dst -Recurse -File -ErrorAction SilentlyContinue)) {
  Run "without /no_ui" @('/cmd=Diff','/auto_close','/force_close','/to=C:\fc_dst\','C:\fc_src\')
}
Remove-Item C:\fc_src, C:\fc_dst -Recurse -Force -ErrorAction SilentlyContinue
