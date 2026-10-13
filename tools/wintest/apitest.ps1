# Exercise a running AVSuite through its API: scan, quarantine, restore with
# exclusion, real-time detection. Uses a harmless text file that trips the
# Ransomware_Note_Text YARA rule (Defender ignores it). Cleans up after itself.
$ErrorActionPreference = "Stop"
$info = Get-Content "$env:LOCALAPPDATA\AVSuite\instance.json" | ConvertFrom-Json
$h = @{ Authorization = "Bearer $($info.token)"; "X-AVSuite" = "1" }
function Api($method, $path, $body) {
  $p = @{ Method = $method; Uri = $info.url + $path; Headers = $h; ContentType = "application/json" }
  if ($body) { $p.Body = ($body | ConvertTo-Json -Compress) }
  Invoke-RestMethod @p
}
$note = "Your files have been encrypted. To decrypt your files you need the decryption key. Send bitcoin."
$dir = "$env:USERPROFILE\avs-apitest"
New-Item -ItemType Directory -Force $dir | Out-Null
$f = Join-Path $dir "README_RESTORE.txt"
Set-Content $f $note

$s = Api POST /api/scan @{ kind = "custom"; paths = @($dir) }
do { Start-Sleep -Milliseconds 300; $s = (Api GET /api/scan).scan } while ($s.running)
"scan: files=$($s.files) threats=$($s.threats) first=$($s.findings[0].detections[0].name)"

$q = Api POST /api/scan/quarantine @{ path = $f }
"quarantine: n=$($q.quarantined) original_exists=$(Test-Path $f)"
$entry = (Api GET /api/quarantine).entries | ? { $_.original_path -eq $f } | select -First 1
$v = Api POST /api/quarantine/verify @{ id = $entry.id }
"verify: ok=$($v.ok)"
$r = Api POST /api/quarantine/restore @{ id = $entry.id; exclude = $true }
$cfg = Get-Content C:\ProgramData\AVSuite\config.yaml -Raw
"restore: path=$($r.path) restored_ok=$((Get-Content $f -Raw).Trim() -eq $note) excluded_in_config=$($cfg.Contains('avs-apitest'))"

# Real-time: drop the same note into Downloads.
$rt = "$env:USERPROFILE\Downloads\avs-rt-test.txt"
Set-Content $rt $note
$deadline = (Get-Date).AddSeconds(25)
while ((Test-Path $rt) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
$st = Api GET /api/state
"realtime: removed=$(-not (Test-Path $rt)) unseen=$($st.unseen_threats) health=$($st.health.level) quarantine_count=$($st.quarantine_count)"

# Clean up: drop the exclusion, delete the vault entries, remove files.
$set = Api GET /api/settings
$set.exclude_paths = @($set.exclude_paths | ? { $_ -notlike "*avs-apitest*" })
Api PUT /api/settings $set | Out-Null
foreach ($e in (Api GET /api/quarantine).entries | ? { $_.original_path -like "*avs-apitest*" -or $_.original_path -like "*avs-rt-test*" }) {
  Api POST /api/quarantine/delete @{ id = $e.id } | Out-Null
}
Api POST /api/ack @{} | Out-Null
Remove-Item -Recurse -Force $dir
"cleanup: exclusion_removed=$(-not (Get-Content C:\ProgramData\AVSuite\config.yaml -Raw).Contains('avs-apitest')) vault_left=$(@((Api GET /api/quarantine).entries).Count)"
$ev = (Api GET "/api/events?limit=12").events | % { "  " + $_.kind.PadRight(11) + $_.source.PadRight(9) + $_.title }
"events:"; $ev
