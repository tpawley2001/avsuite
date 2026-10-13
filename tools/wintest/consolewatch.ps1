# Count console windows that flash up while files change in Downloads, i.e.
# helper processes started without a hidden console. Run in the user's
# session (interactive.ps1). Writes the result to Downloads\avs-consolewatch.txt.
Add-Type -Namespace W -Name E -MemberDefinition @'
public delegate bool EnumProc(IntPtr h, IntPtr l);
[DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc f, IntPtr l);
[DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, System.Text.StringBuilder s, int n);
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, System.Text.StringBuilder s, int n);
'@
$dir = Join-Path $env:USERPROFILE "Downloads\avs-consolewatch"
New-Item -ItemType Directory -Force $dir | Out-Null
$seen = @{}
$end = (Get-Date).AddSeconds(20); $n = 0
while ((Get-Date) -lt $end) {
  if ($n -lt 40) { Set-Content (Join-Path $dir "file$n.txt") "harmless test file $n"; $n++ }
  [W.E]::EnumWindows({ param($h, $l)
    if ([W.E]::IsWindowVisible($h)) {
      $c = New-Object Text.StringBuilder 256; [W.E]::GetClassName($h, $c, 256) | Out-Null
      if ($c.ToString() -in "ConsoleWindowClass", "CASCADIA_HOSTING_WINDOW_CLASS") {
        $t = New-Object Text.StringBuilder 512; [W.E]::GetWindowText($h, $t, 512) | Out-Null
        if ($t.ToString() -match "yara|clamscan|avscan") { $seen["$h"] = $t.ToString() }
      }
    }
    $true }, [IntPtr]::Zero) | Out-Null
  Start-Sleep -Milliseconds 100
}
Remove-Item -Recurse -Force $dir
"files=$n console_windows=$($seen.Count)" + $(if ($seen.Count) { " e.g. " + ($seen.Values | Select-Object -First 1) } else { "" }) |
  Set-Content (Join-Path $env:USERPROFILE "Downloads\avs-consolewatch.txt")
