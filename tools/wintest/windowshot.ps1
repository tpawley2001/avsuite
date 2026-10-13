# Capture only AVSuite's own dashboard window (PrintWindow on that one HWND),
# never the rest of the desktop, which may be in use. Also reports whether
# the tray's hidden window exists. Must run in the user's session.
param([string]$Out = "$env:USERPROFILE\Downloads\avs-window.png", [string]$Title = "AVSuite")
Add-Type -AssemblyName System.Drawing
Add-Type -Namespace W -Name U -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t);
[DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
[DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint f);
[StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
'@
[W.U]::SetProcessDPIAware() | Out-Null
$tray = [W.U]::FindWindow("AVSuiteTrayWindowClass", [NullString]::Value)   # $null would marshal as ""
$win = Get-Process msedge -EA SilentlyContinue | ? { $_.MainWindowTitle -eq $Title } | select -First 1
$report = "tray_window=$([int64]$tray) dashboard_window=$(if ($win) { $win.MainWindowHandle } else { 0 })"
if ($win) {
  $r = New-Object W.U+RECT
  [W.U]::GetWindowRect($win.MainWindowHandle, [ref]$r) | Out-Null
  $bmp = New-Object System.Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $dc = $g.GetHdc()
  [W.U]::PrintWindow($win.MainWindowHandle, $dc, 2) | Out-Null   # PW_RENDERFULLCONTENT
  $g.ReleaseHdc($dc)
  $bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
}
$report | Set-Content "$env:USERPROFILE\Downloads\avs-window.txt"
