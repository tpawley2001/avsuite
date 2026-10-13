# Close AVSuite the way the installer does (WM_CLOSE to the tray window), and close its dashboard window.
Add-Type -Namespace W -Name C -MemberDefinition @'
[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t);
[DllImport("user32.dll")] public static extern IntPtr SendMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
'@
$h = [W.C]::FindWindow("AVSuiteTrayWindowClass", [NullString]::Value)
if ($h -ne [IntPtr]::Zero) { [W.C]::SendMessage($h, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }

# Also close the dashboard window, if one is open.
Add-Type -Namespace W -Name D -MemberDefinition '[DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);'
Get-Process msedge -EA SilentlyContinue | ? { $_.MainWindowTitle -eq "AVSuite" } | % { [W.D]::PostMessage($_.MainWindowHandle, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero) | Out-Null }
