# Look for AVSuite's notification-area icon through UI Automation (by its
# tooltip text) instead of a screenshot. Run in the user's session.
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$root = [Windows.Automation.AutomationElement]::RootElement
$cond = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ClassNameProperty, "Shell_TrayWnd")
$out = @()
foreach ($bar in @($root.FindFirst("Children", $cond)) + @($root.FindAll("Children", [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ClassNameProperty, "NotifyIconOverflowWindow")))) {
  if (-not $bar) { continue }
  foreach ($e in $bar.FindAll("Descendants", [Windows.Automation.Condition]::TrueCondition)) {
    if ($e.Current.Name -like "AVSuite*") { $out += "found: " + $e.Current.Name }
  }
}
if (-not $out) { $out = "not found (it may be in the hidden overflow area)" }
$out | Set-Content "$env:USERPROFILE\Downloads\avs-tray.txt"
