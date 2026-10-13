# Windows test helpers

Driving the GUI on a Windows test box over SSH. Processes started over SSH run
in a non-interactive session, where windows and tray icons are invisible, so
these go through a scheduled task with an Interactive principal instead.

    scp tools/wintest/*.ps1 box:wintest/
    ssh box powershell -ExecutionPolicy Bypass -File wintest\interactive.ps1 -Exe "C:\Program Files\AVSuite\avsuite.exe" -Args --background
    ssh box powershell -ExecutionPolicy Bypass -File wintest\interactive.ps1 -Exe powershell.exe -Args "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\Users\<user>\wintest\windowshot.ps1"
    scp box:Downloads/avs-window.png box:Downloads/avs-window.txt .

Both need a user logged on at the console.

`windowshot.ps1` captures only AVSuite's dashboard window via `PrintWindow`,
never the whole screen: the test box's desktop may be in use by a person.

Test boxes: `the test box` first; the backup test box (`backup test box`, PowerShell as
its SSH shell) when the test box is in use. It is the backup Windows test box for
all projects, not only AVSuite. On the recorder the Blue Iris folders are
excluded, and full scans are off limits (its data drives are full USB
enclosures).
