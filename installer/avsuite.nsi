; AVSuite installer.
;
; Layout follows the convention the ClamAV Windows build expects: the engine
; and its configuration live together under Program Files, while everything
; mutable (signatures, quarantine, logs) lives under ProgramData so the
; service account and every interactive user see the same state.
;
; Built by build/build-windows.sh, which passes VERSION, STAGE and OUTDIR.

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "x64.nsh"
!include "WinMessages.nsh"

!ifndef VERSION
  !define VERSION "0.3.0"
!endif
!ifndef STAGE
  !define STAGE "..\build\stage"
!endif
!ifndef OUTDIR
  !define OUTDIR "..\build\dist"
!endif

!define APPNAME       "AVSuite"
!define PUBLISHER     "Hillyard Tech"
!define UNINST_KEY    "Software\Microsoft\Windows\CurrentVersion\Uninstall\AVSuite"
!define PROGRAMDATA_DIR "$APPDATA\AVSuite"
!define RUN_KEY       "Software\Microsoft\Windows\CurrentVersion\Run"
!define TRAY_CLASS    "AVSuiteTrayWindowClass"

Name "${APPNAME} ${VERSION}"
OutFile "${OUTDIR}/AVSuite-${VERSION}-setup.exe"
InstallDir "$PROGRAMFILES64\AVSuite"
InstallDirRegKey HKLM "Software\AVSuite" "InstallDir"
RequestExecutionLevel admin
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName"     "${APPNAME}"
VIAddVersionKey "FileDescription" "${APPNAME} antivirus installer"
VIAddVersionKey "FileVersion"     "${VERSION}"
VIAddVersionKey "ProductVersion"  "${VERSION}"
VIAddVersionKey "LegalCopyright"  "${PUBLISHER}"

; ---------------------------------------------------------------- pages ----
!define MUI_ABORTWARNING
!define MUI_ICON   "avsuite.ico"
!define MUI_UNICON "avsuite.ico"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\build\clamav-LICENSE.txt"
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES

!define MUI_FINISHPAGE_TITLE "AVSuite is installed"
!define MUI_FINISHPAGE_TEXT "AVSuite runs in the notification area, next to the clock, and protects your files in real time alongside Windows Defender.$\r$\n$\r$\nOpen it any time from the Start menu or the tray icon. Quarantined files are encrypted and can always be restored. Nothing is ever deleted automatically."
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Open AVSuite"
!define MUI_FINISHPAGE_RUN_FUNCTION LaunchAsUser
!define MUI_FINISHPAGE_SHOWREADME "$INSTDIR\README.txt"
!define MUI_FINISHPAGE_SHOWREADME_TEXT "Show getting-started notes"
!define MUI_FINISHPAGE_SHOWREADME_NOTCHECKED
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

; ------------------------------------------------------------ components ----
LangString DESC_Engine     ${LANG_ENGLISH} "Scanner, ClamAV engine and YARA rules (required)."
LangString DESC_Signatures ${LANG_ENGLISH} "Download the ClamAV signature database now (about 250 MB). Without it, signature scanning finds nothing until the first scheduled update."
LangString DESC_Monitor    ${LANG_ENGLISH} "Start AVSuite in the notification area at logon, with real-time protection watching Downloads, Desktop, Documents and Temp."
LangString DESC_Context    ${LANG_ENGLISH} "Add 'Scan with AVSuite' to the right-click menu for files, folders and drives."
LangString DESC_Scheduled  ${LANG_ENGLISH} "Scan every user profile once a week, in the background."
LangString DESC_Updates    ${LANG_ENGLISH} "Install new AVSuite releases automatically. Only releases signed by the AVSuite release key are installed."

; ------------------------------------------------------------------ init ----
Function .onInit
  ; A 32-bit NSIS process would otherwise write to the Wow6432Node view.
  ; Set here so it applies to every registry write in the installer.
  SetRegView 64
  ; "all" makes $APPDATA resolve to C:\ProgramData and $SMPROGRAMS to the
  ; all-users Start Menu, which is what a machine-wide install needs.
  SetShellVarContext all

  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "AVSuite requires 64-bit Windows." /SD IDOK
    Abort
  ${EndIf}

FunctionEnd

; Close every running copy so its files can be replaced or removed: politely
; first (WM_CLOSE lets the tray icon remove itself and a scan stop cleanly),
; then by force for copies in other logon sessions, which FindWindow cannot
; see. avscan.exe covers the console monitor that 0.1.x started at logon.
!macro CloseRunning UN
Function ${UN}CloseRunning
  ; The updater service holds avupdate.exe open. When it is the one running
  ; this installer it has already exited; stopping it again is harmless.
  nsExec::ExecToLog 'sc stop AVSuiteUpdate'
  Pop $0
  StrCpy $1 0
  loop:
    FindWindow $0 "${TRAY_CLASS}" ""
    StrCmp $0 0 gone
    SendMessage $0 ${WM_CLOSE} 0 0 /TIMEOUT=3000
    Sleep 500
    IntOp $1 $1 + 1
    IntCmp $1 10 gone loop gone
  gone:
  nsExec::ExecToLog 'taskkill /F /IM avsuite.exe'
  Pop $0
  nsExec::ExecToLog 'taskkill /F /IM avscan.exe'
  Pop $0
  Sleep 500
FunctionEnd
!macroend
!insertmacro CloseRunning ""
!insertmacro CloseRunning "un."

; The installer runs elevated, and anything it starts directly would run
; elevated too, including the dashboard's browser window. Asking Explorer to
; open the program starts it as the logged-in user instead.
Function LaunchAsUser
  Exec '"$WINDIR\explorer.exe" "$INSTDIR\avsuite.exe"'
FunctionEnd

; --------------------------------------------------------------- install ----
Section "Engine" SEC_ENGINE
  SectionIn RO
  DetailPrint "Closing any running copy of AVSuite..."
  Call CloseRunning
  SetOutPath "$INSTDIR"
  File /r "${STAGE}/*"

  ; Data directories live under ProgramData, not the install directory.
  CreateDirectory "$APPDATA\AVSuite"
  CreateDirectory "$APPDATA\AVSuite\quarantine"
  CreateDirectory "$APPDATA\AVSuite\database"
  CreateDirectory "$APPDATA\AVSuite\logs"
  CreateDirectory "$APPDATA\AVSuite\temp"

  ; Grant built-in Users modify rights on the data directory so an
  ; unelevated scan can still quarantine a file. Using the SID rather than
  ; the name keeps this working on non-English Windows.
  DetailPrint "Granting users access to the data directory..."
  nsExec::ExecToLog 'icacls "$APPDATA\AVSuite" /grant *S-1-5-32-545:(OI)(CI)M /T /C'
  Pop $0

  DetailPrint "Writing configuration..."
  nsExec::ExecToLog '"$INSTDIR\avsetup.exe" init'
  Pop $0
  ${If} $0 != 0
    DetailPrint "avsetup init returned $0 (continuing; configuration can be regenerated later)"
  ${EndIf}

  WriteRegStr HKLM "Software\AVSuite" "InstallDir" "$INSTDIR"
  WriteRegStr HKLM "Software\AVSuite" "Version" "${VERSION}"
SectionEnd

Section "Signatures" SEC_SIGNATURES
  DetailPrint "Downloading the ClamAV signature database (this takes a few minutes)..."
  nsExec::ExecToLog '"$INSTDIR\avscan.exe" update-db'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONEXCLAMATION \
      "The signature download did not complete.$\r$\n$\r$\nRun 'avscan update-db' from an elevated prompt, or wait for the freshclam service to fetch them within two hours." /SD IDOK
  ${EndIf}
SectionEnd

Section "ClamAV services" SEC_SERVICES
  DetailPrint "Registering the ClamAV daemon and updater as services..."
  nsExec::ExecToLog '"$INSTDIR\avsetup.exe" install-service'
  Pop $0
  ${If} $0 != 0
    MessageBox MB_OK|MB_ICONEXCLAMATION \
      "The ClamAV services could not be started.$\r$\n$\r$\nOn-demand scanning still works, but real-time protection will fall back to the much slower clamscan path. Check with: sc query clamd" /SD IDOK
  ${Else}
    DetailPrint "Waiting for clamd to answer..."
    nsExec::ExecToLog '"$INSTDIR\avsetup.exe" verify'
    Pop $0
  ${EndIf}
SectionEnd

Section "Real-time protection" SEC_MONITOR
  DetailPrint "Starting AVSuite at logon for every user..."
  ; Machine-wide, so each user who logs on gets the tray icon and protection
  ; for their own folders, not only the account that ran setup.
  WriteRegStr HKLM "${RUN_KEY}" "AVSuite" '"$INSTDIR\avsuite.exe" --background'
SectionEnd

Section "Explorer context menu" SEC_CONTEXT
  ; Hands the path to the running AVSuite (or starts it) and shows the scan
  ; in the dashboard.
  WriteRegStr HKCR "*\shell\AVSuiteScan" "" "Scan with AVSuite"
  WriteRegStr HKCR "*\shell\AVSuiteScan" "Icon" "$INSTDIR\avsuite.exe,0"
  WriteRegStr HKCR "*\shell\AVSuiteScan\command" "" '"$INSTDIR\avsuite.exe" --scan "%1"'

  WriteRegStr HKCR "Directory\shell\AVSuiteScan" "" "Scan with AVSuite"
  WriteRegStr HKCR "Directory\shell\AVSuiteScan" "Icon" "$INSTDIR\avsuite.exe,0"
  WriteRegStr HKCR "Directory\shell\AVSuiteScan\command" "" '"$INSTDIR\avsuite.exe" --scan "%1"'

  WriteRegStr HKCR "Drive\shell\AVSuiteScan" "" "Scan with AVSuite"
  WriteRegStr HKCR "Drive\shell\AVSuiteScan" "Icon" "$INSTDIR\avsuite.exe,0"
  WriteRegStr HKCR "Drive\shell\AVSuiteScan\command" "" '"$INSTDIR\avsuite.exe" --scan "%1"'
SectionEnd

Section "Weekly scheduled scan" SEC_SCHEDULED
  DetailPrint "Registering the weekly scan task..."
  ; As SYSTEM, over every profile: it runs in session 0, so no console window
  ; pops up on anyone's desktop, and it covers all users, not only the one
  ; who ran setup. /F replaces the per-user task earlier versions created.
  nsExec::ExecToLog 'schtasks /Create /F /TN "AVSuite Weekly Scan" /SC WEEKLY /D SUN /ST 20:00 /RU SYSTEM /RL HIGHEST /TR "\"$INSTDIR\avscan.exe\" scan --source scheduled %SystemDrive%\Users"'
  Pop $0
SectionEnd

Section -StartMenu
  ; 0.1.x started a console monitor from the installing user's Run key and
  ; shipped console shortcuts; the desktop app replaces both.
  DeleteRegValue HKCU "${RUN_KEY}" "AVSuiteMonitor"
  Delete "$SMPROGRAMS\AVSuite\AVSuite Scan.lnk"
  Delete "$SMPROGRAMS\AVSuite\Quarantine.lnk"
  Delete "$SMPROGRAMS\AVSuite\Update signatures.lnk"

  CreateDirectory "$SMPROGRAMS\AVSuite"
  CreateShortCut "$SMPROGRAMS\AVSuite\AVSuite.lnk" "$INSTDIR\avsuite.exe" "" "$INSTDIR\avsuite.exe" 0
  CreateShortCut "$SMPROGRAMS\AVSuite\Uninstall AVSuite.lnk" "$INSTDIR\uninstall.exe"

  WriteUninstaller "$INSTDIR\uninstall.exe"

  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName"     "${APPNAME}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion"  "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher"       "${PUBLISHER}"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon"     '"$INSTDIR\avsuite.exe",0'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKLM "${UNINST_KEY}" "EstimatedSize" "$0"
SectionEnd

Section "Automatic updates" SEC_UPDATES
  ; Last section, so the new service starts only once every file is in place:
  ; after an automatic update it is what brings the app back up.
  DetailPrint "Starting the AVSuite Update service..."
  nsExec::ExecToLog '"$INSTDIR\avupdate.exe" install'
  Pop $0
SectionEnd

Section -Readme
  FileOpen $9 "$INSTDIR\README.txt" w
  FileWrite $9 "AVSuite ${VERSION}$\r$\n"
  FileWrite $9 "=================$\r$\n$\r$\n"
  FileWrite $9 "AVSuite runs alongside Windows Defender. It does not replace it and$\r$\n"
  FileWrite $9 "does not turn it off. Defender keeps doing real-time protection;$\r$\n"
  FileWrite $9 "AVSuite adds a second opinion, on-demand scanning and its own$\r$\n"
  FileWrite $9 "real-time watcher over your user folders.$\r$\n$\r$\n"
  FileWrite $9 "Open AVSuite from the Start menu or the shield icon in the$\r$\n"
  FileWrite $9 "notification area. From there you can scan, review and restore$\r$\n"
  FileWrite $9 "quarantined files, pause protection and change settings. Right-click$\r$\n"
  FileWrite $9 "any file or folder and choose 'Scan with AVSuite' to check it.$\r$\n$\r$\n"
  FileWrite $9 "Command line (avscan.exe, for scripts):$\r$\n$\r$\n"
  FileWrite $9 "  avscan status                 show which engines are live$\r$\n"
  FileWrite $9 "  avscan scan C:\Users          scan a tree$\r$\n"
  FileWrite $9 "  avscan scan --quarantine X    scan and quarantine detections$\r$\n"
  FileWrite $9 "  avscan quarantine list        list quarantined files$\r$\n"
  FileWrite $9 "  avscan quarantine restore ID  put a file back, byte for byte$\r$\n"
  FileWrite $9 "  avscan update-db              refresh signatures now$\r$\n$\r$\n"
  FileWrite $9 "Nothing is ever deleted automatically. A quarantined file is$\r$\n"
  FileWrite $9 "encrypted into $APPDATA\AVSuite\quarantine and can always$\r$\n"
  FileWrite $9 "be restored.$\r$\n$\r$\n"
  FileWrite $9 "If a detection looks wrong, restore the file and please report it:$\r$\n"
  FileWrite $9 "false positives are treated as bugs.$\r$\n"
  FileClose $9
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_ENGINE}     $(DESC_Engine)
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_SIGNATURES} $(DESC_Signatures)
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_MONITOR}    $(DESC_Monitor)
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_CONTEXT}    $(DESC_Context)
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_SCHEDULED}  $(DESC_Scheduled)
  !insertmacro MUI_DESCRIPTION_TEXT ${SEC_UPDATES}    $(DESC_Updates)
!insertmacro MUI_FUNCTION_DESCRIPTION_END

; ------------------------------------------------------------- uninstall ----
Function un.onInit
  SetRegView 64
  SetShellVarContext all
FunctionEnd

Section "Uninstall"
  ; Stop the app first so it cannot quarantine a file mid-uninstall.
  Call un.CloseRunning

  DeleteRegValue HKLM "${RUN_KEY}" "AVSuite"
  DeleteRegValue HKCU "${RUN_KEY}" "AVSuiteMonitor"

  DetailPrint "Removing the update service..."
  nsExec::ExecToLog '"$INSTDIR\avupdate.exe" uninstall'
  Pop $0

  DetailPrint "Removing the ClamAV services..."
  nsExec::ExecToLog '"$INSTDIR\avsetup.exe" uninstall-service'
  Pop $0

  nsExec::ExecToLog 'schtasks /Delete /F /TN "AVSuite Weekly Scan"'
  Pop $0

  DeleteRegKey HKCR "*\shell\AVSuiteScan"
  DeleteRegKey HKCR "Directory\shell\AVSuiteScan"
  DeleteRegKey HKCR "Drive\shell\AVSuiteScan"

  RMDir /r "$SMPROGRAMS\AVSuite"
  RMDir /r "$INSTDIR"

  DeleteRegKey HKLM "${UNINST_KEY}"
  DeleteRegKey HKLM "Software\AVSuite"

  ; The quarantine and signature database are deliberately left behind. A
  ; quarantine holds the only copy of files the user may still want, and
  ; deleting it silently during an uninstall would be indefensible.
  ; A silent uninstall (/S) keeps them: the safe answer needs no one present.
  MessageBox MB_YESNO|MB_ICONQUESTION \
    "Keep the signature database and quarantine?$\r$\n$\r$\nYes: keep them (recommended - the quarantine may hold files you want back)$\r$\nNo: delete $APPDATA\AVSuite and everything in it" \
    /SD IDYES IDYES keep_data
  RMDir /r "$APPDATA\AVSuite"
  Goto done
keep_data:
  DetailPrint "Kept $APPDATA\AVSuite"
done:
SectionEnd
