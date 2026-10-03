/*
   AVSuite starter rule set.

   Design rule: a rule that fires on legitimate software is worse than no rule
   at all, because it trains the user to ignore alerts. Every rule below is
   therefore scoped by file type where the behaviour it describes is a
   property of a binary, and text rules require several independent
   indicators rather than one suggestive string.

   The scoping idioms used throughout:

     uint16(0) == 0x5A4D              PE executable ("MZ")
     uint32(0) == 0xE011CFD0          OLE2 compound file (.doc/.xls/.ppt)
     uint32(0) == 0x04034B50          ZIP container (.docx/.xlsx/.pptx)

   Without these gates a rule mentioning, say, "schtasks /create" matches the
   product documentation of every antivirus vendor on earth, which is how the
   first draft of this file behaved.
*/

rule EICAR_Test_File
{
    meta:
        description = "Standard EICAR antivirus test file"
        severity = "high"
        author = "AVSuite"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

/* ---------------------------------------------------------------------------
   Binary behaviour: these describe what a PE does, so they are PE-gated.
   --------------------------------------------------------------------------- */

rule Process_Injection_String_Set
{
    meta:
        description = "Combination of APIs typical of process injection"
        severity = "high"
        author = "AVSuite"
    strings:
        $a = "VirtualAllocEx"
        $b = "WriteProcessMemory"
        $c = "CreateRemoteThread"
        $d = "NtUnmapViewOfSection"
        $e = "SetThreadContext"
        $f = "VirtualProtectEx"
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule Suspended_Process_Hollowing
{
    meta:
        description = "Creates a suspended process and unmaps its image"
        severity = "high"
        author = "AVSuite"
    strings:
        $cp1 = "CreateProcessA"
        $cp2 = "CreateProcessW"
        $susp = "CREATE_SUSPENDED"
        $unmap = "NtUnmapViewOfSection"
        $resume = "ResumeThread"
    condition:
        uint16(0) == 0x5A4D and ($cp1 or $cp2) and $susp and ($unmap or $resume)
}

rule Credential_Dumping_Tooling
{
    meta:
        description = "Strings associated with credential dumping tools"
        severity = "high"
        author = "AVSuite"
    strings:
        $a = "sekurlsa" nocase
        $b = "lsadump" nocase
        $c = "kerberos::golden" nocase
        $d = "gentilkiwi" nocase
        $e = "vault::cred" nocase
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Cryptominer_Binary
{
    meta:
        description = "Mining protocol strings inside an executable"
        severity = "high"
        author = "AVSuite"
    strings:
        $a = "stratum+tcp://" nocase
        $b = "stratum+ssl://" nocase
        $c = "xmrig" nocase
        $d = "cryptonight" nocase
        $e = "--donate-level" nocase
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Ransomware_ShadowCopy_Deletion
{
    meta:
        description = "Deletes backups or disables recovery from a binary"
        severity = "high"
        author = "AVSuite"
    strings:
        $a = "vssadmin delete shadows" nocase
        $b = "wbadmin delete catalog" nocase
        $c = "recoveryenabled no" nocase
        $d = "vssadmin.exe Delete Shadows" nocase
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Run_Key_Persistence_Suspicious
{
    meta:
        description = "Writes a Run key pointing at a temporary or interpreter payload"
        severity = "high"
        author = "AVSuite"
    strings:
        $run1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase
        $run2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" nocase
        $api = "RegSetValueEx" nocase
        // Writing a Run key is what every legitimate installer does, so it is
        // only interesting when the payload sits somewhere a signed installer
        // would not put it, or is an interpreter one-liner.
        $tmp1 = /\\AppData\\Local\\Temp\\/i
        $tmp2 = /\\Temp\\/i
        $tmp3 = /\\ProgramData\\[A-Za-z0-9]{8,}\\/i
        $interp = /powershell|mshta|rundll32|regsvr32|wscript|cscript/i
    condition:
        uint16(0) == 0x5A4D and ($run1 or $run2) and $api and
        ($tmp1 or $tmp2 or $tmp3 or $interp)
}

rule Scheduled_Task_Persistence_Suspicious
{
    meta:
        description = "Registers a scheduled task that runs an interpreter or temp payload"
        severity = "high"
        author = "AVSuite"
    strings:
        $api1 = "RegisterTaskDefinition" nocase
        $api2 = "ITaskService" nocase
        $cli1 = "schtasks" nocase
        $cli2 = "/create" nocase
        $interp = /powershell|mshta|rundll32|regsvr32|wscript|cscript/i
        $tmp = /\\Temp\\|\\AppData\\Local\\Temp|FromBase64String/i
    condition:
        uint16(0) == 0x5A4D and
        (($api1 and $api2) or ($cli1 and $cli2)) and
        ($interp or $tmp)
}

/*
   A "Service_Installation" rule was tried here and removed. It fired on
   clamd.exe and freshclam.exe, which legitimately manage a Windows service.
   Installing a service is not malware-specific behaviour, so the rule cost
   more in false positives than it bought in detection. ClamAV's signatures
   cover the malware that abuses services.
*/

/* ---------------------------------------------------------------------------
   Office documents: macro auto-execution is a property of the container.
   --------------------------------------------------------------------------- */

rule Office_Macro_AutoExec
{
    meta:
        description = "Office document with an auto-executing macro entry point"
        severity = "high"
        author = "AVSuite"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $auto3 = "Workbook_Open" nocase
        $auto4 = "AutoExec" nocase
        $exec1 = "WScript.Shell" nocase
        $exec2 = "Shell.Application" nocase
        $exec3 = "CreateObject" nocase
        $exec4 = "powershell" nocase
        $exec5 = "ShellExecute" nocase
    condition:
        (uint32(0) == 0xE011CFD0 or uint32(0) == 0x04034B50) and
        ($auto1 or $auto2 or $auto3 or $auto4) and
        ($exec1 or $exec2 or $exec3 or $exec4 or $exec5)
}

/* ---------------------------------------------------------------------------
   Scripts and text: no magic number to gate on, so these require several
   independent indicators. A single suggestive string is never enough.
   --------------------------------------------------------------------------- */

rule PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell invoked with a base64-encoded command block"
        severity = "high"
        author = "AVSuite"
    strings:
        $ps = "powershell" nocase
        // -enc / -encodedcommand followed by a long base64 blob. The blob
        // length is what separates real usage from prose about it.
        $enc = /-(enc|encodedcommand)[\s:]+[A-Za-z0-9+\/]{60,}={0,2}/ nocase
        $bypass = "-ExecutionPolicy Bypass" nocase
        $hidden = "-WindowStyle Hidden" nocase
        $nop = "-NoProfile" nocase
    condition:
        $ps and $enc and ($bypass or $hidden or $nop)
}

rule PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell downloads and executes remote code"
        severity = "high"
        author = "AVSuite"
    strings:
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $dl3 = "Invoke-WebRequest" nocase
        $dl4 = "Start-BitsTransfer" nocase
        $exec1 = "Invoke-Expression" nocase
        $exec2 = "IEX(" nocase
        $exec3 = "FromBase64String" nocase
        $exec4 = "iex " nocase
    condition:
        ($dl1 or $dl2 or $dl3 or $dl4) and
        ($exec1 or $exec2 or $exec3 or $exec4)
}

rule Script_Download_And_Execute
{
    meta:
        description = "Script fetches a remote payload and runs it"
        severity = "high"
        author = "AVSuite"
    strings:
        $get1 = "bitsadmin" nocase
        $get2 = "certutil" nocase
        $get3 = "curl " nocase
        $get4 = "wget " nocase
        $exec1 = "start " nocase
        $exec2 = "cmd /c" nocase
        $url = /https?:\/\/[A-Za-z0-9.-]{4,}\/[A-Za-z0-9._\/-]{2,}/
        $tmp = /%TEMP%|%APPDATA%|%PUBLIC%|C:\\Users\\Public/i
    condition:
        ($get1 or $get2 or $get3 or $get4) and ($exec1 or $exec2) and $url and $tmp
}

rule Ransomware_Note_Text
{
    meta:
        description = "Text characteristic of a ransomware demand note"
        severity = "high"
        author = "AVSuite"
    strings:
        $a = "your files have been encrypted" nocase
        $b = "your files are encrypted" nocase
        $c = "to decrypt your files" nocase
        $d = "decryption key" nocase
        $e = "send bitcoin" nocase
        $f = "recover your files" nocase
        $g = "unique id for your computer" nocase
    condition:
        3 of them
}

/* ---------------------------------------------------------------------------
   Encoded payloads: high signal, no gating needed.
   --------------------------------------------------------------------------- */

rule Base64_Encoded_PE
{
    meta:
        description = "A base64 blob that decodes to an MZ header"
        severity = "high"
        author = "AVSuite"
    strings:
        // "MZ" rendered at a 4-byte base64 boundary.
        $b64a = "TVqQAAMAAAAEAAAA"
        $b64b = "TVpQAAIAAAAEAA8A"
        $b64c = "TVoAAAAAAAAAAAAA"
    condition:
        any of them
}
