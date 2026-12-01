/* Kiosk-MAV Default Media Security YARA Rules */

rule KioskMAV_EICAR_Test_Signature {
    meta:
        description = "Standard EICAR test string for self-testing YARA engine"
        severity = "test"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
    condition:
        $eicar
}

rule KioskMAV_Suspicious_PE_Embedded_In_Media {
    meta:
        description = "Detects Windows PE executable header at offset 0 (disguised media)"
        severity = "critical"
    strings:
        $mz = { 4D 5A }
        $pe = "This program cannot be run in DOS mode" ascii
    condition:
        $mz at 0 and $pe
}

rule KioskMAV_Suspicious_PowerShell_Payload {
    meta:
        description = "Detects obfuscated PowerShell download cradle inside text sidecars"
        severity = "high"
    strings:
        $ps1 = "powershell" nocase ascii
        $enc = "-EncodedCommand" nocase ascii
        $dl1 = "DownloadString" nocase ascii
        $dl2 = "Invoke-Expression" nocase ascii
    condition:
        $ps1 and ($enc or $dl1 or $dl2)
}
