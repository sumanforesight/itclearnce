<#
.SYNOPSIS
   IT & Data Clearance Verification Script for Windows 10
.DESCRIPTION
   Collects audit information from a departing employee's laptop:
   - USB device history
   - Installed applications
   - BitLocker encryption status
   - Recent logon events
   Outputs to a report file for IT clearance checklist.
#>

# Set output report path
$ReportPath = "C:\Temp\IT_Clearance_Audit_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"

# Create folder if missing
If (!(Test-Path "C:\Temp")) { 
    New-Item -Path "C:\Temp" -ItemType Directory 
}

"===============================" | Out-File $ReportPath
"IT & Data Clearance Audit Report" | Out-File $ReportPath -Append
"Generated: $(Get-Date)" | Out-File $ReportPath -Append
"===============================" | Out-File $ReportPath -Append
"" | Out-File $ReportPath -Append

# --- USB Device History ---
"[USB] USB Device History" | Out-File $ReportPath -Append
try {
    Get-PnpDevice -Class USB | Select-Object FriendlyName, Status, InstanceId | Out-File $ReportPath -Append
} catch {
    "Error retrieving USB devices: $($_.Exception.Message)" | Out-File $ReportPath -Append
}
"" | Out-File $ReportPath -Append

# --- Installed Applications ---
"[APPS] Installed Applications" | Out-File $ReportPath -Append
try {
    Get-ItemProperty HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* |
        Where-Object { $_.DisplayName -ne $null } |
        Select-Object DisplayName, DisplayVersion, Publisher |
        Sort-Object DisplayName |
        Format-Table -AutoSize | Out-String | Out-File $ReportPath -Append
} catch {
    "Error retrieving installed applications: $($_.Exception.Message)" | Out-File $ReportPath -Append
}
"" | Out-File $ReportPath -Append

# --- BitLocker Status ---
"[SECURITY] BitLocker Status" | Out-File $ReportPath -Append
try {
    manage-bde -status | Out-File $ReportPath -Append
} catch {
    "Error retrieving BitLocker status: $($_.Exception.Message)" | Out-File $ReportPath -Append
}
"" | Out-File $ReportPath -Append

# --- Recent Login Events ---
"[EVENTS] User Login/Logoff Events (last 7 days)" | Out-File $ReportPath -Append
try {
    $StartDate = (Get-Date).AddDays(-7)
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624; StartTime=$StartDate} -MaxEvents 50 -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Id, @{Name='User';Expression={($_.Message -split "`n" | Where-Object {$_ -match "Account Name:"} | Select-Object -First 1) -replace ".*Account Name:\s*", ""}} |
        Format-Table -AutoSize | Out-String | Out-File $ReportPath -Append
} catch {
    "Error retrieving login events: $($_.Exception.Message)" | Out-File $ReportPath -Append
}
"" | Out-File $ReportPath -Append

# --- Large File Operations ---
"[FILES] Large File Operations (last 30 days)" | Out-File $ReportPath -Append
try {
    $StartDate = (Get-Date).AddDays(-30)
    $LargeSizeThresholdMB = 100  # Files larger than 100MB
    
    # Check common locations for recently modified large files
    $SearchPaths = @(
        "$env:USERPROFILE\Downloads",
        "$env:USERPROFILE\Desktop", 
        "$env:USERPROFILE\Documents",
        "C:\Temp",
        "D:\"  # Common external drive location
    )
    
    "[INFO] Searching for files larger than $LargeSizeThresholdMB MB modified in the last 30 days..." | Out-File $ReportPath -Append
    "" | Out-File $ReportPath -Append
    
    foreach ($Path in $SearchPaths) {
        if (Test-Path $Path) {
            "[LOCATION] $Path" | Out-File $ReportPath -Append
            Get-ChildItem -Path $Path -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { 
                    $_.LastWriteTime -gt $StartDate -and 
                    $_.Length -gt ($LargeSizeThresholdMB * 1MB) 
                } |
                Select-Object Name, 
                    @{Name='SizeMB';Expression={[math]::Round($_.Length/1MB, 2)}},
                    LastWriteTime,
                    @{Name='Path';Expression={$_.DirectoryName}} |
                Sort-Object LastWriteTime -Descending |
                Format-Table -AutoSize | Out-String | Out-File $ReportPath -Append
        } else {
            "[SKIP] Path not found: $Path" | Out-File $ReportPath -Append
        }
    }
    
    # Also check for file system events if available
    "[INFO] Checking Windows Event Log for file system activities (last 30 days)..." | Out-File $ReportPath -Append
    try {
        # Event ID 4656: A handle to an object was requested (file access)
        # Event ID 4658: The handle to an object was closed (file close)
        Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4656,4658; StartTime=$StartDate} -MaxEvents 50 -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match "\.(zip|rar|7z|tar|gz|pdf|docx|xlsx|pptx|mp4|avi|mkv|iso)" } |
            Select-Object TimeCreated, Id, 
                @{Name='FileName';Expression={
                    if ($_.Message -match "Object Name:\s*([^\r\n]+)") { $matches[1].Trim() }
                }} |
            Where-Object { $_.FileName -ne $null } |
            Sort-Object TimeCreated -Descending |
            Format-Table -AutoSize | Out-String | Out-File $ReportPath -Append
    } catch {
        "[WARNING] Could not retrieve file system events: $($_.Exception.Message)" | Out-File $ReportPath -Append
    }
    
} catch {
    "Error checking large file operations: $($_.Exception.Message)" | Out-File $ReportPath -Append
}
"" | Out-File $ReportPath -Append

# --- Network Adapter Information ---
"[NETWORK] Network Adapters" | Out-File $ReportPath -Append
try {
    Get-NetAdapter | Select-Object Name, InterfaceDescription, Status, LinkSpeed | 
        Format-Table -AutoSize | Out-String | Out-File $ReportPath -Append
} catch {
    "Error retrieving network adapter information: $($_.Exception.Message)" | Out-File $ReportPath -Append
}
"" | Out-File $ReportPath -Append

# --- System Information ---
"[SYSTEM] Computer Information" | Out-File $ReportPath -Append
try {
    Get-ComputerInfo | Select-Object WindowsProductName, WindowsVersion, TotalPhysicalMemory, CsProcessors |
        Format-List | Out-String | Out-File $ReportPath -Append
} catch {
    "Error retrieving system information: $($_.Exception.Message)" | Out-File $ReportPath -Append
}
"" | Out-File $ReportPath -Append

# --- PowerShell Command History ---
"[HISTORY] Recent PowerShell Commands (potential file operations)" | Out-File $ReportPath -Append
try {
    $PSHistoryPath = "$env:USERPROFILE\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    if (Test-Path $PSHistoryPath) {
        "[INFO] Checking PowerShell command history for file operations..." | Out-File $ReportPath -Append
        Get-Content $PSHistoryPath -Tail 100 -ErrorAction SilentlyContinue |
            Where-Object { 
                $_ -match "(copy|move|xcopy|robocopy|cp|mv)" -or
                $_ -match "(Copy-Item|Move-Item|Remove-Item)" -or
                $_ -match "\.zip|\.rar|\.7z|\.tar|\.gz" 
            } |
            Select-Object -Last 20 |
            ForEach-Object { "  $_" } |
            Out-File $ReportPath -Append
    } else {
        "[INFO] PowerShell history file not found." | Out-File $ReportPath -Append
    }
} catch {
    "Error retrieving PowerShell history: $($_.Exception.Message)" | Out-File $ReportPath -Append
}
"" | Out-File $ReportPath -Append

# --- External Storage Activity ---
"[STORAGE] External Storage & USB Activity" | Out-File $ReportPath -Append
try {
    # Method 1: Check Windows Event Logs for USB events
    "[INFO] USB Storage Devices from Event Logs (last 30 days):" | Out-File $ReportPath -Append
    $USBEvents = @()
    
    # Try multiple event sources and IDs
    $EventSources = @(
        @{LogName='System'; Ids=@(20001,20003,10000,10001)},
        @{LogName='Microsoft-Windows-Kernel-PnP/Configuration'; Ids=@(400,410)},
        @{LogName='Microsoft-Windows-DriverFrameworks-UserMode/Operational'; Ids=@(2003,2004)}
    )
    
    foreach ($Source in $EventSources) {
        try {
            $Events = Get-WinEvent -FilterHashtable @{
                LogName=$Source.LogName; 
                Id=$Source.Ids; 
                StartTime=(Get-Date).AddDays(-30)
            } -MaxEvents 20 -ErrorAction SilentlyContinue
            
            if ($Events) {
                $USBEvents += $Events | Select-Object TimeCreated, LogName, Id, 
                    @{Name='DeviceInfo';Expression={
                        $msg = $_.Message
                        if ($msg -match "USB") { "USB Device Activity" }
                        elseif ($msg -match "([A-Z]):\\") { "Drive: $($matches[1]):" }
                        else { "Storage Device" }
                    }}
            }
        } catch {
            # Continue to next source
        }
    }
    
    if ($USBEvents) {
        $USBEvents | Sort-Object TimeCreated -Descending | Format-Table -AutoSize | Out-String | Out-File $ReportPath -Append
    } else {
        "[WARNING] No USB events found in standard event logs" | Out-File $ReportPath -Append
    }
    
    # Method 2: Registry-based USB device history
    "[INFO] USB Device History from Registry:" | Out-File $ReportPath -Append
    try {
        $USBStorKeys = Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR" -ErrorAction SilentlyContinue
        if ($USBStorKeys) {
            foreach ($Key in $USBStorKeys) {
                $DeviceName = $Key.PSChildName
                $SubKeys = Get-ChildItem $Key.PSPath -ErrorAction SilentlyContinue
                foreach ($SubKey in $SubKeys) {
                    try {
                        $FriendlyName = (Get-ItemProperty $SubKey.PSPath -Name "FriendlyName" -ErrorAction SilentlyContinue).FriendlyName
                        $LastWrite = $SubKey.LastWriteTime
                        if ($FriendlyName -and $LastWrite -gt (Get-Date).AddDays(-30)) {
                            "  Device: $FriendlyName | Last Seen: $LastWrite" | Out-File $ReportPath -Append
                        }
                    } catch {
                        # Skip problematic entries
                    }
                }
            }
        } else {
            "[INFO] No USB storage devices found in registry" | Out-File $ReportPath -Append
        }
    } catch {
        "[WARNING] Could not access USB registry keys: $($_.Exception.Message)" | Out-File $ReportPath -Append
    }
    "" | Out-File $ReportPath -Append
    
    # Method 3: Current drives and storage
    "[INFO] All Current Drives:" | Out-File $ReportPath -Append
    Get-WmiObject -Class Win32_LogicalDisk | 
        Select-Object DeviceID, VolumeName, 
            @{Name='DriveType';Expression={
                switch ($_.DriveType) {
                    0 {"Unknown"}
                    1 {"No Root Directory"}
                    2 {"Removable Disk"}
                    3 {"Local Disk"}
                    4 {"Network Drive"}
                    5 {"Compact Disc"}
                    6 {"RAM Disk"}
                }
            }},
            @{Name='SizeGB';Expression={[math]::Round($_.Size/1GB, 2)}},
            @{Name='FreeSpaceGB';Expression={[math]::Round($_.FreeSpace/1GB, 2)}},
            @{Name='UsedSpaceGB';Expression={[math]::Round(($_.Size - $_.FreeSpace)/1GB, 2)}} |
        Format-Table -AutoSize | Out-String | Out-File $ReportPath -Append
    
    # Method 4: Physical disk information
    "[INFO] Physical Disk Information:" | Out-File $ReportPath -Append
    Get-WmiObject -Class Win32_DiskDrive |
        Where-Object { $_.InterfaceType -eq "USB" -or $_.MediaType -match "Removable" } |
        Select-Object Model, Size, InterfaceType, MediaType |
        Format-Table -AutoSize | Out-String | Out-File $ReportPath -Append
        
} catch {
    "Error retrieving external storage information: $($_.Exception.Message)" | Out-File $ReportPath -Append
}
"" | Out-File $ReportPath -Append

# --- Final Note ---
"[COMPLETE] Audit completed. Review this file:" | Out-File $ReportPath -Append
$ReportPath | Out-File $ReportPath -Append

Write-Host "[SUCCESS] Audit completed. Report saved to: $ReportPath" -ForegroundColor Green
Write-Host "Report location: $ReportPath" -ForegroundColor Yellow