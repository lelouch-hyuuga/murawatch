<#
  Murawatch collector for Windows 10, 11 and Windows Server 2016 or newer.

  What it does: reads entries about security from the Windows event logs and sends them to your Murawatch server.
  What it does not do: it never changes or deletes anything in the logs, never opens your files, and accepts no
  orders from the server. It only adds its own folder (C:\Program Files\Murawatch) and one scheduled task.

  See what would be sent, without installing or sending anything:
    powershell -ExecutionPolicy RemoteSigned -File windows.ps1 -Preview

  Install (as administrator). The Machines page shows this line with your own address and code:
    powershell -ExecutionPolicy RemoteSigned -File windows.ps1 -Server https://... -Code ...

  Also record started programs, failed sign-ins and new accounts, which Windows does not do by itself everywhere:
    add -RecordMore

  Remove it again (as administrator):
    powershell -ExecutionPolicy RemoteSigned -File "C:\Program Files\Murawatch\collector.ps1" -Uninstall
#>
[CmdletBinding()]
param(
  [string]$Server,
  [string]$Code,
  [switch]$RecordMore,
  [switch]$Preview,
  [switch]$Uninstall,
  [switch]$Run,
  [switch]$Once,
  [string]$Folder = "$env:ProgramFiles\Murawatch"
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$Version = '1.0'
$TaskName = 'Murawatch Collector'
$KeyFile = Join-Path $Folder 'key.dat'
$SettingsFile = Join-Path $Folder 'settings.json'
$StateFile = Join-Path $Folder 'state.json'
$LogFile = Join-Path $Folder 'collector.log'
$Utf8 = New-Object System.Text.UTF8Encoding($false)
$MaxEvents = 1000   # read from each log in one go
$MaxChars = 2000000 # and at most this much text
Add-Type -AssemblyName System.Security

# ---- which entries are read ----
# Each log has one or more filters in the language of the Windows event log. {0} is where "newer than" goes.
$Logs = @(
  @{ Name = 'Security'; Must = $true; Filters = @(
      '*[System[(EventID=1102 or EventID=4625 or EventID=4697 or EventID=4698 or EventID=4702 or EventID=4719 or EventID=4720 or EventID=4722 or EventID=4724 or EventID=4726 or EventID=4728 or EventID=4732 or EventID=4740 or EventID=4756){0}]]',
      '*[System[EventID=4624{0}] and EventData[Data[@Name="LogonType"]="2" or Data[@Name="LogonType"]="3" or Data[@Name="LogonType"]="7" or Data[@Name="LogonType"]="8" or Data[@Name="LogonType"]="9" or Data[@Name="LogonType"]="10" or Data[@Name="LogonType"]="11"]]',
      '*[System[EventID=4688{0}]]',
      '*[System[EventID=4662{0}] and EventData[Data[@Name="AccessMask"]="0x100"]]',
      '*[System[EventID=4769{0}] and EventData[Data[@Name="TicketEncryptionType"]="0x17" or Data[@Name="TicketEncryptionType"]="0x18"]]',
      '*[System[EventID=4771{0}] and EventData[Data[@Name="Status"]="0x18"]]'
    ) },
  @{ Name = 'System'; Must = $true; Filters = @('*[System[(EventID=104 or EventID=7045){0}]]') },
  @{ Name = 'Microsoft-Windows-PowerShell/Operational'; Must = $false; Filters = @('*[System[EventID=4104 and Level=3{0}]]') },
  @{ Name = 'Microsoft-Windows-Windows Defender/Operational'; Must = $false; Filters = @('*[System[(EventID=1006 or EventID=1008 or EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119 or EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012){0}]]') },
  @{ Name = 'Microsoft-Windows-Sysmon/Operational'; Must = $false; Filters = @('*[System[(EventID=1 or EventID=10 or EventID=13){0}]]') }
)

# A computer starts thousands of programs a day. Sent are only those that attackers also use, and those from places where programs do not belong.
$Watched = '^(?:powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|msbuild|installutil|wmic|net|net1|nltest|whoami|systeminfo|quser|qwinsta|query|tasklist|arp|route|netstat|ipconfig|nslookup|dsquery|setspn|schtasks|sc|reg|vssadmin|wbadmin|bcdedit|diskshadow|wevtutil|auditpol|netsh|ntdsutil|procdump(?:64)?|psexe[c](?:64)?|psexesvc|curl|ssh|plink|rclone|7z|winrar|rar|esentutl|takeown|icacls|cipher|fsutil|winrs|mstsc|cmdkey|vaultcmd|python|wsl|bash)\.exe$'
$OddPlace = '\\(?:Windows\\Temp|Users\\Public|PerfLogs|\$Recycle\.Bin|AppData\\Local\\Temp|AppData\\Roaming|Downloads|ProgramData)\\[^\\]+(?:\\[^\\]+)?$'
$ServiceName = '^(?:SYSTEM|LOCAL SERVICE|NETWORK SERVICE|ANONYMOUS LOGON|DWM-\d+|UMFD-\d+|.*\$)$'

function Test-Worth([int]$Id, $Data) {
  switch ($Id) {
    4624 {
      if ($Data['TargetUserName'] -match $ServiceName) { return $false }
      return -not ($Data['LogonType'] -eq '3' -and $Data['IpAddress'] -match '^(?:|-|::1|127\..*)$')
    }
    { $_ -in 1, 4688 } {
      $image = if ($Id -eq 1) { [string]$Data['Image'] } else { [string]$Data['NewProcessName'] }
      return ($image.Split('\')[-1] -match $Watched) -or ($image -match $OddPlace)
    }
    5007 { return $Data['New Value'] -match '\\Exclusions\\' }
    10 { return $Data['TargetImage'] -match '\\lsass\.exe$' }
    13 { return $Data['TargetObject'] -match '\\CurrentVersion\\(?:Run|RunOnce|RunServices|Policies\\Explorer\\Run)\\|\\Winlogon\\(?:Shell|Userinit)$' }
    default { return $true }
  }
}

# ---- reading ----
function ConvertTo-Entry($Item) {
  # Signs that are not allowed in XML would make an entry unreadable, and an attacker could put one into a name on purpose.
  $text = $Item.ToXml() -replace '[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFE\uFFFF]', '?' -replace '&#x(?:[0-8bceBCE]|1[0-9a-fA-F]);', '?'
  $xml = New-Object System.Xml.XmlDocument
  $xml.XmlResolver = $null
  $xml.LoadXml($text)
  $data = @{}
  $n = 0
  foreach ($part in 'EventData', 'UserData') {
    $top = $xml.DocumentElement[$part]
    if (-not $top) { continue }
    foreach ($node in $top.SelectNodes('.//*[not(*)]')) {
      $name = $node.LocalName
      if ($name -eq 'Data') { $name = $node.GetAttribute('Name'); if (-not $name) { $n += 1; $name = "param$n" } }
      $value = $node.InnerText
      $data[$name] = if ($value.Length -gt 8000) { $value.Substring(0, 8000) } else { $value }
    }
  }
  # For a new member of a local group, Windows writes only a number. The name behind it can be looked up only here.
  if ($data['MemberSid'] -and (-not $data['MemberName'] -or $data['MemberName'] -eq '-')) {
    try { $data['MemberName'] = (New-Object Security.Principal.SecurityIdentifier($data['MemberSid'])).Translate([Security.Principal.NTAccount]).Value } catch { }
  }
  $time = if ($Item.TimeCreated) { $Item.TimeCreated.ToUniversalTime() } else { [DateTime]::UtcNow }
  @{ channel = $Item.LogName; id = [int]$Item.Id; record = [long]$Item.RecordId; time = $time.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); host = $Item.MachineName; level = [int]$Item.Level; data = $data }
}

function Get-Query($Log, [string]$Newer) {
  $path = [Security.SecurityElement]::Escape($Log.Name)
  $selects = foreach ($filter in $Log.Filters) { "<Select Path=`"$path`">$([Security.SecurityElement]::Escape($filter.Replace('{0}', $Newer)))</Select>" }
  $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Log.Name, [System.Diagnostics.Eventing.Reader.PathType]::LogName, "<QueryList><Query Id=`"0`" Path=`"$path`">$($selects -join '')</Query></QueryList>")
  $query
}

<#  Reads what is new in one log. $Mark holds the number of the last entry that was looked at, and while the collector
    runs also Windows' own bookmark, with which it need not look through the whole log again.  #>
function Read-Log($Log, $Mark) {
  $out = @{ Entries = New-Object System.Collections.ArrayList; Mark = $Mark; Full = $false; Problem = '' }
  $kind = [System.Diagnostics.Eventing.Reader.PathType]::LogName
  $reader = $null
  try {
    # The end of the log right now. Once everything up to here was looked at, reading goes on from here.
    $all = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery($Log.Name, $kind)
    $all.ReverseDirection = $true
    $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($all)
    $newest = $reader.ReadEvent()
    $reader.Dispose(); $reader = $null
    if (-not $newest) { return $out }
    $end = @{ Record = [long]$newest.RecordId; Bookmark = $newest.Bookmark }
    $newest.Dispose()

    # A number beyond the end means that the log was started again, so everything in it is new.
    $again = $Mark.Record -gt $end.Record
    if ($Mark.Bookmark -and -not $again) {
      $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader((Get-Query $Log ''), $Mark.Bookmark)
    } else {
      $newer = if ($Mark.Record -lt 0) { ' and TimeCreated[timediff(@SystemTime) <= 86400000]' } elseif ($again) { '' } else { " and EventRecordID > $($Mark.Record)" }
      $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader((Get-Query $Log $newer))
    }
    $count = 0; $size = 0; $last = $null
    while ($count -lt $MaxEvents -and $size -lt $MaxChars) {
      $found = $reader.ReadEvent()
      if (-not $found) { break }
      $count += 1
      $last = @{ Record = [long]$found.RecordId; Bookmark = $found.Bookmark }
      try {
        $entry = ConvertTo-Entry $found
        if (Test-Worth $entry.id $entry.data) {
          $line = ConvertTo-Json $entry -Compress -Depth 3
          $size += $line.Length
          [void]$out.Entries.Add($line)
        }
      } catch { $out.Problem = "Entry $($found.RecordId) in $($Log.Name) could not be read." } finally { $found.Dispose() }
    }
    $out.Full = $count -ge $MaxEvents -or $size -ge $MaxChars
    $out.Mark = if ($out.Full -or ($last -and $last.Record -gt $end.Record)) { $last } else { $end }
  } catch {
    $e = $_.Exception.GetBaseException()
    $out.Entries.Clear()
    if ($e -isnot [System.Diagnostics.Eventing.Reader.EventLogNotFoundException]) {   # Sysmon, for example, is not on every machine
      if ($Log.Must) { $out.Problem = "The $($Log.Name) log could not be read: $($e.Message)" }
      $out.Mark = @{ Record = $Mark.Record; Bookmark = $null }                         # next time by number
    }
  } finally { if ($reader) { $reader.Dispose() } }
  $out
}

# ---- sending ----
function Connect-Safely([string]$Address) {
  $uri = [Uri]$Address
  if ($uri.Scheme -ne 'https' -and -not $uri.IsLoopback) { throw 'The server address must start with https://' }
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

function Send-Web([string]$Path, [byte[]]$Body, [string]$Type, [string]$Key) {
  $request = [Net.WebRequest]::Create($script:Address + $Path)
  $request.Method = 'POST'; $request.ContentType = $Type; $request.Timeout = 60000; $request.AllowAutoRedirect = $false; $request.UserAgent = "Murawatch-Collector/$Version"
  if ($Key) { $request.Headers['Authorization'] = "Bearer $Key" }
  $request.ContentLength = $Body.Length
  try {
    $stream = $request.GetRequestStream(); $stream.Write($Body, 0, $Body.Length); $stream.Dispose()
    $response = $request.GetResponse()
  } catch {
    $e = $_.Exception.GetBaseException()
    if ($e -isnot [Net.WebException] -or -not $e.Response) { return @{ Status = 0; Text = $e.Message } }
    $response = $e.Response
  }
  $reader = New-Object IO.StreamReader($response.GetResponseStream(), $Utf8)
  $out = @{ Status = [int]$response.StatusCode; Text = $reader.ReadToEnd() }
  $reader.Dispose(); $response.Dispose()
  $out
}

function Compress-Text([string]$Text) {
  $memory = New-Object IO.MemoryStream
  $zip = New-Object IO.Compression.GZipStream($memory, [IO.Compression.CompressionMode]::Compress)
  $bytes = $Utf8.GetBytes($Text); $zip.Write($bytes, 0, $bytes.Length); $zip.Dispose()
  , $memory.ToArray()
}

function Write-Log([string]$Text) {
  if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 1MB) { Move-Item $LogFile "$LogFile.old" -Force }
  Add-Content -Path $LogFile -Value "$((Get-Date).ToString('s')) $Text" -Encoding UTF8
  if ($Once) { Write-Host $Text }
}

# ---- running ----
function Start-Collecting {
  $settings = Get-Content $SettingsFile -Raw | ConvertFrom-Json
  $script:Address = $settings.server
  Connect-Safely $script:Address
  $key = $Utf8.GetString([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($KeyFile), $null, 'LocalMachine'))
  $marks = @{}
  foreach ($log in $Logs) { $marks[$log.Name] = @{ Record = [long]-1; Bookmark = $null } }
  if (Test-Path $StateFile) {
    try { foreach ($p in (Get-Content $StateFile -Raw | ConvertFrom-Json).PSObject.Properties) { if ($marks.ContainsKey($p.Name)) { $marks[$p.Name].Record = [long]$p.Value } } }
    catch { Write-Log 'The list of what was already sent is damaged, so the last 24 hours are sent again.' }
  }
  try { (Get-Process -Id $PID).PriorityClass = 'BelowNormal' } catch { Write-Verbose 'Priority unchanged' }

  $wait = 60; $told = ''
  while ($true) {
    $lines = New-Object System.Collections.ArrayList; $next = @{}; $problems = @(); $more = $false
    foreach ($log in $Logs) {
      $r = Read-Log $log $marks[$log.Name]
      $next[$log.Name] = $r.Mark
      if ($r.Entries.Count) { $lines.AddRange($r.Entries) }
      if ($r.Problem) { $problems += $r.Problem }
      if ($r.Full) { $more = $true }
    }
    $problem = ($problems | Select-Object -First 2) -join ' '
    # Sent in parts, because the server takes at most 2 MB and 5000 entries at a time. A part that was already accepted is simply ignored the next time.
    $own = "{`"collector`":`"$Version`"," + (ConvertTo-Json @{ problem = $problem } -Compress).Substring(1)
    $status = 200; $reply = $null; $i = 0
    do {
      $part = New-Object System.Text.StringBuilder($own)
      for ($n = 0; $i -lt $lines.Count -and $n -lt 2000 -and $part.Length -lt 500000; $n += 1) { [void]$part.Append("`n").Append($lines[$i]); $i += 1 }
      $reply = Send-Web '/api/collector/events' (Compress-Text $part.ToString()) 'application/octet-stream' $key
      $status = $reply.Status
    } while ($status -eq 200 -and $i -lt $lines.Count)
    if ($status -eq 200) {
      $marks = $next
      $state = @{}
      foreach ($name in $marks.Keys) { if ($marks[$name].Record -ge 0) { $state[$name] = $marks[$name].Record } }
      [IO.File]::WriteAllText("$StateFile.new", (ConvertTo-Json $state), $Utf8)
      Move-Item "$StateFile.new" $StateFile -Force
      if ($lines.Count) { Write-Log "$($lines.Count) entries sent." }
      if ($problem -and $problem -ne $told) { Write-Log $problem }
      $told = $problem
      $wait = if ($more) { 1 } else { 60 }
    } else {
      Write-Log "Not sent. Answer $($status): $($reply.Text)"
      # 401: removed on the Machines page. 429: today's limit is reached. Everything else is tried again soon, then less and less often.
      $wait = if ($status -eq 401) { 3600 } elseif ($status -eq 429) { 900 } else { [Math]::Min(900, [Math]::Max(60, $wait) * 2) }
    }
    if ($Once -and -not ($status -eq 200 -and $more)) { return $status }
    Start-Sleep -Seconds $wait
  }
}

# ---- installing ----
function Test-Administrator { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

function Protect-Folder {
  # Only administrators and Windows itself may look inside, whatever the folder above allows.
  $acl = New-Object Security.AccessControl.DirectorySecurity
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
  }
  $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
  Set-Acl -Path $Folder -AclObject $acl
}

function Enable-Recording {
  # By number, because their names differ between languages of Windows. Failures matter only for sign-ins.
  $what = @{
    '9215' = 'sign-ins'; '9217' = 'locked accounts'; '9235' = 'changed accounts'; '9237' = 'changed groups'; '922B' = 'started programs'
    '9227' = 'scheduled tasks'; '9211' = 'new services'; '922F' = 'changed audit settings'
  }
  foreach ($id in $what.Keys) {
    $failure = if ($id -in '9215', '9217') { 'enable' } else { 'disable' }
    if ($failure -eq 'enable') { & auditpol.exe /set "/subcategory:{0CCE$id-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable | Out-Null }
    else { & auditpol.exe /set "/subcategory:{0CCE$id-69AE-11D9-BED3-505054503030}" /success:enable | Out-Null }
    if ($LASTEXITCODE) { Write-Warning "Windows did not accept recording of $($what[$id]). A group policy may decide this." } else { Write-Host "  now recorded: $($what[$id])" }
  }
  $path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
  if (-not (Test-Path $path)) { New-Item $path -Force | Out-Null }
  Set-ItemProperty $path -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
  Write-Host '  now recorded: the full command of started programs'
}

function Install-Collector {
  if (-not (Test-Administrator)) { throw 'Open PowerShell with "Run as administrator" and try again.' }
  $script:Address = $Server.TrimEnd('/')
  Connect-Safely $script:Address
  if (Test-Path $KeyFile) { throw "It is already installed in $Folder. To start over, run it with -Uninstall first." }
  $os = Get-CimInstance Win32_OperatingSystem
  $ask = ConvertTo-Json @{ code = $Code; name = $env:COMPUTERNAME; system = 'windows'; version = $Version; server = ($os.ProductType -ne 1) } -Compress
  # The folder comes first, so that a machine is never registered without a safe place for its key.
  New-Item -ItemType Directory -Path $Folder -Force | Out-Null
  Protect-Folder
  $reply = Send-Web '/api/collector/enroll' $Utf8.GetBytes($ask) 'application/json' ''
  if ($reply.Status -ne 200) {
    Remove-Item $Folder -Recurse -Force
    $why = try { (ConvertFrom-Json $reply.Text).error } catch { $reply.Text }
    throw "The server did not accept this machine: $why"
  }
  $me = ConvertFrom-Json $reply.Text
  [IO.File]::WriteAllBytes($KeyFile, [Security.Cryptography.ProtectedData]::Protect($Utf8.GetBytes($me.key), $null, 'LocalMachine'))
  [IO.File]::WriteAllText($SettingsFile, (ConvertTo-Json @{ server = $script:Address; name = $me.name }), $Utf8)
  $script = Join-Path $Folder 'collector.ps1'
  [IO.File]::WriteAllText($script, [IO.File]::ReadAllText($PSCommandPath), (New-Object Text.UTF8Encoding($true)))

  $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$script`" -Run"
  $start = New-ScheduledTaskTrigger -AtStartup
  $again = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
  $rules = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
  $who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $start, $again -Settings $rules -Principal $who -Description 'Sends entries about security from the Windows event logs to Murawatch.' -Force | Out-Null
  if ($RecordMore) { Enable-Recording }
  Start-ScheduledTask -TaskName $TaskName
  Write-Host "Done. $($me.name) now sends its security entries to $($me.company)."
}

function Uninstall-Collector {
  if (-not (Test-Administrator)) { throw 'Open PowerShell with "Run as administrator" and try again.' }
  if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $TaskName
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
  }
  if (Test-Path $KeyFile) {
    try {
      $script:Address = (Get-Content $SettingsFile -Raw | ConvertFrom-Json).server
      Connect-Safely $script:Address
      $key = $Utf8.GetString([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($KeyFile), $null, 'LocalMachine'))
      [void](Send-Web '/api/collector/leave' $Utf8.GetBytes('{}') 'application/json' $key)
    } catch { Write-Warning 'The server could not be told. Remove this machine on the Machines page.' }
  }
  if (Test-Path (Join-Path $Folder 'collector.ps1')) { Remove-Item $Folder -Recurse -Force }
  Write-Host 'Removed. What Windows records about itself was not changed back.'
}

function Show-Preview {
  Write-Host "Entries from the last 24 hours that would be sent. Nothing is sent or installed.`n"
  foreach ($log in $Logs) {
    $mark = @{ Record = [long]-1; Bookmark = $null }; $found = @(); $r = $null
    do { $r = Read-Log $log $mark; $mark = $r.Mark; $found += $r.Entries } while ($r.Full -and $found.Count -lt 5000)
    Write-Host "$($log.Name): $($found.Count) entries $(if ($r.Problem) { "($($r.Problem))" })"
    $found | ForEach-Object { ConvertFrom-Json $_ } | Group-Object id | Sort-Object Count -Descending | ForEach-Object { Write-Host "    event $($_.Name): $($_.Count)" }
    if ($found.Count) { Write-Host "    for example: $($found[0].Substring(0, [Math]::Min(400, $found[0].Length)))" }
  }
}

if ($Preview) { Show-Preview }
elseif ($Uninstall) { Uninstall-Collector }
elseif ($Run -or $Once) {
  # Only one at a time, whoever starts it.
  $mutex = New-Object Threading.Mutex($false, $(if ($Once) { 'MurawatchOnce' } else { 'Global\MurawatchCollector' }))
  $mine = try { $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $true }
  if (-not $mine) { return }
  try { $result = Start-Collecting; if ($Once -and $result -ne 200) { exit 1 } }
  catch { Write-Log "Stopped: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"; exit 1 }
  finally { $mutex.ReleaseMutex() }
}
elseif ($Server -and $Code) { Install-Collector }
else { Get-Content $PSCommandPath -TotalCount 20 | Select-Object -Skip 1 | Write-Host }
