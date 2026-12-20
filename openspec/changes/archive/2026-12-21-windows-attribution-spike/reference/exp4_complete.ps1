# exp4_complete.ps1 - one-shot experiment 4 (ETW vs snapshot CreateTime)
# Run from an ELEVATED PowerShell:
#   powershell -ExecutionPolicy Bypass -File .\exp4_complete.ps1
# Writes C:\Users\<you>\exp4_result.txt - send that file back.

$ErrorActionPreference = 'Continue'
$work    = $env:USERPROFILE
$session = 'SynSightExp4'
$etl     = Join-Path $work 'exp4.etl'
$xml     = Join-Path $work 'exp4.xml'
$out     = Join-Path $work 'exp4_result.txt'

$log = New-Object System.Collections.Generic.List[string]
function Add { param([string]$s) $log.Add($s); Write-Host $s }

Add '=== exp4 capture + parse ==='

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Add "Elevated: $isAdmin"
if (-not $isAdmin) {
    Add 'ERROR: must run as Administrator'
    Set-Content -Path $out -Value $log -Encoding UTF8
    exit 1
}

# cleanup leftover session
& logman stop   $session -ets 2>$null | Out-Null
& logman delete $session -ets 2>$null | Out-Null
& logman delete $session      2>$null | Out-Null
Add 'cleanup done'

# create + attach both providers
$r = & logman create trace $session -p 'Microsoft-Windows-Kernel-Process' -o $etl -ets 2>&1 | Out-String
Add "create: $($r.Trim())"
$r = & logman update trace $session -p 'Microsoft-Windows-Kernel-Network' -ets 2>&1 | Out-String
Add "update: $($r.Trim())"

# verify both providers attached
$q = & logman query $session -ets 2>&1 | Out-String
$hasProc = $q.Contains('Microsoft-Windows-Kernel-Process')
$hasNet  = $q.Contains('Microsoft-Windows-Kernel-Network')
Add "Provider check -> Kernel-Process: $hasProc, Kernel-Network: $hasNet"
if (-not ($hasProc -and $hasNet)) {
    Add 'ERROR: providers not both attached - aborting before probe'
    & logman stop $session -ets 2>$null | Out-Null
    Set-Content -Path $out -Value $log -Encoding UTF8
    exit 1
}

# spawn probe process so its ProcessStart lands in the live session
$proc = Start-Process powershell -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 60' -PassThru
Start-Sleep -Milliseconds 800
$procId   = $proc.Id
$filetime = $proc.StartTime.ToFileTime()
Add "PID=$procId"
Add "FILETIME=$filetime"

# let events flush, then stop
Start-Sleep -Seconds 5
& logman stop $session -ets 2>&1 | Out-Null
Add 'session stopped'

# tracerpt to XML
Add 'running tracerpt...'
& tracerpt $etl -o $xml -of XML -y 2>&1 | Out-Null
Add 'tracerpt done'

# parse: find Kernel-Process EventID 1 (ProcessStart) for our PID
$createTime = $null
$startCount = 0
$providers  = @{}

$reader = [System.Xml.XmlReader]::Create($xml)
while ($reader.Read()) {
    if ($reader.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
    if ($reader.LocalName -ne 'Event') { continue }

    $prov = ''
    $eid  = ''
    $data = @{}
    while ($reader.Read()) {
        if ($reader.NodeType -eq [System.Xml.XmlNodeType]::EndElement -and $reader.LocalName -eq 'Event') { break }
        if ($reader.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
        if ($reader.LocalName -eq 'Provider') {
            $prov = $reader.GetAttribute('Name')
            if (-not $prov) { $prov = $reader.GetAttribute('Guid') }
        }
        elseif ($reader.LocalName -eq 'EventID') {
            $eid = $reader.ReadElementContentAsString(); continue
        }
        elseif ($reader.LocalName -eq 'Data') {
            $n = $reader.GetAttribute('Name')
            $v = $reader.ReadElementContentAsString()
            $data[$n] = $v.Trim()
            continue
        }
    }

    if ($prov -and $prov.Contains('Kernel-Process')) { $providers['Process'] = $true }
    if ($prov -and $prov.Contains('Kernel-Network')) { $providers['Network'] = $true }

    if ($prov -and -not $prov.Contains('Kernel-Process')) { continue }
    if ($eid -ne '1') { continue }
    $startCount++

    if ($data['ProcessID'] -eq [string]$procId -and $data.ContainsKey('CreateTime')) {
        $createTime = $data['CreateTime']
        break
    }
}
$reader.Close()

Add "Providers seen: Process=$($providers.ContainsKey('Process')) Network=$($providers.ContainsKey('Network'))"
Add "ProcessStart events (EventID 1): $startCount"
Add "ETW CreateTime: $createTime"

if ($createTime) {
    $match = ([string]$createTime -eq [string]$filetime)
    Add "MATCH: $match"
    if ($match) { Add 'RESULT: PASS - bit-identical CreateTime convergence' }
    else { Add 'RESULT: FAIL - values differ' }
} else {
    Add "MATCH: NO (no ProcessStart found for PID $procId)"
}

Set-Content -Path $out -Value $log -Encoding UTF8
Write-Host "wrote $out"
