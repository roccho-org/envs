#requires -Version 5.1
# The fleet's Windows join under Windows PowerShell 5.1, against a stand-in of the fleet served on this machine's
# loopback and the real pinned tools from their real addresses. Every key here is created for this run and deleted
# with it. The runner is elevated, so this run does not show the join needs no elevation; a terminal's own run does.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$source = Split-Path -Parent $PSScriptRoot
$work = Join-Path ([IO.Path]::GetTempPath()) ('envs-join-test-' + [Guid]::NewGuid().ToString('N'))
$site = Join-Path $work 'site'
$root = Join-Path $work 'root'
$null = New-Item -ItemType Directory -Path (Join-Path $site 'proposals\contracts'), $root
$real = [IO.File]::ReadAllText((Join-Path $source 'contracts\fleet-settings.json'))
$decided = ConvertFrom-Json $real
$sealedDir = Join-Path $site ($decided.sealed.ref -creplace '^refs/heads/', '')
$null = New-Item -ItemType Directory -Path $sealedDir
$settingsFile = Join-Path $site 'proposals\contracts\fleet-settings.json'
$listFile = Join-Path $site 'proposals\contracts\fleet.jsonl'
$plain = New-Object Text.UTF8Encoding($false)
function Set-Site([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, $plain) }
Set-Site $settingsFile $real
Set-Site $listFile ''

$probe = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
$probe.Start(); $port = $probe.LocalEndpoint.Port; $probe.Stop()
$base = "http://127.0.0.1:$port/proposals/"
$server = Start-Job -ArgumentList $site, $port -ScriptBlock {
    param($site, $port)
    $listener = New-Object Net.HttpListener
    $listener.Prefixes.Add("http://127.0.0.1:$port/")
    $listener.Start()
    while ($true) {
        $context = $listener.GetContext()
        $relative = $context.Request.Url.AbsolutePath.TrimStart('/').Replace('/', '\')
        $path = Join-Path $site $relative
        if ($relative -ceq 'stop') { $context.Response.Close(); $listener.Stop(); break }
        if ($relative -match '\.\.') { $context.Response.StatusCode = 404 }
        elseif (Test-Path -LiteralPath ($path + '.broken')) { $context.Response.StatusCode = 500 }
        elseif (Test-Path -LiteralPath $path -PathType Leaf) {
            $bytes = [IO.File]::ReadAllBytes($path)
            $context.Response.OutputStream.Write($bytes, 0, $bytes.Length)
        } else { $context.Response.StatusCode = 404 }
        $context.Response.Close()
    }
}

$script:said = New-Object Text.StringBuilder
function Check([bool]$Condition, [string]$What) { if (-not $Condition) { throw "JOIN_TEST=FAIL: $What" } }
function Invoke-Probe([string]$Identity, [bool]$AsPlace) {
    $result = Invoke-Join $Identity $AsPlace $base $root
    $null = $script:said.AppendLine([string]$result.State + ' ' + [string]$result.Row + ' ' + [string]$result.Note)
    return $result
}
function Refused([scriptblock]$Action, [string]$Pattern, [string]$What) {
    try { $null = & $Action } catch [InvalidOperationException] {
        $null = $script:said.AppendLine($_.Exception.Message)
        Check ($_.Exception.Message -cmatch $Pattern) "$What refused with: $($_.Exception.Message)"
        return
    }
    throw "JOIN_TEST=FAIL: $What was not refused"
}
function Tree { return @(Get-ChildItem -LiteralPath $root -Recurse -File | Sort-Object FullName | ForEach-Object { $_.FullName + ' ' + (Get-FileHash -LiteralPath $_.FullName).Hash }) -join "`n" }

try {
    for ($wait = 0; $wait -lt 100; $wait++) {
        try { $null = (New-Object Net.WebClient).DownloadData($base + 'contracts/fleet.jsonl'); break } catch { Start-Sleep -Milliseconds 200 }
    }

    # Loading the join runs nothing and writes nothing.
    # (The join's own parameters are variables of this scope once it is loaded: $Id and $Place are not used here.)
    . (Join-Path $source 'adapters\join.ps1')
    Check (@(Get-ChildItem -LiteralPath $root).Count -eq 0) 'loading the join wrote something'
    $dir = Join-Path $root $decided.join.dir

    # The entrance itself, as a terminal runs it: an id of another shape is refused before anything is asked of the
    # network. Standard output stays empty, standard error is one line that names no path, and nothing is created.
    $info = New-Object Diagnostics.ProcessStartInfo('powershell.exe', ('-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $source 'adapters\join.ps1') + '" Probe0'))
    $info.UseShellExecute = $false; $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
    $info.EnvironmentVariables['LOCALAPPDATA'] = $root
    $child = [Diagnostics.Process]::Start($info)
    $errors = $child.StandardError.ReadToEndAsync()
    $printed = $child.StandardOutput.ReadToEnd()
    $child.WaitForExit()
    $lines = @($errors.Result -split "`r?`n" | Where-Object { $_ -ne '' })
    Check ($child.ExitCode -eq 2 -and $printed -ceq '' -and $lines.Count -eq 1) "the entrance's refusal: exit $($child.ExitCode), out '$printed', err $($lines.Count) lines"
    Check ($lines[0] -cmatch '^join: the id is not a fleet id; nothing changed\.$' -and $lines[0] -cnotmatch '[\\/]') "the entrance said: $($lines[0])"
    Check (@(Get-ChildItem -LiteralPath $root).Count -eq 0) 'the refused entrance wrote something'
    $null = $script:said.AppendLine($printed + $errors.Result)

    # The settings come first: a shape the join does not know stops it before anything is created. The same three
    # changes are refused by the reader in checks/test_fleet.py.
    foreach ($change in @(
            { param($value) $value.kind = 'envs.fleetSettings.v2' },
            { param($value) $value | Add-Member -NotePropertyName extra -NotePropertyValue 1 },
            { param($value) $value.origins.ssh.windows = '2222' })) {
        $bad = ConvertFrom-Json $real
        & $change $bad
        Set-Site $settingsFile (ConvertTo-Json $bad -Depth 8)
        Refused { Invoke-Probe 'probe0' $false } 'settings are not the shape' 'a settings shape the join does not know'
        Check (-not (Test-Path -LiteralPath $dir)) 'refused settings left a directory'
    }
    Refused { Invoke-Probe 'Probe0' $false } 'not a fleet id' 'an id of another shape'

    # A fetched tool that is not the pinned one: deleted, nothing of it runs, nothing is left.
    $bad = ConvertFrom-Json $real
    $bad.binaries.windows.age.sha256 = '0' * 64
    Set-Site $settingsFile (ConvertTo-Json $bad -Depth 8)
    Refused { Invoke-Probe 'probe0' $false } 'not the pinned one' 'a tool with another digest'
    Check (-not (Test-Path -LiteralPath $dir)) 'a refused tool left a directory'
    Set-Site $settingsFile $real

    # Every pinned tool is at its address and is the pinned bytes.
    $spare = Join-Path $work 'tools'
    $null = New-Item -ItemType Directory -Path $spare
    foreach ($name in $FleetTools) { $null = Get-Binary (Read-Settings $real) $name $spare }

    # No key: the tools, the three keys, and the row. Again: the same bytes, and nothing here changes. The directory
    # is there before the join and open to whoever its parent is open to: the join makes it this user's alone before a
    # key exists.
    $null = New-Item -ItemType Directory -Path $dir
    $first = Invoke-Probe 'probe0' $false
    Check ($first.State -ceq 'row') 'the first run is not the row'
    Check ($first.Row -cmatch '^\{"id":"probe0","kind":"envs\.fleet\.v1","os":"windows","entrances":\[\],"recipient":"age1[02-9ac-hj-np-z]{58}","ssh_key":"ssh-ed25519 [0-9A-Za-z+/]{68}"\}$') "the client row: $($first.Row)"
    foreach ($name in 'identity.age', 'enter', 'enter.pub', 'host', 'host.pub') { Check (Test-Path -LiteralPath (Join-Path $dir $name) -PathType Leaf) "no $name" }
    Check (@(Get-ChildItem -LiteralPath $root).Count -eq 1) 'the join wrote outside its directory'
    $acl = Get-Acl -LiteralPath $dir
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $who = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    Check ($acl.AreAccessRulesProtected -and $who.Count -eq 1 -and $who[0] -ceq $me.Value) 'the directory is not this user''s alone'
    $before = Tree
    $again = Invoke-Probe 'probe0' $false
    Check ($again.State -ceq 'row' -and $again.Row -ceq $first.Row -and (Tree) -ceq $before) 'a second run is not the same row and the same files'

    # -Place before a row exists: the row of a terminal that offers the fleet's entrances, with its host key.
    $offer = Invoke-Probe 'probe0' $true
    $shape = ConvertFrom-Json $offer.Row
    Check ((@($shape.PSObject.Properties | ForEach-Object { $_.Name }) -join ' ') -ceq 'id kind os entrances recipient ssh_key host_key') "the place row's keys: $($offer.Row)"
    Check ((@($shape.entrances) -join ' ') -ceq (@($decided.origins.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object) -join ' ')) 'the place row does not offer the settings'' words'
    Check ($shape.host_key -cne $shape.ssh_key -and $shape.recipient -ceq (ConvertFrom-Json $first.Row).recipient -and (Tree) -ceq $before) 'the place row is not of the same keys'

    # A row in the list and no seal: awaited. The row decides the role.
    Set-Site $listFile ($first.Row + "`n")
    Check ((Invoke-Probe 'probe0' $false).State -ceq 'awaited') 'a row without a seal is not awaited'
    Refused { Invoke-Probe 'probe0' $true } 'the row decides' '-Place against a row that offers nothing'
    Set-Site $listFile ($offer.Row + "`n")
    Check ((Invoke-Probe 'probe0' $true).State -ceq 'awaited' -and (Invoke-Probe 'probe0' $false).State -ceq 'awaited') 'a place row without a seal is not awaited'

    # A row whose public values are another terminal's.
    $other = 'age1' + ('q' * 58)
    foreach ($row in @(($offer.Row -creplace 'age1[02-9ac-hj-np-z]{58}', $other), ($offer.Row -creplace '"os":"windows"', '"os":"nixos"'),
            ($offer.Row -creplace ',"host_key":"[^"]+"', (',"host_key":"' + $shape.ssh_key + '"')))) {
        Set-Site $listFile ($row + "`n")
        Refused { Invoke-Probe 'probe0' $false } 'not this terminal' 'a row of other public values'
    }
    Set-Site $listFile ($offer.Row + "`n")

    # The seal: its one recipient, read in the clear. Not there is awaited; could not ask is not.
    $sealFile = Join-Path $sealedDir ('probe0' + $decided.sealed.suffix)
    $seal = "FLEET_ACCESS_CLIENT_ID: ENC[AES256_GCM,data:AA==,type:str]`nsops:`n    age:`n        - recipient: {0}`n          enc: |`n            -----BEGIN AGE ENCRYPTED FILE-----`n            -----END AGE ENCRYPTED FILE-----`n"
    Set-Site ($sealFile + '.broken') ''
    Refused { Invoke-Probe 'probe0' $false } 'could not be read' 'a seal that could not be asked for'
    Remove-Item -LiteralPath ($sealFile + '.broken')
    Set-Site $sealFile ($seal -f $other)
    Refused { Invoke-Probe 'probe0' $false } 'not addressed to this terminal alone' 'a seal for another'
    Set-Site $sealFile (($seal -f $shape.recipient) + "        - recipient: $other`n          enc: |`n")
    Refused { Invoke-Probe 'probe0' $false } 'not addressed to this terminal alone' 'a seal for two'
    Set-Site $sealFile ($seal -f $shape.recipient)
    Check ((Invoke-Probe 'probe0' $false).State -ceq 'sealed' -and (Tree) -ceq $before) 'a seal for this terminal is not sealed, or something changed'

    # Nothing said holds a private key.
    $spoken = $script:said.ToString()
    foreach ($name in 'identity.age', 'enter', 'host') {
        foreach ($line in [IO.File]::ReadAllLines((Join-Path $dir $name))) {
            if ($line.Length -ge 40 -and $line -cnotmatch '^(#|-----)') { Check (-not $spoken.Contains($line)) "a private line of $name was said" }
        }
    }

    # Some keys and not all: refused, never filled in.
    Remove-Item -LiteralPath (Join-Path $dir 'host')
    Refused { Invoke-Probe 'probe0' $false } 'some of its keys' 'a directory with some keys'
    'JOIN_TEST=PASS'
} finally {
    try { $null = (New-Object Net.WebClient).DownloadData("http://127.0.0.1:$port/stop") } catch { }
    $null = Wait-Job $server -Timeout 10
    Stop-Job $server; Remove-Job $server -Force
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
