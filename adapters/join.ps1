#requires -Version 5.1
# The fleet's join for a Windows terminal. One entrance, run on the terminal that joins, as its own user, unelevated:
#
#   powershell -ExecutionPolicy Bypass -File join.ps1 <id>
#
# It looks at four things in this order -- the fleet's settings, this terminal's keys, the fleet's list, this
# terminal's seal -- and does the one thing the state it finds asks for:
#
#   no key here                    fetch the pinned tools, create the keys, print this terminal's row and stop
#   no row for <id> in the list    print the same row again and stop
#   a row whose public values are not this terminal's      refuse
#   a row, and no seal             say the seal is awaited and stop
#   a seal addressed to another    refuse
#   a seal addressed to this terminal   keep its bytes, open it and hold what it holds to the row
#
# With -Run it then makes this terminal what its row says, and only in that last state: a row that offers an entrance
# has this terminal's connector running (started if it is not, left alone if it is, started again if the pinned tool
# changed); a row that offers none has no connector of this join's running. The Tunnel's token reaches the connector in
# its environment alone: never as an argument, never in a file. A row that offers the ssh entrance has, before its
# connector, this terminal's ssh server: the pinned one, on this terminal's loopback alone, as the user who ran this
# join, keys only, and the keys are the list's -- every row's and no other. Running it again changes nothing.
#
# -Run is also what keeps it so, and it needs running by hand once: from the moment this terminal has its keys, it
# keeps a copy of this join in this terminal's directory and a task of this user's that runs that copy with -Run at
# every logon and every few minutes after. So a row that is merged, a seal that is published, a list that changes, a
# pinned tool that changes and a newer join all reach this terminal without a hand. The task runs as this user while
# this user is logged on, unelevated, and holds no password. A terminal leaves the fleet by its row being removed;
# the task and the directory are then removed by hand on the terminal, or left: with no row they run nothing.
#
# The row is one line on standard output and nothing else is written there; every other word goes to standard error.
# The row holds public values only. A private key is created here and stays here: it is never printed, passed as an
# argument or sent anywhere. What a seal holds is opened into this process's memory when it is needed and is never
# written down: the copy this terminal keeps is the seal's own sealed bytes.
#
# Everything this join reads from the fleet it reads over HTTPS from the one address below. The values the fleet has
# decided (the entrance words, the sealed ref and its suffix, the tools and their digests, this join's directory) are
# contracts/fleet-settings.jsonl's and are written nowhere in this file. -Place is for the first run alone: it asks for
# the row of a terminal that offers the fleet's entrances. Once a row exists, the row decides.
#
# -Enter <place> [command] is the kept join's: it enters a place of the list from what this terminal's directory holds
# (the settings, the list and the seal its last run kept there) and asks the fleet's address for nothing. The place's
# login and host key are its row's; the Access service token is opened from the seal into the environment of the one
# child that enters. It writes nothing under the user's own ssh directory, takes no lock and leaves no last word.
# The id is the one word taken by its position; a place is entered by name alone.
param(
    [Parameter(Position = 0)][string]$Id,
    [switch]$Place,
    [switch]$Run,
    [string]$Enter = '',
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Command = @()
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$FleetBase = 'https://raw.githubusercontent.com/roccho-org/envs/proposals/'
$FleetSystem = 'windows'
$FleetTools = @('age', 'cloudflared', 'openssh', 'sops')
$FleetSealKeys = @('FLEET_ACCESS_CLIENT_ID', 'FLEET_ACCESS_CLIENT_SECRET')
$FleetTunnelKey = 'FLEET_TUNNEL_TOKEN'
$FleetServerWord = 'ssh'
# The name a row that offers an entrance is entered under: the account this join runs as, when it can be written so.
$FleetLogin = '^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}$'
$FleetId = '^(?=.{1,52}$)[a-z0-9]{1,20}(?:\.[a-z0-9]{1,20}){0,2}$(?!\n)'
$FleetKey = '^ssh-ed25519 [0-9A-Za-z+/]{68}$'
# A path that can be written into a command another program's shell will read: no space, no quote, nothing to expand.
$FleetPath = '^[A-Za-z]:\\[A-Za-z0-9._~\\-]+$'

function Stop-Join([string]$Reason) {
    throw [InvalidOperationException]::new("join: $Reason")
}

# One file of the fleet, or $null when the address answers that there is none. Any other failure stops the join: "not
# there" and "could not ask" are never taken for each other.
function Get-FleetBytes([string]$Url) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $client = New-Object Net.WebClient
    try {
        return , $client.DownloadData($Url)
    } catch {
        $failure = $_.Exception
        while ($failure -and -not ($failure -is [Net.WebException])) { $failure = $failure.InnerException }
        if ($failure -and $failure.Response -and [int]$failure.Response.StatusCode -eq 404) { return $null }
        Stop-Join 'the fleet could not be read; nothing changed'
    } finally {
        $client.Dispose()
    }
}

function Get-FleetText([string]$Url) {
    $bytes = Get-FleetBytes $Url
    if ($null -eq $bytes) { return $null }
    return (New-Object Text.UTF8Encoding($false, $true)).GetString($bytes)
}

function Test-Keys($Value, [string[]]$Names) {
    if (-not ($Value -is [Management.Automation.PSCustomObject])) { return $false }
    $have = @($Value.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
    $want = @($Names | Sort-Object)
    return ($have -join ' ') -ceq ($want -join ' ')
}

# The fleet's settings, refused unless they are exactly the shape this join knows: an older join never takes a newer
# file for its own.
function Read-Settings([string]$Text) {
    $bad = 'the fleet''s settings are not the shape this join knows; nothing changed'
    $word = '^[a-z]{2,10}$'
    try { $value = ConvertFrom-Json $Text } catch { Stop-Join $bad }
    if (-not (Test-Keys $value @('binaries', 'join', 'kind', 'origins', 'sealed', 'service_token_duration', 'zone'))) { Stop-Join $bad }
    # The lifetime of a terminal's service token is the apply's to use; this join holds it to its shape and no more.
    if (-not ($value.service_token_duration -is [string]) -or $value.service_token_duration -cnotmatch '^[1-9][0-9]{1,5}h$') { Stop-Join $bad }
    # The zone every entrance's name is in. This join holds it to its shape; the entering side is what reads it.
    if (-not ($value.zone -is [string]) -or $value.zone -cnotmatch '^[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,3}$') { Stop-Join $bad }
    if (-not ($value.kind -is [string]) -or $value.kind -cne 'envs.fleetSettings.v1') { Stop-Join $bad }
    if (-not (Test-Keys $value.sealed @('ref', 'suffix'))) { Stop-Join $bad }
    if (-not ($value.sealed.ref -is [string]) -or $value.sealed.ref -cnotmatch '^refs/heads/[a-z][a-z0-9-]{0,40}$') { Stop-Join $bad }
    if (-not ($value.sealed.suffix -is [string]) -or $value.sealed.suffix -cnotmatch '^(?:\.[a-z0-9]{1,10}){1,3}$') { Stop-Join $bad }
    if (-not (Test-Keys $value.join @('dir'))) { Stop-Join $bad }
    if (-not ($value.join.dir -is [string]) -or $value.join.dir -cnotmatch '^(?!\.+$)[A-Za-z0-9._-]{1,40}$') { Stop-Join $bad }
    if (-not ($value.origins -is [Management.Automation.PSCustomObject])) { Stop-Join $bad }
    $words = @($value.origins.PSObject.Properties | ForEach-Object { $_.Name })
    if ($words.Count -eq 0) { Stop-Join $bad }
    foreach ($entrance in $words) {
        if ($entrance -cnotmatch $word) { Stop-Join $bad }
        $ports = $value.origins.$entrance
        if (-not ($ports -is [Management.Automation.PSCustomObject])) { Stop-Join $bad }
        $systems = @($ports.PSObject.Properties | ForEach-Object { $_.Name })
        if ($systems -cnotcontains $FleetSystem) { Stop-Join $bad }
        foreach ($system in $systems) {
            $port = $ports.$system
            if ($system -cnotmatch $word -or -not ($port -is [int]) -or $port -lt 1 -or $port -gt 65535) { Stop-Join $bad }
        }
    }
    if (-not ($value.binaries -is [Management.Automation.PSCustomObject])) { Stop-Join $bad }
    if (@($value.binaries.PSObject.Properties | ForEach-Object { $_.Name }) -cnotcontains $FleetSystem) { Stop-Join $bad }
    $tools = $value.binaries.$FleetSystem
    if (-not (Test-Keys $tools $FleetTools)) { Stop-Join $bad }
    foreach ($name in $FleetTools) {
        $tool = $tools.$name
        if (-not (Test-Keys $tool @('sha256', 'url'))) { Stop-Join $bad }
        if (-not ($tool.url -is [string]) -or $tool.url -cnotmatch '^https://[!-~]{1,300}$') { Stop-Join $bad }
        if (-not ($tool.sha256 -is [string]) -or $tool.sha256 -cnotmatch '^[0-9a-f]{64}$') { Stop-Join $bad }
    }
    return $value
}

# A child with no shell and no window. Its standard output is returned; its standard error is drained and dropped. Both
# are read while it runs, so one that never finishes is stopped at its limit and not waited on. It is for a tool that
# ends: what the join leaves running (a connector, a server) is never started through it, for its streams never close.
function Invoke-Tool([string]$Exe, [string]$Arguments, [hashtable]$Environment = @{}, [int]$Limit = 120000) {
    $info = New-Object Diagnostics.ProcessStartInfo($Exe, $Arguments)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($name in $Environment.Keys) {
        if ($null -eq $Environment[$name]) { $info.EnvironmentVariables.Remove($name) } else { $info.EnvironmentVariables[$name] = $Environment[$name] }
    }
    $child = [Diagnostics.Process]::Start($info)
    try { $child.StandardInput.Close() } catch { }
    $dropped = $child.StandardError.ReadToEndAsync()
    $printed = $child.StandardOutput.ReadToEndAsync()
    if (-not $child.WaitForExit($Limit)) {
        try { $child.Kill() } catch { }
        throw [TimeoutException]::new('join: a pinned tool did not finish; nothing changed')
    }
    $child.WaitForExit()
    $null = $dropped.Result
    $text = $printed.Result
    if ($child.ExitCode -ne 0) { Stop-Join 'a pinned tool failed' }
    return $text
}

# One pinned tool: fetched, held to its digest, and only then unpacked. A file that is not the pinned one is deleted
# and the join stops; nothing of it runs.
function Get-Binary($Settings, [string]$Name, [string]$Dir, [bool]$Fetch = $true) {
    $pin = $Settings.binaries.$FleetSystem.$Name
    $store = Join-Path $Dir 'tools'
    $null = New-Item -ItemType Directory -Force -Path $store
    $packed = $pin.url -cmatch '\.zip$'
    $file = Join-Path $store ($Name + '-' + $pin.sha256.Substring(0, 16) + $(if ($packed) { '.zip' } else { '.exe' }))
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        if (-not $Fetch) { Stop-Join 'this terminal has not joined: run the join first' }
        $bytes = Get-FleetBytes $pin.url
        if ($null -eq $bytes) { Stop-Join 'a pinned tool is not at its address; nothing changed' }
        [IO.File]::WriteAllBytes($file, $bytes)
    }
    $digest = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($digest -cne $pin.sha256) {
        Remove-Item -LiteralPath $file -Force
        Stop-Join 'a fetched tool is not the pinned one; it was deleted and nothing of it ran'
    }
    if (-not $packed) { return $file }
    $open = Join-Path $store ($Name + '-' + $pin.sha256.Substring(0, 16))
    if (-not (Test-Path -LiteralPath $open -PathType Container)) {
        # Unpacked beside its place and moved there whole: an unpacking that was cut short is never taken for a tool.
        $part = $open + '.part'
        if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Recurse -Force }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [IO.Compression.ZipFile]::ExtractToDirectory($file, $part)
        [IO.Directory]::Move($part, $open)
    }
    return $open
}

function Find-Tool([string]$Open, [string]$Exe) {
    $found = @(Get-ChildItem -LiteralPath $Open -Recurse -File -Filter $Exe)
    if ($found.Count -ne 1) { Stop-Join 'a pinned tool does not hold what it should' }
    return $found[0].FullName
}

# This join's directory belongs to this user alone, and so does everything created in it.
function Protect-Dir([string]$Path) {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($me)
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    [IO.Directory]::SetAccessControl($Path, $acl)
}

function Read-PublicKey([string]$Path) {
    $parts = @(([IO.File]::ReadAllText($Path)).Trim() -split '\s+')
    if ($parts.Count -lt 2 -or ($parts[0] + ' ' + $parts[1]) -cnotmatch '^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[0-9A-Za-z+/]{43}$') {
        Stop-Join 'a key of this terminal is not readable'
    }
    return $parts[0] + ' ' + $parts[1]
}

# The row is a pure function of the id, the role and the three public values: the same keys print the same bytes.
function Format-Row([string]$Identity, [string[]]$Entrances, [string]$Recipient, [string]$Enter, [string]$HostKey, [string]$Login) {
    $offered = @($Entrances | ForEach-Object { '"' + $_ + '"' }) -join ','
    $row = '{"id":"' + $Identity + '","kind":"envs.fleet.v1","os":"' + $FleetSystem + '","entrances":[' + $offered + '],"recipient":"' + $Recipient + '","ssh_key":"' + $Enter + '"'
    if ($Entrances.Count -gt 0) { $row += ',"host_key":"' + $HostKey + '","login":"' + $Login + '"' }
    return $row + '}'
}

# What this terminal's seal holds, opened into memory by the pinned tool with this terminal's own identity and returned
# to the caller alone. It is held to the row: the Access service token, and the Tunnel's token exactly when the row
# offers an entrance.
function Open-Seal($Settings, [string]$Dir, [string]$File, [bool]$Entered) {
    $sops = Get-Binary $Settings 'sops' $Dir
    $retire = 'retire it (remove the row, apply, remove this directory) and join again'
    try {
        $text = Invoke-Tool $sops ('--decrypt --input-type yaml --output-type json "' + $File + '"') @{ SOPS_AGE_KEY_FILE = (Join-Path $Dir 'identity.age'); SOPS_AGE_KEY = $null; SOPS_AGE_KEY_CMD = $null }
        $held = ConvertFrom-Json $text
    } catch [TimeoutException] {
        # Not finishing says nothing about the seal or the keys: the terminal is not told to retire.
        throw
    } catch {
        Stop-Join ('the seal of this id is not one this terminal opens; ' + $retire)
    }
    $want = $FleetSealKeys
    if ($Entered) { $want = $FleetSealKeys + $FleetTunnelKey }
    if (-not (Test-Keys $held $want)) { Stop-Join ('the seal of this id does not hold what its row asks for; ' + $retire) }
    foreach ($name in $want) {
        if (-not ($held.$name -is [string]) -or $held.$name -ceq '') { Stop-Join ('the seal of this id does not hold what its row asks for; ' + $retire) }
    }
    return $held
}

# One file made this user's alone, whoever else it was open to, and seen to be: the pinned server reads no key from a
# file another may write.
function Protect-File([string]$Path) {
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = [IO.File]::GetAccessControl($Path)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) { $null = $acl.RemoveAccessRule($rule) }
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, 'FullControl', 'Allow')))
    [IO.File]::SetAccessControl($Path, $acl)
    $seen = [IO.File]::GetAccessControl($Path)
    $who = @($seen.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    if (-not $seen.AreAccessRulesProtected -or $who.Count -ne 1 -or $who[0] -cne $me.Value) { Stop-Join 'a file of this terminal could not be made this user''s alone' }
}

# A file of this join's own words: written whole beside its place and moved there, and only when the words changed.
function Set-Kept([string]$Path, [string]$Text) {
    if ((Test-Path -LiteralPath $Path -PathType Leaf) -and [IO.File]::ReadAllText($Path) -ceq $Text) { return $false }
    $next = $Path + '.next'
    [IO.File]::WriteAllText($next, $Text, (New-Object Text.UTF8Encoding($false)))
    Protect-File $next
    if (Test-Path -LiteralPath $Path -PathType Leaf) { [IO.File]::Replace($next, $Path, [NullString]::Value) } else { [IO.File]::Move($next, $Path) }
    return $true
}

# What -Run starts for a row that offers the ssh entrance: the pinned server and the whole of its configuration. It
# listens on this terminal's loopback alone, at the settings' port; it takes keys and nothing else; its host key is the
# one this terminal's row publishes; the keys it takes are the list's, every row's, in one file that is replaced whole.
function Get-ServerPlan($Settings, [string]$Dir, [string[]]$Keys) {
    if (@($Settings.origins.PSObject.Properties | ForEach-Object { $_.Name }) -cnotcontains $FleetServerWord) { Stop-Join 'the fleet''s settings do not say where this entrance listens' }
    if ($Dir -cmatch '["\r\n]') { Stop-Join 'this terminal''s directory cannot be named to its server' }
    $at = $Dir.Replace('\', '/')
    $config = @(
        ('Port ' + [string]$Settings.origins.$FleetServerWord.$FleetSystem), 'ListenAddress 127.0.0.1',
        ('HostKey "' + $at + '/host"'), ('AuthorizedKeysFile "' + $at + '/authorized_keys"'), ('PidFile "' + $at + '/server.pid"'),
        'PubkeyAuthentication yes', 'PasswordAuthentication no', 'KbdInteractiveAuthentication no', 'PermitEmptyPasswords no',
        'AuthenticationMethods publickey',
        # Every entry reaches this server from this terminal's own loopback, through its connector: a penalty kept per
        # source would shut every terminal out for the failures of one. The gate against the many is the entrance's.
        'PerSourcePenalties no')
    $listed = @($Keys | Sort-Object -Unique)
    $config_file = Join-Path $Dir 'sshd_config'
    return @{
        What        = 'ssh server'
        Port        = [int]$Settings.origins.$FleetServerWord.$FleetSystem
        Exe         = (Find-Tool (Get-Binary $Settings 'openssh' $Dir) 'sshd.exe')
        Arguments   = ('-D -e -f "' + $config_file + '"')
        Environment = @{}
        Log         = (Join-Path $Dir 'server.log')
        Out         = (Join-Path $Dir 'server.out')
        Mark        = (Join-Path $Dir 'server.mark')
        Desktop     = 'fleet-unseen'
        Sight       = (Join-Path $Dir 'server.sight')
        Config      = $config_file
        ConfigText  = (($config -join "`n") + "`n")
        Keys        = (Join-Path $Dir 'authorized_keys')
        KeysText    = $(if ($listed.Count -eq 0) { '' } else { ($listed -join "`n") + "`n" })
        HostKey     = (Join-Path $Dir 'host')
    }
}

function Test-Foreign([string]$Domain, [string]$Machine) { return $Domain -ine $Machine }

# The one label a row publishes for an entrance: the reader's own formula.
function Get-Label([string]$Identity, [string]$Entrance) { return $Identity.Replace('.', '-') + '-' + $Entrance }

# One word of a far command, written so the child reads it as one word.
function Format-Argument([string]$Text) {
    if ($Text -cmatch '^[A-Za-z0-9._:/=@,+~-]+$') { return $Text }
    return '"' + (($Text -creplace '(\\*)"', '$1$1\"') -creplace '(\\+)$', '$1$1') + '"'
}

# What entering runs: the pinned ssh through the pinned connector, and the two values that alone are added to the
# child's environment. Everything is read from this terminal's directory -- the settings, the list and the seal its
# last run kept -- so entering asks the fleet's address for nothing, and no tool is fetched for it.
function Get-EnterPlan([string]$Identity, [string]$Place, [string[]]$Rest, [string]$Dir) {
    $first = 'this terminal has not joined: run the join first'
    $settingsCopy, $listCopy, $copy = (Join-Path $Dir 'settings.json'), (Join-Path $Dir 'fleet.jsonl'), (Join-Path $Dir 'sealed')
    if (-not (Test-Path -LiteralPath $settingsCopy -PathType Leaf) -or -not (Test-Path -LiteralPath $listCopy -PathType Leaf)) { Stop-Join $first }
    $settings = Read-Settings ([IO.File]::ReadAllText($settingsCopy))
    $mine, $target = $null, $null
    foreach ($line in ([IO.File]::ReadAllText($listCopy) -split "`n")) {
        if ($line.Trim() -eq '') { continue }
        try {
            $row = ConvertFrom-Json $line
            if ($row.id -ceq $Identity) { $mine = $row }
            if ($row.id -ceq $Place) { $target = $row }
        } catch { Stop-Join $first }
    }
    if ($null -eq $mine -or -not (Test-Path -LiteralPath $copy -PathType Leaf)) { Stop-Join 'this terminal has no seal yet: run the join again after its row is merged and applied' }
    $offers = $false
    try {
        $offers = $Place -cmatch $FleetId -and @($target.entrances) -ccontains $FleetServerWord -and $target.host_key -is [string] -and $target.host_key -cmatch $FleetKey -and $target.login -is [string] -and $target.login -cmatch $FleetLogin
    } catch { }
    if ($Place -ceq $Identity) { Stop-Join 'a terminal does not enter itself' }
    if (-not $offers) { Stop-Join 'the place is not a terminal of the list that offers this entrance' }
    $null = Get-Binary $settings 'sops' $Dir $false
    $ssh = Find-Tool (Get-Binary $settings 'openssh' $Dir $false) 'ssh.exe'
    $connector = Get-Binary $settings 'cloudflared' $Dir $false
    # ssh runs the connector through a shell: a path that shell would split or expand is not written into its command.
    if ($Dir -cnotmatch $FleetPath -or $connector -cnotmatch $FleetPath) { Stop-Join 'this terminal''s directory has a path the entering side cannot name to its connector; nothing ran' }
    $held = Open-Seal $settings $Dir $copy (@($mine.entrances).Count -gt 0)
    $name = (Get-Label $Place $FleetServerWord) + '.' + $settings.zone
    $known = Join-Path $Dir ('known_' + $Place)
    $null = Set-Kept $known ($name + ' ' + $target.host_key + "`n")
    $arguments = '-F none -i ' + (Join-Path $Dir 'enter') + ' -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=' + $known + ' -o HostKeyAlias=' + $name + ' -o "ProxyCommand=' + $connector + ' access ssh --hostname ' + $name + '" -l ' + $target.login + ' ' + $name
    foreach ($word in @($Rest)) { $arguments += ' ' + (Format-Argument $word) }
    return @{
        Exe         = $ssh
        Arguments   = $arguments
        Known       = $known
        # The Access service token and nothing else the seal holds: a place's own Tunnel token is not the child's.
        Environment = @{ TUNNEL_SERVICE_TOKEN_ID = $held.($FleetSealKeys[0]); TUNNEL_SERVICE_TOKEN_SECRET = $held.($FleetSealKeys[1]) }
    }
}

# The child that enters: this console is its console, nothing of it is read or limited, and what it ends with is
# returned. Of the connector's and the seal tool's own variables it inherits none but the plan's two.
function Start-Entry($Plan) {
    $info = New-Object Diagnostics.ProcessStartInfo($Plan.Exe, $Plan.Arguments)
    $info.UseShellExecute = $false
    foreach ($name in @($info.EnvironmentVariables.Keys)) {
        if ($name -match '^(?:TUNNEL_|SOPS_)') { $info.EnvironmentVariables.Remove($name) }
    }
    foreach ($name in $Plan.Environment.Keys) { $info.EnvironmentVariables[$name] = $Plan.Environment[$name] }
    $child = [Diagnostics.Process]::Start($info)
    $child.WaitForExit()
    return $child.ExitCode
}

# Entering changes nothing of this terminal: it is not asked for together with what makes or runs one.
function Assert-Asked([string]$To, [bool]$AsPlace, [bool]$AndRun, [string[]]$Words = @()) {
    if (($To -ne '' -and ($AsPlace -or $AndRun)) -or ($To -eq '' -and @($Words).Count -gt 0)) { Stop-Join 'usage: join.ps1 <id> [-Place] [-Run] | join.ps1 <id> -Enter <place> [command]' }
}

# Enter a place; what the far side's command ends with is what this ends with. ssh's own failure (255) is tried once
# more, and only when taking the seal and the list again changed what this terminal keeps: that taking is a run
# without -Run, so it starts nothing, stops nothing, sets no task and takes no newer join.
function Invoke-Enter([string]$Identity, [string]$Place, [string[]]$Rest, [string]$Base, [string]$Root, [string]$From, [scriptblock]$Start = $null, [scriptblock]$Again = $null) {
    $kept = $From -ne '' -and @(@('identity.age', 'enter', 'host') | Where-Object { Test-Path -LiteralPath (Join-Path $From $_) -PathType Leaf }).Count -eq 3
    if (-not $kept) { Stop-Join 'entering is for the join kept in this terminal''s directory: run that one' }
    if ($Identity -cnotmatch $FleetId) { Stop-Join 'the id is not a fleet id; nothing changed' }
    if ($null -eq $Start) { $Start = { param($Plan) Start-Entry $Plan } }
    if ($null -eq $Again) { $Again = { $null = Invoke-Join $Identity $false $Base $Root $false $false $From } }
    $holds = { @(@('sealed', 'fleet.jsonl') | ForEach-Object { [Convert]::ToBase64String([IO.File]::ReadAllBytes((Join-Path $From $_))) }) -join ' ' }
    $code = [int](& $Start (Get-EnterPlan $Identity $Place $Rest $From))
    if ($code -ne 255) { return $code }
    $before = & $holds
    [Console]::Error.WriteLine('join: the entry failed; taking the seal and the list again.')
    try { & $Again } catch [InvalidOperationException], [TimeoutException] {
        # ssh's failure stays the answer: 2 would read as the far side's own.
        [Console]::Error.WriteLine($_.Exception.Message + '.')
        return $code
    }
    if ((& $holds) -ceq $before) { return $code }
    return [int](& $Start (Get-EnterPlan $Identity $Place $Rest $From))
}

# What -Run starts for a row that offers an entrance: the pinned connector, arguments that hold nothing sealed, and the
# Tunnel's token in the child's environment alone. A pure function of the settings, the directory and the seal.
function Get-RunPlan($Settings, [string]$Dir, $Held) {
    return @{
        What        = 'connector'
        Exe         = (Get-Binary $Settings 'cloudflared' $Dir)
        Arguments   = 'tunnel --no-autoupdate run'
        Environment = @{ TUNNEL_TOKEN = $Held.$FleetTunnelKey }
        Log         = (Join-Path $Dir 'connector.log')
        Out         = (Join-Path $Dir 'connector.out')
        Mark        = (Join-Path $Dir 'connector.mark')
    }
}

# Two spellings of one file are one file: every comparison of a process's file goes through here.
function Test-SameFile([string]$One, [string]$Other) {
    if ($One -eq '' -or $Other -eq '') { return $false }
    return [IO.Path]::GetFullPath($One).TrimEnd('\') -ieq [IO.Path]::GetFullPath($Other).TrimEnd('\')
}

# The connector this join started, if it is still the one running: the mark names a process, the moment it started and
# its file, and all three must be that process's. A process id that was given to something else is never believed.
function Get-Marked([string]$Mark) {
    if (-not (Test-Path -LiteralPath $Mark -PathType Leaf)) { return $null }
    $parts = @([IO.File]::ReadAllText($Mark) -split "`n")
    if ($parts.Count -ne 3 -or $parts[0] -cnotmatch '^[0-9]{1,9}$' -or $parts[1] -cnotmatch '^[0-9]{1,20}$') { return $null }
    $process = Get-Process -Id ([int]$parts[0]) -ErrorAction SilentlyContinue
    if ($null -eq $process) { return $null }
    $began, $file, $gone = '', '', $false
    try { $began = $process.StartTime.ToFileTimeUtc().ToString() } catch { }
    try { $file = [string]$process.Path } catch { }
    try { $gone = $process.HasExited } catch { }
    $verdict = Get-MarkVerdict $parts[1] $parts[2] $began $file $gone
    if ($verdict -ceq 'unseen') { Stop-Join 'what this join started here cannot be seen yet; nothing changed, run this again' }
    if ($verdict -cne 'same') { return $null }
    return @{ Process = $process; Path = $parts[2] }
}

# What a mark and the process with its id say together. 'none': that process is gone, or began at another moment, or
# is another file. 'unseen': it began at the mark's moment and cannot be asked for its file yet (a process that has
# just started): the mark is kept and nothing is started beside it. 'same': it is the marked connector.
function Get-MarkVerdict([string]$MarkBegan, [string]$MarkFile, [string]$Began, [string]$File, [bool]$Gone) {
    if ($Gone -or $Began -eq '' -or $Began -cne $MarkBegan) { return 'none' }
    if ($File -eq '') { return 'unseen' }
    if (Test-SameFile $File $MarkFile) { return 'same' }
    return 'none'
}

# Stops the connector this join started, and nothing else: only the process its mark still names. The mark goes only
# once that process is seen to have ended: a connector that does not end stays marked, and the join stops.
function Stop-Connector([string]$Mark, [int]$Limit = 10000) {
    $marked = Get-Marked $Mark
    if ($null -ne $marked) {
        try { $marked.Process.Kill() } catch { }
        $ended = $false
        try { $ended = $marked.Process.WaitForExit($Limit) } catch { }
        if (-not $ended -and $null -ne (Get-Marked $Mark)) { Stop-Join 'what this join started here did not stop; it is still marked as running' }
    }
    if (Test-Path -LiteralPath $Mark) { Remove-Item -LiteralPath $Mark -Force }
    return ($null -ne $marked)
}

# Whether what the connector said holds a value the plan gave it in its environment. Read in memory; only yes or no
# leaves here.
function Test-Spoken($Plan, [int]$Piece = 65536) {
    $values = @(@($Plan.Environment.Values) | ForEach-Object { [string]$_ } | Where-Object { $_ -ne '' })
    if ($values.Count -eq 0) { return $false }
    $longest = (@($values | ForEach-Object { $_.Length }) | Measure-Object -Maximum).Maximum
    foreach ($file in (Get-Spoken $Plan)) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
        $stream = New-Object IO.FileStream($file, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        try {
            # A piece at a time, each read with the end of the one before it, so a value across two pieces is seen.
            $reader = New-Object IO.StreamReader($stream)
            $buffer = New-Object char[] $Piece
            $kept = ''
            while (($count = $reader.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $text = $kept + (New-Object string($buffer, 0, $count))
                foreach ($value in $values) { if ($text.Contains($value)) { return $true } }
                $kept = $text.Substring([Math]::Max(0, $text.Length - $longest))
            }
        } finally { $stream.Dispose() }
    }
    return $false
}

# Every file a connector's words are kept in: the last start's, and the one before it.
function Get-Spoken($Plan) { return @($Plan.Log, ($Plan.Log + '.old'), $Plan.Out) }

# A connector that wrote down what it was given in its environment is stopped, and what it wrote is deleted. (When it
# cannot be stopped yet, the join stops first and what it wrote is deleted by the run that can.)
function Assert-Unspoken($Plan) {
    if (-not (Test-Spoken $Plan)) { return }
    $null = Stop-Connector $Plan.Mark
    foreach ($file in (Get-Spoken $Plan)) { if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force } }
    Stop-Join 'what this join started here wrote down what was sealed; it is stopped and what it wrote is deleted'
}

# The server's commands run out of sight: it is started on a desktop of this session that is never shown, and what it
# starts for an entry opens its windows there, none on the screen. Its words go to the plan's files and it reads nothing.
# Where that cannot be done (a terminal whose desktops cannot be made so), nothing is started and $null is returned.
function Start-OutOfSight($Plan) {
    if (-not ('EnvsFleetSight' -as [type])) {
        try {
            Add-Type -TypeDefinition @'
using System; using System.ComponentModel; using System.Diagnostics; using System.Runtime.InteropServices;
public static class EnvsFleetSight {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct Startup { public int cb; public string reserved; public string desktop; public string title; public int x, y, width, height, columns, rows, fill, flags; public short show, reserved2; public IntPtr reserved3, input, output, error; }
    [StructLayout(LayoutKind.Sequential)] struct Info { public IntPtr process, thread; public int id, threadId; }
    [StructLayout(LayoutKind.Sequential)] struct Inherited { public int length; public IntPtr descriptor; public bool inherit; }
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateDesktop(string name, IntPtr device, IntPtr mode, int flags, uint access, IntPtr security);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateFile(string name, uint access, uint share, ref Inherited security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CreateProcess(string application, string command, IntPtr processSecurity, IntPtr threadSecurity, bool inherit, uint flags, IntPtr environment, string directory, ref Startup startup, out Info info);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr process, uint code);
    static IntPtr Open(string name, uint access, uint disposition) {
        Inherited security = new Inherited(); security.length = Marshal.SizeOf(security); security.inherit = true;
        IntPtr handle = CreateFile(name, access, 7, ref security, disposition, 0x80, IntPtr.Zero);
        if (handle == new IntPtr(-1)) { throw new Win32Exception(); }
        return handle;
    }
    // Started suspended, so the process is held (its handle and start time) before it can run and end.
    static IntPtr place = IntPtr.Zero;
    public static Process Start(string exe, string command, string desktop, string output, string error) {
        // Held for as long as this join runs: a desktop closed at once is gone before the server can take it.
        if (place == IntPtr.Zero) { place = CreateDesktop(desktop, IntPtr.Zero, IntPtr.Zero, 0, 0x10000000, IntPtr.Zero); }
        if (place == IntPtr.Zero) { throw new Win32Exception(); }
        IntPtr input = IntPtr.Zero, said = IntPtr.Zero, told = IntPtr.Zero;
        try {
            input = Open("NUL", 0x80000000, 3);
            said = Open(output, 0x40000000, 2);
            told = Open(error, 0x40000000, 2);
            Startup startup = new Startup(); startup.cb = Marshal.SizeOf(startup); startup.desktop = desktop; startup.flags = 0x101; startup.show = 0;
            startup.input = input; startup.output = said; startup.error = told;
            Info info;
            if (!CreateProcess(exe, command, IntPtr.Zero, IntPtr.Zero, true, 0x14, IntPtr.Zero, null, ref startup, out info)) { throw new Win32Exception(); }
            Process held = null;
            try { held = Process.GetProcessById(info.id); IntPtr own = held.Handle; DateTime began = held.StartTime; }
            catch { TerminateProcess(info.process, 1); CloseHandle(info.thread); CloseHandle(info.process); throw; }
            ResumeThread(info.thread);
            CloseHandle(info.thread); CloseHandle(info.process);
            return held;
        } finally {
            foreach (IntPtr handle in new IntPtr[] { input, said, told }) { if (handle != IntPtr.Zero) { CloseHandle(handle); } }
        }
    }
}
'@
        } catch { return $null }
    }
    $child = $null
    try { $child = [EnvsFleetSight]::Start($Plan.Exe, ('"' + $Plan.Exe + '" ' + $Plan.Arguments), (Get-Desktop $Plan), $Plan.Out, $Plan.Log) } catch { return $null }
    return $child
}

# The desktop a plan's process is started on, out of sight: only a server's plan names one.
function Get-Desktop($Plan) {
    if ($Plan -is [hashtable]) { return $Plan['Desktop'] }
    $named = $Plan.PSObject.Properties['Desktop']
    if ($null -ne $named) { return $named.Value }
    return $null
}

# Whether the running server was started by this join's ways: the plan's sight file holds the very mark of the process
# it was written for and the way it was started (unseen, or plain where unseen could not stand), so one from another
# start (or from a join that did not know it) is never believed.
function Test-Sight($Plan) {
    if (-not (Get-Desktop $Plan)) { return $true }
    if (-not ((Test-Path -LiteralPath $Plan.Sight -PathType Leaf) -and (Test-Path -LiteralPath $Plan.Mark -PathType Leaf))) { return $false }
    $mark = [IO.File]::ReadAllText($Plan.Mark)
    $sight = [IO.File]::ReadAllText($Plan.Sight)
    return ($sight -ceq ($mark + "`nunseen")) -or ($sight -ceq ($mark + "`nplain")) -or ($sight -ceq ($mark + "`nraised"))
}

# Whether this join runs elevated. An elevated server's entries show their commands on the screen even out of sight
# (seen on an elevated runner): such a server is said to be seen. It is left as it is: a run that is not elevated
# could not stop it.
function Test-Raised { return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

# Whether the running server is one that could not be started out of sight: what an entry runs is seen on this screen.
function Test-InSight($Plan) { return [bool](Get-Desktop $Plan) -and (Test-Sight $Plan) -and (([IO.File]::ReadAllText($Plan.Sight)).EndsWith("`nplain") -or ([IO.File]::ReadAllText($Plan.Sight)).EndsWith("`nraised")) }

# Makes the plan's connector the one running. It is left running when the join ends, so it is not started through
# Invoke-Tool: its output goes to this terminal's directory (the last start's, and the one before it), and what the
# plan adds to its environment is in this process's environment only for the moment of the start.
function Start-Connector($Plan, [int]$Settle = 5000) {
    # Whatever is running or was: what it wrote is held to the plan first, before any of it is kept as the old log.
    Assert-Unspoken $Plan
    $marked = Get-Marked $Plan.Mark
    if ($null -ne $marked -and (Test-SameFile $marked.Path $Plan.Exe) -and (Test-Sight $Plan)) { return 'running' }
    $null = Stop-Connector $Plan.Mark
    if (Test-Path -LiteralPath $Plan.Log -PathType Leaf) { Move-Item -LiteralPath $Plan.Log -Destination ($Plan.Log + '.old') -Force }
    # A server is tried out of sight first; where it cannot stand so, it is started as before, and its last word says so.
    # Anything else is started as before.
    $ways = if ((Get-Desktop $Plan)) { @('unseen', 'plain') } else { @('plain') }
    foreach ($way in $ways) {
        $saved = @{}
        $child = $null
        try {
            foreach ($name in @($Plan.Environment.Keys)) {
                $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
                [Environment]::SetEnvironmentVariable($name, $Plan.Environment[$name], 'Process')
            }
            if ($way -ceq 'unseen') { $child = Start-OutOfSight $Plan }
            else { $child = Start-Process -FilePath $Plan.Exe -ArgumentList $Plan.Arguments -WindowStyle Hidden -PassThru -RedirectStandardOutput $Plan.Out -RedirectStandardError $Plan.Log }
        } finally {
            foreach ($name in @($saved.Keys)) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
        }
        if ($null -eq $child) { continue }
        # It is marked the moment it exists, so a join that is cut short here leaves no process the next run cannot see.
        # The mark's file is the plan's: a process that has just started cannot be asked for its own yet.
        $began = $null
        try {
            $began = $child.StartTime.ToFileTimeUtc().ToString()
            $markText = $child.Id.ToString() + "`n" + $began + "`n" + [IO.Path]::GetFullPath($Plan.Exe)
            [IO.File]::WriteAllText($Plan.Mark, $markText, (New-Object Text.UTF8Encoding($false)))
            $word = $way
            if ($way -ceq 'unseen' -and (Test-Raised)) { $word = 'raised' }
            if ((Get-Desktop $Plan)) { [IO.File]::WriteAllText($Plan.Sight, ($markText + "`n" + $word), (New-Object Text.UTF8Encoding($false))) }
        } catch { $began = $null }
        if ($null -eq $began) {
            try { $child.Kill(); $null = $child.WaitForExit(10000) } catch { }
            if (Test-Path -LiteralPath $Plan.Mark) { Remove-Item -LiteralPath $Plan.Mark -Force }
            Stop-Join 'what this join started here could not be marked; it is stopped'
        }
        if (-not $child.WaitForExit($Settle)) { break }
        Remove-Item -LiteralPath $Plan.Mark -Force
        if ($way -cne 'unseen') { Stop-Join ('the ' + $Plan.What + ' of this terminal did not stay up; what it said is in this terminal''s directory') }
    }
    Assert-Unspoken $Plan
    return 'started'
}

# Makes the plan's server the one running, with the plan's keys and the plan's configuration. The keys are replaced
# whole and the server is not touched for them: it reads them at every entry. A configuration the pinned server does
# not take is never put in place; one it takes replaces the old, and only then is the server started again.
function Start-Server($Plan, [int]$Settle = 5000) {
    # Whether a key that could enter until now no longer can: the caller then cuts whoever is in.
    $before = @()
    if (Test-Path -LiteralPath $Plan.Keys -PathType Leaf) { $before = @([IO.File]::ReadAllLines($Plan.Keys) | Where-Object { $_ -ne '' }) }
    $now = @($Plan.KeysText -split "`n" | Where-Object { $_ -ne '' })
    $Plan.Shrunk = @($before | Where-Object { $now -cnotcontains $_ }).Count -gt 0
    $null = Set-Kept $Plan.Keys $Plan.KeysText
    foreach ($file in @($Plan.Keys, $Plan.HostKey)) { Protect-File $file }
    if (-not ((Test-Path -LiteralPath $Plan.Config -PathType Leaf) -and [IO.File]::ReadAllText($Plan.Config) -ceq $Plan.ConfigText)) {
        $next = $Plan.Config + '.next'
        [IO.File]::WriteAllText($next, $Plan.ConfigText, (New-Object Text.UTF8Encoding($false)))
        Protect-File $next
        try { $null = Invoke-Tool $Plan.Exe ('-t -f "' + $next + '"') } catch [InvalidOperationException] {
            Remove-Item -LiteralPath $next -Force
            Stop-Join 'the configuration of this terminal''s ssh server is not one the pinned server takes; nothing changed'
        }
        $null = Stop-Connector $Plan.Mark
        if (Test-Path -LiteralPath $Plan.Config -PathType Leaf) { [IO.File]::Replace($next, $Plan.Config, [NullString]::Value) } else { [IO.File]::Move($next, $Plan.Config) }
    }
    return Start-Connector $Plan $Settle
}

# This join, kept in this terminal's directory for its task to run: the one at the fleet's address, taken only when it
# is plain text that parses. One that is not leaves the copy this terminal has.
function Save-Join([string]$Base, [string]$Dir) {
    $text = Get-FleetText ($Base + 'adapters/join.ps1')
    if ($null -eq $text) { Stop-Join 'the join is not at its address; the one this terminal has stays' }
    $errors = $null
    $null = [Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors)
    # Nor is one that could not keep itself: it reads the fleet where this one does, and it holds this function.
    $keeps = $text.Contains("'" + $FleetBase + "'") -and $text -cmatch '(?m)^function Save-Join\('
    if ($text -cmatch '[^\x0A\x20-\x7E]' -or @($errors).Count -ne 0 -or -not $keeps) { Stop-Join 'the join at its address is not one this terminal takes; the one it has stays' }
    return Set-Kept (Join-Path $Dir 'join.ps1') $text
}

# The task that keeps this terminal what its row says: this user's, unelevated, no password; at this user's logon and
# every few minutes after; never two at once. It runs the kept join with -Run and nothing else, with no window.
function Get-TaskPlan($Settings, [string]$Dir, [string]$Identity) {
    $system = [Environment]::SystemDirectory
    return @{
        Name      = ($Settings.join.dir + '-' + $Identity)
        Execute   = (Join-Path $system 'conhost.exe')
        Arguments = ('--headless "' + (Join-Path $system 'WindowsPowerShell\v1.0\powershell.exe') + '" -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $Dir 'join.ps1') + '" ' + $Identity + ' -Run')
        Every     = 5
        Limit     = 10
    }
}

# The kept join is the newest one this terminal takes. One that is not there or is refused does not stop a terminal
# that already has one: the run goes on with the join it is, and says so. Only a terminal with none stops.
function Update-Join([string]$Base, [string]$Dir) {
    try { $null = Save-Join $Base $Dir } catch {
        # Whatever kept it from being taken -- refused, not there, or its file held by another.
        if (-not (Test-Path -LiteralPath (Join-Path $Dir 'join.ps1') -PathType Leaf)) { throw }
        $script:JoinWarn = 'a newer join was not taken'
    }
}

function Test-Task($Have, $Plan) {
    if ($null -eq $Have -or @($Have.Actions).Count -ne 1 -or @($Have.Triggers).Count -ne 2) { return $false }
    $logon, $timed = $Have.Triggers[0], $Have.Triggers[1]
    return ($Have.Actions[0].Execute -ceq $Plan.Execute -and $Have.Actions[0].Arguments -ceq $Plan.Arguments -and [string]$Have.State -cne 'Disabled' -and
        $logon.CimClass.CimClassName -ceq 'MSFT_TaskLogonTrigger' -and $timed.CimClass.CimClassName -ceq 'MSFT_TaskTimeTrigger' -and
        [string]$timed.Repetition.Interval -ceq ('PT' + $Plan.Every + 'M') -and [string]$timed.Repetition.Duration -eq '' -and
        [string]$Have.Settings.MultipleInstances -ceq 'IgnoreNew' -and [string]$Have.Principal.RunLevel -ceq 'Limited')
}

function Set-Task($Plan) {
    $have = Get-ScheduledTask -TaskName $Plan.Name -ErrorAction SilentlyContinue
    if (Test-Task $have $Plan) { return 'kept' }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute $Plan.Execute -Argument $Plan.Arguments
    $triggers = @((New-ScheduledTaskTrigger -AtLogOn -User $me),
                  (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes $Plan.Every)))
    $rules = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes $Plan.Limit) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    try { $null = Register-ScheduledTask -TaskName $Plan.Name -Action $action -Trigger $triggers -Settings $rules -Force } catch { Stop-Join 'the task that keeps this terminal could not be set' }
    return 'set'
}

# One run of the join. With -Run it is the only one at work in this terminal's directory -- a second finds the first
# at work and changes nothing -- and it leaves its last word there, for a run nobody watched: the moment, the state and
# the note, nothing sealed.
function Invoke-Join([string]$Identity, [bool]$AsPlace, [string]$Base, [string]$Root, [bool]$AndRun = $false, [bool]$AndTask = $false, [string]$From = '') {
    $script:JoinLock, $script:JoinDir, $script:JoinWarn = $null, $null, $null
    $word = $null
    try {
        $result = Invoke-JoinSteps $Identity $AsPlace $Base $Root $AndRun $AndTask $From
        if ($null -ne $script:JoinWarn) { $result.Note = $result.Note + '; ' + $script:JoinWarn }
        $word = [string]$result.State + ' ' + [string]$result.Note
        return $result
    } catch [InvalidOperationException], [TimeoutException] {
        $word = 'stopped ' + $_.Exception.Message
        throw
    } catch {
        # A failure the join has no word for: its kind is kept, never its message.
        $word = 'failed ' + $_.Exception.GetType().Name
        throw
    } finally {
        if ($AndRun -and $null -ne $script:JoinLock -and $null -ne $word) {
            try { [IO.File]::WriteAllText((Join-Path $script:JoinDir 'last'), ([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') + ' ' + $word + "`n"), (New-Object Text.UTF8Encoding($false))) } catch { }
        }
        if ($null -ne $script:JoinLock) { $script:JoinLock.Dispose(); $script:JoinLock = $null }
    }
}

function Enter-Run([string]$Dir) {
    # The lock is a file that exists only while a run holds it.
    try { $script:JoinLock = New-Object IO.FileStream((Join-Path $Dir 'lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 1, [IO.FileOptions]::DeleteOnClose) } catch [IO.IOException] { return $false }
    $script:JoinDir = $Dir
    return $true
}

function Invoke-JoinSteps([string]$Identity, [bool]$AsPlace, [string]$Base, [string]$Root, [bool]$AndRun, [bool]$AndTask, [string]$From) {
    if ($Identity -cnotmatch $FleetId) { Stop-Join 'the id is not a fleet id; nothing changed' }
    if ($Base -cnotmatch '/[a-z]+/$' -or -not (Test-Path -LiteralPath $Root -PathType Container)) { Stop-Join 'nothing changed' }
    $busy = @{ State = 'busy'; Row = $null; Note = 'another run of this join is at work here; nothing changed' }

    # 0. A kept join -- one run from beside this terminal's keys -- takes its successor before it reads anything it
    # could fail to know. Settings of a shape this join does not know stop this run; the next is the join that does.
    $ahead = $false
    $kept = $From -ne '' -and @(@('identity.age', 'enter', 'host') | Where-Object { Test-Path -LiteralPath (Join-Path $From $_) -PathType Leaf }).Count -eq 3
    if ($AndTask -and $kept) {
        if (-not (Enter-Run $From)) { return $busy }
        Update-Join $Base $From
        $ahead = $true
    }

    # 1. The settings, before anything is created.
    $text = Get-FleetText ($Base + 'contracts/fleet-settings.jsonl')
    if ($null -eq $text) { Stop-Join 'the fleet''s settings are not there; nothing changed' }
    $settings = Read-Settings $text
    $words = @($settings.origins.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)

    # 2. This terminal's keys: all three or none. A directory that holds some of them is not filled in.
    $dir = Join-Path $Root $settings.join.dir
    # A join kept beside a terminal's keys is that terminal's: settings that name another directory would make a
    # second terminal of it here, so it stops (what it runs stays running) until a hand decides.
    if ($kept -and [IO.Path]::GetFullPath($From).TrimEnd('\') -ine [IO.Path]::GetFullPath($dir).TrimEnd('\')) {
        Stop-Join 'this join is kept in a directory the settings no longer name; nothing changed'
    }
    $login = [Environment]::UserName
    $age, $enter, $hostKey = (Join-Path $dir 'identity.age'), (Join-Path $dir 'enter'), (Join-Path $dir 'host')
    $have = @(@($age, $enter, $hostKey) | Where-Object { Test-Path -LiteralPath $_ })
    if ($have.Count -ne 0 -and $have.Count -ne 3) {
        Stop-Join 'this terminal holds some of its keys and not all; retire it (remove its row and its directory) and join again'
    }
    $fresh = -not (Test-Path -LiteralPath $dir)
    # A terminal that has its keys is worked on by one run at a time, with -Run or without.
    if ($have.Count -eq 3) {
        if ($null -eq $script:JoinLock -and -not (Enter-Run $dir)) { return $busy }
        # The newest join first, before anything else of this run can fail: a join that is broken further on still
        # takes its successor.
        if ($AndTask -and -not $ahead) { Update-Join $Base $dir }
    }
    try {
        if ($fresh) { $null = New-Item -ItemType Directory -Path $dir }
        # Before a key exists the directory is made this user's alone, whoever made it and whatever it inherited.
        if ($have.Count -eq 0) { Protect-Dir $dir }
        $keygen = Find-Tool (Get-Binary $settings 'age' $dir) 'age-keygen.exe'
        $sshKeygen = Find-Tool (Get-Binary $settings 'openssh' $dir) 'ssh-keygen.exe'
        if ($have.Count -eq 0) {
            $null = Invoke-Tool $keygen ('-o "' + $age + '"')
            $null = Invoke-Tool $sshKeygen ('-q -t ed25519 -N "" -C "" -f "' + $enter + '"')
            $null = Invoke-Tool $sshKeygen ('-q -t ed25519 -N "" -C "" -f "' + $hostKey + '"')
        }
    } catch {
        if ($fresh -and (Test-Path -LiteralPath $dir)) { Remove-Item -LiteralPath $dir -Recurse -Force }
        throw
    }
    $recipient = (Invoke-Tool $keygen ('-y "' + $age + '"')).Trim()
    if ($recipient -cnotmatch '^age1[02-9ac-hj-np-z]{58}$') { Stop-Join 'a key of this terminal is not readable' }
    # The run that made the keys is the one at work from here on: its task may start before it ends.
    if ($AndRun -and $null -eq $script:JoinLock -and -not (Enter-Run $dir)) { return $busy }
    $enterKey, $knownAs = (Read-PublicKey ($enter + '.pub')), (Read-PublicKey ($hostKey + '.pub'))
    # What entering reads is kept here: the settings this run knew, and below the list it could read.
    $null = Set-Kept (Join-Path $dir 'settings.json') $text
    # From here this terminal keeps itself: the kept join and its task, whatever state the rest of this run finds.
    if ($AndTask) {
        if ($have.Count -eq 0) { Update-Join $Base $dir }
        $null = Set-Task (Get-TaskPlan $settings $dir $Identity)
    }

    # 3. The list. No row yet: the row is printed, as often as asked, and nothing else happens.
    $list = Get-FleetText ($Base + 'contracts/fleet.jsonl')
    if ($null -eq $list) { Stop-Join 'the fleet''s list is not there' }
    $mine = $null
    $keys = @()
    foreach ($line in ($list -split "`n")) {
        if ($line.Trim() -eq '') { continue }
        try { $row = ConvertFrom-Json $line } catch { Stop-Join 'the fleet''s list is not readable' }
        if ($row.id -ceq $Identity) { $mine = $row }
        # Every row's key is a key of the fleet: one that is not the shape of a key stops the join, it is not skipped.
        $key = $null
        try { $key = $row.ssh_key } catch { }
        if (-not ($key -is [string]) -or $key -cnotmatch $FleetKey) { Stop-Join 'the fleet''s list is not readable' }
        $keys += $key
    }
    $null = Set-Kept (Join-Path $dir 'fleet.jsonl') $list
    $connectorMark, $serverMark = (Join-Path $dir 'connector.mark'), (Join-Path $dir 'server.mark')
    if ($null -eq $mine) {
        # -Run on a terminal whose row is gone from a list that was read: it is retired, and its connector stops.
        if ($AndRun) { $null = Stop-Connector $connectorMark; $null = Stop-Connector $serverMark }
        $offered = @()
        if ($AsPlace) { $offered = $words }
        # The server looks the row's name up among this terminal's own accounts: an account of a domain is not one.
        if ($offered.Count -gt 0 -and (Test-Foreign ([Environment]::UserDomainName) ([Environment]::MachineName))) { Stop-Join 'this account is not one of this terminal''s own; join as a local account' }
        if ($offered.Count -gt 0 -and $login -cnotmatch $FleetLogin) { Stop-Join 'the name of this account cannot be written in a row; join as an account whose name is letters, digits, dot, hyphen or underscore' }
        $nextStep = if ($AndTask) { 'The task retries while you are logged on; no manual rerun is needed' }
                    else { 'Run this join again after the row is merged and applied' }
        return @{ State = 'row'; Row = (Format-Row $Identity $offered $recipient $enterKey $knownAs $login)
                  Note = 'this is the row of this terminal: add it to the fleet''s list. ' + $nextStep + ' (the list is read through a cache: allow a few minutes)' }
    }
    $names = @($mine.PSObject.Properties | ForEach-Object { $_.Name })
    $entered = @($mine.entrances).Count -gt 0
    $same = $mine.os -ceq $FleetSystem -and $mine.recipient -ceq $recipient -and $mine.ssh_key -ceq $enterKey
    if ($same -and $entered) { $same = ($names -ccontains 'host_key') -and $mine.host_key -ceq $knownAs }
    # The login is this account's, whatever case the row writes it in: the row's own text is what others enter under.
    if ($same -and $entered) { $same = ($names -ccontains 'login') -and $mine.login -is [string] -and $mine.login -ieq $login }
    if (-not $same) {
        Stop-Join 'the row of this id holds public values that are not this terminal''s; retire it (remove the row, apply, remove this directory) and join again'
    }
    if ($AsPlace -and -not $entered) { Stop-Join 'the row of this id offers no entrance and -Place asks for one; the row decides' }

    # 4. The seal: its one recipient is read in the clear, before anything is opened.
    $branch = $settings.sealed.ref -creplace '^refs/heads/', ''
    $sealed = Get-FleetText (($Base -creplace '[a-z]+/$', '') + $branch + '/' + $Identity + $settings.sealed.suffix)
    if ($null -eq $sealed) {
        return @{ State = 'awaited'; Row = $null
                  Note = 'the row is in the list and its seal is not published yet: it is published by the apply that follows the merge (read through a cache: allow a few minutes)' }
    }
    $addressed = @([regex]::Matches($sealed, '(?m)^\s*(?:-\s+)?recipient:\s*(\S+)\s*$') | ForEach-Object { $_.Groups[1].Value })
    if ($addressed.Count -ne 1 -or $addressed[0] -cne $recipient) {
        Stop-Join 'the seal of this id is not addressed to this terminal alone; retire it (remove the row, apply, remove this directory) and join again'
    }
    # The seal's own bytes are what this terminal keeps, and only once they open and hold what the row asks for; a
    # newer seal that does replaces them. What they hold is opened here to be held to the row, and let go.
    $copy = Join-Path $dir 'sealed'
    $next = $copy + '.next'
    [IO.File]::WriteAllText($next, $sealed, (New-Object Text.UTF8Encoding($false)))
    try {
        $held = Open-Seal $settings $dir $next $entered
        if ((Test-Path -LiteralPath $copy -PathType Leaf) -and [IO.File]::ReadAllText($copy) -ceq $sealed) {
            Remove-Item -LiteralPath $next -Force
        } elseif (Test-Path -LiteralPath $copy -PathType Leaf) {
            [IO.File]::Replace($next, $copy, [NullString]::Value)
        } else {
            [IO.File]::Move($next, $copy)
        }
    } catch {
        if (Test-Path -LiteralPath $next) { Remove-Item -LiteralPath $next -Force }
        throw
    }
    $note = 'the seal of this id is this terminal''s and holds what its row asks for'
    if (-not $AndRun) { return @{ State = 'sealed'; Row = $null; Note = $note } }

    # 5. -Run: this terminal is made what its row says. A row that offers nothing runs no connector of this join's.
    # What is started is started server first, connector after; what is stopped, connector first.
    if (-not $entered) {
        $null = Stop-Connector $connectorMark
        $null = Stop-Connector $serverMark
        return @{ State = 'sealed'; Row = $null; Note = ($note + '; its row offers no entrance, so this join runs no connector here') }
    }
    $server = $null
    if (@($mine.entrances) -ccontains $FleetServerWord) {
        $serverPlan = Get-ServerPlan $settings $dir $keys
        $server = Start-Server $serverPlan
        # A key left the list: the connector is started again, so whoever entered with it is no longer in. (A run
        # that is cut between the keys and this does not cut them: the next run sees no key leave.)
        if ($serverPlan.Shrunk) { $null = Stop-Connector $connectorMark }
    } else { $null = Stop-Connector $serverMark }
    $state = Start-Connector (Get-RunPlan $settings $dir $held)
    $said = 'the connector of this terminal is ' + $state.Replace('started', 'started and running')
    if ($null -ne $server) {
        $said += '; its ssh server is ' + $server.Replace('started', 'started and running')
        if (Test-InSight $serverPlan) { $said += ' (what an entry runs is seen on this screen: it could not start out of sight here, or was started elevated)' }
    }
    if ($server -ceq 'started') { $state = 'started' }
    return @{ State = $state; Row = $null; Note = $said }
}

if ($MyInvocation.InvocationName -ne '.') {
    $data = $env:LOCALAPPDATA
    try {
        Assert-Asked $Enter $Place.IsPresent $Run.IsPresent $Command
        if ($Enter -ne '') { exit (Invoke-Enter $Id $Enter $Command $FleetBase $data $PSScriptRoot) }
        $result = Invoke-Join $Id $Place.IsPresent $FleetBase $data $Run.IsPresent $Run.IsPresent $PSScriptRoot
        if ($null -ne $result.Row) { [Console]::Out.Write($result.Row + "`n") }
        [Console]::Error.WriteLine('join: ' + $result.Note + '.')
        exit 0
    } catch [InvalidOperationException], [TimeoutException] {
        [Console]::Error.WriteLine($_.Exception.Message + '.')
        exit 2
    } catch {
        [Console]::Error.WriteLine('join: failed; see the state of this terminal''s directory before running again.')
        exit 2
    }
}
