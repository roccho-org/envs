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
$real = [IO.File]::ReadAllText((Join-Path $source 'contracts\fleet-settings.jsonl'))
$decided = ConvertFrom-Json $real
$sealedDir = Join-Path $site ($decided.sealed.ref -creplace '^refs/heads/', '')
$null = New-Item -ItemType Directory -Path $sealedDir
$settingsFile = Join-Path $site 'proposals\contracts\fleet-settings.jsonl'
$listFile = Join-Path $site 'proposals\contracts\fleet.jsonl'
$plain = New-Object Text.UTF8Encoding($false)
function Set-Site([string]$Path, [string]$Text) { [IO.File]::WriteAllText($Path, $Text, $plain) }
Set-Site $settingsFile $real
Set-Site $listFile ''
$null = New-Item -ItemType Directory -Path (Join-Path $site 'proposals\adapters')
$joinFile = Join-Path $site 'proposals\adapters\join.ps1'
$joinText = [IO.File]::ReadAllText((Join-Path $source 'adapters\join.ps1')).Replace("`r`n", "`n")
Set-Site $joinFile $joinText
$taskNames = @()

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
# (The list this terminal keeps for entering is a copy of the site's, and changes with it: it is not counted here.)
function Tree { return @(Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object { $_.Name -cne 'fleet.jsonl' } | Sort-Object FullName | ForEach-Object { $_.FullName + ' ' + (Get-FileHash -LiteralPath $_.FullName).Hash }) -join "`n" }

try {
    for ($wait = 0; $wait -lt 100; $wait++) {
        try { $null = (New-Object Net.WebClient).DownloadData($base + 'contracts/fleet.jsonl'); break } catch { Start-Sleep -Milliseconds 200 }
    }

    # Loading the join runs nothing and writes nothing.
    # (The join's own parameters are variables of this scope once it is loaded: $Id, $Place and $Run are not used here.)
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
    # A failure the join has no word for: one fixed line that names no path and no error, and nothing on standard output.
    $info.Arguments = $info.Arguments -creplace 'Probe0$', 'probe0'
    $info.EnvironmentVariables['LOCALAPPDATA'] = ''
    $child = [Diagnostics.Process]::Start($info)
    $errors = $child.StandardError.ReadToEndAsync()
    $printed = $child.StandardOutput.ReadToEnd()
    $child.WaitForExit()
    $lines = @($errors.Result -split "`r?`n" | Where-Object { $_ -ne '' })
    Check ($child.ExitCode -eq 2 -and $printed -ceq '' -and $lines.Count -eq 1 -and $lines[0] -cmatch '^join: failed; ' -and $lines[0] -cnotmatch '[\\/]|Exception') "the entrance's unnamed failure: exit $($child.ExitCode), out '$printed', err $($errors.Result)"
    Check (@(Get-ChildItem -LiteralPath $root).Count -eq 0) 'the failed entrance wrote something'

    # The settings come first: a shape the join does not know stops it before anything is created. The same three
    # changes are refused by the reader in checks/test_fleet.py.
    foreach ($change in @(
            { param($value) $value.kind = 'envs.fleetSettings.v2' },
            { param($value) $value | Add-Member -NotePropertyName extra -NotePropertyValue 1 },
            { param($value) $value.origins.ssh.windows = '2222' },
            { param($value) $value.zone = 'Example.test' },
            { param($value) $value.service_token_duration = '525600m' },
            { param($value) $value.PSObject.Properties.Remove('zone') })) {
        $bad = ConvertFrom-Json $real
        & $change $bad
        Set-Site $settingsFile (ConvertTo-Json $bad -Depth 8)
        Refused { Invoke-Probe 'probe0' $false } 'settings are not the shape' 'a settings shape the join does not know'
        Check (-not (Test-Path -LiteralPath $dir)) 'refused settings left a directory'
    }
    Refused { Invoke-Probe 'Probe0' $false } 'not a fleet id' 'an id of another shape'
    $limitId = ('a' * 20) + '.' + ('b' * 20) + '.' + ('c' * 10)
    Check ($limitId -cmatch $FleetId) 'a 52-byte id was refused'
    foreach ($role in @($false, $true)) {
        Refused { Invoke-Probe ($limitId + 'c') $role } 'not a fleet id' 'a 53-byte id'
        Refused { Invoke-Probe ($limitId + "`n") $role } 'not a fleet id' 'an id ending in LF'
    }
    Check (-not (Test-Path -LiteralPath $dir)) 'a refused id left a directory'

    # A tool that does not finish is stopped at its limit: the join says so, does not wait on it, and leaves no child.
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $stopped = $false
    try { $null = Invoke-Tool 'powershell.exe' '-NoProfile -Command "Start-Sleep 60 # envs-join-test-sleeper"' @{} 2000 } catch [TimeoutException] {
        $stopped = $_.Exception.Message -ceq 'join: a pinned tool did not finish; nothing changed'
    }
    Check ($stopped -and $watch.Elapsed.TotalSeconds -lt 30) "a tool that does not finish: stopped $stopped after $($watch.Elapsed.TotalSeconds) s"
    Start-Sleep -Milliseconds 500
    Check (@(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains('envs-join-test-sleeper') -and $_.ProcessId -ne $PID }).Count -eq 0) 'the stopped tool is still running'

    # A fetched tool that is not the pinned one: deleted, nothing of it runs, nothing is left.
    $bad = ConvertFrom-Json $real
    $bad.binaries.windows.age.sha256 = '0' * 64
    Set-Site $settingsFile (ConvertTo-Json $bad -Depth 8)
    Refused { Invoke-Probe 'probe0' $false } 'not the pinned one' 'a tool with another digest'
    Check (-not (Test-Path -LiteralPath $dir)) 'a refused tool left a directory'
    Set-Site $settingsFile $real

    # Every pinned tool is at its address and is the pinned bytes. An unpacking that was cut short is cleared, not used.
    $spare = Join-Path $work 'tools'
    $cut = Join-Path $spare ('tools\openssh-' + $decided.binaries.windows.openssh.sha256.Substring(0, 16) + '.part')
    $null = New-Item -ItemType Directory -Path $spare, $cut
    Set-Site (Join-Path $cut 'ssh-keygen.exe') 'cut short'
    foreach ($name in $FleetTools) { $null = Get-Binary (Read-Settings $real) $name $spare }
    Check (-not (Test-Path -LiteralPath $cut) -and @(Get-ChildItem -LiteralPath $spare -Recurse -File -Filter 'ssh-keygen.exe').Count -eq 1) 'a cut unpacking was kept'

    # Bootstrap a place with no keys. Capture the task plan, then simulate its -Run calls against the same site.
    # Do not register a live task for this fixture. Registration itself is tested separately below.
    & {
        $homeRoot = Join-Path $work 'bootstrap'
        $placeDir = Join-Path $homeRoot $decided.join.dir
        $null = New-Item -ItemType Directory -Path $homeRoot
        Copy-Item -LiteralPath $spare -Destination $placeDir -Recurse
        $capture = @{}
        function Set-Task($Plan) { $capture.Plan = $Plan }
        $start = Invoke-Join 'probe2' $true $base $homeRoot $true $true
        $place = ConvertFrom-Json $start.Row
        Check ($start.State -ceq 'row' -and $place.id -ceq 'probe2' -and $place.entrances -ccontains 'ssh') 'no initial place row'
        Check ($capture.Plan.Arguments.EndsWith('-File "' + (Join-Path $placeDir 'join.ps1') + '" probe2 -Run')) 'unexpected bootstrap task'
        Check ($start.Note -cmatch 'task retries while you are logged on' -and $start.Note -cnotmatch 'Run this join again') 'manual retry requested despite task'
        $retry = Invoke-Join 'probe2' $false $base $homeRoot $true $true $placeDir
        $pending = ConvertFrom-Json $retry.Row
        Check ($retry.State -ceq 'row' -and $pending.id -ceq $place.id -and $pending.recipient -ceq $place.recipient -and $pending.ssh_key -ceq $place.ssh_key) 'retry changed the pending identity'
        Check ($pending.entrances.Count -eq 0) 'a retry without -Place proposed an entrance'
        # Approval uses the original -Place output, not the retry's client-only row.
        Set-Site $listFile ($start.Row + "`n")
        $approved = Invoke-Join 'probe2' $false $base $homeRoot $true $true $placeDir
        Check ($approved.State -ceq 'awaited' -and $null -eq $approved.Row) 'retry did not accept the original place row before sealing'
        Set-Site $listFile ''
    }

    # No key: the tools, the three keys, and the row. Again: the same bytes, and nothing here changes. The directory
    # is there before the join and open to whoever its parent is open to: the join makes it this user's alone before a
    # key exists.
    $null = New-Item -ItemType Directory -Path $dir
    $first = Invoke-Probe 'probe0' $false
    Check ($first.State -ceq 'row' -and $first.Note -cmatch 'Run this join again') 'the first run without a task needs a manual retry'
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
    Check ((@($shape.PSObject.Properties | ForEach-Object { $_.Name }) -join ' ') -ceq 'id kind os entrances recipient ssh_key host_key login' -and $shape.login -ceq [Environment]::UserName) "the place row's keys: $($offer.Row)"
    Check ((@((ConvertFrom-Json $first.Row).PSObject.Properties | ForEach-Object { $_.Name }) -join ' ') -ceq 'id kind os entrances recipient ssh_key') 'a row that offers nothing names a login'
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
            ($offer.Row -creplace ',"host_key":"[^"]+"', (',"host_key":"' + $shape.ssh_key + '"')),
            ($offer.Row -creplace ',"login":"[^"]+"', ',"login":"nosuchname0"'), ($offer.Row -creplace ',"login":"[^"]+"', ''))) {
        Set-Site $listFile ($row + "`n")
        Refused { Invoke-Probe 'probe0' $false } 'not this terminal' 'a row of other public values'
    }
    # The login is this account's in whatever case the row writes it.
    Set-Site $listFile (($offer.Row -creplace ',"login":"[^"]+"', (',"login":"' + [Environment]::UserName.ToUpperInvariant() + '"')) + "`n")
    Check ((Invoke-Probe 'probe0' $false).State -ceq 'awaited') 'a login written in another case is not this terminal''s'
    Set-Site $listFile ($offer.Row + "`n")

    # The seal, made by the real pinned sops for the recipient created above, holding stand-in values. Its one
    # recipient is read in the clear first; not there is awaited, could not ask is not.
    $sops = Get-Binary (Read-Settings $real) 'sops' $spare
    $ageKeygen = Find-Tool (Get-Binary (Read-Settings $real) 'age' $spare) 'age-keygen.exe'
    $values = @{ FLEET_ACCESS_CLIENT_ID = ('i' * 32) + '.access'; FLEET_ACCESS_CLIENT_SECRET = 's' * 64; FLEET_TUNNEL_TOKEN = 't' * 120 }
    function New-Seal([string[]]$Names, [string]$Recipient) {
        $clear = Join-Path $work 'clear.json'
        Set-Site $clear ('{' + (@($Names | ForEach-Object { '"' + $_ + '":"' + $values[$_] + '"' }) -join ',') + '}')
        try { return Invoke-Tool $sops ('--encrypt --age ' + $Recipient + ' --input-type json --output-type yaml "' + $clear + '"') }
        finally { Remove-Item -LiteralPath $clear -Force }
    }
    $all = @('FLEET_ACCESS_CLIENT_ID', 'FLEET_ACCESS_CLIENT_SECRET', 'FLEET_TUNNEL_TOKEN')
    $sealFile = Join-Path $sealedDir ('probe0' + $decided.sealed.suffix)
    $strangerKey = Join-Path $work 'stranger.age'
    $null = Invoke-Tool $ageKeygen ('-o "' + $strangerKey + '"')
    $stranger = (Invoke-Tool $ageKeygen ('-y "' + $strangerKey + '"')).Trim()
    Set-Site ($sealFile + '.broken') ''
    Refused { Invoke-Probe 'probe0' $false } 'could not be read' 'a seal that could not be asked for'
    Remove-Item -LiteralPath ($sealFile + '.broken')
    # Addressed to another, or to two: refused on the recipient in the clear, before the tool is asked to open anything.
    Set-Site $sealFile (New-Seal $all $stranger)
    Refused { Invoke-Probe 'probe0' $false } 'not addressed to this terminal alone' 'a seal for another'
    Set-Site $sealFile (New-Seal $all ($shape.recipient + ',' + $stranger))
    Refused { Invoke-Probe 'probe0' $false } 'not addressed to this terminal alone' 'a seal for two'
    # It names this terminal and this terminal cannot open it.
    Set-Site $sealFile ((New-Seal $all $stranger).Replace($stranger, $shape.recipient))
    Refused { Invoke-Probe 'probe0' $false } 'not one this terminal opens' 'a seal that only names this terminal'
    # It opens and does not hold what the row asks for: a place's seal without its Tunnel's token.
    Set-Site $sealFile (New-Seal $all[0..1] $shape.recipient)
    Refused { Invoke-Probe 'probe0' $false } 'does not hold what its row asks for' 'a place''s seal without a tunnel token'
    Check (-not (Test-Path -LiteralPath (Join-Path $dir 'sealed')) -and -not (Test-Path -LiteralPath (Join-Path $dir 'sealed.next'))) 'a refused seal was kept'
    # This terminal's seal: kept as its sealed bytes, opened, held to the row. Again: nothing changes. It is opened by
    # this terminal's own identity and no other the environment may offer.
    $env:SOPS_AGE_KEY_FILE = $strangerKey
    $env:SOPS_AGE_KEY = 'AGE-SECRET-KEY-1' + ('Q' * 58)
    $good = New-Seal $all $shape.recipient
    Set-Site $sealFile $good
    Check ((Invoke-Probe 'probe0' $false).State -ceq 'sealed') 'a seal for this terminal is not sealed'
    Check ([IO.File]::ReadAllText((Join-Path $dir 'sealed')) -ceq $good) 'the kept seal is not the seal''s bytes'
    $kept = Tree
    Check ((Invoke-Probe 'probe0' $false).State -ceq 'sealed' -and (Tree) -ceq $kept) 'a second run on the same seal changed something'
    $opened = Open-Seal (Read-Settings $real) $dir (Join-Path $dir 'sealed') $true
    Check ($opened.FLEET_TUNNEL_TOKEN -ceq $values.FLEET_TUNNEL_TOKEN -and $opened.FLEET_ACCESS_CLIENT_SECRET -ceq $values.FLEET_ACCESS_CLIENT_SECRET) 'the seal does not open to what was sealed'
    # With the environment's identity the stranger's and this terminal's own left out, the same seal does not open: the
    # join's child is given this terminal's identity alone.
    Refused { $null = Invoke-Tool $sops ('--decrypt --input-type yaml --output-type json "' + (Join-Path $dir 'sealed') + '"') } 'a pinned tool failed' 'the seal opened by an identity of the environment'
    Remove-Item Env:SOPS_AGE_KEY_FILE, Env:SOPS_AGE_KEY
    # A client's row and seal: two fields, and a third is refused.
    Set-Site $listFile ($first.Row + "`n")
    Refused { Invoke-Probe 'probe0' $false } 'does not hold what its row asks for' 'a client''s seal with a tunnel token'
    Check ((Tree) -ceq $kept) 'a refused seal replaced the kept one'
    Set-Site $sealFile (New-Seal $all[0..1] $shape.recipient)
    Check ((Invoke-Probe 'probe0' $false).State -ceq 'sealed') 'a client''s seal is not sealed'
    Set-Site $listFile ($offer.Row + "`n")
    # Nothing a seal held is written under this terminal's directory or said.
    foreach ($file in @(Get-ChildItem -LiteralPath $dir -File)) {
        $content = [IO.File]::ReadAllText($file.FullName)
        foreach ($value in $values.Values) { Check (-not $content.Contains($value)) "a sealed value is written in $($file.Name)" }
    }
    foreach ($value in $values.Values) { Check (-not $script:said.ToString().Contains($value)) 'a sealed value was said' }

    # The pinned connector takes its tokens from its environment, as the join will give them: never an argument.
    $cloudflared = Get-Binary (Read-Settings $real) 'cloudflared' $spare
    Check ((Invoke-Tool $cloudflared 'tunnel run --help') -cmatch 'TUNNEL_TOKEN(?![A-Z_])') 'the pinned connector does not read its token from its environment'
    $help = Invoke-Tool $cloudflared 'access ssh --help'
    Check ($help -cmatch 'TUNNEL_SERVICE_TOKEN_ID(?![A-Z_])' -and $help -cmatch 'TUNNEL_SERVICE_TOKEN_SECRET(?![A-Z_])') 'the pinned connector does not read a service token from its environment'
    # Nothing said holds a private key.
    $spoken = $script:said.ToString()
    foreach ($name in 'identity.age', 'enter', 'host') {
        foreach ($line in [IO.File]::ReadAllLines((Join-Path $dir $name))) {
            if ($line.Length -ge 40 -and $line -cnotmatch '^(#|-----)') { Check (-not $spoken.Contains($line)) "a private line of $name was said" }
        }
    }

    # -Run where there is nothing to run: a row that offers no entrance. Nothing is started and nothing is marked.
    $mark = Join-Path $dir 'connector.mark'
    Set-Site $listFile ($first.Row + "`n")
    $quiet = Invoke-Join 'probe0' $false $base $root $true
    Check ($quiet.State -ceq 'sealed' -and $quiet.Note -cmatch 'runs no connector' -and -not (Test-Path -LiteralPath $mark)) 'a row that offers nothing ran something'
    # -Run where the seal is not there yet: awaited, as without it.
    Remove-Item -LiteralPath $sealFile
    Check ((Invoke-Join 'probe0' $false $base $root $true).State -ceq 'awaited' -and -not (Test-Path -LiteralPath $mark)) '-Run without a seal is not awaited'
    Set-Site $listFile ($offer.Row + "`n")
    Set-Site $sealFile $good
    # The plan: the pinned connector in this terminal's directory, arguments that hold nothing sealed, and the
    # Tunnel's token added to the child's environment and nowhere else.
    $plan = Get-RunPlan (Read-Settings $real) $dir $opened
    Check ($plan.Exe -ceq (Get-Binary (Read-Settings $real) 'cloudflared' $dir) -and $plan.Exe.StartsWith($dir + '\')) 'the plan''s connector is not the pinned one in this directory'
    Check ((@($plan.Environment.Keys) -join ' ') -ceq 'TUNNEL_TOKEN' -and $plan.Environment.TUNNEL_TOKEN -ceq $values.FLEET_TUNNEL_TOKEN) 'the plan does not give the token in the environment alone'
    foreach ($value in $values.Values) { Check (-not ($plan.Arguments + $plan.Exe + $plan.Log + $plan.Out + $plan.Mark).Contains($value)) 'the plan holds a sealed value outside the environment' }
    Check ($plan.Arguments -ceq 'tunnel --no-autoupdate run' -and $plan.Mark -ceq $mark) "the plan's arguments: $($plan.Arguments)"
    # The real pinned connector, given a token that is not one, does not stay up: the join says so and marks nothing.
    # (A connector that reaches its Tunnel is first seen on a real terminal: that takes a real token.)
    Refused { Invoke-Join 'probe0' $false $base $root $true } 'did not stay up' 'a connector that does not stay up'
    Check (-not (Test-Path -LiteralPath $mark) -and -not (Test-Path Env:TUNNEL_TOKEN)) 'a connector that did not stay up left a mark or its token in this process'
    # The same start with a stand-in that stays up and says how long its token is: started, marked, and given the
    # token. Again: it is the one running, and nothing is started.
    $shell = (Get-Command powershell.exe).Source
    $witness = Join-Path $work 'witness'
    $standIn = @{ Exe = $shell; Environment = $plan.Environment; Log = $plan.Log; Out = $plan.Out; Mark = $plan.Mark
                  Arguments = '-NoProfile -Command "[IO.File]::WriteAllText(''' + $witness + ''', [string]$env:TUNNEL_TOKEN.Length); Start-Sleep 300"' }
    Check ((Start-Connector $standIn 2000) -ceq 'started') 'the stand-in connector was not started'
    $one = Get-Marked $mark
    for ($wait = 0; $wait -lt 100 -and -not (Test-Path -LiteralPath $witness); $wait++) { Start-Sleep -Milliseconds 200 }
    Check ($null -ne $one -and [IO.File]::ReadAllText($witness) -ceq [string]$values.FLEET_TUNNEL_TOKEN.Length) 'the started connector was not given its token'
    Check (-not (Test-Path Env:TUNNEL_TOKEN)) 'the token stayed in this process''s environment'
    Check ((Start-Connector $standIn 2000) -ceq 'running' -and (Get-Marked $mark).Process.Id -eq $one.Process.Id) 'a running connector was started again'
    # A mark whose process id is another process's is not believed.
    $marked = [IO.File]::ReadAllText($mark)
    Set-Site $mark ($marked -creplace '^[0-9]+', [string]$PID)
    Check ($null -eq (Get-Marked $mark)) 'a mark that names another process was believed'
    Set-Site $mark $marked
    # It died: the next run starts it again.
    $one.Process.Kill(); $null = $one.Process.WaitForExit(10000)
    Check ($null -eq (Get-Marked $mark)) 'a dead connector is still marked as running'
    Check ((Start-Connector $standIn 2000) -ceq 'started' -and (Test-Path -LiteralPath ($plan.Log + '.old'))) 'a dead connector was not started again'
    $two = Get-Marked $mark
    # The pinned tool changed: the one running is stopped and the new one started.
    $moved = @{ Exe = (Get-Command ping.exe).Source; Arguments = '-n 300 localhost'; Environment = @{}; Log = $plan.Log; Out = $plan.Out; Mark = $plan.Mark }
    Check ((Start-Connector $moved 2000) -ceq 'started' -and $two.Process.HasExited) 'a connector of another tool was left running'
    $three = Get-Marked $mark
    Check ($null -ne $three -and $three.Path -ieq $moved.Exe) 'the new connector is not the one marked'
    # Another spelling of the same file is the same connector: it is not started again.
    $spelled = $moved.Clone(); $spelled.Exe = (Split-Path -Parent $moved.Exe) + '\.\' + (Split-Path -Leaf $moved.Exe).ToUpperInvariant()
    Check ((Start-Connector $spelled 2000) -ceq 'running' -and (Get-Marked $mark).Process.Id -eq $three.Process.Id) 'another spelling of the same tool was started again'
    # The list is not there: nothing is stopped. The row is gone from a list that is there: the terminal is retired
    # and -Run stops its connector.
    Remove-Item -LiteralPath $listFile
    Refused { Invoke-Join 'probe0' $false $base $root $true } 'list is not there' 'a list that is not there'
    Check (-not $three.Process.HasExited -and $null -ne (Get-Marked $mark)) 'a list that is not there stopped the connector'
    Set-Site $listFile ''
    Check ((Invoke-Join 'probe0' $false $base $root $false).State -ceq 'row' -and -not $three.Process.HasExited) 'a join without -Run stopped the connector'
    Check ((Invoke-Join 'probe0' $false $base $root $true).State -ceq 'row' -and $three.Process.HasExited -and -not (Test-Path -LiteralPath $mark)) 'a retired terminal kept its connector'
    Check ((Start-Connector $moved 2000) -ceq 'started') 'the connector was not started after the retirement'
    $three = Get-Marked $mark
    # A connector that writes down what it was given: stopped, and what it wrote is deleted. It is seen at the start
    # or, when it writes later, at the next run.
    $null = Stop-Connector $mark
    $loud = @{ Exe = $shell; Environment = $plan.Environment; Log = $plan.Log; Out = $plan.Out; Mark = $plan.Mark
               Arguments = '-NoProfile -Command "[Console]::Out.WriteLine($env:TUNNEL_TOKEN); [Console]::Out.Flush(); Start-Sleep 300"' }
    $caught = 0
    for ($turn = 0; $turn -lt 2 -and $caught -eq 0; $turn++) {
        try { $null = Start-Connector $loud 2000 } catch [InvalidOperationException] {
            Check ($_.Exception.Message -cmatch 'wrote down what was sealed') "a loud connector was refused with: $($_.Exception.Message)"
            $caught = 1
        }
        for ($wait = 0; $caught -eq 0 -and $wait -lt 100 -and -not (Test-Spoken $loud); $wait++) { Start-Sleep -Milliseconds 200 }
    }
    Check ($caught -eq 1 -and -not (Test-Path -LiteralPath $mark) -and -not (Test-Path -LiteralPath $plan.Out) -and -not (Test-Path -LiteralPath $plan.Log)) 'a connector that wrote down its token was kept'
    Check (@(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains('Out.WriteLine($env:TUNNEL_TOKEN)') }).Count -eq 0) 'the loud connector is still running'
    # What a connector wrote before it died is held to the plan too, in the log that was kept as the old one, and a
    # value that lies across two pieces of a long file is seen.
    Set-Site ($plan.Log + '.old') (('a' * 65530) + $values.FLEET_TUNNEL_TOKEN + "`n")
    Check ((Test-Spoken $standIn) -and (Test-Spoken $standIn 7)) 'a value across two pieces of the old log was not seen'
    Refused { Start-Connector $standIn 2000 } 'wrote down what was sealed' 'an old log that holds the token'
    Check (-not (Test-Path -LiteralPath ($plan.Log + '.old')) -and -not (Test-Path -LiteralPath $mark)) 'an old log that holds the token was kept'
    # A mark and its process: gone, another moment or another file is no connector; the same moment and no file to
    # ask for yet is one that cannot be seen, never one to start beside.
    $here = (Get-Command ping.exe).Source
    foreach ($case in @(@('5', $here, '5', $here, $false, 'same'), @('5', $here, '5', $here, $true, 'none'), @('5', $here, '6', $here, $false, 'none'),
            @('5', $here, '', '', $false, 'none'), @('5', $here, '5', $shell, $false, 'none'), @('5', $here, '5', '', $false, 'unseen'))) {
        Check ((Get-MarkVerdict $case[0] $case[1] $case[2] $case[3] $case[4]) -ceq $case[5]) "a mark's verdict: $($case[2..5] -join ' ')"
    }
    Check ((Start-Connector $moved 2000) -ceq 'started') 'the connector was not started after the loud one'
    $three = Get-Marked $mark
    # The row stops offering an entrance: -Run stops this join's connector and nothing else.
    Set-Site $listFile ($first.Row + "`n")
    Set-Site $sealFile (New-Seal $all[0..1] $shape.recipient)
    Check ((Invoke-Join 'probe0' $false $base $root $true).State -ceq 'sealed' -and -not (Test-Path -LiteralPath $mark) -and $three.Process.HasExited) 'a row that stopped offering left its connector running'
    Set-Site $listFile ($offer.Row + "`n")
    foreach ($file in @(Get-ChildItem -LiteralPath $dir -File)) {
        $content = [IO.File]::ReadAllText($file.FullName)
        foreach ($value in $values.Values) { Check (-not $content.Contains($value)) "a sealed value is written in $($file.Name) after -Run" }
    }

    # The ssh server. Its plan: the pinned server in this terminal's directory, this terminal's loopback alone, the
    # settings' port, keys and nothing else, and the list's keys, each once.
    function Get-FreePort { $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0); $listener.Start(); $free = $listener.LocalEndpoint.Port; $listener.Stop(); return $free }
    function Get-Live([int]$Port) { $value = ConvertFrom-Json $real; $value.origins.ssh.windows = $Port; return (ConvertTo-Json $value -Depth 8) }
    $sshPort = Get-FreePort
    $serverMark = Join-Path $dir 'server.mark'
    $openssh = Get-Binary (Read-Settings $real) 'openssh' $dir
    $ssh = Find-Tool $openssh 'ssh.exe'
    $strangerSsh = Join-Path $work 'stranger-ssh'
    $null = Invoke-Tool (Find-Tool $openssh 'ssh-keygen.exe') ('-q -t ed25519 -N "" -C "" -f "' + $strangerSsh + '"')
    Protect-File $strangerSsh
    $strangerPub = Read-PublicKey ($strangerSsh + '.pub')
    $serverPlan = Get-ServerPlan (Read-Settings (Get-Live $sshPort)) $dir @($shape.ssh_key)
    $text = $serverPlan.ConfigText
    Check ($serverPlan.Exe.StartsWith($dir + '\') -and $serverPlan.Environment.Count -eq 0) 'the server''s plan is not the pinned server alone'
    Check (@([regex]::Matches($text, '(?m)^ListenAddress ')).Count -eq 1 -and $text -cmatch '(?m)^ListenAddress 127\.0\.0\.1$' -and $text -cmatch ('(?m)^Port ' + $sshPort + '$') -and @([regex]::Matches($text, '(?m)^Port ')).Count -eq 1) "where the server listens: $text"
    Check ($text -cmatch '(?m)^PasswordAuthentication no$' -and $text -cmatch '(?m)^KbdInteractiveAuthentication no$' -and $text -cmatch '(?m)^PubkeyAuthentication yes$' -and $text -cnotmatch '(?m)^(Match|Include|AuthorizedKeysCommand)') 'the server takes more than keys'
    # Refused entries do not shut the next one out: all of them come from the same loopback (seen below, where a key of
    # the list enters after three that were refused).
    Check ($text -cmatch '(?m)^PerSourcePenalties no$') 'the server keeps a penalty per source'
    Check ($text -cmatch '(?m)^AuthenticationMethods publickey$') 'the server does not say keys alone in one line'
    Check ((Get-ServerPlan (Read-Settings $real) $dir @('b', 'a', 'b')).KeysText -ceq "a`nb`n" -and (Get-ServerPlan (Read-Settings $real) $dir @()).KeysText -ceq '') 'the plan''s keys are not the list''s, each once'
    foreach ($value in $values.Values) { Check (-not ($text + $serverPlan.Arguments + $serverPlan.KeysText).Contains($value)) 'the server''s plan holds a sealed value' }
    # Entering, as another terminal of the list would from this loopback: the host key is the row's, the key is the list's.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $known = Join-Path $work 'known'
    function Enter([string]$Key, [int]$Port, [string]$As = [Environment]::UserName) {
        Set-Site $known ('[127.0.0.1]:' + $Port + ' ' + $shape.host_key + "`n")
        $info = New-Object Diagnostics.ProcessStartInfo($ssh, ('-F none -i "' + $Key + '" -p ' + $Port + ' -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=' + $known + '" -o ConnectTimeout=20 -l "' + $As + '" 127.0.0.1 whoami'))
        $info.UseShellExecute = $false; $info.CreateNoWindow = $true
        $info.RedirectStandardInput = $true; $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
        $entering = [Diagnostics.Process]::Start($info)
        $entering.StandardInput.Close()
        $why = $entering.StandardError.ReadToEndAsync()
        $answer = $entering.StandardOutput.ReadToEndAsync()
        if (-not $entering.WaitForExit(60000)) { $entering.Kill(); throw 'JOIN_TEST=FAIL: entering did not finish' }
        $entering.WaitForExit()
        $script:whyNot = ($why.Result -replace '\s+', ' ').Trim()
        if ($entering.ExitCode -ne 0) { Stop-Join 'a pinned tool failed' }
        return $answer.Result
    }
    # An entry that is expected: when it fails, the client's own words say why.
    function Entered([string]$Key, [int]$Port, [string]$What) {
        try { $answer = Enter $Key $Port } catch [InvalidOperationException] { throw "JOIN_TEST=FAIL: $What ($script:whyNot)" }
        Check ($answer.Trim() -ieq $me) "$What (entered as another)"
    }
    function Wait-Port([int]$Port) {
        for ($wait = 0; $wait -lt 50; $wait++) {
            $client = New-Object Net.Sockets.TcpClient
            try { $client.Connect('127.0.0.1', $Port); return } catch { Start-Sleep -Milliseconds 200 } finally { $client.Dispose() }
        }
        throw "JOIN_TEST=FAIL: nothing listens at the server's port"
    }
    Check ((Start-Server $serverPlan 3000) -ceq 'started') 'the server was not started'
    Wait-Port $sshPort
    $serving = (Get-Marked $serverMark).Process.Id
    Entered (Join-Path $dir 'enter') $sshPort 'a key of the list did not enter as this user'
    # The server's sight holds its own mark and the way it was started, and an entry is in its log. Out of sight is
    # held below only where it stood; where it could not (some machines, this runner among them), the server is as
    # before and says so.
    $way = ([IO.File]::ReadAllText($serverPlan.Sight) -split "`n")[-1]
    Check ((Test-Sight $serverPlan) -and @('unseen', 'plain', 'raised') -ccontains $way -and (Test-InSight $serverPlan) -eq ($way -cne 'unseen') -and ($way -ceq 'raised') -eq ((Test-Raised) -and $way -cne 'plain')) 'the server''s sight does not hold its mark and its way'
    'JOIN_PROBE the server was started ' + $(if ($way -ceq 'unseen') { 'out of sight' } elseif ($way -ceq 'raised') { 'out of sight, elevated: said to be seen' } else { 'as before: out of sight could not stand here' })
    Check (@(Select-String -LiteralPath $serverPlan.Log -Pattern 'Accepted publickey').Count -ge 1) 'the server''s log does not hold an entry'
    # A command entered runs on the server's desktop: its window is there, and none of it is on this one.
    Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class EnvsFleetSeen {
    delegate bool Each(IntPtr window, IntPtr value);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr OpenDesktop(string name, int flags, bool inherit, uint access);
    [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr desktop);
    [DllImport("user32.dll")] static extern bool EnumDesktopWindows(IntPtr desktop, Each each, IntPtr value);
    [DllImport("user32.dll")] static extern bool EnumWindows(Each each, IntPtr value);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint id);
    static uint[] Owners(string name) {
        List<uint> owners = new List<uint>();
        Each each = delegate(IntPtr window, IntPtr value) { uint id; GetWindowThreadProcessId(window, out id); owners.Add(id); return true; };
        if (name == null) { EnumWindows(each, IntPtr.Zero); return owners.ToArray(); }
        IntPtr desktop = OpenDesktop(name, 0, false, 0x41);
        if (desktop == IntPtr.Zero) { return owners.ToArray(); }
        try { EnumDesktopWindows(desktop, each, IntPtr.Zero); } finally { CloseDesktop(desktop); }
        return owners.ToArray();
    }
    public static uint[] Here() { return Owners(null); }
    public static uint[] There(string name) { return Owners(name); }
}
'@
    if ($way -cne 'plain') {
    $info = New-Object Diagnostics.ProcessStartInfo($ssh, ('-F none -i "' + (Join-Path $dir 'enter') + '" -p ' + $sshPort + ' -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=' + $known + '" -o ConnectTimeout=20 -l "' + [Environment]::UserName + '" 127.0.0.1 "ping -n 9 127.0.0.1"'))
    $info.UseShellExecute = $false; $info.CreateNoWindow = $true; $info.RedirectStandardInput = $true; $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
    $long = [Diagnostics.Process]::Start($info)
    $long.StandardInput.Close(); $null = $long.StandardOutput.ReadToEndAsync(); $null = $long.StandardError.ReadToEndAsync()
    $there, $here, $ranSeen = $false, $false, $false
    for ($wait = 0; $wait -lt 40 -and -not $there; $wait++) {
        Start-Sleep -Milliseconds 200
        $ran = @(Get-CimInstance Win32_Process -Filter "Name = 'cmd.exe'" | Where-Object { $_.CommandLine -like '*ping -n 9 127.0.0.1*' } | ForEach-Object { [uint32]$_.ProcessId })
        if ($ran.Count -eq 0) { continue }
        $ranSeen = $true
        $there = @([EnvsFleetSeen]::There($serverPlan.Desktop) | Where-Object { $ran -contains $_ }).Count -gt 0
        $here = $here -or @([EnvsFleetSeen]::Here() | Where-Object { $ran -contains $_ }).Count -gt 0
    }
    if (-not $long.WaitForExit(60000)) { $long.Kill() }
    # Held where the server runs as a terminal's does, unelevated: the command ran, its window is on the server's
    # desktop and nothing of it is on this one. On this runner, elevated, an entry's command was seen on the desktop
    # that is shown although its server was not: there it is only told.
    'JOIN_PROBE a command entered: ran ' + $ranSeen + ', its window on this desktop ' + $here + ', on the server''s desktop ' + $there
    if (-not (Test-Raised)) { Check ($ranSeen -and $there -and -not $here) 'a command entered opened a window that is not out of sight' }
    else { Check $ranSeen 'a command entered did not run' }
    }
    Refused { Enter $strangerSsh $sshPort } 'a pinned tool failed' 'a key the list does not hold'
    # Not held to an answer, only reported: what this server does with a key of the list under a name that is not the
    # user it runs as. (This runner is elevated; a terminal's own run is what decides.)
    foreach ($other in 'nosuchname0', 'Administrator') {
        $how = 'refused'
        try { if ((Enter (Join-Path $dir 'enter') $sshPort $other).Trim() -ieq $me) { $how = 'entered as the user the server runs as' } else { $how = 'entered as another' } } catch [InvalidOperationException] { }
        'JOIN_PROBE a key of the list under the name ' + $other + ': ' + $how
        # Held for a name that is no account: a key of the list never enters as this user under it.
        if ($other -ceq 'nosuchname0') { Check ($how -cne 'entered as the user the server runs as') 'a key of the list under a name that is no account entered as this user' }
    }
    Check ((Start-Server $serverPlan 3000) -ceq 'running' -and (Get-Marked $serverMark).Process.Id -eq $serving) 'a running server was started again'
    # Where out of sight cannot stand (here: a desktop that cannot be named), the server is started as before and says so.
    $inSight = $serverPlan.Clone(); $inSight.Desktop = 'no\such'
    [IO.File]::Delete($serverPlan.Sight)
    Check ((Start-Server $inSight 3000) -ceq 'started' -and (Test-InSight $inSight)) 'a server that could not start out of sight did not start as before'
    Wait-Port $sshPort
    Entered (Join-Path $dir 'enter') $sshPort 'a server started as before could not be entered'
    $serving = (Get-Marked $serverMark).Process.Id
    Check ((Start-Server $inSight 3000) -ceq 'running' -and (Get-Marked $serverMark).Process.Id -eq $serving) 'a server started as before was started again in the same way'
    # A server not started out of sight (a join before this one started it) is started again once, then left running.
    [IO.File]::Delete($serverPlan.Sight)
    Check ((Start-Server $serverPlan 3000) -ceq 'started' -and (Get-Marked $serverMark).Process.Id -ne $serving) 'a server not out of sight was left running'
    Wait-Port $sshPort
    $serving = (Get-Marked $serverMark).Process.Id
    Check ((Start-Server $serverPlan 3000) -ceq 'running' -and (Get-Marked $serverMark).Process.Id -eq $serving) 'a server out of sight was started again'
    Check ((Test-Foreign 'CORP' 'PC1') -and -not (Test-Foreign 'pc1' 'PC1')) 'an account of a domain is not told from a local one'
    # The list grows and shrinks: the keys are replaced whole and the server is not touched.
    $grown = Get-ServerPlan (Read-Settings (Get-Live $sshPort)) $dir @($shape.ssh_key, $strangerPub)
    Check ((Start-Server $grown 3000) -ceq 'running' -and (Get-Marked $serverMark).Process.Id -eq $serving) 'new keys restarted the server'
    Check (-not $grown.Shrunk) 'a list that grew was taken for one that lost a key'
    Entered $strangerSsh $sshPort 'a key added to the list did not enter'
    Check ((Start-Server $serverPlan 3000) -ceq 'running') 'fewer keys restarted the server'
    Check ($serverPlan.Shrunk) 'a key that left the list was not seen to leave'
    Refused { Enter $strangerSsh $sshPort } 'a pinned tool failed' 'a key removed from the list'
    $none = Get-ServerPlan (Read-Settings (Get-Live $sshPort)) $dir @()
    Check ((Start-Server $none 3000) -ceq 'running' -and (Get-Item -LiteralPath $none.Keys).Length -eq 0) 'a list of no key kept a key'
    Refused { Enter (Join-Path $dir 'enter') $sshPort } 'a pinned tool failed' 'a list of no key'
    # A key file that was opened to another is made this user's alone again before the server is looked at.
    $opened = [IO.File]::GetAccessControl($serverPlan.Keys)
    $opened.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier('S-1-1-0')), 'Read', 'Allow')))
    [IO.File]::SetAccessControl($serverPlan.Keys, $opened)
    Check ((Start-Server $serverPlan 3000) -ceq 'running') 'the server was restarted for a file''s permissions'
    $who = @([IO.File]::GetAccessControl($serverPlan.Keys).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
    Check ($who.Count -eq 1 -and $who[0] -ceq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) 'the key file stayed open to another'
    Entered (Join-Path $dir 'enter') $sshPort 'the list''s key did not enter after the file was closed again'
    # A configuration the pinned server does not take is never put in place, and the running server is not touched.
    $wrong = $serverPlan.Clone(); $wrong.ConfigText = $serverPlan.ConfigText + "NoSuchWordOfTheServer yes`n"
    Refused { Start-Server $wrong 3000 } 'not one the pinned server takes' 'a configuration the server does not take'
    Check ([IO.File]::ReadAllText($serverPlan.Config) -ceq $serverPlan.ConfigText -and -not (Test-Path -LiteralPath ($serverPlan.Config + '.next')) -and (Get-Marked $serverMark).Process.Id -eq $serving) 'a refused configuration changed something'
    # The settings' port changes: the server is started again, at the new one.
    $otherPort = Get-FreePort
    $elsewhere = Get-ServerPlan (Read-Settings (Get-Live $otherPort)) $dir @($shape.ssh_key)
    Check ((Start-Server $elsewhere 3000) -ceq 'started' -and (Get-Marked $serverMark).Process.Id -ne $serving) 'a new configuration did not restart the server'
    Wait-Port $otherPort
    Entered (Join-Path $dir 'enter') $otherPort 'the list''s key did not enter at the new port'
    # The whole of it through the join: the server first, then the connector -- which, with a token that is not one,
    # does not stay up. The server is the one already running. A key in the list that is not a key stops the join.
    Set-Site $settingsFile (Get-Live $otherPort)
    Set-Site $sealFile $good
    $serving = (Get-Marked $serverMark).Process.Id
    Refused { Invoke-Join 'probe0' $false $base $root $true } 'the connector of this terminal did not stay up' 'the join''s run with a token that is not one'
    Check ((Get-Marked $serverMark).Process.Id -eq $serving -and [IO.File]::ReadAllText($serverPlan.Keys) -ceq ($shape.ssh_key + "`n")) 'the join did not leave the server running with the list''s keys'
    Set-Site $listFile ($offer.Row + "`n" + '{"id":"probe1","ssh_key":"ssh-rsa AAAA"}' + "`n")
    Refused { Invoke-Join 'probe0' $false $base $root $true } 'list is not readable' 'a row whose key is not a key'
    Check ((Get-Marked $serverMark).Process.Id -eq $serving) 'a list that is not readable stopped the server'
    # Retired: the row is gone from the list, and -Run stops the server too.
    $serverProcess = (Get-Marked $serverMark).Process
    Set-Site $listFile ''
    Check ((Invoke-Join 'probe0' $false $base $root $true).State -ceq 'row' -and $serverProcess.HasExited -and -not (Test-Path -LiteralPath $serverMark)) 'a retired terminal kept its server'
    Set-Site $settingsFile $real
    Set-Site $listFile ($offer.Row + "`n")
    foreach ($file in @(Get-ChildItem -LiteralPath $dir -File)) {
        $content = [IO.File]::ReadAllText($file.FullName)
        foreach ($value in $values.Values) { Check (-not $content.Contains($value)) "a sealed value is written in $($file.Name) after the server" }
    }

    # The kept join: the one at the fleet's address, taken when it is plain text that parses, and only then.
    Check ((Save-Join $base $dir) -and [IO.File]::ReadAllText((Join-Path $dir 'join.ps1')) -ceq $joinText.Replace("`r`n", "`n") -and -not (Save-Join $base $dir)) 'the join was not kept, or was kept twice'
    foreach ($broken in @(($joinText + "`nfunction {"), ($joinText + "`n# " + [char]0x3042))) {
        Set-Site $joinFile $broken
        Refused { Save-Join $base $dir } 'not one this terminal takes' 'a join that is not plain text that parses'
        Check ([IO.File]::ReadAllText((Join-Path $dir 'join.ps1')) -ceq $joinText.Replace("`r`n", "`n")) 'a refused join replaced the kept one'
    }
    # A join that could not keep itself is not taken: one that reads the fleet elsewhere, one without this function.
    foreach ($broken in @($joinText.Replace("'" + $FleetBase + "'", "'https://example.invalid/'"), ($joinText -creplace '(?m)^function Save-Join\(', 'function Save-Other('))) {
        Set-Site $joinFile $broken
        Refused { Save-Join $base $dir } 'not one this terminal takes' 'a join that could not keep itself'
    }
    Remove-Item -LiteralPath $joinFile
    Refused { Save-Join $base $dir } 'not at its address' 'a join that is not there'
    # A terminal that has a join goes on with it when a newer one is refused or not there, and says so; one that is
    # at work in this directory keeps a second run out, and the run's last word is kept.
    $taskNames += ($decided.join.dir + '-probe0')
    Set-Site $listFile ''
    $held = Invoke-Join 'probe0' $false $base $root $true $true
    Check ($held.Note -cmatch 'a newer join was not taken$' -and [IO.File]::ReadAllText((Join-Path $dir 'join.ps1')) -ceq $joinText) "a missing newer join stopped the run: $($held.Note)"
    $last = [IO.File]::ReadAllText((Join-Path $dir 'last'))
    Check ($last -cmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z \S+ .*a newer join was not taken\n$') "the run's last word: $last"
    foreach ($value in $values.Values) { Check (-not $last.Contains($value)) 'the last word holds a sealed value' }
    $lock = [IO.File]::Open((Join-Path $dir 'lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    try {
        $second = Invoke-Join 'probe0' $false $base $root $true $true
        Check ($second.State -ceq 'busy' -and [IO.File]::ReadAllText((Join-Path $dir 'last')) -ceq $last) 'a second run did not stay out'
        # Without -Run too: a terminal that has its keys is worked on by one run at a time.
        Check ((Invoke-Join 'probe0' $false $base $root $false $false).State -ceq 'busy') 'a run without -Run did not stay out'
    } finally { $lock.Dispose() }
    # The join's own lock exists only while its run holds it (the one held above was this test's, and is removed).
    Remove-Item -LiteralPath (Join-Path $dir 'lock')
    Check ((Invoke-Join 'probe0' $false $base $root $false $false).State -ceq 'row' -and -not (Test-Path -LiteralPath (Join-Path $dir 'lock'))) 'the lock outlived its run'
    # A failure the join has no word for leaves its kind as the last word, and never its message.
    $original = ${function:Get-FleetText}
    $script:asked = 0
    function Get-FleetText([string]$Url) { $script:asked++; if ($script:asked -ge 2) { throw [IO.IOException]::new('a word with a path C:\nowhere') }; return (& $original $Url) }
    $unnamed = $false
    try { $null = Invoke-Join 'probe0' $false $base $root $true $false } catch [InvalidOperationException] { } catch { $unnamed = $true }
    ${function:Get-FleetText} = $original
    $last = [IO.File]::ReadAllText((Join-Path $dir 'last'))
    Check ($unnamed -and $last -cmatch '^[0-9TZ:-]{20} failed IOException\n$') "the last word of an unnamed failure: $last"
    Set-Site $joinFile $joinText
    # A kept join takes its successor before it reads the settings: settings of a shape it does not know stop this run
    # with its last word, and the join that is kept for the next run is the one that came with them.
    $newer = $joinText + "# one that knows more`n"
    Set-Site $joinFile $newer
    $more = ConvertFrom-Json $real
    $more | Add-Member -NotePropertyName extra -NotePropertyValue 1
    Set-Site $settingsFile (ConvertTo-Json $more -Depth 8)
    Refused { Invoke-Join 'probe0' $false $base $root $true $true $dir } 'settings are not the shape' 'settings a kept join does not know'
    Check ([IO.File]::ReadAllText((Join-Path $dir 'join.ps1')) -ceq $newer) 'a kept join did not take its successor before the settings'
    Check ([IO.File]::ReadAllText((Join-Path $dir 'last')) -cmatch '^[0-9TZ:-]{20} stopped .*settings are not the shape') 'settings a kept join does not know left no last word'
    Check (-not (Test-Path -LiteralPath (Join-Path $dir 'lock'))) 'the lock outlived a stopped run'
    # The next run is the kept join: one that knows the settings' new key goes on where the old one stopped.
    $after = & {
        . (Join-Path $dir 'join.ps1')
        $knows = ${function:Read-Settings}
        function Read-Settings([string]$Text) { $value = ConvertFrom-Json $Text; $value.PSObject.Properties.Remove('extra'); return (& $knows (ConvertTo-Json $value -Depth 8)) }
        Invoke-Join 'probe0' $false $base $root $true $true $dir
    }
    Check ($after.State -ceq 'row') "the kept join did not go on with settings it knows: $($after.State)"
    # A join kept beside keys in a directory the settings do not name stops, and makes no terminal of the named one.
    $moved = Join-Path $work 'moved'
    $null = New-Item -ItemType Directory -Path $moved
    foreach ($name in 'identity.age', 'enter', 'host') { Set-Site (Join-Path $moved $name) 'x' }
    Set-Site $settingsFile $real
    $treeNow = Tree
    Refused { Invoke-Join 'probe0' $false $base $root $false $false $moved } 'no longer name' 'a join kept in a directory the settings do not name'
    Check ((Tree) -ceq $treeNow) 'a join kept elsewhere changed this terminal''s directory'
    Set-Site $settingsFile (ConvertTo-Json $more -Depth 8)
    # A join run from anywhere else (the first hand's copy) takes nothing before the settings.
    Set-Site $joinFile $joinText
    Refused { Invoke-Join 'probe0' $false $base $root $true $true $spare } 'settings are not the shape' 'settings a join does not know'
    Check ([IO.File]::ReadAllText((Join-Path $dir 'join.ps1')) -ceq $newer) 'a join run from elsewhere replaced the kept one before the settings'
    Set-Site $settingsFile $real
    $null = Save-Join $base $dir
    # The task's plan: this terminal's name, the kept join with -Run and nothing sealed, no window.
    $taskPlan = Get-TaskPlan (Read-Settings $real) $dir 'probe0'
    Check ($taskPlan.Name -ceq ($decided.join.dir + '-probe0') -and $taskPlan.Arguments.EndsWith('-File "' + (Join-Path $dir 'join.ps1') + '" probe0 -Run') -and $taskPlan.Arguments.StartsWith('--headless ') -and $taskPlan.Every -ge 1 -and $taskPlan.Every -le 15) "the task's plan: $($taskPlan.Name) $($taskPlan.Arguments)"
    foreach ($value in $values.Values) { Check (-not ($taskPlan.Name + $taskPlan.Execute + $taskPlan.Arguments).Contains($value)) 'the task''s plan holds a sealed value' }
    # Set once, kept as often as asked, set again when its plan changes. It is never started here: what it would run
    # is the real fleet's join.
    $taskPlan.Name = 'envs-join-test-' + [Guid]::NewGuid().ToString('N')
    $taskNames += $taskPlan.Name
    Check ((Set-Task $taskPlan) -ceq 'set' -and (Set-Task $taskPlan) -ceq 'kept') 'the task was not set once and kept'
    $set = Get-ScheduledTask -TaskName $taskPlan.Name
    Check (@($set.Triggers).Count -eq 2 -and [string]$set.Settings.MultipleInstances -ceq 'IgnoreNew' -and @($set.Actions).Count -eq 1 -and [string]$set.Principal.RunLevel -ceq 'Limited') 'the task is not the plan''s'
    Check ((Test-Task $set $taskPlan) -and $set.Triggers[0].CimClass.CimClassName -ceq 'MSFT_TaskLogonTrigger' -and [string]$set.Triggers[1].Repetition.Interval -ceq 'PT5M') 'the task''s triggers are not the plan''s'
    # A task whose repetition was changed by hand is not the plan's, and is set again.
    $slow = $taskPlan.Clone(); $slow.Every = 7
    Check (-not (Test-Task $set $slow) -and (Set-Task $slow) -ceq 'set' -and (Set-Task $taskPlan) -ceq 'set' -and (Set-Task $taskPlan) -ceq 'kept') 'a task of another repetition was kept'
    $taskPlan.Arguments = $taskPlan.Arguments -creplace 'probe0 -Run$', 'probe1 -Run'
    Check ((Set-Task $taskPlan) -ceq 'set' -and (Get-ScheduledTask -TaskName $taskPlan.Name).Actions[0].Arguments.EndsWith('probe1 -Run')) 'a changed plan did not set the task again'
    # Through the join, in the state before a row: the kept join and the task are there, and the row is printed as ever.
    $taskNames += ($decided.join.dir + '-probe0')
    Remove-Item -LiteralPath (Join-Path $dir 'join.ps1')
    Set-Site $listFile ''
    Check ((Invoke-Join 'probe0' $false $base $root $true $true).State -ceq 'row' -and (Test-Path -LiteralPath (Join-Path $dir 'join.ps1')) -and $null -ne (Get-ScheduledTask -TaskName ($decided.join.dir + '-probe0') -ErrorAction SilentlyContinue)) 'the join did not keep itself and set its task'
    Set-Site $listFile ($offer.Row + "`n")

    # Entering, from what the directory holds. The place is a second row of the list that offers the entrance.
    $there = $offer.Row.Replace('"id":"probe0"', '"id":"probe1"')
    $both = $offer.Row + "`n" + $there + "`n"
    Set-Site $listFile $both
    Refused { Assert-Asked 'probe1' $true $false } '^join: usage: ' 'entering together with -Place'
    Refused { Assert-Asked 'probe1' $false $true } '^join: usage: ' 'entering together with -Run'
    Assert-Asked 'probe1' $false $false; Assert-Asked '' $true $true; Assert-Asked 'probe1' $false $false @('whoami')
    Refused { Assert-Asked '' $false $false @('probe1') } '^join: usage: ' 'a second word without -Enter'
    # As a terminal runs it: a second word by position is neither a place nor a far command, and nothing is asked.
    $words = Join-Path $work 'usage.txt'
    $asked = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $source 'adapters\join.ps1') + '" probe0 probe1') -Wait -PassThru -WindowStyle Hidden -RedirectStandardError $words -RedirectStandardOutput ($words + '.out')
    Check ($asked.ExitCode -eq 2 -and [IO.File]::ReadAllText($words) -cmatch '^join: usage: ' -and [IO.File]::ReadAllText($words + '.out') -ceq '') "a second word by position: $($asked.ExitCode) $([IO.File]::ReadAllText($words))"
    Check ((Get-Label 'a.b' 'ssh') -ceq 'a-b-ssh' -and (Get-Label 'a.b.c' 'ssh') -ceq 'a-b-c-ssh') 'the label is not the reader''s'
    Check ((Format-Argument 'whoami') -ceq 'whoami' -and (Format-Argument 'a b') -ceq '"a b"' -and (Format-Argument 'a"b\') -ceq '"a\"b\\"' -and (Format-Argument '') -ceq '""') 'a word of a far command is not written as one word'
    Set-Site $settingsFile $real
    Set-Site $sealFile $good
    $state = (Invoke-Join 'probe0' $false $base $root $false $false).State
    Check ($state -ceq 'sealed' -and [IO.File]::ReadAllText((Join-Path $dir 'settings.json')) -ceq $real -and [IO.File]::ReadAllText((Join-Path $dir 'fleet.jsonl')) -ceq $both) "the join did not keep what entering reads: $state"
    $original = ${function:Get-FleetBytes}
    function Get-FleetBytes([string]$Url) { throw 'JOIN_TEST=FAIL: entering asked the fleet''s address' }
    try {
        $enterPlan = Get-EnterPlan 'probe0' 'probe1' @('whoami', 'a b') $dir
        $entrance = 'probe1-ssh.' + $decided.zone
        $connector = Get-Binary (Read-Settings $real) 'cloudflared' $dir $false
        Check ($enterPlan.Exe -ceq (Find-Tool (Get-Binary (Read-Settings $real) 'openssh' $dir $false) 'ssh.exe')) 'entering does not run the pinned ssh'
        Check ($enterPlan.Arguments.StartsWith('-F none -i ' + (Join-Path $dir 'enter') + ' ') -and $enterPlan.Arguments.EndsWith(' -l ' + $shape.login + ' ' + $entrance + ' whoami "a b"')) "entering's arguments: $($enterPlan.Arguments)"
        Check ($enterPlan.Arguments.Contains(' -o "ProxyCommand=' + $connector + ' access ssh --hostname ' + $entrance + '" ') -and $enterPlan.Arguments.Contains(' -o StrictHostKeyChecking=yes -o UserKnownHostsFile=' + (Join-Path $dir 'known_probe1') + ' -o HostKeyAlias=' + $entrance + ' ')) "entering's connector and host key: $($enterPlan.Arguments)"
        Check ([IO.File]::ReadAllText((Join-Path $dir 'known_probe1')) -ceq ($entrance + ' ' + $shape.host_key + "`n")) 'the place''s host key is not its row''s'
        foreach ($value in $values.Values) { Check (-not $enterPlan.Arguments.Contains($value)) 'entering''s arguments hold a sealed value' }
        Check (@($enterPlan.Environment.Keys | Sort-Object) -join ' ' -ceq 'TUNNEL_SERVICE_TOKEN_ID TUNNEL_SERVICE_TOKEN_SECRET' -and $enterPlan.Environment.TUNNEL_SERVICE_TOKEN_ID -ceq $values.FLEET_ACCESS_CLIENT_ID -and $enterPlan.Environment.TUNNEL_SERVICE_TOKEN_SECRET -ceq $values.FLEET_ACCESS_CLIENT_SECRET) 'the child is not given the Access service token and that alone'
        Refused { Get-EnterPlan 'probe0' 'probe9' @() $dir } 'not a terminal of the list that offers' 'a place that is not in the list'
        Refused { Get-EnterPlan 'probe0' '-oProxyCommand=x' @() $dir } 'not a terminal of the list that offers' 'a place that is not an id'
        Refused { Get-EnterPlan 'probe2' 'probe1' @() $dir } 'no seal yet' 'a terminal that is not in the list'
        Refused { Get-EnterPlan 'probe0' 'probe0' @() $dir } 'does not enter itself' 'a terminal entering itself'
        Refused { Get-EnterPlan 'probe0' 'probe1' @() $spare } 'has not joined' 'a directory that holds no join'
    } finally { ${function:Get-FleetBytes} = $original }
    # A directory whose path a shell would split is not named to the connector.
    $spaced = Join-Path $work 'a b'
    Copy-Item -LiteralPath $dir -Destination $spaced -Recurse
    Refused { Get-EnterPlan 'probe0' 'probe1' @() $spaced } 'cannot name to its connector' 'a directory with a space'
    Remove-Item -LiteralPath $spaced -Recurse -Force
    # The child: the plan's two values, and none of the connector's or the seal tool's own from this process.
    [Environment]::SetEnvironmentVariable('TUNNEL_TOKEN', 'x', 'Process'); [Environment]::SetEnvironmentVariable('SOPS_AGE_KEY', 'x', 'Process')
    try {
        $shell = Join-Path ([Environment]::SystemDirectory) 'cmd.exe'
        $seen = Start-Entry @{ Exe = $shell; Arguments = '/d /c "if defined TUNNEL_TOKEN (exit 7) else if defined SOPS_AGE_KEY (exit 8) else if "%TUNNEL_SERVICE_TOKEN_ID%"=="one" (exit 5) else (exit 6)"'; Environment = @{ TUNNEL_SERVICE_TOKEN_ID = 'one'; TUNNEL_SERVICE_TOKEN_SECRET = 'two' } }
        Check ($seen -eq 5) "the child's environment: $seen"
    } finally { [Environment]::SetEnvironmentVariable('TUNNEL_TOKEN', $null, 'Process'); [Environment]::SetEnvironmentVariable('SOPS_AGE_KEY', $null, 'Process') }
    # The far side's end is the join's end. ssh's own failure is tried once more, and only when taking the seal and
    # the list again changed what this terminal keeps; entering leaves the last word and the lock alone.
    # Nothing of the terminal is reached on the way: no newer join is taken, no task set, nothing started or stopped.
    Set-Site $joinFile ($joinText + "# one that entering does not take`n")
    $reach = { @([IO.File]::ReadAllText((Join-Path $dir 'join.ps1')), [IO.File]::ReadAllText((Join-Path $dir 'last')), (Test-Path -LiteralPath (Join-Path $dir 'connector.mark')), (Test-Path -LiteralPath (Join-Path $dir 'server.mark')), (Get-ScheduledTask -TaskName ($decided.join.dir + '-probe0')).Actions[0].Arguments, (Test-Path -LiteralPath (Join-Path $dir 'lock'))) -join "`n" }
    $reached = & $reach
    $lastNow = [IO.File]::ReadAllText((Join-Path $dir 'last'))
    function Enter-With([int[]]$Codes, [scriptblock]$Again) {
        # (A closure has a script scope of its own: what it counts is counted in a table both sides hold.)
        $count = @{ Starts = 0; Agains = 0 }
        $start = { param($Plan) $count.Starts++; $Codes[$count.Starts - 1] }.GetNewClosure()
        $taken = { $count.Agains++; & $Again }.GetNewClosure()
        $code = Invoke-Enter 'probe0' 'probe1' @() $base $root $dir $start $taken
        return ('' + $code + ' ' + $count.Starts + ' ' + $count.Agains)
    }
    $turn = { $now = [IO.File]::ReadAllText((Join-Path $dir 'fleet.jsonl')); if ($now.EndsWith("`n`n")) { Set-Site $listFile $both } else { Set-Site $listFile ($both + "`n") }; $null = Invoke-Join 'probe0' $false $base $root $false $false $dir }
    $same = { $null = Invoke-Join 'probe0' $false $base $root $false $false $dir }
    Check ((Enter-With @(0) $turn) -ceq '0 1 0' -and (Enter-With @(1) $turn) -ceq '1 1 0') 'an entry that ssh made was tried again'
    Check ((Enter-With @(255, 0) $turn) -ceq '0 2 1' -and (Enter-With @(255, 255) $turn) -ceq '255 2 1') 'a failed entry was not tried once more after the list changed'
    Check ((Enter-With @(255) $same) -ceq '255 1 1') 'the same seal and the same list were tried twice'
    Check ((Enter-With @(255) { Stop-Join 'stopped on the way' }) -ceq '255 1 1') 'a taking that stopped did not leave ssh''s failure as the answer'
    Refused { Invoke-Enter 'probe0' 'probe1' @() $base $root $spare } 'kept in this terminal''s directory' 'entering from a join that is not the kept one'
    # With the join's own taking again (no stand-in): the same, and still nothing of the terminal is reached.
    $script:starts = 0
    Check ((Invoke-Enter 'probe0' 'probe1' @() $base $root $dir { param($Plan) $script:starts++; 255 }) -eq 255 -and $script:starts -eq 1) 'the join''s own taking again tried the same seal and list twice'
    Check ([IO.File]::ReadAllText((Join-Path $dir 'last')) -ceq $lastNow -and (& $reach) -ceq $reached) 'entering reached the terminal: its kept join, its last word, its task, a mark or a lock'
    Set-Site $joinFile $joinText
    Set-Site $listFile ($offer.Row + "`n")

    # Some keys and not all: refused, never filled in.
    Remove-Item -LiteralPath (Join-Path $dir 'host')
    Refused { Invoke-Probe 'probe0' $false } 'some of its keys' 'a directory with some keys'
    'JOIN_TEST=PASS'
} finally {
    try { $null = Stop-Connector (Join-Path (Join-Path $root $decided.join.dir) 'connector.mark') } catch { }
    try { $null = Stop-Connector (Join-Path (Join-Path $root $decided.join.dir) 'server.mark') } catch { }
    foreach ($name in $taskNames) { try { Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop } catch { } }
    try { $null = (New-Object Net.WebClient).DownloadData("http://127.0.0.1:$port/stop") } catch { }
    $null = Wait-Job $server -Timeout 10
    Stop-Job $server; Remove-Job $server -Force
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
