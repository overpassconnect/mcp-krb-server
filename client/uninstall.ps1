# uninstall.ps1 - reverse what setup.ps1 recorded in the install manifest.
#
#   .\uninstall.ps1          # default: DRY RUN - print the plan, change nothing
#   .\uninstall.ps1 -Yes     # apply the plan
#   .\uninstall.ps1 -BrowserRelayOnly [-Yes]   # the browser relay alone; the rest stays
#
# Run it elevated when setup.ps1 put the realm CA into Windows' machine trust
# store, or pointed this account's browsers at the browser relay: only an
# administrator can take the CA out, Windows lets only an elevated PowerShell
# remove a browser policy, and -Yes refuses to start without one rather than
# finish half the job and lose the manifest.
#
# Everything removed or restored here is justified by an entry in
# %USERPROFILE%\bin\mcp-krb-manifest.json saying setup.ps1 created or changed
# it. The VS Code keys are the reason this script exists at all: the old
# documented rollback deleted ssh-dispatch.bat and said nothing about
# remote.SSH.path, which left Remote-SSH launching a file that no longer
# existed, for every host, including ones that worked before the kit arrived.
#
# The browser relay is the one part that is found without the manifest. Each of
# its pieces carries the kit's own name: the mark at the head of the proxy rule
# in the browsers' policies, the subjects of its two certificates, the name of
# its scheduled task. Nothing else on a PC carries those, so they are what says
# a piece is the kit's, also after a setup run that failed before it could
# record anything. -BrowserRelayOnly therefore works with no manifest at all.
#
# What this script deliberately does not do:
#   - `wsl --unregister`. Deleting an entire Linux filesystem is not an
#     uninstall step for an SSH shim; the command is printed for whoever
#     genuinely wants it. A test asserts no code path here runs it.
#   - delete .bak files. settings.json.bak and .claude.json.bak may predate
#     this kit, so they are reported by path and left where they are.
#   - touch the default WSL distro. The WSL cleanup runs uninstall.sh inside
#     the distro the manifest names, with -d, because on a multi-distro
#     machine "the default" is frequently docker-desktop or some other distro
#     the installer never touched.
param(
    [switch]$Yes,
    [switch]$DryRun,
    # Take the browser relay away and nothing else. The rest of the kit stays,
    # and so does the manifest's record of it.
    [switch]$BrowserRelayOnly,
    # Test hooks. Each defaults to the real location; the Pester suite points
    # them at a synthetic tree so the whole script is exercised for real
    # without touching the machine it runs on.
    [string]$ManifestPath = '',
    [string]$UserProfile = $env:USERPROFILE,
    [string]$ProfilePath = '',
    [string]$WslCommand = 'wsl.exe',
    [string]$CertStore = 'Cert:\LocalMachine\Root',
    # Where the browser relay's pieces are looked for. They are found by the
    # names they carry and not by the manifest, so these five come as a set.
    # Left out, they are the real places when -UserProfile is the profile of
    # the account running this, and nowhere at all otherwise: a run against a
    # synthetic tree must never find the relay of whoever runs the tests.
    [string]$PolicyRoot = '',
    [string]$RelayRootStore = '',
    [string]$RelayClientStore = '',
    [string]$RelayCopyStore = '',
    [string]$RelayTaskName = ''
)
$ErrorActionPreference = 'Stop'
function Say($m) { Write-Host "[uninstall] $m" }
function Warn($m) { Write-Host "[warn ] $m" -ForegroundColor Yellow }
function Test-Admin {
    (New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}

# --- the browser relay's names, and how its pieces are found and removed -----
# These functions are setup.ps1's own, copied here whole, because this script
# is run by itself and has to know the same names. A test
# (test_browser_relay_parity.py) fails when a copy differs from its original.
# setup.ps1 explains each one where it defines it.
function Get-RelayNames {
    @{
        PacMark    = '/* mcp-krb browser relay */'
        ClientCn   = 'mcp-krb browser relay client'
        RootCn     = 'mcp-krb browser relay root'
        Task       = 'mcp-krb browser relay'
        # A browser's name and its key under Software\Policies. These all read
        # the same two policies. Firefox has its own and is handled apart.
        Chromium   = [ordered]@{
            'Edge'     = 'Microsoft\Edge'
            'Chrome'   = 'Google\Chrome'
            'Brave'    = 'BraveSoftware\Brave'
            'Vivaldi'  = 'Vivaldi'
            'Chromium' = 'Chromium'
        }
        Firefox    = 'Mozilla\Firefox'
        ProxyNames = @('ProxySettings', 'ProxyMode', 'ProxyPacUrl', 'ProxyServer', 'ProxyBypassList')
    }
}
function Read-RelayKey {
    param([Parameter(Mandatory)][string]$Key)
    if (-not (Test-Path -LiteralPath $Key)) { return $null }
    $item = Get-Item -LiteralPath $Key
    try {
        $values = @{}
        foreach ($name in $item.GetValueNames()) { $values[$name] = $item.GetValue($name) }
        [pscustomobject]@{ Values = $values; SubKeys = $item.SubKeyCount }
    } finally { $item.Close() }
}
function Get-RelayPacPrefix {
    'data:application/x-ns-proxy-autoconfig;base64,' +
        [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes((Get-RelayNames).PacMark))
}
function Remove-RelayEmptyKey {
    param([Parameter(Mandatory)][string]$Key)
    $read = Read-RelayKey $Key
    if ($read -and $read.Values.Count -eq 0 -and $read.SubKeys -eq 0) { Remove-Item -LiteralPath $Key }
}
function Remove-RelayBrowserPolicies {
    param([string]$PolicyRoot = 'HKCU:\Software\Policies',
          [switch]$ListOnly)
    $n = Get-RelayNames
    $prefix = Get-RelayPacPrefix
    $root = $PolicyRoot.TrimEnd('\')
    $had = @()
    foreach ($browser in @($n.Chromium.Keys)) {
        $key = Join-Path $root $n.Chromium[$browser]
        $read = Read-RelayKey $key
        if (-not $read) { continue }
        $mine = @()
        if ($read.Values.ContainsKey('ProxySettings') -and ([string]$read.Values['ProxySettings']).Contains($prefix)) {
            $mine += , @($key, 'ProxySettings')
        }
        $list = Join-Path $key 'AutoSelectCertificateForUrls'
        $entries = Read-RelayKey $list
        if ($entries) {
            foreach ($name in @($entries.Values.Keys)) {
                if ([string]$entries.Values[$name] -like ('*' + $n.ClientCn + ' *')) { $mine += , @($list, $name) }
            }
        }
        if ($mine.Count -eq 0) { continue }
        $had += $browser
        if ($ListOnly) { continue }
        foreach ($value in $mine) { Remove-ItemProperty -LiteralPath $value[0] -Name $value[1] }
        Remove-RelayEmptyKey $list
        Remove-RelayEmptyKey $key
        $vendor = Split-Path $key -Parent
        if ($vendor -ne $root) { Remove-RelayEmptyKey $vendor }
    }
    $key = Join-Path $root ($n.Firefox + '\Proxy')
    $read = Read-RelayKey $key
    if ($read -and ([string]$read.Values['AutoConfigURL']).StartsWith($prefix)) {
        $had += 'Firefox'
        if (-not $ListOnly) {
            Remove-ItemProperty -LiteralPath $key -Name 'AutoConfigURL'
            if ($read.Values['Mode'] -eq 'autoConfig') { Remove-ItemProperty -LiteralPath $key -Name 'Mode' }
            Remove-RelayEmptyKey $key
            Remove-RelayEmptyKey (Join-Path $root $n.Firefox)
            Remove-RelayEmptyKey (Split-Path (Join-Path $root $n.Firefox) -Parent)
        }
    }
    $had
}
function Get-RelayClientCertificate {
    param([string]$Store = 'Cert:\CurrentUser\My',
          [int]$MinDays = 30)
    # The whole subject is that one name, and the certificate is its own issuer.
    $named = '^CN=' + [regex]::Escape((Get-RelayNames).ClientCn) + ' [0-9a-f]{8}$'
    $mine = @(Get-ChildItem -LiteralPath $Store | Where-Object { $_.Subject -match $named -and $_.Issuer -eq $_.Subject })
    $now = Get-Date
    $good = @($mine | Where-Object { $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now.AddDays($MinDays) } |
              Sort-Object NotAfter -Descending)
    [pscustomobject]@{ Keep = $(if ($good.Count -gt 0) { $good[0] } else { $null }); All = $mine }
}
function Remove-RelayCertificate {
    param([Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$Thumbprint,
          [Parameter(Mandatory)][string]$Store,
          [switch]$WithKey)
    $path = Join-Path $Store $Thumbprint
    if (-not (Test-Path -LiteralPath $path)) { return }
    if ($WithKey -and (Get-Item -LiteralPath $path).HasPrivateKey) { Remove-Item -LiteralPath $path -DeleteKey }
    else { Remove-Item -LiteralPath $path }
    if (Test-Path -LiteralPath $path) { throw "Windows kept the certificate in $Store." }
}
function Get-RelayRoots {
    param([byte[]]$NameLimit = $null,
          [string]$Except = '',
          [string]$Store = 'Cert:\CurrentUser\Root')
    $named = '^' + [regex]::Escape((Get-RelayNames).RootCn) + ' [0-9a-f]{8}$'
    $limit = if ($null -ne $NameLimit -and $NameLimit.Length -gt 0) { [BitConverter]::ToString($NameLimit) } else { '' }
    @(Get-ChildItem -LiteralPath $Store | Where-Object {
        $carried = $_.Extensions['2.5.29.30']
        $_.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -match $named -and
        $_.Thumbprint -ne $Except -and
        (-not $limit -or ($carried -and [BitConverter]::ToString($carried.RawData) -eq $limit)) })
}
function Get-RelayTaskName {
    (Get-RelayNames).Task + ' (' + ($env:USERNAME -replace '[^A-Za-z0-9._ -]', '_') + ')'
}
function Get-RelayKeepAlive {
    param([string]$Name = (Get-RelayTaskName))
    Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -eq '\' } | Select-Object -First 1
}
function Unregister-RelayKeepAlive {
    param([string]$Name = (Get-RelayTaskName))
    if (-not (Get-RelayKeepAlive -Name $Name)) { return $false }
    Stop-ScheduledTask -TaskName $Name -TaskPath '\' -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $Name -TaskPath '\' -Confirm:$false
    $true
}

# The WSL distro the relay runs in, as far as the manifest says.
function Get-RelayDistroOnRecord($Doc) {
    if (-not $Doc) { return '' }
    $names = @($Doc.PSObject.Properties.Name)
    if ($names -contains 'browser_relay' -and $Doc.browser_relay -and
        @($Doc.browser_relay.PSObject.Properties.Name) -contains 'wsl_distro' -and $Doc.browser_relay.wsl_distro) {
        return [string]$Doc.browser_relay.wsl_distro
    }
    if ($names -contains 'wsl_distro' -and $Doc.wsl_distro) { return [string]$Doc.wsl_distro }
    ''
}

# Whether this run can take the kit's browser policies out, which it always can
# when there are none. Windows lets only an elevated PowerShell write below
# HKCU\Software\Policies.
function Test-RelayPolicyAccess {
    if (@(Remove-RelayBrowserPolicies -PolicyRoot $PolicyRoot -ListOnly).Count -eq 0) { return $true }
    if ($PolicyRoot.TrimEnd('\') -ine 'HKCU:\Software\Policies') { return $true }
    Test-Admin
}

# Takes the browser relay away, or with -Act:$false says what that would take.
# The browsers come first, so that none stays pointed at a relay on its way
# out, and the two certificates last, once the relay that used them is gone.
# Returns whether anything of the relay's was found on the Windows side.
function Remove-BrowserRelay {
    param([bool]$Act, [string]$Distro = '')
    $browsers = @(Remove-RelayBrowserPolicies -PolicyRoot $PolicyRoot -ListOnly)
    $task = Get-RelayKeepAlive -Name $RelayTaskName
    $clients = @((Get-RelayClientCertificate -Store $RelayClientStore).All)
    $roots = @(Get-RelayRoots -Store $RelayRootStore)
    $found = $browsers.Count -gt 0 -or [bool]$task -or $clients.Count -gt 0 -or $roots.Count -gt 0

    if ($browsers.Count -gt 0) {
        Say "  browser relay: remove its proxy rule and its certificate rule from the policies of $($browsers -join ', ')"
        if ($Act) { [void](Remove-RelayBrowserPolicies -PolicyRoot $PolicyRoot) }
    }
    if ($task) {
        # The task names the distro it keeps running, which is where the relay
        # is, should no manifest say so.
        if (-not $Distro -and ([string]$task.Actions[0].Arguments) -match '^-d ([A-Za-z0-9._-]+) -- sleep infinity$') {
            $Distro = $Matches[1]
        }
        Say "  browser relay: remove the scheduled task `"$RelayTaskName`" (it keeps WSL running while you are logged on)"
        if ($Act) { [void](Unregister-RelayKeepAlive -Name $RelayTaskName) }
    }
    if ($Distro -match '^[A-Za-z0-9._-]+$') {
        Say "  browser relay: WSL ($Distro): stop it and remove its unit and its certificates, where there are any"
        if ($Act) {
            # As the login user and not root: the relay is that user's own
            # service. It is no error when there is none.
            & $WslCommand -d $Distro -e sh -c 'if [ -x /opt/mcp-krb/install-browser-relay.sh ]; then /opt/mcp-krb/install-browser-relay.sh --uninstall; fi'
            if ($LASTEXITCODE -ne 0) { Warn "browser relay: its script inside WSL reported exit code $LASTEXITCODE - review its output above." }
        }
    } elseif ($found) {
        Warn 'browser relay: no WSL distro is on record for it, so WSL was not touched. Where it runs:'
        Warn '  wsl -d <distro> -e /opt/mcp-krb/install-browser-relay.sh --uninstall'
    }
    foreach ($c in $clients) {
        Say "  browser relay: remove this account's certificate for it, and its key ($($c.Subject), $($c.Thumbprint))"
        if ($Act) {
            Remove-RelayCertificate -Thumbprint $c.Thumbprint -Store $RelayCopyStore
            Remove-RelayCertificate -Thumbprint $c.Thumbprint -Store $RelayClientStore -WithKey
        }
    }
    foreach ($r in $roots) {
        Say "  browser relay: remove its certificate $($r.Thumbprint) from this account's trusted roots (Windows asks you to confirm)"
        if ($Act) {
            try { Remove-RelayCertificate -Thumbprint $r.Thumbprint -Store $RelayRootStore }
            catch {
                Warn "browser relay: its certificate $($r.Thumbprint) is still among this account's trusted roots."
                Warn '  With the relay gone from WSL, no key is left that it vouches for. certmgr.msc removes it.'
            }
        }
    }
    $found
}

$relayGiven = @($PolicyRoot, $RelayRootStore, $RelayClientStore, $RelayCopyStore, $RelayTaskName | Where-Object { $_ })
$ownProfile = [IO.Path]::GetFullPath($UserProfile).TrimEnd('\') -ieq [IO.Path]::GetFullPath($env:USERPROFILE).TrimEnd('\')
$relayLooked = $false
if ($relayGiven.Count -eq 5) {
    $relayLooked = $true
} elseif ($relayGiven.Count -gt 0) {
    Say 'ERROR: -PolicyRoot, -RelayRootStore, -RelayClientStore, -RelayCopyStore and -RelayTaskName'
    Say 'come as a set. Nothing was removed.'
    exit 1
} elseif ($ownProfile) {
    $relayLooked = $true
    $PolicyRoot = 'HKCU:\Software\Policies'
    $RelayRootStore = 'Cert:\CurrentUser\Root'
    $RelayClientStore = 'Cert:\CurrentUser\My'
    $RelayCopyStore = 'Cert:\CurrentUser\CA'
    $RelayTaskName = Get-RelayTaskName
}

$binDir = Join-Path $UserProfile 'bin'
if (-not $ManifestPath) { $ManifestPath = Join-Path $binDir 'mcp-krb-manifest.json' }
if (-not $ProfilePath) {
    # The same reconstruction setup.ps1 uses, for the same reason: $PROFILE is
    # empty in the runspaces fleet tooling uses.
    $ProfilePath = $PROFILE.CurrentUserAllHosts
    if ([string]::IsNullOrWhiteSpace($ProfilePath)) {
        $docs = [Environment]::GetFolderPath('MyDocuments')
        if ([string]::IsNullOrWhiteSpace($docs)) { $docs = Join-Path $UserProfile 'Documents' }
        $dir = if ($PSVersionTable.PSEdition -eq 'Core') { 'PowerShell' } else { 'WindowsPowerShell' }
        $ProfilePath = Join-Path (Join-Path $docs $dir) 'profile.ps1'
    }
}

$act = [bool]$Yes -and -not $DryRun

# --- the browser relay alone (-BrowserRelayOnly) -----------------------------
# No manifest is needed for it, and none is required: see the top of this file.
# One that is there is read for the WSL distro, and loses the relay's record.
if ($BrowserRelayOnly) {
    if ($act) { Say 'taking the browser relay away, and nothing else' }
    else { Say 'DRY RUN - the plan for the browser relay alone (pass -Yes to apply)' }
    if (-not $relayLooked) {
        Say 'ERROR: the browser relay is kept per Windows account, and this run is for another'
        Say "profile ($UserProfile). Nothing was removed."
        exit 1
    }
    $doc = $null
    if (Test-Path $ManifestPath) {
        try { $doc = [IO.File]::ReadAllText($ManifestPath) | ConvertFrom-Json }
        catch { Warn "$ManifestPath does not parse - it stays as it is." }
    }
    if ($act -and -not (Test-RelayPolicyAccess)) {
        Say "ERROR: this account's browsers are pointed at the browser relay by policy, and"
        Say 'Windows lets only an elevated PowerShell take a policy out. Re-run this from'
        Say 'PowerShell opened as Administrator, as the same Windows account. Nothing was removed.'
        exit 1
    }
    $had = Remove-BrowserRelay -Act $act -Distro (Get-RelayDistroOnRecord $doc)
    if (-not $had) { Say '  browser relay: none of its pieces is on Windows for this account.' }
    if ($doc -and @($doc.PSObject.Properties.Name) -contains 'browser_relay') {
        if ($doc.manifest_version -ne 1) {
            Warn "$ManifestPath has an unknown manifest_version - it stays as it is."
        } else {
            Say "  ${ManifestPath}: take the relay's record out (the rest of the manifest stays)"
            if ($act) {
                $doc.PSObject.Properties.Remove('browser_relay')
                [IO.File]::WriteAllText($ManifestPath, ($doc | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
            }
        }
    }
    Say ''
    if ($act) { Say 'Done. The rest of the kit is as it was. Close and open each browser once.' }
    else { Say 'Dry run: nothing was changed. Re-run with -Yes to apply.' }
    exit 0
}

if ($act) { Say "uninstalling per $ManifestPath" }
else { Say "DRY RUN - the plan per $ManifestPath (pass -Yes to apply)" }

if (-not (Test-Path $ManifestPath)) {
    Say "ERROR: no install manifest at $ManifestPath - refusing to guess."
    Say ''
    Say 'The manifest is what records which of the following setup.ps1 actually'
    Say 'created on THIS machine, as opposed to what was already here:'
    Say "  $binDir\ssh-dispatch.bat, and $binDir itself"
    Say '  the wslssh, wslgit, krb-fetch, mcp-fetch, krb-git, krb-put and wslk* lines in the PowerShell profile (marker: setup.ps1)'
    Say '  remote.SSH.* keys in each editor settings.json, and their prior values'
    Say '  the internal-tools entry in .claude.json'
    Say '  the realm CA in the machine''s Trusted Root store, if setup.ps1 added it'
    Say '  everything inside the WSL distro (its own manifest lives there)'
    Say ''
    Say 'Without it, removal cannot be told apart from vandalising values you set'
    Say 'yourself. Reverse the pieces you know are the kit''s by hand instead.'
    Say ''
    Say 'The browser relay is the exception: its pieces carry the kit''s own name, so'
    Say '-BrowserRelayOnly finds and removes them without a manifest.'
    exit 1
}
try { $doc = [IO.File]::ReadAllText($ManifestPath) | ConvertFrom-Json }
catch { Say "ERROR: $ManifestPath does not parse - nothing was removed."; exit 1 }
if ($doc.manifest_version -ne 1) {
    Say "ERROR: unknown manifest_version '$($doc.manifest_version)' - nothing was removed."
    exit 1
}

$created = @();     if ($doc.PSObject.Properties.Name -contains 'created')      { $created = @($doc.created) }
$createdDirs = @(); if ($doc.PSObject.Properties.Name -contains 'created_dirs') { $createdDirs = @($doc.created_dirs) }
$thumbprints = @()
if ($doc.PSObject.Properties.Name -contains 'trusted_cert_thumbprints') { $thumbprints = @($doc.trusted_cert_thumbprints) }

# A CA setup.ps1 added that is still trusted. Taking one out of the machine's
# store needs an administrator, so -Yes checks that before it changes anything:
# a run that removed the rest and then the manifest would leave the CA trusted
# with nothing left on record to say it was the kit's.
$trusted = @($thumbprints | Where-Object {
    [string]$_ -match '^[0-9A-Fa-f]{40}$' -and (Test-Path (Join-Path $CertStore $_))
})
if ($act -and $trusted.Count -gt 0 -and $CertStore -like 'Cert:\LocalMachine\*' -and -not (Test-Admin)) {
    Say "ERROR: setup.ps1 put the realm CA into the machine's Trusted Root store, and only"
    Say 'an administrator can take it out. Re-run this from PowerShell opened as'
    Say 'Administrator. Nothing was removed.'
    exit 1
}
if ($act -and $relayLooked -and -not (Test-RelayPolicyAccess)) {
    Say "ERROR: setup.ps1 pointed this account's browsers at the browser relay by policy, and"
    Say 'Windows lets only an elevated PowerShell take a policy out. Re-run this from'
    Say 'PowerShell opened as Administrator, as the same Windows account. Nothing was removed.'
    exit 1
}

# The manifest is data, not authority: only paths under this user's profile
# (or the explicitly resolved PowerShell profile) may be acted on, so a
# corrupted manifest cannot direct the run at an arbitrary file.
function Test-Ours([string]$Path) {
    try { $p = [IO.Path]::GetFullPath($Path) } catch { return $false }
    $u = [IO.Path]::GetFullPath($UserProfile)
    $prof = [IO.Path]::GetFullPath($ProfilePath)
    return $p.StartsWith($u, [StringComparison]::OrdinalIgnoreCase) -or
           $p -eq $prof
}

# --- 1. files the manifest says setup.ps1 created ---------------------------
# The profile is handled separately below (only the marker line is the kit's),
# and the manifest itself goes last, after everything it justifies.
foreach ($f in $created) {
    if ($f -ieq $ManifestPath -or $f -ieq $ProfilePath) { continue }
    if (-not (Test-Ours $f)) {
        Say "  left alone: $f (manifest names it, but it is not under $UserProfile)"
        continue
    }
    if (Test-Path $f) {
        Say "  remove $f (created by installer)"
        if ($act) { Remove-Item -Force $f }
    }
}

# --- 2. the profile lines, by marker comment, never by function name --------
# A user who wrote their own `function wslssh` before or after the kit did
# keeps it: only the lines setup.ps1 stamped with its markers are the kit's.
# One marker per function it writes; a function added to setup.ps1 without its
# marker added here survives uninstall forever.
# That is not hypothetical: the git marker was missing here from the day wslgit
# was added, so every uninstall left it behind. test_profile_marker_parity.py
# now fails if setup.ps1 stamps a marker this list does not carry.
$markers = @(
    '# Kerberos ssh via WSL (setup.ps1)',
    '# Kerberos fetch via WSL (setup.ps1)',
    '# Kerberos fetch, old name, via WSL (setup.ps1)',
    '# Kerberos krb-git via WSL (setup.ps1)',
    '# Kerberos put via WSL (setup.ps1)',
    '# Kerberos git via WSL (setup.ps1)',
    '# Kerberos kinit via WSL (setup.ps1)',
    '# Kerberos klist via WSL (setup.ps1)',
    '# Kerberos kdestroy via WSL (setup.ps1)'
)
if (Test-Path $ProfilePath) {
    $lines = @(Get-Content -Path $ProfilePath)
    $kept = @($lines | Where-Object {
        $line = $_.TrimEnd()
        -not (@($markers | Where-Object { $line.EndsWith($_) }).Count)
    })
    if ($kept.Count -ne $lines.Count) {
        Say "  remove $($lines.Count - $kept.Count) kit line(s) from $ProfilePath (matched by marker comment)"
        if ($act) {
            $remaining = @($kept | Where-Object { $_.Trim() })
            if ($remaining.Count -eq 0 -and ($created | Where-Object { $_ -ieq $ProfilePath })) {
                # The kit created this file and nothing of the user's is in it.
                Say "  remove $ProfilePath (created by installer, now empty)"
                Remove-Item -Force $ProfilePath
            } else {
                [IO.File]::WriteAllLines($ProfilePath, [string[]]$kept)
            }
        }
    }
}

# --- 3. settings keys back to their prior values ----------------------------
# null prior means the key was absent before the kit set it, so it is removed;
# a string is the user's own raw JSON scalar, restored verbatim. Both go
# through JsoncEdit so the user's comments and formatting survive, the same
# way they survived the install.
$helper = Join-Path $PSScriptRoot 'JsoncEdit.ps1'
$haveHelper = Test-Path $helper
if ($haveHelper) { . $helper }
$priorFiles = @()
if ($doc.PSObject.Properties.Name -contains 'prior_values') {
    $priorFiles = @($doc.prior_values.PSObject.Properties)
}
foreach ($fileProp in $priorFiles) {
    $sPath = $fileProp.Name
    if (-not (Test-Ours $sPath)) {
        Say "  left alone: $sPath (manifest names it, but it is not under $UserProfile)"
        continue
    }
    if (-not (Test-Path $sPath)) { continue }
    if (-not $haveHelper) {
        Warn "JsoncEdit.ps1 is not beside this script - settings keys in $sPath were left as installed."
        continue
    }
    $orig = [IO.File]::ReadAllText($sPath)
    if (-not (Test-JsoncValid $orig)) {
        Warn "${sPath}: not valid JSON/JSONC - left alone."
        continue
    }
    $text = $orig
    $ok = $true
    foreach ($kv in @($fileProp.Value.PSObject.Properties)) {
        $key = $kv.Name
        $prior = $kv.Value
        if ($null -eq $prior) {
            Say "  remove $key from $sPath (absent before install)"
            $new = Remove-JsoncKey -Text $text -Key $key
        } else {
            Say "  restore $key = $prior in $sPath (the user's own value)"
            $new = Set-JsoncKey -Text $text -Key $key -JsonValue ([string]$prior)
        }
        if ($null -eq $new) {
            Warn "${sPath}: $key has a shape this script will not edit blindly - left alone."
            $ok = $false; break
        }
        $text = $new
    }
    if ($ok -and $text -ne $orig) {
        if (-not (Test-JsoncValid $text)) {
            Warn "${sPath}: edit would produce invalid JSON - aborted, file untouched."
        } elseif ($act) {
            [IO.File]::WriteAllText($sPath, $text, (New-Object Text.UTF8Encoding($false)))
            Say "  ${sPath}: restored (comments preserved)"
        }
    }
}

# --- 4. the Claude Code registration ----------------------------------------
# Edited directly, the way the fallback in setup.ps1 wrote it: `claude mcp
# remove` is unavailable on exactly the machines that needed the fallback
# registration in the first place (desktop app, no CLI), so it cannot be the
# only route. Same conservatism as the installer: round-trip the whole
# document, re-parse before replacing, copy aside first.
$reg = ''
if ($doc.PSObject.Properties.Name -contains 'claude_registration') { $reg = [string]$doc.claude_registration }
$cfg = Join-Path $UserProfile '.claude.json'
if ($reg -and (Test-Path $cfg)) {
    $cdoc = $null
    try { $cdoc = [IO.File]::ReadAllText($cfg) | ConvertFrom-Json }
    catch { Warn "$cfg is not valid JSON - left untouched." }
    if ($cdoc -and $cdoc.PSObject.Properties.Name -contains 'mcpServers' -and
        $cdoc.mcpServers.PSObject.Properties.Name -contains $reg) {
        Say "  remove mcpServers.$reg from $cfg (registered by installer)"
        if ($act) {
            $cdoc.mcpServers.PSObject.Properties.Remove($reg)
            $out = $cdoc | ConvertTo-Json -Depth 100
            $parses = $true
            try { $null = $out | ConvertFrom-Json } catch { $parses = $false }
            if (-not $parses) {
                Warn 'the rewritten .claude.json would not parse - nothing written.'
            } else {
                Copy-Item $cfg "$cfg.bak" -Force -ErrorAction SilentlyContinue
                [IO.File]::WriteAllText($cfg, $out, (New-Object Text.UTF8Encoding($false)))
            }
        }
    }
} elseif (-not $reg) {
    Say '  MCP registration: none recorded as the installer''s - left alone.'
}

# --- 4b. the realm CA setup.ps1 added to Windows' trust store ---------------
# Only a thumbprint the manifest records is removed, and setup.ps1 records only
# a CA it added itself: one that was trusted before the kit arrived, by policy or
# by hand, is not the kit's to take away.
foreach ($t in $thumbprints) {
    if ([string]$t -notmatch '^[0-9A-Fa-f]{40}$') {
        Say "  left alone: '$t' (manifest names it, but it is not a certificate thumbprint)"
        continue
    }
    $certPath = Join-Path $CertStore $t
    if (Test-Path $certPath) {
        Say "  remove the realm CA $t from $CertStore (added by installer)"
        if ($act) { Remove-Item -Path $certPath }
        elseif ($CertStore -like 'Cert:\LocalMachine\*' -and -not (Test-Admin)) {
            Say '    (that needs Administrator: run -Yes from PowerShell opened as Administrator)'
        }
    }
}

# --- 4c. the browser relay ---------------------------------------------------
# Before the WSL side goes: the relay's own script, which stops it and removes
# its certificates, lives in the kit tree that step 5 deletes.
if ($relayLooked) {
    [void](Remove-BrowserRelay -Act $act -Distro (Get-RelayDistroOnRecord $doc))
} else {
    Say "  browser relay: not looked for. It is kept per Windows account, and this run is for another profile ($UserProfile)."
}

# --- 5. the WSL side, in the distro the installer provisioned ---------------
# Never the default distro: on a multi-distro machine the default is often one
# the installer never touched, which is exactly the bug the old rollback
# command had. uninstall.sh runs inside the recorded distro and reverses the
# manifest that lives there.
$distro = ''
if ($doc.PSObject.Properties.Name -contains 'wsl_distro') { $distro = [string]$doc.wsl_distro }
$wslScript = Join-Path $PSScriptRoot 'uninstall.sh'
if ($distro) {
    Say "  WSL ($distro): run uninstall.sh inside the distro the installer provisioned"
    if (-not (Test-Path $wslScript)) {
        Warn "uninstall.sh is not beside this script - fetch it and run it yourself:"
        Warn "  wsl -d $distro -u root -e sh /path/to/uninstall.sh --yes"
    } else {
        $tmp = Join-Path $env:TEMP ("wsl-uninstall-" + [guid]::NewGuid().ToString('N') + '.sh')
        try {
            $body = [IO.File]::ReadAllText($wslScript) -replace "`r`n", "`n"
            [IO.File]::WriteAllText($tmp, $body)
            $wslPath = '/mnt/' + $tmp.Substring(0, 1).ToLower() + ($tmp.Substring(2) -replace '\\', '/')
            $mode = if ($act) { '--yes' } else { '--dry-run' }
            # The reverse-bridge anchor is a per-user WSL service; tear it down as
            # the user (default, not root) before the root uninstall removes the
            # kit tree it lives in. --uninstall queries nothing, so no ticket is
            # needed. --windows-git takes the realm git identity out of Windows
            # git as well, where wslkinit put it. Dry runs skip it, matching
            # everything else here.
            if ($act) {
                & $WslCommand -d $distro -e sh -c '[ -x /opt/mcp-krb/install-anchor.sh ] && /opt/mcp-krb/install-anchor.sh --uninstall --windows-git' 2>$null
            }
            & $WslCommand -d $distro -u root -e sh $wslPath $mode
            if ($LASTEXITCODE -ne 0) {
                Warn "WSL uninstall reported exit code $LASTEXITCODE - review its output above."
            }
            # The managed ~/.ssh/config block is sentinel-delimited and edited
            # as the login user, not root, because it is the user's file.
            Say "  WSL ($distro): remove the setup-workstation block from ~/.ssh/config"
            if ($act) {
                & $WslCommand -d $distro -e sh -c "[ -f ~/.ssh/config ] && sed -i '/# BEGIN setup-workstation/,/# END setup-workstation/d' ~/.ssh/config || true"
                if ($LASTEXITCODE -ne 0) { Warn 'could not edit ~/.ssh/config inside WSL.' }
            }
        } finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
    }
    Say "  the WSL distro itself stays registered: deleting an entire Linux"
    Say "  filesystem is not an uninstall step for an SSH shim. If you truly"
    Say "  want it gone, that is:  wsl --unregister $distro"
} else {
    Warn 'the manifest records no WSL distro, so WSL was not touched. If setup.ps1'
    Warn 'provisioned one, run uninstall.sh inside that distro yourself:'
    Warn '  wsl -d <distro> -u root -e sh /path/to/uninstall.sh'
}

# --- 6. report .bak files, never delete them --------------------------------
# settings.json.bak and .claude.json.bak may predate this kit; whether they
# still matter is the user's call.
$baks = @()
foreach ($fileProp in $priorFiles) {
    if (Test-Path ($fileProp.Name + '.bak')) { $baks += ($fileProp.Name + '.bak') }
}
if (Test-Path "$cfg.bak") { $baks += "$cfg.bak" }
if ($baks.Count -gt 0) {
    Say '  left in place (backups, possibly older than this kit - review yourself):'
    foreach ($b in $baks) { Say "    $b" }
}

# --- 7. the manifest itself, then the bin dir if the kit created it ---------
Say "  remove $ManifestPath (it no longer describes this machine)"
if ($act) {
    Remove-Item -Force $ManifestPath
    if (($createdDirs | Where-Object { $_ -ieq $binDir }) -and (Test-Path $binDir) -and
        @(Get-ChildItem -Force $binDir).Count -eq 0) {
        Say "  remove $binDir (created by installer, now empty)"
        Remove-Item -Force $binDir
    }
}

Say ''
if ($act) {
    Say 'Done. Windows was never enrolled in the realm, so there is nothing'
    Say 'realm-side to undo for this machine.'
} else {
    Say 'Dry run: nothing was changed. Re-run with -Yes to apply.'
}
