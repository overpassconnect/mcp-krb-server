# One-time Kerberos SSH setup for a Windows workstation (WSL2-based).
#
# Windows' built-in ssh.exe cannot do Kerberos: its GSSAPI is a shim over the
# Windows LSA store (`GSSAPI_SSPI 1`, `KRB5` compiled out), which is empty on a
# non-AD machine. So ssh runs inside WSL2, where kinit and ssh are one MIT krb5
# stack - the same arrangement that works on macOS and Linux.
#
# Usage (once per machine). -IpaUser, -Domain, -Realm and -Kdc are all required:
#     .\setup.ps1 -IpaUser jdoe `
#         -Domain example.internal -Realm EXAMPLE.INTERNAL `
#         -Kdc ipa.example.internal
#
# The minimal case, one file, nothing else needed:
#     .\setup.ps1 -IpaUser jdoe `
#         -Domain example.internal -Realm EXAMPLE.INTERNAL `
#         -Kdc ipa.example.internal -SkipVSCode
# That provisions Kerberos SSH only. It downloads nothing, so it needs no
# -BaseUrl, no -CaSha256 and no network access to a publisher. Copy this single
# script to the workstation and run it elevated. Drop -SkipVSCode if you also
# want VS Code Remote-SSH, the only part that needs JsoncEdit.ps1 beside it.
#
# Optionally also provision the MCP bridge (off by default, so an SSH-only
# workstation is unaffected):
#     .\setup.ps1 -IpaUser jdoe `
#         -BaseUrl https://mcp.example.internal/client `
#         -McpUrl  https://mcp.example.internal
#
# Two URLs, two roles; they may be the same host.
#   -BaseUrl is the publisher: the directory serving setup.ps1, JsoncEdit.ps1,
#            install-bridge.sh and the bridge .py, all under plain names.
#   -McpUrl  is the Kerberized MCP API the installed bridge talks to. It is
#            written into the Claude Code registration.
#            The MCP host serves the client bundle at CLIENT_PATH (default
#            /client/) by default, so -McpUrl and -BaseUrl are normally the same
#            host and -BaseUrl is https://<mcp-host>/client. With run.sh
#            --no-serve-client it serves the API alone, and the bundle is served
#            from wherever you copied an exported copy. Either way this script
#            downloads from -BaseUrl, so point it at wherever the bundle is.
#
# With the bridge comes the browser relay (step 7): the Windows browsers of the
# account that runs this script then sign in to https pages under -Domain with
# the ticket in WSL. -SkipBrowserRelay leaves it out. -WslFirefox installs
# Firefox inside WSL, beside the relay or on a workstation that has none.
#
# What the bridge install trusts: install-bridge.sh is fetched from -BaseUrl
# over TLS and executed as root inside WSL. TLS is the whole of that assurance.
# A compromised publisher, or anyone who can terminate TLS for it, serves
# whatever installer it likes and this script runs it as root. Nothing this
# script downloads proves its own origin, and the code below does not claim
# otherwise. Anything stronger has to be a trust root the publisher does not
# itself hold, so do not add one that lives on the publisher.
#
# What does authenticate that transport is -CaSha256, the only out-of-band root
# left in the Windows path. WSL is not FreeIPA-enrolled, so unlike a realm host
# it has no /etc/ipa/ca.crt to pin against; step 2 installs the realm CA into
# WSL's trust store and pins it by SHA-256 supplied out of band, and step 2b puts
# the same CA into Windows' machine trust store. That is why an unpinned CA
# installs nothing, a mismatched one is fatal, and a missing one is fatal as soon
# as it is pinned or -McpUrl is asked for.
#
# Afterwards:
#     wsl kinit jdoe@EXAMPLE.INTERNAL     (~once a week; -R renews)
#     wslssh anything.example.internal      (no password)
#
# This deliberately provides `wslssh`, not an `ssh` alias: hijacking `ssh`
# would route every SSH the employee makes through WSL, where their existing
# keys, host aliases, known_hosts and ssh-agent do not exist.
param(
    [Parameter(Mandatory = $true)][string]$IpaUser,
    # No defaults for the three realm values, for the same reason -BaseUrl has
    # none: a wrong-but-plausible default is worse than a refusal. They once
    # defaulted to example.internal etc., and a colleague running the documented
    # one-liner provisioned a workstation for a realm that does not exist,
    # finding out only at kinit, far from the cause.
    [string]$Domain = '',
    [string]$Realm = '',
    [string]$Kdc = '',
    # SHA-256 of the realm CA (sha256sum /etc/ipa/ca.crt on any enrolled host).
    # No default and no publish-time substitution: this is the only out-of-band
    # value left in the Windows path, so it has to come from whoever runs the
    # script rather than from whoever served it; a hash injected by the publisher
    # into a script the publisher serves would be checking that host against
    # itself. Empty means the CA is not installed. Given, it goes into WSL and
    # into Windows' machine trust store (step 2b), so the run needs Administrator.
    [string]$CaSha256 = '',
    [string]$WslDistro = 'Ubuntu-24.04',
    # Download base: the publisher's directory everything is fetched from. No
    # default: a wrong-but-plausible default is worse than a refusal, and this
    # value decides which host gets to hand a root shell its installer. Required
    # whenever something has to be downloaded (a missing JsoncEdit.ps1, or the
    # MCP bridge).
    [string]$BaseUrl = '',
    # Opt-in: base URL of the Kerberized MCP API the bridge talks to. That host
    # serves the bundle too by default, in which case -BaseUrl points at it too.
    # Empty means "SSH only".
    [string]$McpUrl = '',
    [switch]$SkipWsl,
    [switch]$SkipVSCode,
    # Kerberos ticket forwardability, written into WSL's /etc/krb5.conf.
    # Off by default, the safer state: see the block above the here-string for
    # what turning it on buys and costs. Required for SECURITY.md [D1]
    # on-behalf-of forwarding, pointless otherwise.
    [switch]$Forwardable,
    [switch]$SkipMcp,
    # Firefox inside WSL, where the ticket is, with a Start menu entry. Opt-in:
    # with the browser relay (step 7) the person's own Windows browsers sign in,
    # and a second browser inside WSL is for a workstation that gets no relay or
    # for someone who wants both.
    [switch]$WslFirefox,
    # Overrules -WslFirefox, so a script that passes it gets what it asks for.
    [switch]$SkipFirefox,
    # The browser relay is set up wherever the MCP bridge is installed. This
    # leaves it out. A relay that an earlier run set up stays as it is:
    # uninstall.ps1 -BrowserRelayOnly is what removes one.
    [switch]$SkipBrowserRelay
)
$ErrorActionPreference = 'Stop'

# --- argv validation, all of it, before anything runs ------------------------
# Every parameter below is interpolated into a here-string that is executed by
# bash as root inside WSL (steps 2 and 3), so a malformed value is root command
# execution reachable from argv alone. argv is not always typed by the person
# at the keyboard: an MDM/Intune template, an SCCM task sequence or a wiki
# copy-paste all supply it, and none of those channels is a trust boundary.
#
# Each shape below is the real one for the thing it names:
#   -Kdc / -Domain  DNS names: labels of alphanumerics and inner hyphens,
#                   dot-separated. No underscore (not legal in a hostname), no
#                   trailing dot, no empty label.
#   -Realm          a Kerberos realm, conventionally the uppercase domain. Both
#                   cases are accepted because a realm is case-sensitive and
#                   forcing one here would silently break a lowercase realm,
#                   but the charset is the same DNS-shaped one.
#   -IpaUser        a POSIX login name. FreeIPA also permits a trailing '$' for
#                   machine accounts; it is excluded deliberately because this
#                   is an interactive human's login and '$' is the one character
#                   that could still mean something to a later expansion. A
#                   leading '-' is refused separately: it would be read as a
#                   flag rather than a value.
#   -CaSha256       a SHA-256, so exactly 64 hex characters, or empty (= "do
#                   not install the CA", the documented default).
#
# Refuse loudly and early. A wrong value here cannot be recovered from further
# down, and a half-provisioned workstation is worse than one that never started.
$dnsName = '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$'
# One https-URL shape, used for both -McpUrl and -BaseUrl. Hoisted like $dnsName
# so the two URL rules cannot drift apart. The charset is deliberately narrow:
# both values are interpolated into single-quoted shell words in the step-6
# here-string, so a quote or semicolon in the path would break out and run as
# root inside WSL. Validate the shape once, here, instead of quoting later.
$httpsUrl = '^https://[A-Za-z0-9._-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$'

# Presence first, shape second. Checked here rather than with Mandatory=$true on
# the parameters, because Mandatory prompts when a value is missing, and this
# script is run unattended by MDM, Intune and SCCM task sequences as often as by
# a human. A prompt in that context hangs the job instead of failing it.
$missing = @()
if (-not $Domain) { $missing += '-Domain (e.g. example.internal)' }
if (-not $Realm)  { $missing += '-Realm (e.g. EXAMPLE.INTERNAL, usually the domain uppercased)' }
if (-not $Kdc)    { $missing += '-Kdc (e.g. ipa.example.internal, your FreeIPA server)' }
if ($missing.Count -gt 0) {
    throw ("Missing required realm settings: " + ($missing -join '; ') + ". These have no defaults on purpose: a wrong one provisions a workstation for a realm that does not exist and fails later at kinit, far from the cause. Ask whoever runs your FreeIPA for the three values.")
}

if ($Kdc -notmatch $dnsName) {
    throw "-Kdc must be a DNS hostname (letters, digits, hyphens, dots) and nothing else (got '$Kdc')."
}
if ($Domain -notmatch $dnsName) {
    throw "-Domain must be a DNS domain (letters, digits, hyphens, dots) and nothing else (got '$Domain')."
}
if ($Realm -notmatch $dnsName) {
    throw "-Realm must be a Kerberos realm in DNS form, e.g. EXAMPLE.INTERNAL (got '$Realm')."
}
if ($IpaUser -notmatch '^[A-Za-z0-9_][A-Za-z0-9._-]*$') {
    throw "-IpaUser must be a POSIX login name: letters, digits, dot, underscore, hyphen, not starting with a hyphen (got '$IpaUser')."
}
if ($CaSha256 -and $CaSha256 -notmatch '^[0-9A-Fa-f]{64}$') {
    throw "-CaSha256 must be exactly 64 hex characters, the output of ``sha256sum /etc/ipa/ca.crt`` on an enrolled host (got '$CaSha256')."
}

# Validate up front rather than at step 6: the bridge speaks HTTPS with a
# Kerberos Negotiate header, so a plain-http URL would silently ship the token
# in clear. Reject anything that is not https, and normalise the trailing slash
# once so the registration and the download agree. The narrow-charset rationale
# is at $httpsUrl above.
if ($McpUrl -and -not $SkipMcp) {
    if ($McpUrl -notmatch $httpsUrl) {
        throw "-McpUrl must be an https:// URL with no shell metacharacters (got '$McpUrl')."
    }
}
$McpBase = $McpUrl.TrimEnd('/')

# -BaseUrl gets the same treatment, for a stronger reason: it is the host that
# hands a root shell inside WSL its installer. It is also fetched over plain
# Invoke-WebRequest for JsoncEdit.ps1, so http:// has to be refused here rather
# than discovered later.
if ($BaseUrl) {
    if ($BaseUrl -notmatch $httpsUrl) {
        throw "-BaseUrl must be an https:// URL with no shell metacharacters (got '$BaseUrl')."
    }
}
$BaseUrl = $BaseUrl.TrimEnd('/')

function Say($m) { Write-Host "[setup] $m" }
function Warn($m) { Write-Host "[warn ] $m" -ForegroundColor Yellow }
function Test-Admin {
    (New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
}
function Get-WslDistros {
    if (-not (Get-Command wsl -ErrorAction SilentlyContinue)) { return @() }
    @(wsl --list --quiet 2>$null | ForEach-Object { ($_ -replace "`0", '').Trim() } | Where-Object { $_ })
}
# Run a multi-line bash script in WSL. Passing it inline to wsl.exe gets mangled
# by argument parsing, so it goes via a temp file. It runs in the default distro
# unless -Distro names another.
function Invoke-WslScript {
    param([string]$Script, [switch]$AsRoot, [string]$Distro = '')
    $tmp = Join-Path $env:TEMP ("wsl-setup-" + [guid]::NewGuid().ToString('N') + '.sh')
    try {
        Set-Content -Path $tmp -Value ($Script -replace "`r`n", "`n") -Encoding ascii -NoNewline
        $wslPath = '/mnt/' + $tmp.Substring(0, 1).ToLower() + ($tmp.Substring(2) -replace '\\', '/')
        # A WSL step may write a non-fatal warning to stderr (install-bridge.sh
        # does, on the CA-pin fallback). Windows PowerShell 5.1 wraps a native
        # command's redirected stderr in an ErrorRecord, and ErrorActionPreference
        # =Stop then turns that into a terminating error thrown BEFORE the
        # exit-code check below, discarding a clean run's stdout, including its OK
        # marker. The caller then saw "no output at all" and failed a step that
        # had actually succeeded. Relax the preference around the native call and
        # let $LASTEXITCODE be the sole arbiter, exactly as the claude-CLI calls
        # below already do. 2>&1 keeps the warning as captured data; the cast
        # collapses the ErrorRecord lines back to plain strings so the caller's
        # -contains / -like marker checks match as before.
        $wslArgs = @()
        if ($Distro) { $wslArgs += @('-d', $Distro) }
        if ($AsRoot) { $wslArgs += @('-u', 'root') }
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $out = wsl @wslArgs -e bash $wslPath 2>&1
        } finally { $ErrorActionPreference = $prevEap }
        $out = @($out | ForEach-Object { [string]$_ })
        if ($LASTEXITCODE -ne 0) { throw "WSL step failed ($LASTEXITCODE): $out" }
        return $out
    } finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
}
# Adds the realm CA in $Path to the Windows certificate store $Store, a Cert:
# path such as Cert:\LocalMachine\Root, and returns its thumbprint when this call
# added it, or $null when it was there already. The file is hashed again here
# rather than trusted for having come out of WSL: step 2 keeps a copy it finds
# already installed without fetching or checking it again, so a copy left by an
# earlier run, or put there by hand, would otherwise reach Windows' root store
# unchecked against this run's pin.
function Add-RealmCaToStore {
    param([Parameter(Mandatory)][string]$Path,
          [Parameter(Mandatory)][string]$Sha256,
          [Parameter(Mandatory)][string]$Store)
    $want = $Sha256.ToLower()
    $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLower()
    if ($got -ne $want) {
        throw "realm CA: the copy in WSL's trust store does not match -CaSha256 (want $want, got $got), so nothing was added to Windows. If the realm CA was replaced, delete /usr/local/share/ca-certificates/realm-ca.crt inside WSL so step 2 fetches it again, then re-run."
    }
    $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $Path
    $inStore = Join-Path $Store $cert.Thumbprint
    if (Test-Path $inStore) { return $null }
    Import-Certificate -FilePath $Path -CertStoreLocation $Store | Out-Null
    if (-not (Test-Path $inStore)) { throw "realm CA: Windows did not keep it in $Store." }
    return $cert.Thumbprint
}

# --- install manifest --------------------------------------------------------
# What this run changed on the Windows side, accumulated as the steps run and
# written once at the very end, so the manifest only ever describes a run that
# completed. The WSL side keeps its own manifest at
# /opt/mcp-krb/install-manifest.json, written inside the distro by step 2 and
# by install-bridge.sh, because the two filesystems are cleaned by two
# different uninstallers.
#
# An uninstaller with no record of the prior state can only leave things behind
# or delete things it did not install. The merge rules, shared with the shell
# side: created/created_dirs merge as sets, and only what an installer created
# may ever be removed; a package first recorded as already-present is never
# reclassified as installed; replaced and prior_values keep the first record,
# because only the first run saw the machine as the user had it. In
# prior_values, keyed by settings file then by key, $null means the key was
# absent (uninstall deletes it) and a string is the user's own raw JSON scalar
# (uninstall restores it verbatim). trusted_cert_thumbprints holds the SHA-1
# thumbprint of each CA step 2b added to Windows' trust store, which is how the
# Cert: drive names a certificate; it merges as a set, like created.
# browser_relay describes the relay step 7 set up, and is the one record that
# follows the latest run: a run that sets the relay up replaces it, a run whose
# relay step failed removes it, and a run that left the relay alone keeps it.
$Manifest = @{
    written_by               = 'setup.ps1'
    created                  = @()
    created_dirs             = @()
    packages_installed       = @()
    packages_already_present = @()
    replaced                 = @{}
    prior_values             = @{}
    trusted_cert_thumbprints = @()
}

function Merge-InstallManifest {
    param([Parameter(Mandatory)][string]$Path,
          [Parameter(Mandatory)][hashtable]$Fragment)
    $doc = $null
    if (Test-Path $Path) {
        try { $doc = [IO.File]::ReadAllText($Path) | ConvertFrom-Json }
        catch {
            # A corrupt record is still evidence; overwriting it would turn the
            # next uninstall into guesswork.
            Warn "manifest: $Path exists but is not JSON - refusing to overwrite it."
            return
        }
    }
    $out = [ordered]@{
        manifest_version         = 1
        written_by               = $Fragment.written_by
        created                  = @()
        created_dirs             = @()
        packages_installed       = @()
        packages_already_present = @()
        replaced                 = @{}
        prior_values             = @{}
        trusted_cert_thumbprints = @()
    }
    if ($doc) {
        foreach ($k in 'created', 'created_dirs', 'packages_installed', 'packages_already_present', 'trusted_cert_thumbprints') {
            if ($doc.PSObject.Properties.Name -contains $k) { $out[$k] = @($doc.$k) }
        }
        foreach ($k in 'replaced', 'prior_values') {
            if ($doc.PSObject.Properties.Name -contains $k) {
                $h = @{}
                foreach ($p in $doc.$k.PSObject.Properties) { $h[$p.Name] = $p.Value }
                $out[$k] = $h
            }
        }
        if ($doc.PSObject.Properties.Name -contains 'claude_registration') {
            $out['claude_registration'] = $doc.claude_registration
        }
        if ($doc.PSObject.Properties.Name -contains 'wsl_distro') {
            $out['wsl_distro'] = $doc.wsl_distro
        }
        if ($doc.PSObject.Properties.Name -contains 'browser_relay') {
            $out['browser_relay'] = $doc.browser_relay
        }
    }
    foreach ($i in @($Fragment.created))      { if ($out['created'] -notcontains $i)      { $out['created'] += $i } }
    foreach ($i in @($Fragment.created_dirs)) { if ($out['created_dirs'] -notcontains $i) { $out['created_dirs'] += $i } }
    foreach ($i in @($Fragment.trusted_cert_thumbprints)) {
        if ($i -and $out['trusted_cert_thumbprints'] -notcontains $i) { $out['trusted_cert_thumbprints'] += $i }
    }
    foreach ($p in @($Fragment.packages_already_present)) {
        if ($out['packages_installed'] -notcontains $p -and $out['packages_already_present'] -notcontains $p) {
            $out['packages_already_present'] += $p
        }
    }
    foreach ($p in @($Fragment.packages_installed)) {
        if ($out['packages_already_present'] -notcontains $p -and $out['packages_installed'] -notcontains $p) {
            $out['packages_installed'] += $p
        }
    }
    foreach ($k in @($Fragment.replaced.Keys)) {
        if (-not $out['replaced'].ContainsKey($k)) { $out['replaced'][$k] = $Fragment.replaced[$k] }
    }
    foreach ($file in @($Fragment.prior_values.Keys)) {
        if (-not $out['prior_values'].ContainsKey($file)) {
            $out['prior_values'][$file] = @{}
        } elseif ($out['prior_values'][$file] -isnot [hashtable]) {
            $h = @{}
            foreach ($p in $out['prior_values'][$file].PSObject.Properties) { $h[$p.Name] = $p.Value }
            $out['prior_values'][$file] = $h
        }
        foreach ($k in @($Fragment.prior_values[$file].Keys)) {
            if (-not $out['prior_values'][$file].ContainsKey($k)) {
                $out['prior_values'][$file][$k] = $Fragment.prior_values[$file][$k]
            }
        }
    }
    if ($Fragment.ContainsKey('claude_registration')) {
        $out['claude_registration'] = $Fragment.claude_registration
    }
    if ($Fragment.ContainsKey('wsl_distro')) {
        $out['wsl_distro'] = $Fragment.wsl_distro
    }
    if ($Fragment.ContainsKey('browser_relay')) {
        if ($null -eq $Fragment.browser_relay) { $out.Remove('browser_relay') }
        else { $out['browser_relay'] = $Fragment.browser_relay }
    }
    $json = $out | ConvertTo-Json -Depth 6
    # No BOM, same reason as .claude.json below: 5.1's utf8 writes one and JSON
    # readers choke on it.
    [IO.File]::WriteAllText($Path, $json, (New-Object Text.UTF8Encoding($false)))
}

# The raw JSON scalar a key currently has in a JSONC document, found through
# the same masked search Set-JsoncKey uses, so a commented-out copy of the key
# is never matched. $null means absent, or a non-scalar value, which
# Set-JsoncKey refuses to touch anyway, so nothing is recorded for it either.
# Only called after JsoncEdit.ps1 has been dot-sourced (it needs Get-JsoncMask).
function Get-JsoncScalarRaw {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text,
          [Parameter(Mandatory)][string]$Key)
    $mask = Get-JsoncMask $Text
    $esc = [regex]::Escape($Key)
    $m = [regex]::Match($mask, '("' + $esc + '"\s*:\s*)("(?:[^"\\]|\\.)*"|true|false|null|-?[\d.]+(?:[eE][-+]?\d+)?)')
    if ($m.Success) { return $Text.Substring($m.Groups[2].Index, $m.Groups[2].Length) }
    return $null
}

# A pinned CA goes into the machine's Trusted Root store in step 2b, which only
# an administrator can write, and that step is fatal. Refused here, before
# anything runs, rather than after WSL has been provisioned.
if ($CaSha256 -and -not (Test-Admin)) {
    throw "Run this from PowerShell opened as Administrator: with -CaSha256 it puts the realm CA into Windows' machine trust store, and only an administrator can."
}

# --- 1. WSL2 (skipped entirely if a distro already exists) ------------------
$distros = @(Get-WslDistros)
if ($distros.Count -gt 0) {
    Say "WSL distro present: $($distros[0])  (install skipped)"
} elseif ($SkipWsl) {
    throw 'No WSL distro and -SkipWsl was given.'
} else {
    if (-not (Test-Admin)) {
        throw "No WSL distro found; installing one needs Administrator. Run elevated:  wsl --install -d $WslDistro   then launch it once to create your Linux user, then re-run this."
    }
    Say "installing WSL distro $WslDistro (several minutes)..."
    wsl --install -d $WslDistro --no-launch
    if ($LASTEXITCODE -ne 0) { throw "wsl --install failed ($LASTEXITCODE). A reboot may be required." }
    $distros = @(Get-WslDistros)
    if ($distros.Count -eq 0) { throw 'Distro not registered yet. Reboot, launch it once to create your Linux user, then re-run.' }
    Say "WSL distro installed: $($distros[0])"
}

# --- 2. Kerberos client inside WSL ------------------------------------------
# ticket_lifetime/renew_lifetime must be explicit: MIT's default renew_lifetime
# is 0, which makes tickets non-renewable and breaks the documented `kinit -R`.
# The ccache goes in the user's home, not /var/tmp: that directory is 1777 and
# the path is predictable, so another uid can squat the filename and lock the
# user out. It must also not be /tmp, which systemd-tmpfiles wipes on every
# boot; WSL2 shuts its VM down after ~60s idle, so that is constant.
#
# forwardable defaults to the literal `false`, which is what step 3 pairs it with
# (GSSAPIDelegateCredentials no) and what an SSH-only fleet wants.
#
# History, because this line was got wrong twice: it was once rendered by a
# PowerShell subexpression inline in the double-quoted here-string below,
# testing a $Forwardable variable that was not a parameter, so it evaluated
# $null on every run and emitted 'false' unconditionally, a security-relevant
# value that looked configurable and was not. The fix is a real parameter plus
# a pre-computed variable interpolated below. Do not put a $( ) back inside
# that here-string.
#
# What the switch means: a non-forwardable ticket cannot be delegated even by a
# client that asks to, so leaving this off makes a fleet structurally unable to
# hand its users' credentials to anything, the stronger posture and the right
# default. Turn it on only for a fleet using [D1] on-behalf-of forwarding:
# evidence-based S4U2Proxy hard-requires a forwardable caller ticket and the
# KDC refuses the whole flow without it.
#
# The trade is bounded by the server, not by this flag: forwardable also lets a
# modified client hand the MCP server a full TGT instead of a narrow evidence
# credential, but the server refuses that (delegation.is_narrow_evidence), so
# the realm's target allowlist still applies. See SECURITY.md [D1]. The shipped
# bridge never delegates either way, [CL1].
$fwd = if ($Forwardable) { 'true' } else { 'false' }
$caWant = $CaSha256.ToLower()
# Interpolated into the WSL script below as a literal 1 or 0, so the bash side
# needs no PowerShell-typed value. Firefox inside WSL is installed when it is
# asked for and never otherwise; one that is already there is left alone.
$wantFirefox = [bool]$WslFirefox -and -not $SkipFirefox
$skipFf = if ($wantFirefox) { '0' } else { '1' }
$bash = @"
set -e
export DEBIAN_FRONTEND=noninteractive
# Name the distro actually being provisioned, from inside it. uninstall.ps1
# must clean this distro and not whatever the default happens to be by then
# (Docker Desktop loves to steal the default), so the manifest records it.
echo "DISTRO=`$WSL_DISTRO_NAME"
# Three independent prerequisites: krb5-user provides kinit for SSH,
# python3-gssapi is what the MCP bridge imports, and git is what `wslgit` runs.
# The previous guard tested kinit only, so a workstation that already had
# krb5-user skipped the apt step entirely and the bridge later died with
# 'missing Kerberos support: install python3-gssapi'.
#
# git is needed HERE, not on Windows, because the ticket is here. Windows git
# cannot clone from the realm at all: its bundled curl has SPNEGO and SSPI
# compiled in, but SSPI reads the Windows LSA ticket cache, which is empty on a
# machine that is not realm-joined. The capability is present and the credential
# is not, so it fails with 'Authentication failed' and reads like a password
# problem rather than a design constraint.
need=''
present=''
if command -v kinit >/dev/null 2>&1; then present="`$present krb5-user"; else need="`$need krb5-user"; fi
if python3 -c 'import gssapi' >/dev/null 2>&1; then present="`$present python3-gssapi"; else need="`$need python3-gssapi"; fi
if command -v git >/dev/null 2>&1; then present="`$present git"; else need="`$need git"; fi
if [ -n "`$need" ]; then
  apt-get update -qq >/dev/null 2>&1 || true
  # Deliberately unquoted so the package names word-split. The value is
  # script-literal, never user input.
  apt-get install -y -qq `$need >/tmp/krb5-install.log 2>&1 || { echo 'APT FAILED'; tail -15 /tmp/krb5-install.log; exit 1; }
fi
# Back up the distro's krb5.conf before the heredoc below replaces it, and only
# when no backup exists yet: the first run sees the file as the distro (or the
# user) had it, and a re-run must not overwrite that with this kit's own
# rendering. The manifest at the end records the backup so uninstall restores
# it instead of just deleting.
optdir_new=0
[ -d /opt/mcp-krb ] || optdir_new=1
mkdir -p /opt/mcp-krb/backup
replaced=0
if [ -f /etc/krb5.conf ]; then
  [ -f /opt/mcp-krb/backup/krb5.conf ] || cp -p /etc/krb5.conf /opt/mcp-krb/backup/krb5.conf
  replaced=1
elif [ -f /opt/mcp-krb/backup/krb5.conf ]; then
  replaced=1
fi
cat > /etc/krb5.conf <<'CONF'
[libdefaults]
    default_realm = $Realm
    dns_lookup_realm = false
    dns_lookup_kdc = false
    rdns = false
    ticket_lifetime = 24h
    renew_lifetime = 7d
    udp_preference_limit = 0
    forwardable = $fwd
    default_ccache_name = FILE:/home/%{username}/.krb5/ccache

[realms]
    $Realm = {
        kdc = $Kdc
        admin_server = $Kdc
        default_domain = $Domain
    }

[domain_realm]
    .$Domain = $Realm
    $Domain = $Realm
CONF
command -v kinit klist >/dev/null || { echo 'kinit missing'; exit 1; }
ldd /usr/bin/ssh | grep -q gssapi || { echo 'WSL ssh has no GSSAPI'; exit 1; }
# stderr must be discarded: an ImportError traceback would land in the output
# array that the caller inspects for 'OK', which is noise at best.
python3 -c 'import gssapi' >/dev/null 2>&1 || { echo 'python3-gssapi missing (the MCP bridge will not be able to authenticate)'; exit 1; }

# Realm CA into WSL's trust store. SSH does not need this (GSSAPI + host keys),
# but every HTTPS client does, and without it internal sites fail with the
# misleading 'self-signed certificate in chain'. Non-fatal: ssh must still work
# on a workstation that cannot reach the CA endpoint.
ca_new=0
ca_step() {
  [ -f /usr/local/share/ca-certificates/realm-ca.crt ] && { echo CA-OK; return 0; }
  curl -fsS --max-time 15 -o /tmp/realm-ca.crt http://$Kdc/ipa/config/ca.crt || { echo CA-SKIP; return 0; }
  openssl x509 -in /tmp/realm-ca.crt -noout 2>/dev/null || { echo CA-SKIP; return 0; }
  # The fetch is plain HTTP, so pass -CaSha256 to make it verifiable rather than
  # trust-on-first-use. Read the value once from an enrolled host:
  #   sha256sum /etc/ipa/ca.crt
  # NOTE: this is a DOUBLE-quoted here-string, so PowerShell interpolates it and
  # the escape character is the BACKTICK, not the backslash. Every shell variable
  # below must therefore be backtick-escaped. An unescaped dollar-parenthesis is
  # a PowerShell SUBEXPRESSION: it runs on the ADMIN'S WINDOWS MACHINE while the
  # string is being built, not in WSL. This very comment used to spell that out
  # with a literal example, which meant building the string spawned cmd.exe and
  # hung any non-interactive run.
  want='$caWant'
  got=`$(sha256sum /tmp/realm-ca.crt | cut -d' ' -f1)
  # No pin means no way to tell the real CA from whatever answered port 80, so
  # installing it would be trust-on-first-use over an unauthenticated channel.
  # Leave the trust store untouched and let the caller explain the fix. Still
  # non-fatal: SSH does not need the CA.
  if [ -z "`$want" ]; then
    echo CA-UNPINNED
    return 0
  fi
  if [ "`$want" != "`$got" ]; then
    echo "CA-PIN-MISMATCH want=`$want got=`$got"
    return 1
  fi
  install -m 0644 /tmp/realm-ca.crt /usr/local/share/ca-certificates/realm-ca.crt
  ca_new=1
  update-ca-certificates >/dev/null 2>&1 && echo CA-OK || echo CA-SKIP
}
ca_step || exit 1

# A browser inside WSL. Not a convenience: Windows is not joined to the realm and
# holds no ticket, so a Windows browser cannot answer a Negotiate challenge at
# all. It prompts, whatever is typed goes up as Basic or NTLM, the server pins
# krb5 and refuses, and the dialog returns forever. Running the browser where the
# credential already lives is the only route.
#
# Ubuntu's `firefox` package is a transitional shim for the snap, which is
# unreliable under WSL, so this takes the real .deb from Mozilla's own APT
# repository and checks the signing key fingerprint before trusting it. Every
# failure below is non-fatal: SSH and the bridge must still come up on a
# workstation that cannot reach Mozilla.
ff_new=0
ff_pkg=''
# Test the PACKAGE, not the command name. Ubuntu ships a transitional `firefox`
# deb whose entire content is /usr/bin/firefox, a shell script that execs the
# snap. It satisfies `command -v firefox`, so the previous guard skipped this
# whole block and left the snap in place: precisely what the paragraph above
# says not to use. It also ships no .desktop file, so WSLg has nothing to
# publish and the browser never reaches the Start menu.
#
# This is the same mistake the krb5-user guard above already documents: testing
# for *a* binary rather than *the right* package. Written down once and then not
# carried four lines down the file.
ff_installed() {
  case "`$(dpkg-query -W -f='`${Version}' firefox 2>/dev/null)" in
    ''|*snap*) return 1 ;;
  esac
  [ -f /usr/share/applications/firefox.desktop ]
}
ff_step() {
  [ '$skipFf' = '1' ] && { echo FF-SKIP; return 0; }
  if ! ff_installed; then
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL --max-time 20 https://packages.mozilla.org/apt/repo-signing-key.gpg \
      -o /etc/apt/keyrings/packages.mozilla.org.asc || { echo FF-SKIP; return 0; }
    fpr=`$(gpg --show-keys --with-colons /etc/apt/keyrings/packages.mozilla.org.asc 2>/dev/null | awk -F: '/^fpr:/{print `$10; exit}')
    if [ "`$fpr" != '35BAA0B33E9EB396F59CA838C0BA5CE6DC6315A3' ]; then
      rm -f /etc/apt/keyrings/packages.mozilla.org.asc
      echo "FF-KEY-MISMATCH `$fpr"
      return 0
    fi
    echo 'deb [signed-by=/etc/apt/keyrings/packages.mozilla.org.asc] https://packages.mozilla.org/apt mozilla main' > /etc/apt/sources.list.d/mozilla.list
    # Without the pin, Ubuntu's snap shim outranks the real package.
    printf 'Package: *\nPin: origin packages.mozilla.org\nPin-Priority: 1000\n' > /etc/apt/preferences.d/mozilla
    # Tolerate a failing apt-get update, but not blindly: its exit code covers
    # every repository on the machine, and one unrelated broken PPA (seen live: a
    # jammy-era yq PPA with no noble Release) would block this install forever.
    # What this step actually needs is narrower and testable: that apt now
    # resolves firefox to Mozilla's package rather than Ubuntu's shim. Check that
    # directly and let everything else on the box be someone else's problem.
    apt-get update -qq >/dev/null 2>&1 || true
    candidate=`$(apt-cache policy firefox 2>/dev/null | awk '/Candidate:/{print `$2}')
    case "`$candidate" in
      ''|*snap*) echo "FF-NO-CANDIDATE `$candidate"; return 0 ;;
    esac
    # --allow-downgrades because Ubuntu's shim carries epoch 1 and Mozilla's real
    # package does not, so by version alone the shim looks newer. The pin already
    # makes Mozilla's the candidate; this lets apt act on that.
    # p11-kit-modules lets Firefox see the system CA store as well as its own.
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --allow-downgrades firefox p11-kit-modules >/tmp/firefox-install.log 2>&1 || { echo FF-APT-FAILED; return 0; }
    # Verify rather than assume. Every failure mode above this line is loud; this
    # one is silent, and it is the one that actually happened.
    if ! ff_installed; then
      echo "FF-STILL-SNAP `$(dpkg-query -W -f='`${Version}' firefox 2>/dev/null)"
      return 0
    fi
    ff_new=1
    ff_pkg='firefox'
  fi
  # A policy file rather than per-profile prefs: it survives a new profile, and it
  # is one place to read when someone asks what this browser is configured to
  # trust. Written by python so the JSON cannot come out malformed.
  install -d -m 0755 /etc/firefox/policies
  FF_URIS='.$Domain' python3 - <<'PYFIREFOX' || { echo FF-POLICY-FAILED; return 0; }
import json, os
ca = '/usr/local/share/ca-certificates/realm-ca.crt'
pol = {
    # network.negotiate-auth.delegation-uris is DELIBERATELY absent. Setting it
    # forwards the TGT to those hosts, which is the one thing this whole design
    # refuses to do. Do not add it.
    'Preferences': {
        'network.negotiate-auth.trusted-uris': {
            'Value': os.environ['FF_URIS'], 'Status': 'locked',
        },
    },
    'DisableTelemetry': True,
    'DisableFirefoxStudies': True,
}
# Firefox keeps its own NSS trust store and does not read the system one by
# default, so the realm CA has to be handed to it explicitly or every internal
# host fails TLS.
if os.path.exists(ca):
    pol['Certificates'] = {'ImportEnterpriseRoots': True, 'Install': [ca]}
with open('/etc/firefox/policies/policies.json', 'w') as fh:
    json.dump({'policies': pol}, fh, indent=2)
PYFIREFOX
  echo FF-OK
}
ff_step

# Record what this run changed, into the WSL-side manifest that uninstall.sh
# reads. Same merge rules as install-bridge.sh's merge_manifest; duplicated
# here because this step runs before that script has been fetched, and on an
# SSH-only workstation it never is. Non-fatal: a run without a manifest still
# works today, it just cannot be cleanly uninstalled, which the caller warns
# about on the marker.
REPLACED="`$replaced" CA_NEW="`$ca_new" OPTDIR_NEW="`$optdir_new" \
FF_NEW="`$ff_new" FF_PKG="`$ff_pkg" \
INSTALLED="`$need" PRESENT="`$present" python3 - <<'PYMANIFEST' || echo MANIFEST-SKIP
import json, os
path = '/opt/mcp-krb/install-manifest.json'
env = os.environ
frag = {
    'written_by': 'setup.ps1',
    'created': [],
    'created_dirs': ['/opt/mcp-krb'] if env.get('OPTDIR_NEW') == '1' else [],
    'packages_installed': env.get('INSTALLED', '').split(),
    'packages_already_present': env.get('PRESENT', '').split(),
    'replaced': {},
    'prior_values': {},
}
if env.get('REPLACED') == '1':
    frag['replaced']['/etc/krb5.conf'] = '/opt/mcp-krb/backup/krb5.conf'
else:
    frag['created'].append('/etc/krb5.conf')
if env.get('CA_NEW') == '1':
    frag['created'].append('/usr/local/share/ca-certificates/realm-ca.crt')
# The policy file is rewritten on every run, so it is ours whether or not the
# package was installed this time. The repo, pin and keyring only exist if this
# run added them, which is what FF_NEW records.
if os.path.exists('/etc/firefox/policies/policies.json'):
    frag['created'].append('/etc/firefox/policies/policies.json')
if env.get('FF_NEW') == '1':
    frag['created'] += ['/etc/apt/sources.list.d/mozilla.list',
                        '/etc/apt/preferences.d/mozilla',
                        '/etc/apt/keyrings/packages.mozilla.org.asc']
    frag['created_dirs'].append('/etc/firefox/policies')
if env.get('FF_PKG'):
    frag['packages_installed'] = frag['packages_installed'] + env['FF_PKG'].split()
doc = {}
if os.path.exists(path):
    try:
        with open(path) as f:
            doc = json.load(f)
    except ValueError:
        raise SystemExit('manifest: refusing to overwrite a manifest that does not parse')
doc.setdefault('manifest_version', 1)
doc['written_by'] = frag['written_by']
for key in ('created', 'created_dirs'):
    have = list(doc.get(key, []))
    for item in frag[key]:
        if item not in have:
            have.append(item)
    doc[key] = have
already = list(doc.get('packages_already_present', []))
installed = list(doc.get('packages_installed', []))
for p in frag['packages_already_present']:
    if p not in already and p not in installed:
        already.append(p)
for p in frag['packages_installed']:
    if p not in installed and p not in already:
        installed.append(p)
doc['packages_already_present'] = already
doc['packages_installed'] = installed
for key in ('replaced', 'prior_values'):
    have = dict(doc.get(key, {}))
    for k, v in frag[key].items():
        if k not in have:
            have[k] = v
    doc[key] = have
tmp = path + '.tmp'
with open(tmp, 'w') as f:
    json.dump(doc, f, indent=2, sort_keys=True)
    f.write('\n')
os.chmod(tmp, 0o644)
os.replace(tmp, path)
PYMANIFEST
echo OK
"@
$wslStep2 = @(Invoke-WslScript -Script $bash -AsRoot)
if ($wslStep2 -notcontains 'OK') { throw 'WSL Kerberos provisioning failed' }
$provisioned = @($wslStep2 | Where-Object { $_ -like 'DISTRO=*' })
if ($provisioned.Count -gt 0 -and $provisioned[0].Substring(7).Trim()) {
    $Manifest.wsl_distro = $provisioned[0].Substring(7).Trim()
}
Say 'WSL: krb5-user + python3-gssapi installed, /etc/krb5.conf written (renewable, private ccache)'
if ($wslStep2 -contains 'CA-UNPINNED') {
    Warn 'realm CA NOT installed, in WSL or in Windows: this copy of the script carries no pinned hash.'
    Warn 'Pass -CaSha256 <sha256sum of /etc/ipa/ca.crt, taken from any enrolled host>.'
} elseif ($wslStep2 -contains 'CA-SKIP') {
    Warn "realm CA endpoint unreachable (http://$Kdc/ipa/config/ca.crt). SSH works; HTTPS to internal hosts will not until this is installed."
}
# Firefox inside WSL was asked for (-WslFirefox), so a failure here is worth
# naming rather than swallowing. Not asked for, there is nothing to say: the
# closing lines tell which browsers on this PC reach Kerberos pages.
$ffInWsl = $wslStep2 -contains 'FF-OK'
if ($ffInWsl) {
    Say "Firefox: installed in WSL, trusted-uris locked to .$Domain (open it from the Start menu)"
} elseif ($wantFirefox) {
    $ffKey = @($wslStep2 | Where-Object { $_ -like 'FF-KEY-MISMATCH*' })
    if ($ffKey) {
        Warn "Firefox NOT installed: Mozilla's signing key did not match the expected fingerprint ($ffKey)."
        Warn 'The repository was not added. Nothing was installed from it.'
    } elseif ($wslStep2 -contains 'FF-APT-FAILED') {
        Warn 'Firefox NOT installed: apt failed. See /tmp/firefox-install.log inside WSL.'
    } elseif (@($wslStep2 | Where-Object { $_ -like 'FF-NO-CANDIDATE*' })) {
        $ffCand = @($wslStep2 | Where-Object { $_ -like 'FF-NO-CANDIDATE*' })
        Warn "Firefox NOT installed: after adding Mozilla's repository, apt still resolves firefox to '$ffCand'."
        Warn 'The Mozilla index did not land, so installing now would take Ubuntu''s snap shim. Nothing was installed.'
    } elseif (@($wslStep2 | Where-Object { $_ -like 'FF-STILL-SNAP*' })) {
        $ffVer = @($wslStep2 | Where-Object { $_ -like 'FF-STILL-SNAP*' })
        Warn "Firefox is still Ubuntu's transitional snap package ($ffVer)."
        Warn 'Mozilla''s .deb did not replace it. The snap is unreliable under WSL and ships no'
        Warn '.desktop, so WSLg cannot publish it to the Start menu. See /tmp/firefox-install.log.'
    } elseif ($wslStep2 -contains 'FF-POLICY-FAILED') {
        Warn 'Firefox installed but its policy file could not be written; Integrated Auth will prompt.'
    } elseif ($wslStep2 -contains 'FF-SKIP') {
        Warn 'Firefox NOT installed: could not reach packages.mozilla.org.'
    }
}

# A Start menu entry, because installing a browser nobody can launch is not
# installing a browser. WSLg publishes GUI apps from the distro's .desktop files,
# but that is not something to depend on: it did not happen on the machine this
# was written for, and the failure is silent. Writing the shortcut here makes it
# a property of the install rather than of WSLg's mood.
#
# The name matters as much as the shortcut. A Windows Firefox may well be in the
# Start menu already, and 'Firefox' next to 'Firefox' leaves nobody able to tell
# which one they opened when a page asks for a password.
if ($ffInWsl) {
    $wslgExe = Join-Path $env:ProgramFiles 'WSL\wslg.exe'
    $distroName = if ($Manifest.wsl_distro) { $Manifest.wsl_distro } else { $distros[0] }
    if ((Test-Path $wslgExe) -and $distroName) {
        try {
            $startPrograms = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'
            New-Item -ItemType Directory -Force $startPrograms | Out-Null
            $lnk = Join-Path $startPrograms 'Firefox (WSL).lnk'
            $existed = Test-Path $lnk
            $wsh = New-Object -ComObject WScript.Shell
            $s = $wsh.CreateShortcut($lnk)
            $s.TargetPath       = $wslgExe
            $s.Arguments        = "-d $distroName --cd `"~`" -- firefox"
            $s.WorkingDirectory = Split-Path $wslgExe -Parent
            $s.IconLocation     = "$wslgExe,0"
            $s.Description      = "Firefox inside WSL, where the Kerberos ticket is"
            $s.Save()
            if (-not $existed) { $Manifest.created += $lnk }
            Say 'Start menu: "Firefox (WSL)" added (the plain "Firefox" entry, if any, is the Windows one)'
        } catch {
            Warn "Firefox is installed in WSL but the Start menu shortcut could not be written: $_"
            Warn "Launch it with: wsl.exe -d $distroName -- firefox"
        }
    } else {
        Warn "Firefox is installed in WSL but wslg.exe was not found, so no Start menu entry was made."
        Warn "Launch it with: wsl.exe -d $distroName -- firefox"
    }
}
if ($wslStep2 -contains 'MANIFEST-SKIP') {
    Warn 'WSL: the install manifest could not be updated - uninstall will not know what this run changed inside WSL.'
}

# --- 2b. the realm CA in Windows' own trust store ---------------------------
# Step 2 trusts the CA inside WSL, and Firefox there reads that copy, but nothing
# that runs on Windows itself does: Windows programs check certificates against
# Windows' store alone, so any Windows program that speaks HTTPS to a realm host
# fails TLS without it. A pinned CA therefore goes into
# the machine's Trusted Root store as well, for every account on this PC, and a
# run that cannot put it there fails, as a mismatched pin already does. Only a
# CA this run added is recorded, so uninstall never removes one that was trusted
# before the kit arrived.
if ($CaSha256) {
    $caCopy = Join-Path $env:TEMP ('realm-ca-' + [guid]::NewGuid().ToString('N') + '.crt')
    $caCopyWsl = '/mnt/' + $caCopy.Substring(0, 1).ToLower() + ($caCopy.Substring(2) -replace '\\', '/')
    $distroArgs = if ($Manifest.wsl_distro) { @('-d', $Manifest.wsl_distro) } else { @() }
    try {
        # Same relaxed preference as Invoke-WslScript: a missing file is the
        # expected failure here, and it is reported below, not as stderr.
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { wsl @distroArgs -e cp /usr/local/share/ca-certificates/realm-ca.crt $caCopyWsl 2>$null | Out-Null }
        finally { $ErrorActionPreference = $prevEap }
        if (-not (Test-Path $caCopy)) {
            throw "realm CA: step 2 could not install it in WSL (http://$Kdc/ipa/config/ca.crt unreachable?), and with -CaSha256 Windows' trust store needs it too. Re-run once the CA endpoint answers."
        }
        $added = Add-RealmCaToStore -Path $caCopy -Sha256 $CaSha256 -Store 'Cert:\LocalMachine\Root'
        if ($added) {
            $Manifest.trusted_cert_thumbprints += $added
            Say "Windows: realm CA added to the machine's Trusted Root store (thumbprint $added)"
        } else {
            Say "Windows: realm CA already in the machine's Trusted Root store"
        }
    } finally { Remove-Item $caCopy -ErrorAction SilentlyContinue }
}

# --- 3. ssh_config inside WSL, in a sentinel-delimited managed block ---------
# Sentinels make this genuinely idempotent: re-running with a different
# -IpaUser rewrites the block instead of silently doing nothing.
$bash2 = @"
set -e
mkdir -p ~/.ssh ~/.krb5 && chmod 700 ~/.ssh ~/.krb5
touch ~/.ssh/config && chmod 600 ~/.ssh/config
sed -i '/# BEGIN setup-workstation/,/# END setup-workstation/d' ~/.ssh/config
cat >> ~/.ssh/config <<'CONF'
# BEGIN setup-workstation
Host *.$Domain
    User $IpaUser
    GSSAPIAuthentication yes
    GSSAPIDelegateCredentials no
# END setup-workstation
CONF
echo OK
"@
if ((Invoke-WslScript -Script $bash2) -notcontains 'OK') { throw 'WSL ssh_config step failed' }
Say "WSL: ~/.ssh/config managed block for *.$Domain (user $IpaUser)"

# --- 4. wslssh ---------------------------------------------------------------
# A PowerShell function rather than a .bat: batch %* is re-parsed by cmd.exe, so
# an argument containing & | < > ^ becomes local command execution. @args splats
# safely with no cmd layer. The .bat exists only because VS Code's
# remote.SSH.path needs a file on disk; it is not for interactive use.
$binDir = "$env:USERPROFILE\bin"
$binDirExisted = Test-Path $binDir
New-Item -ItemType Directory -Force $binDir | Out-Null
if (-not $binDirExisted) { $Manifest.created_dirs += $binDir }
$wrapper = Join-Path $binDir 'ssh-dispatch.bat'
# remote.SSH.path is global in VS Code, so this wrapper must serve both worlds:
# realm hosts go to WSL (Kerberos), everything else falls through to the native
# Windows ssh so existing Host aliases, keys and known_hosts keep working. That
# keeps the user on a single VS Code profile.
# `set "ARGS=%*"` (quoted) rather than `echo %*` so an argument containing
# & | < > is not re-parsed as cmd syntax.
Set-Content -Path $wrapper -Encoding ascii -Value @"
@echo off
REM Managed by setup.ps1 - dispatches by destination.
REM   *.$Domain            -> WSL ssh  (Kerberos/GSSAPI)
REM   everything else      -> Windows ssh.exe (your keys, aliases, known_hosts)
setlocal enabledelayedexpansion
set "ARGS=%*"
set "STRIPPED=!ARGS:.$Domain=!"
if not "!STRIPPED!"=="!ARGS!" (
    endlocal & wsl.exe -e ssh %*
) else (
    endlocal & "%SystemRoot%\System32\OpenSSH\ssh.exe" %*
)
"@
$Manifest.created += $wrapper
Remove-Item (Join-Path $binDir 'ssh-wsl.bat') -ErrorAction SilentlyContinue   # old name

# $PROFILE is populated by the host, so it is empty in runspaces that never load
# one: background jobs, `powershell -NonInteractive`, and most remote-management
# tooling (Intune, SCCM, PSRemoting), i.e. exactly how a fleet rollout runs this.
# Reconstruct the documented path rather than letting Join-Path throw on $null.
$profilePath = $PROFILE.CurrentUserAllHosts
if ([string]::IsNullOrWhiteSpace($profilePath)) {
    $docs = [Environment]::GetFolderPath('MyDocuments')
    if ([string]::IsNullOrWhiteSpace($docs)) { $docs = Join-Path $env:USERPROFILE 'Documents' }
    $dir = if ($PSVersionTable.PSEdition -eq 'Core') { 'PowerShell' } else { 'WindowsPowerShell' }
    $profilePath = Join-Path (Join-Path $docs $dir) 'profile.ps1'
}
New-Item -ItemType Directory -Force (Split-Path $profilePath -Parent) | Out-Null
if (-not (Test-Path $profilePath)) {
    New-Item -ItemType File $profilePath | Out-Null
    $Manifest.created += $profilePath
}
# @() on both sides: a single-line file makes -notmatch return a scalar boolean,
# which previously got written back over the profile as the text "False".
#
# Match on the function definition itself, not the trailing comment: a filter of
# 'setup-workstation\.ps1' stopped matching when the script was renamed to
# setup.ps1, and every re-run then appended a second `function` line. Anchoring
# on the thing being managed stays idempotent across any future rename.
#
# The alternation carries the old name too: the function was called `kssh`
# before, and profiles provisioned back then still define it. Matching only the
# current name would leave that stale `kssh` working forever, updated by
# nothing. Removing the retired name is the point of listing it: do not drop
# `kssh` here.
$kept = @(@(Get-Content -Path $profilePath) | Where-Object { $_ -notmatch '^\s*function\s+(wslssh|kssh|krb-fetch|mcp-fetch|krb-git|krb-put|wslgit|wslkinit|wslklist|wslkdestroy)\b' })
$kept += "function wslssh { wsl.exe -e ssh @args }   # Kerberos ssh via WSL (setup.ps1)"
# Same reasoning as wslssh, one addition: git is directory-sensitive where ssh is
# not, so this carries --cd. $PWD is the Windows working directory and wsl.exe
# translates it, which is what lets the checkout live on the Windows filesystem
# while the network call happens where the ticket is.
#
# Only the verbs that talk to the server need this: clone, fetch, pull, push,
# ls-remote, submodule update. status/add/commit/diff/log/branch are local and
# work with the ordinary Windows git, which matters because editors and agents
# shell out to plain `git` and must keep working. It proxies all of git anyway,
# so nobody has to memorise that list; using it for local work only costs a
# round trip.
$kept += "function wslgit { wsl.exe --cd `"`$PWD`" -e git @args }   # Kerberos git via WSL (setup.ps1)"
# krb-fetch runs in WSL because that is where the ticket is, which puts the
# destination path across a filesystem boundary. A path like C:\tmp\x reaches a
# WSL process as an ordinary relative filename, backslashes and all, so it would
# create a file by that literal name and report success. The bridge refuses such
# a path outright; this translates it instead, so the Windows spelling a Windows
# user naturally types does the thing they meant. Relative paths need no help:
# wsl.exe inherits the translated working directory.
# One line, because the profile is kept idempotent by matching whole `function`
# lines and a multi-line definition would leave orphans behind on re-run.
$kept += "function krb-fetch { `$a=@(`$args); for(`$i=0;`$i -lt `$a.Count-1;`$i++){ if((`$a[`$i] -eq '-o' -or `$a[`$i] -eq '--output') -and `$a[`$i+1] -match '^[A-Za-z]:[\\/]'){ `$a[`$i+1]=(wsl.exe -e wslpath -u `$a[`$i+1]).Trim() } }; wsl.exe -e krb-fetch @a }   # Kerberos fetch via WSL (setup.ps1)"
# The name krb-fetch had before. Kept so that notes and scripts which learned it
# keep working; it only forwards to krb-fetch, translation included.
$kept += "function mcp-fetch { krb-fetch @args }   # Kerberos fetch, old name, via WSL (setup.ps1)"
# krb-git is the git command a shared host has, where there is no ticket and
# git's HTTP is relayed back to this workstation. On the workstation itself it
# is git with Negotiate switched on, which is what wslgit already is; it exists
# here so that the one name learned on a shared host also works at home, and
# carries --cd for the same reason wslgit does.
$kept += "function krb-git { wsl.exe --cd `"`$PWD`" -e krb-git @args }   # Kerberos krb-git via WSL (setup.ps1)"
# krb-put runs in WSL for the same reason krb-fetch does, and its source path has
# the same boundary to cross: C:\reports\kit is translated here, so the spelling
# a Windows user naturally types does what they meant. One line, as krb-fetch's
# is, because the profile is kept idempotent by matching whole `function` lines.
$kept += "function krb-put { `$a=@(`$args); if(`$a.Count -gt 0 -and `$a[0] -match '^[A-Za-z]:[\\/]'){ `$a[0]=(wsl.exe -e wslpath -u `$a[0]).Trim() }; wsl.exe --cd `"`$PWD`" -e krb-put @a }   # Kerberos put via WSL (setup.ps1)"
# The three ticket verbs. Everything above is a consumer of a ticket; these are
# how you get one, look at it and drop it, so they are the commands actually
# typed daily and the ones worth not typing in full.
#
# wslkinit defaults to this workstation's principal because that is the part
# people get wrong: `kinit stergios` (no realm) succeeds against the local
# default realm and yields a ticket for the wrong principal, which then fails
# much later at the service with an error that names neither. Baking in the
# realm removes the chance. Arguments still pass through, so `wslkinit -R`
# renews and `wslkinit someone-else@REALM` works.
#
# After a ticket, the reverse-bridge anchor is (re)checked. install-anchor.sh
# decides for itself whether anything is missing and is silent when nothing is,
# so it is called every time rather than behind a guard here: a guard on one
# unit name is exactly what left anchors a listener short when a third socket
# was added. --windows-git has it give Windows git the realm identity too, not
# only WSL's: a checkout on the Windows filesystem is committed to by either.
#
# The browser relay is looked at in the same breath and by the same rule: its
# script starts a relay that was set up and has stopped, says when the relay's
# certificates are near their end, and is silent otherwise. Where step 7 set no
# relay up there is no unit, and it does nothing.
#
# There is no Windows equivalent to fall back on: this estate holds no tickets
# outside WSL, so unlike ssh and git there is no native `kinit` these could
# shadow. Naming them wsl* anyway keeps one rule for the whole set rather than
# an exception to remember.
$kept += "function wslkinit { if (`$args.Count) { wsl.exe -e kinit @args } else { wsl.exe -e kinit $IpaUser@$Realm }; if (`$?) { wsl.exe -e sh -c '[ -x /opt/mcp-krb/install-anchor.sh ] && /opt/mcp-krb/install-anchor.sh --mcp-url $McpBase/ --domain $Domain --ipa-url https://$Kdc --windows-git; if [ -x /opt/mcp-krb/install-browser-relay.sh ]; then /opt/mcp-krb/install-browser-relay.sh --start; fi' } }   # Kerberos kinit via WSL (setup.ps1)"
$kept += "function wslklist { wsl.exe -e klist @args }   # Kerberos klist via WSL (setup.ps1)"
$kept += "function wslkdestroy { wsl.exe -e kdestroy @args }   # Kerberos kdestroy via WSL (setup.ps1)"
Set-Content -Path $profilePath -Value $kept -Encoding ascii
Say 'PowerShell: wslssh, wslgit, krb-fetch (and mcp-fetch, its old name), krb-git, krb-put, wslkinit, wslklist and wslkdestroy functions added (your `ssh` and `git` are left untouched)'

# Windows git defaults to core.autocrlf=true and WSL git to false. With the
# checkout on the Windows filesystem BOTH act on one worktree, so each sees files
# the other has touched as modified. Measured, not theorised: after a plain
# `git checkout -- .` on the Windows side, WSL git reported three files dirty
# that Windows git called clean. You would chase that for an hour.
#
# Pinning the Windows side is the smaller change, since false is already what WSL
# assumes. Only when it has not been set deliberately: someone who chose `input`
# knows what they are doing and this must not silently overrule them. The durable
# per-repository fix is `* text=auto eol=lf` in .gitattributes, which travels with
# the repo instead of depending on how each workstation was provisioned.
if (Get-Command git -ErrorAction SilentlyContinue) {
    $autocrlf = (& git config --global --get core.autocrlf 2>$null)
    if ($LASTEXITCODE -ne 0) { $autocrlf = '' }
    if ([string]::IsNullOrWhiteSpace($autocrlf) -or $autocrlf -eq 'true') {
        if ($autocrlf) { $Manifest.prior_values['git:core.autocrlf'] = $autocrlf }
        & git config --global core.autocrlf false
        Say 'git: core.autocrlf=false on the Windows side, so it agrees with WSL git'
    } else {
        Say "git: core.autocrlf left at '$autocrlf' (set deliberately; see client/README)"
    }
} else {
    Say 'git: not on the Windows PATH, so nothing to align (wslgit uses the one in WSL)'
}

# --- 5. VS Code --------------------------------------------------------------
# enableDynamicForwarding=false is deliberate. VS Code's default reaches the
# remote server through a SOCKS proxy (ssh -D) that our WSL ssh binds inside WSL's
# own network namespace. On a cold connect Windows can try to reach that port
# before WSL has mirrored it to the Windows loopback, which surfaces as
# `connect ECONNREFUSED 127.0.0.1:<port>` after the remote server has already
# started (and often as a follow-on "extension failed to launch" that is really
# just the dead connection). A plain TCP forward sidesteps that timing. It does
# not move the port out of WSL, so the durable cure is WSL mirrored networking
# (documented in client/README); this setting is the low-cost mitigation the
# installer can safely own without touching machine-wide networking.
$desired = @{
    'remote.SSH.path'                    = $wrapper
    'remote.SSH.useLocalServer'          = $false
    'remote.SSH.enableDynamicForwarding' = $false
}
if ($SkipVSCode) {
    Say 'VS Code: skipped (-SkipVSCode)'
} else {
    # JsoncEdit.ps1 is loaded here, in the only step that uses it: editing VS
    # Code's settings.json, which is JSONC and cannot be round-tripped through
    # ConvertTo-Json without destroying the user's comments and formatting.
    # Requiring it unconditionally up front made an SSH-only workstation demand
    # a helper it was never going to call. Users should only ever have to
    # download one file, so if the helper is not sitting next to this script we
    # fetch it over TLS.
    #
    # A SHA-256 of the helper was once pinned here, substituted at publish time.
    # It was removed with the rest of the signing chain and for the same reason:
    # a hash injected by the publisher into a script served by the publisher
    # only proved that host agreed with itself. Against a network attacker it
    # added nothing TLS did not already give, and against a compromised
    # publisher it added nothing at all. So this is plain TLS trust, the same
    # level install-bridge.sh gets before being run as root: one trust level
    # for everything fetched from the publisher.
    $helper = Join-Path $PSScriptRoot 'JsoncEdit.ps1'
    if (-not (Test-Path $helper)) {
        if (-not $BaseUrl) {
            throw "VS Code setup needs JsoncEdit.ps1, which is not next to this script, and no -BaseUrl was given to fetch it from. Either put JsoncEdit.ps1 beside setup.ps1, or pass -BaseUrl (e.g. https://mcp.example.internal/client when the MCP host serves the bundle, which is the default, or https://<host>/client wherever you copied an exported bundle), or pass -SkipVSCode to provision Kerberos SSH only, which needs no helper at all."
        }
        $helper = Join-Path ([IO.Path]::GetTempPath()) ("JsoncEdit-$([guid]::NewGuid().ToString('N')).ps1")
        Write-Host "[setup] fetching JsoncEdit.ps1 from $BaseUrl (TLS only, not verified further)"
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/JsoncEdit.ps1" -OutFile $helper
    }
    . $helper

    $editors = @(
        @{ Name = 'VS Code'; Proc = 'Code'; Path = "$env:APPDATA\Code\User\settings.json" }
        @{ Name = 'VS Code Insiders'; Proc = 'Code - Insiders'; Path = "$env:APPDATA\Code - Insiders\User\settings.json" }
        @{ Name = 'VSCodium'; Proc = 'VSCodium'; Path = "$env:APPDATA\VSCodium\User\settings.json" }
    )
    # remote.SSH.path is global, but the wrapper dispatches, so non-realm hosts
    # still go to the native Windows ssh. Name them so the user can confirm.
    $winSshCfg = "$env:USERPROFILE\.ssh\config"
    if (Test-Path $winSshCfg) {
        $others = @(Select-String -Path $winSshCfg -Pattern '^\s*Host\s+(?!\*)' |
            ForEach-Object { ($_.Line -replace '^\s*Host\s+', '').Trim() })
        if ($others.Count -gt 0) {
            Say ("VS Code: these keep using the native Windows ssh (keys/aliases intact): " +
                (($others | Select-Object -First 8) -join ', '))
            Say "VS Code: only *.$Domain is routed through WSL. One profile, both worlds."
        }
    }
    $any = $false
    foreach ($ed in $editors) {
        $name = $ed.Name; $path = $ed.Path
        if (-not (Test-Path (Split-Path $path -Parent))) { continue }
        $any = $true
        if (Get-Process -Name $ed.Proc -ErrorAction SilentlyContinue) {
            Warn "$name is running - it may rewrite settings.json on exit; re-run if the keys do not stick."
        }
        if (Test-Path $path) {
            $orig = [IO.File]::ReadAllText($path)
            if ([string]::IsNullOrWhiteSpace($orig)) { $orig = "{`n}" }
        } else {
            New-Item -ItemType Directory -Force (Split-Path $path -Parent) | Out-Null
            $orig = "{`n}"
        }
        if (-not (Test-JsoncValid $orig)) {
            Warn "${name}: settings.json is not valid JSON/JSONC - left alone. Add manually:"
            Write-Host "    `"remote.SSH.path`": $($wrapper | ConvertTo-Json)," -ForegroundColor Cyan
            Write-Host '    "remote.SSH.useLocalServer": false,' -ForegroundColor Cyan
            Write-Host '    "remote.SSH.enableDynamicForwarding": false' -ForegroundColor Cyan
            continue
        }
        # What each key held before this run touches it, read off the original
        # text. Recorded only for keys this run actually changes: a key already
        # at the desired value was set by an earlier run, and its true prior,
        # if any, is already in the manifest under first-record-wins.
        $priors = @{}
        $text = $orig
        foreach ($k in $desired.Keys) {
            $val = if ($desired[$k] -is [bool]) { $desired[$k].ToString().ToLower() } else { $desired[$k] | ConvertTo-Json }
            $had = Get-JsoncScalarRaw -Text $orig -Key $k
            if ($had -ne $val) { $priors[$k] = $had }
            $new = Set-JsoncKey -Text $text -Key $k -JsonValue $val
            if ($null -eq $new) { $text = $null; break }
            $text = $new
        }
        if ($null -eq $text) {
            Warn "${name}: settings.json has a shape this script will not edit blindly (key present with a non-scalar value, or no top-level object) - left alone."
        } elseif ($text -eq $orig) {
            Say "${name}: settings already correct"
        } elseif (-not (Test-JsoncValid $text)) {
            Warn "${name}: edit would produce invalid JSON - aborted, file untouched."
        } else {
            Copy-Item $path "$path.bak" -Force -ErrorAction SilentlyContinue
            [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding($false)))
            if ($priors.Count -gt 0) { $Manifest.prior_values[$path] = $priors }
            Say "${name}: settings updated (comments preserved; backup at settings.json.bak)"
        }
    }
    if (-not $any) { Say 'VS Code: not installed, skipped' }
}


# --- 6. MCP bridge (opt-in: -McpUrl) -----------------------------------------
# Claude Code runs on Windows, but the Kerberos ticket lives in WSL, so the
# bridge has to be launched through wsl.exe. That is why the registration below
# is command=wsl.exe with the interpreter and script path as arguments, and not
# command=/usr/bin/python3 like the Linux examples in bridge/examples/.
$mcpDone = $false
if ($SkipMcp) {
    Say 'MCP: skipped (-SkipMcp)'
} elseif (-not $McpBase) {
    Say 'MCP: skipped (no -McpUrl; this workstation is SSH-only)'
} else {
    # Which distro: on a machine with Docker Desktop, a bare `wsl.exe -e` targets
    # the default distro, which is frequently docker-desktop and has none of this
    # provisioning. The name is reported by the provisioned distro itself below
    # (WSL_DISTRO_NAME), not taken from `wsl --list` ordering: that list is in
    # registration order, not default order, so on a two-distro machine the
    # registration would have named a distro the earlier steps never touched.
    $distro = if ($distros.Count -gt 0) { $distros[0] } else { $WslDistro }

    # The bridge speaks HTTPS to the MCP server, so without the realm CA it would
    # fail later with an opaque certificate error. Fatal here, unlike step 2,
    # where the CA is merely nice to have.
    #
    # Every handled failure inside WSL echoes a marker and exits 0 on purpose: a
    # non-zero exit makes Invoke-WslScript throw, which would swallow the marker
    # and leave the operator with "WSL step failed (1)" and nothing to act on.
    # PowerShell reads the markers below; all of them are fatal, the marker just
    # names which thing broke.

    # Both values were charset-validated at the top of this script, which is what
    # makes single-quoting them into the here-string safe: neither can close its
    # shell word and run as root inside WSL. install-bridge.sh has no baked-in
    # host, so everything it needs is passed in here.
    $urlArgs = "--base-url '$BaseUrl' --mcp-url '$McpBase/'"

    # Refuse before anything runs as root inside WSL. Steps 1-5 are already
    # done, so SSH is provisioned either way; this is the same posture as
    # CA-MISSING below, and the same reason: -McpUrl was asked for, it cannot be
    # satisfied, and a zero exit would read as success to Intune or SCCM.
    if (-not $BaseUrl) {
        throw "MCP: -McpUrl was given but -BaseUrl was not, so there is nowhere to download the bridge from. They are two roles, not necessarily two hosts: -McpUrl is the API the bridge talks to, -BaseUrl is wherever the client files are published. The MCP host serves them itself by default, so pass -BaseUrl https://mcp.example.internal/client ; otherwise point -BaseUrl at wherever you copied an exported bundle, e.g. https://<host>/client ."
    }
    $mcpBash = @"
set -e
echo "DISTRO=`$WSL_DISTRO_NAME"
[ -f /usr/local/share/ca-certificates/realm-ca.crt ] || { echo CA-MISSING; exit 0; }
tmp=`$(mktemp -d)
trap 'rm -rf "`$tmp"' EXIT
# Fetch the installer published at -BaseUrl and run it as root.
#
# TLS is the whole of the assurance here, and the flags are what keep it that
# much: --proto '=https' refuses a redirect to plain http, --tlsv1.2 sets a
# floor, and --cacert pins the leg to the realm CA installed in step 2.
#
# None of it helps against the publisher itself. A publisher that is compromised
# serves whatever it likes and this runs it as root; that is the accepted
# posture, not an oversight. Everything below is a control on the wire, not on
# the party at the other end of it. See SECURITY.md [SC1].
#
# The pin is explicit rather than inherited from the trust store. Step 2 does
# run update-ca-certificates, so the realm CA is in the system bundle and an
# unpinned curl would succeed - but it would also succeed for any of the ~150
# public CAs Ubuntu ships, and these bytes are executed as root on the next
# line. Adding the realm CA widened the trust set for this fetch instead of
# narrowing it. Naming the file narrows it back to one issuer, which is exactly
# what client/setup.sh does with /etc/ipa/ca.crt on its own fetch of the same
# installer. -CaSha256 pinned the CA on the way in; this is what makes that pin
# mean anything for the artifact that becomes root code.
#
# No fallback to the system store here, unlike setup.sh. There, dropping the pin
# keeps a half-enrolled host from being stranded mid-ipa-client-install. Here
# steps 1-5 are already complete and SSH works, so a failure costs the operator
# a re-run and nothing else. Fail closed.
#
# The file is guaranteed present: the CA-MISSING guard above returns before this
# line when it is absent.
#
# Never install from the repo checkout on /mnt/c instead: drvfs reports 0777, so
# any local user could have rewritten those bytes, which is strictly weaker than
# an authenticated fetch from the publisher.
curl --proto '=https' --tlsv1.2 -fsS \
     --cacert /usr/local/share/ca-certificates/realm-ca.crt \
     -o "`$tmp/install-bridge.sh" '$BaseUrl/install-bridge.sh' || { echo FETCH-FAILED; exit 0; }
sh "`$tmp/install-bridge.sh" $urlArgs || { echo INSTALL-FAILED; exit 0; }
[ -f /opt/mcp-krb/mcp-krb-bridge.py ] || { echo MISSING-AFTER-INSTALL; exit 0; }
echo OK
"@
    $mcpOut = @()
    try {
        $mcpOut = @(Invoke-WslScript -Script $mcpBash -AsRoot)
    } catch {
        Warn "MCP: bridge install failed inside WSL. $_"
    }
    $reported = @($mcpOut | Where-Object { $_ -like 'DISTRO=*' })
    if ($reported.Count -gt 0) {
        $named = $reported[0].Substring(7).Trim()
        if ($named) { $distro = $named; $Manifest.wsl_distro = $named }
    }
    if ($mcpOut -contains 'CA-MISSING') {
        # Checked before the catch-all below so the operator gets the actionable
        # message: this failure has one specific fix. Fatal for the same reason
        # as everything else here; see the refusal above.
        throw "MCP: the realm CA is not in WSL's trust store, so the bridge cannot be installed over HTTPS. Fix the CA step first (pass -CaSha256, see the Realm CA section of README.md), then re-run."
    }
    if ($mcpOut -contains 'OK') {
        $mcpDone = $true
        # Claim only what this path established: the bytes came from $BaseUrl
        # over TLS, validated against the realm CA pinned in step 2.
        Say "WSL: MCP bridge installed to /opt/mcp-krb (fetched over TLS from $BaseUrl)"
    } elseif ($mcpOut.Count -gt 0) {
        # Fatal for the same reason as CA-MISSING: a zero exit would read as
        # success to Intune or SCCM while /opt/mcp-krb is absent or stale. This
        # used to be a Warn plus exit 0, which is how a failed install reported
        # clean across a whole fleet.
        throw "MCP: the bridge install did not complete and /opt/mcp-krb was NOT updated. Markers from WSL: $($mcpOut -join '; '). Steps 1-5 (SSH/Kerberos) did complete. Fix the cause and re-run; nothing else on this machine depends on it."
    } else {
        throw "MCP: the bridge install produced no output at all from WSL, so nothing can be said about whether it ran. /opt/mcp-krb was NOT confirmed. Steps 1-5 (SSH/Kerberos) did complete."
    }
}

# Write the registration straight into %USERPROFILE%\.claude.json, which is the
# file `claude mcp add-json --scope user` maintains.
#
# This exists because the `claude` CLI is not always present. A workstation with
# only the Claude Code desktop app has no standalone `claude` on PATH, and that
# is now the common case, so the CLI branch below would leave the bridge
# installed and correctly configured but unreachable, with the user told to run
# a command they have no binary for.
#
# Conservative on every failure: malformed JSON is left alone, an existing entry
# of the same name is never overwritten (it may have been tuned by hand), the
# rewritten document is parsed again before it replaces anything, and the old
# file is copied aside first. The file also holds unrelated session state, so it
# is round-tripped whole rather than edited textually.
function Register-McpInUserConfig {
    param([Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][hashtable]$Entry)

    $cfg = Join-Path $env:USERPROFILE '.claude.json'
    try {
        if (Test-Path $cfg) {
            $raw = [IO.File]::ReadAllText($cfg)
            if ([string]::IsNullOrWhiteSpace($raw)) { $doc = [pscustomobject]@{} }
            else { $doc = $raw | ConvertFrom-Json }
        } else {
            $doc = [pscustomobject]@{}
        }
    } catch {
        Warn "MCP: $cfg is not valid JSON - left untouched."
        return $false
    }

    if ($doc.PSObject.Properties.Name -notcontains 'mcpServers') {
        $doc | Add-Member -NotePropertyName 'mcpServers' -NotePropertyValue ([pscustomobject]@{})
    }
    if ($doc.mcpServers.PSObject.Properties.Name -contains $Name) {
        Say "MCP: $Name is already in .claude.json - left untouched"
        return $true
    }
    $doc.mcpServers | Add-Member -NotePropertyName $Name -NotePropertyValue ([pscustomobject]$Entry)

    # Depth 100: this file nests deeply (per-project session state). The 5.1
    # default of 2 would silently truncate it to the string "System.Object[]".
    $out = $doc | ConvertTo-Json -Depth 100
    try { $null = $out | ConvertFrom-Json } catch {
        Warn 'MCP: the rewritten .claude.json would not parse - nothing written.'
        return $false
    }
    if (Test-Path $cfg) { Copy-Item $cfg "$cfg.bak" -Force -ErrorAction SilentlyContinue }
    # No BOM: Out-File -Encoding utf8 emits one on 5.1 and JSON readers choke.
    [IO.File]::WriteAllText($cfg, $out, (New-Object Text.UTF8Encoding($false)))
    # Only a registration this run created is recorded: an entry that was
    # already there (either branch above) may be hand-tuned and is not this
    # kit's to remove at uninstall.
    $Manifest.claude_registration = $Name
    return $true
}

if ($mcpDone) {
    # Strict JSON, built by ConvertTo-Json so quoting and escaping cannot drift.
    $mcpServerEntry = @{
        type    = 'stdio'
        command = 'wsl.exe'
        args    = @('-d', $distro, '-e',
                    '/opt/mcp-krb/mcp-krb', "$McpBase/")
    }
    $mcpEntry = @{ mcpServers = @{ 'internal-tools' = $mcpServerEntry } }
    $mcpJson = $mcpEntry | ConvertTo-Json -Depth 6 -Compress
    $claudeCli = Get-Command claude -ErrorAction SilentlyContinue
    $registered = $false
    if ($claudeCli) {
        # Windows PowerShell 5.1 wraps a native command's stderr in an ErrorRecord
        # when it is redirected, and ErrorActionPreference=Stop then turns an
        # ordinary "not found" exit into a terminating NativeCommandError.
        # Relax it around the CLI calls and branch on the exit code instead.
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            # Probe first: an existing entry may have been tuned by hand, and the
            # CLI owns the file. %USERPROFILE%\.claude.json also holds unrelated
            # session state, so it is never edited directly here.
            & claude mcp get internal-tools 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Say 'MCP: internal-tools is already registered - left untouched'
                $registered = $true
            } else {
                & claude mcp add-json --scope user internal-tools $mcpJson 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    Say 'MCP: registered internal-tools for your user (via wsl.exe)'
                    $Manifest.claude_registration = 'internal-tools'
                    $registered = $true
                } else {
                    Warn 'MCP: `claude mcp add-json` failed - register manually:'
                }
            }
        } finally { $ErrorActionPreference = $prevEap }
    } else {
        Say 'MCP: no `claude` CLI on PATH (desktop app only) - writing .claude.json directly'
    }
    if (-not $registered) {
        # Same destination the CLI would have written, reached without it.
        if (Register-McpInUserConfig -Name 'internal-tools' -Entry $mcpServerEntry) {
            Say 'MCP: registered internal-tools for your user in .claude.json'
            Say 'MCP: restart the Claude Code app, or open a new session, to pick it up'
            $registered = $true
        }
    }
    if (-not $registered) {
        Write-Host "    claude mcp add-json --scope user internal-tools '$mcpJson'" -ForegroundColor Cyan
    }
}

# --- 7. browser relay (comes with the MCP bridge; -SkipBrowserRelay) ---------
# A Windows browser has no way to the ticket: it takes a Negotiate token from
# Windows alone, and this kit keeps the ticket in WSL. The relay is a port on
# this PC's loopback, served by the bridge inside WSL, that the browsers of this
# Windows account use as their proxy for https addresses under -Domain and for
# nothing else. It answers them with certificates of its own, adds a fresh
# Negotiate header from the WSL ticket to each request and sends it on over
# https to the real host.
#
# What that takes on Windows, all of it for this account alone:
#   a client certificate    in this account's Personal store, with a key that
#                           cannot be exported. The relay serves whoever shows
#                           it and nobody else on this PC.
#   the relay's top         in this account's Trusted Root store. Windows asks
#   certificate             the person before it is added. It vouches for names
#                           under -Domain only, which this script reads from the
#                           certificate itself before the question is put.
#   a scheduled task        that keeps WSL running while this person is logged
#                           on. WSL stops when nothing started from Windows is
#                           using it, and the relay would stop with it.
#   browser policies        under HKCU: the proxy rule, and which certificate to
#                           show the relay. Written last, and only once the
#                           relay has answered this account and refused a caller
#                           without the certificate.
#
# Nothing here is machine-wide, and nothing here is fatal: a workstation where
# the relay cannot be set up keeps all that steps 1 to 6 gave it. A step that
# fails part-way takes the browsers' policies, the task and the relay's unit
# away again, so that no browser stays pointed at a relay nobody checked.

# Every name the relay goes by on Windows, in one place. uninstall.ps1 carries
# the same names, because it finds what to remove by them and not by a record
# that a failed run may never have written.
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

# The values of one registry key and how many keys it has below it, or $null
# when there is no such key.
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

# Whether a domain is one the relay can be set up for: a DNS name of two labels
# or more. One label alone would be a whole top-level name, and the relay's
# certificate vouches for every name under its domain.
function Test-RelayDomain {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Domain)
    $Domain -match '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$'
}

# The proxy rule, as the address a browser is given for it: a data: URL, so
# there is no file to keep and no server to ask. https and wss addresses under
# the domain go to the relay, and everything else goes where it went before.
# The rule opens with the kit's mark, which is how a value is known to be this
# kit's own later on.
function Get-RelayPacUrl {
    param([Parameter(Mandatory)][string]$Domain,
          [Parameter(Mandatory)][ValidateRange(1024, 65535)][int]$Port)
    # The domain becomes part of a script that browsers run, so it is held to
    # the shape of a DNS name here too, whatever the caller checked.
    if (-not (Test-RelayDomain $Domain)) { throw "'$Domain' is not a DNS domain the relay can be set up for." }
    $d = $Domain.ToLower()
    $pac = (Get-RelayNames).PacMark +
        ' function FindProxyForURL(url, host) { return (url.substring(0, 6) == "https:" || url.substring(0, 4) == "wss:")' +
        ' && (host == "' + $d + '" || dnsDomainIs(host, ".' + $d + '")) ? "PROXY 127.0.0.1:' + $Port + '" : "DIRECT"; }'
    'data:application/x-ns-proxy-autoconfig;base64,' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pac))
}
# The mark as it stands at the head of such an address. It is 27 characters, a
# whole number of 3-byte groups, so its base64 form is the same in front of
# every rule that opens with it.
function Get-RelayPacPrefix {
    'data:application/x-ns-proxy-autoconfig;base64,' +
        [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes((Get-RelayNames).PacMark))
}

# What one browser's proxy policy is now: 'none', 'ours' (this kit's own value,
# from this run or an earlier one) or 'other'. A browser with another proxy
# policy is somebody's decision and is left as it is, and a machine-wide one
# overrules anything written for one account anyway.
function Get-RelayPolicyState {
    param([Parameter(Mandatory)][string]$Browser,
          [string]$PolicyRoot = 'HKCU:\Software\Policies',
          [string]$MachineRoot = 'HKLM:\Software\Policies')
    $n = Get-RelayNames
    $prefix = Get-RelayPacPrefix
    if ($Browser -eq 'Firefox') {
        if (Read-RelayKey (Join-Path $MachineRoot ($n.Firefox + '\Proxy'))) { return 'other' }
        $key = Read-RelayKey (Join-Path $PolicyRoot ($n.Firefox + '\Proxy'))
        if (-not $key -or ($key.Values.Count -eq 0 -and $key.SubKeys -eq 0)) { return 'none' }
        $rest = @($key.Values.Keys | Where-Object { @('AutoConfigURL', 'Mode') -notcontains $_ })
        if (([string]$key.Values['AutoConfigURL']).StartsWith($prefix) -and $rest.Count -eq 0 -and $key.SubKeys -eq 0) {
            return 'ours'
        }
        return 'other'
    }
    $machine = Read-RelayKey (Join-Path $MachineRoot $n.Chromium[$Browser])
    if ($machine) {
        foreach ($name in $n.ProxyNames) { if ($machine.Values.ContainsKey($name)) { return 'other' } }
    }
    $key = Read-RelayKey (Join-Path $PolicyRoot $n.Chromium[$Browser])
    if (-not $key) { return 'none' }
    $state = 'none'
    foreach ($name in $n.ProxyNames) {
        if (-not $key.Values.ContainsKey($name)) { continue }
        if ($name -eq 'ProxySettings' -and ([string]$key.Values[$name]).Contains($prefix)) { $state = 'ours' }
        else { return 'other' }
    }
    $state
}

# Whether Windows sends this account's traffic through a proxy, as words for a
# message, or $null. A browser that is given a proxy policy stops reading
# Windows' own setting, so on such a PC the relay's rule would cut the browsers
# off from their proxy, and with it from everything outside the realm.
function Get-RelayWindowsProxy {
    param([string]$UserKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings',
          [string]$UserPolicyKey = 'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings',
          [string]$MachineKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings',
          [string]$MachinePolicyKey = 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings',
          [switch]$SettingsOnly)
    $keys = @($UserKey, $UserPolicyKey, $MachinePolicyKey)
    $policy = Read-RelayKey $MachinePolicyKey
    # With this policy Windows keeps one proxy setting for the whole PC.
    if ($policy -and $policy.Values['ProxySettingsPerUser'] -eq 0) { $keys += $MachineKey }
    foreach ($k in $keys) {
        $read = Read-RelayKey $k
        if (-not $read) { continue }
        if ([string]$read.Values['AutoConfigURL']) { return 'a proxy script (AutoConfigURL)' }
        if ($read.Values['ProxyEnable'] -eq 1 -and [string]$read.Values['ProxyServer']) {
            return "the proxy $($read.Values['ProxyServer'])"
        }
    }
    if ($SettingsOnly) { return $null }
    # A proxy that Windows finds on the network (WPAD) is in none of those, so
    # Windows is asked where it would send a request for a public name. Nothing
    # is sent to that name.
    try {
        $probe = [Uri]'https://www.example.com/'
        $via = [Net.WebRequest]::GetSystemWebProxy().GetProxy($probe)
        if ($via -and $via.AbsoluteUri -ne $probe.AbsoluteUri) {
            return "the proxy $($via.Authority), which it found on the network"
        }
    } catch { }
    $null
}

# A port for the relay: outside the ranges Windows has set aside, and free on
# this PC's loopback right now. WSL carries a port the relay listens on inside
# it over to the same number here, so both sides have to be able to have it.
# The WSL side says so itself when it cannot, and the caller then asks again.
function Test-RelayPortFree {
    param([Parameter(Mandatory)][int]$Port)
    if ($Port -lt 1024 -or $Port -gt 65535) { return $false }
    try {
        $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $Port)
        $listener.Start()
        $listener.Stop()
        $true
    } catch { $false }
}
function Get-RelayPort {
    param([int[]]$Avoid = @())
    $reserved = @()
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $lines = @(& netsh int ipv4 show excludedportrange protocol=tcp 2>$null) }
    catch { $lines = @() }
    finally { $ErrorActionPreference = $prevEap }
    foreach ($line in $lines) {
        if ([string]$line -match '^\s*(\d+)\s+(\d+)') { $reserved += ,@([int]$Matches[1], [int]$Matches[2]) }
    }
    for ($try = 0; $try -lt 400; $try++) {
        $p = Get-Random -Minimum 20000 -Maximum 30000
        if ($Avoid -contains $p) { continue }
        $aside = $false
        foreach ($r in $reserved) { if ($p -ge $r[0] -and $p -le $r[1]) { $aside = $true; break } }
        if ($aside) { continue }
        if (Test-RelayPortFree $p) { return $p }
    }
    throw 'no free port was found between 20000 and 29999'
}

function Get-RelaySha256 {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') }) }
    finally { $sha.Dispose() }
}

function ConvertTo-RelayPem {
    param([Parameter(Mandatory)][Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
    $body = [Convert]::ToBase64String($Certificate.RawData, [Base64FormattingOptions]::InsertLineBreaks) -replace "`r`n", "`n"
    "-----BEGIN CERTIFICATE-----`n$body`n-----END CERTIFICATE-----"
}
# Whether bytes have the outer shape of one certificate: a single DER sequence
# that is all there is and that opens with another sequence. A bundle of
# certificates opens with an object identifier and a key store with a number.
function Test-RelayCertificateShape {
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes)
    if ($Bytes.Length -lt 8 -or $Bytes[0] -ne 0x30) { return $false }
    $at = 2
    $length = [int]$Bytes[1]
    if ($length -ge 0x80) {
        $octets = $length -band 0x7F
        if ($octets -lt 1 -or $octets -gt 3) { return $false }
        $length = 0
        for ($i = 0; $i -lt $octets; $i++) { $length = ($length -shl 8) -bor $Bytes[2 + $i] }
        $at = 2 + $octets
    }
    ($at + $length -eq $Bytes.Length) -and ($Bytes[$at] -eq 0x30)
}
# The one certificate in a PEM text. Windows reads more than certificates from
# such bytes, a bundle or a store that carries a private key among them. So
# the bytes are held to the shape of one certificate before Windows is shown
# them, and what Windows read is held against the bytes afterwards: one
# certificate, whole, and nothing else.
function ConvertFrom-RelayPem {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Pem)
    if ($Pem -notmatch '^\s*-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----\s*$') {
        throw 'the text is not one certificate in PEM'
    }
    try { $bytes = [Convert]::FromBase64String(($Matches[1] -replace '\s', '')) }
    catch { throw 'the text is not one certificate in PEM' }
    if (-not (Test-RelayCertificateShape $bytes)) { throw 'the text holds something other than one certificate' }
    $read = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $bytes)
    if ($read.HasPrivateKey -or [BitConverter]::ToString($read.RawData) -ne [BitConverter]::ToString($bytes)) {
        throw 'the text holds something other than one certificate'
    }
    $read
}

# What is run inside WSL to set the relay up: the kit's script, with this
# account's certificate on its standard input. A certificate in PEM is base64
# between two fixed lines, so nothing in it can end the quoted here-document.
# The script's exit code comes back as a line, so that what it said on the way
# comes back with it.
function Get-RelaySetupScript {
    param([Parameter(Mandatory)][string]$Kit,
          [Parameter(Mandatory)][int]$Port,
          [Parameter(Mandatory)][string]$Domain,
          [Parameter(Mandatory)][string]$ClientPem)
    if (-not (Test-RelayDomain $Domain)) { throw "'$Domain' is not a DNS domain the relay can be set up for." }
    if ($ClientPem -notmatch '^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE-----$') {
        throw 'the certificate for the relay is not in PEM'
    }
    @(
        "$Kit --port $Port --domain '$($Domain.ToLower())' --client-cert - <<'MCPKRB_CLIENT_CERTIFICATE' || echo RELAY-EXIT=`$?"
        $ClientPem
        'MCPKRB_CLIENT_CERTIFICATE'
        'echo RELAY-RAN'
    ) -join "`n"
}

# This account's certificates for the relay: every one this kit made, and among
# them the one to keep using, if any will do. One will do when its key is here
# and it has more than a month left, so the certificate is replaced in good
# time by whichever run comes first, and never while it is still good.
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

# Makes that certificate. It proves one thing, that its holder is this Windows
# account, and can do nothing else: it signs no certificate, it is of use to a
# TLS client only, and its key is made inside Windows' key store marked as not
# exportable, so no copy of the key exists to hand to another machine.
function New-RelayClientCertificate {
    param([string]$Store = 'Cert:\CurrentUser\My',
          [string]$CopyStore = 'Cert:\CurrentUser\CA')
    $bytes = New-Object byte[] 4
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $cn = (Get-RelayNames).ClientCn + ' ' + (-join ($bytes | ForEach-Object { $_.ToString('x2') }))
    $made = New-SelfSignedCertificate -Type Custom -Subject "CN=$cn" `
        -FriendlyName 'Kerberos browser relay (mcp-krb)' `
        -CertStoreLocation $Store `
        -KeyAlgorithm ECDSA_nistP256 -HashAlgorithm SHA256 `
        -KeyExportPolicy NonExportable -KeyUsage DigitalSignature `
        -Provider 'Microsoft Software Key Storage Provider' `
        -NotAfter (Get-Date).AddDays(730) `
        -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.2')
    # Windows is known to file a copy of a certificate that is its own issuer
    # among the intermediate authorities. Such a copy has no key and grants
    # nothing. If one is there it is taken out, so that the Personal store
    # holds all there is of this certificate.
    Remove-RelayCertificate -Thumbprint $made.Thumbprint -Store $CopyStore
    # Read back from the store, so what is returned is the stored certificate
    # with its key, whichever PowerShell made it.
    Get-Item -LiteralPath (Join-Path $Store $made.Thumbprint)
}

# Removes one certificate from a store of this account, and with -WithKey its
# private key from Windows' key store too. Nothing happens when the store does
# not hold it. For the Trusted Root store Windows asks the person first.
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

# The length octets of a DER value.
function Get-RelayDerLength {
    param([Parameter(Mandatory)][int]$Length)
    if ($Length -lt 128) { return ,[byte[]]@($Length) }
    if ($Length -lt 256) { return ,[byte[]]@(0x81, $Length) }
    return ,[byte[]]@(0x82, ($Length -shr 8), ($Length -band 0xFF))
}
# The one name limit the relay's top certificate may carry, as the bytes of the
# extension: names under the domain are permitted, and every IP address, v4 and
# v6, is excluded. Whatever else an extension said would be a different limit,
# so the certificate's own bytes are compared with these and not interpreted.
function Get-RelayNameLimitDer {
    param([Parameter(Mandatory)][string]$Domain)
    $name = [Text.Encoding]::ASCII.GetBytes($Domain.ToLower())
    $dns = [byte[]](@(0x82) + (Get-RelayDerLength $name.Length) + $name)
    $subtree = [byte[]](@(0x30) + (Get-RelayDerLength $dns.Length) + $dns)
    $permitted = [byte[]](@(0xA0) + (Get-RelayDerLength $subtree.Length) + $subtree)
    $v4 = [byte[]](@(0x30, 0x0A, 0x87, 0x08) + (New-Object byte[] 8))
    $v6 = [byte[]](@(0x30, 0x22, 0x87, 0x20) + (New-Object byte[] 32))
    $excluded = [byte[]](@(0xA1) + (Get-RelayDerLength ($v4.Length + $v6.Length)) + $v4 + $v6)
    return ,[byte[]](@(0x30) + (Get-RelayDerLength ($permitted.Length + $excluded.Length)) + $permitted + $excluded)
}

# What is wrong with the relay's top certificate as something for this account
# to trust: a list, empty when nothing is. Trusting it lets whoever holds the
# key under it answer this account's browsers, so its limits are read from the
# certificate itself and not taken on the word of the script that made it. It
# has to be an authority for server certificates and nothing else, with one
# authority below it at most, for names under the domain and no others, for
# two years at most, with the kind of key the relay makes.
function Test-RelayRoot {
    param([Parameter(Mandatory)][Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
          [Parameter(Mandatory)][string]$Domain)
    $d = $Domain.ToLower()
    $wrong = @()
    $cn = $Certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    if ($cn -notmatch ('^' + [regex]::Escape((Get-RelayNames).RootCn) + ' [0-9a-f]{8}$')) {
        $wrong += "it is named '$cn', which is not the relay's name"
    }
    if ([BitConverter]::ToString($Certificate.SubjectName.RawData) -ne [BitConverter]::ToString($Certificate.IssuerName.RawData)) {
        $wrong += 'it was issued by another certificate'
    }
    $now = Get-Date
    if ($Certificate.NotBefore -gt $now.AddMinutes(10) -or $Certificate.NotAfter -le $now) { $wrong += 'it is not valid today' }
    if (($Certificate.NotAfter - $Certificate.NotBefore).TotalDays -gt 732) { $wrong += 'it is valid for more than two years' }
    $ext = @{}
    foreach ($e in $Certificate.Extensions) { $ext[$e.Oid.Value] = $e }
    $basic = $ext['2.5.29.19']
    if (-not ($basic -is [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension] -and $basic.Critical -and
              $basic.CertificateAuthority -and $basic.HasPathLengthConstraint -and $basic.PathLengthConstraint -eq 1)) {
        $wrong += 'it is not an authority with one authority below it at most'
    }
    $usage = $ext['2.5.29.15']
    if (-not ($usage -is [Security.Cryptography.X509Certificates.X509KeyUsageExtension] -and $usage.Critical -and
              $usage.KeyUsages -eq [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign)) {
        $wrong += 'its key may do something other than sign certificates'
    }
    $purposes = @()
    $extended = $ext['2.5.29.37']
    if ($extended -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
        $purposes = @($extended.EnhancedKeyUsages | ForEach-Object { $_.Value })
    }
    if (-not ($purposes.Count -eq 1 -and $purposes[0] -eq '1.3.6.1.5.5.7.3.1')) {
        $wrong += 'it is not limited to server certificates'
    }
    $limit = $ext['2.5.29.30']
    if (-not ($limit -and $limit.Critical -and
              [BitConverter]::ToString($limit.RawData) -eq [BitConverter]::ToString((Get-RelayNameLimitDer $d)))) {
        $wrong += "it is not limited to names under $d"
    }
    # The relay makes one kind of key and signs with one hash. A certificate
    # with any other did not come from it, and a weak one would let somebody
    # work out the key that this account is about to believe. The first number
    # is the name for an elliptic-curve key, the bytes are the curve P-256, and
    # the second number is ECDSA with SHA-256.
    $key = $Certificate.PublicKey
    if (-not ($key.Oid.Value -eq '1.2.840.10045.2.1' -and $key.EncodedParameters -and
              [BitConverter]::ToString($key.EncodedParameters.RawData) -eq '06-08-2A-86-48-CE-3D-03-01-07')) {
        $wrong += 'its key is not an elliptic-curve key on P-256'
    }
    if ($Certificate.SignatureAlgorithm.Value -ne '1.2.840.10045.4.3.2') {
        $wrong += 'it is not signed with ECDSA and SHA-256'
    }
    $wrong
}

# Adds the relay's top certificate to a certificate store of this account and
# says whether this call added it. For the Trusted Root store Windows asks the
# person first, in a dialog of its own that shows the thumbprint. "No" there, or
# a session that cannot show the dialog, is an error here and nothing is added.
function Add-RelayRootToStore {
    param([Parameter(Mandatory)][Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
          [string]$Store = 'Cert:\CurrentUser\Root')
    if (Test-RelayRootTrusted -Thumbprint $Certificate.Thumbprint -Store $Store) { return $false }
    $at = Get-Item -LiteralPath $Store
    $open = New-Object Security.Cryptography.X509Certificates.X509Store($at.Name, $at.Location)
    $open.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    try { $open.Add($Certificate) } finally { $open.Close() }
    if (-not (Test-RelayRootTrusted -Thumbprint $Certificate.Thumbprint -Store $Store)) {
        throw "Windows did not keep the certificate in $Store."
    }
    $true
}
function Test-RelayRootTrusted {
    param([Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$Thumbprint,
          [string]$Store = 'Cert:\CurrentUser\Root')
    Test-Path -LiteralPath (Join-Path $Store $Thumbprint)
}

# This kit's top certificates among this account's trusted roots, known by
# their name, but for the one in -Except. The name does not say the domain, so
# those of one domain are told by the name limit they carry: -NameLimit takes
# it as Get-RelayNameLimitDer builds it, and without it all of them are
# returned. The key of such a certificate was never kept, and the key below it
# is replaced whenever the certificate is, so an earlier one vouches for
# nothing any more and is removed to keep the store to what is in use.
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

# Whether this run has a desktop for Windows to put its question on: a person's
# own session, and not SYSTEM or a service.
function Test-RelayDesktop {
    -not [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -and [Environment]::UserInteractive
}
# wslg.exe, which starts a program inside WSL without a window, or $null where
# this WSL has none. It comes with WSL from the Microsoft Store.
function Get-RelayLauncher {
    $at = Join-Path $env:ProgramFiles 'WSL\wslg.exe'
    if (Test-Path -LiteralPath $at) { $at } else { $null }
}

# The account whose desktop this PowerShell is on, which is the owner of the
# shell in this session, or $null when that cannot be told. It differs from the
# account this script runs as when PowerShell was elevated with somebody else's
# password.
function Get-RelayDesktopOwner {
    try {
        $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
        $shell = @(Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe' AND SessionId = $session" -ErrorAction Stop)
        if ($shell.Count -eq 0) { return $null }
        $sid = [string](Invoke-CimMethod -InputObject $shell[0] -MethodName GetOwnerSid -ErrorAction Stop).Sid
        if (-not $sid) { return $null }
        $name = $sid
        try { $name = (New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value } catch { }
        [pscustomobject]@{ Sid = $sid; Name = $name }
    } catch { $null }
}

# The keep-alive task is named for the account, so each person on a shared PC
# has their own and removes only their own.
function Get-RelayTaskName {
    (Get-RelayNames).Task + ' (' + ($env:USERNAME -replace '[^A-Za-z0-9._ -]', '_') + ')'
}
# WSL stops a distribution once nothing that Windows started in it is running,
# and services inside it do not count. So one idle process is started in it at
# logon, without a window, and looked for again every five minutes: after a
# `wsl --shutdown` the relay is back within that time. The task runs as this
# person, with no more rights than they have, and only while they are logged on.
function Register-RelayKeepAlive {
    param([Parameter(Mandatory)][string]$Distro,
          [Parameter(Mandatory)][string]$Launcher)
    $name = Get-RelayTaskName
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute $Launcher -Argument "-d $Distro -- sleep infinity"
    $atLogon = New-ScheduledTaskTrigger -AtLogOn -User $me
    $again = New-ScheduledTaskTrigger -Once -At (Get-Date).Date -RepetitionInterval (New-TimeSpan -Minutes 5)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable
    $principal = New-ScheduledTaskPrincipal -UserId $me -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $name -Action $action -Trigger @($atLogon, $again) -Settings $settings `
        -Principal $principal -Force `
        -Description 'Keeps WSL running while you are logged on, so that the Kerberos browser relay (mcp-krb) can answer your browsers. The kit''s uninstall.ps1 removes it.' | Out-Null
    Start-ScheduledTask -TaskName $name
    $name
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

# Asks the relay, as a browser of this account would reach it, whether it serves
# the caller. The question is `OPTIONS *` inside a tunnel for a host under the
# domain: the relay answers that itself and sends it nowhere, and every answer
# of the relay's own says so in its Server line. Result is one of
#   served     the relay answered 200: it knows the certificate that was shown
#   refused    the relay answered 403: no certificate was shown, or not its own
#   silent     nothing answers on the port from Windows
#   untrusted  the secure connection failed, which is what happens while this
#              account does not trust the relay's certificate for that name
#   foreign    something answered that is not the relay: the host itself, which
#              the relay hands a tunnel to unread when WSL does not trust the
#              host's certificate, or another program on the port
# The relay's certificate is checked the way Windows checks any server's, by
# -Validation when one is given and by Windows' own rules for this account
# otherwise, so 'served' also means the browsers will accept the relay.
function Test-BrowserRelay {
    param([Parameter(Mandatory)][int]$Port,
          [Parameter(Mandatory)][string]$HostName,
          [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
          [Net.Security.RemoteCertificateValidationCallback]$Validation)
    $say = { param($result, $detail) [pscustomobject]@{ Result = $result; Detail = $detail } }
    $readHead = {
        param($stream)
        $bytes = New-Object Collections.Generic.List[byte]
        while ($bytes.Count -lt 8192) {
            $b = $stream.ReadByte()
            if ($b -lt 0) { break }
            $bytes.Add([byte]$b)
            $c = $bytes.Count
            if ($c -ge 4 -and $bytes[$c - 4] -eq 13 -and $bytes[$c - 3] -eq 10 -and $bytes[$c - 2] -eq 13 -and $bytes[$c - 1] -eq 10) { break }
        }
        [Text.Encoding]::ASCII.GetString($bytes.ToArray())
    }
    $tcp = New-Object Net.Sockets.TcpClient
    try {
        try {
            $pending = $tcp.BeginConnect('127.0.0.1', $Port, $null, $null)
            if (-not $pending.AsyncWaitHandle.WaitOne(3000)) {
                return & $say 'silent' "nothing answered on 127.0.0.1:$Port within three seconds"
            }
            $tcp.EndConnect($pending)
        } catch { return & $say 'silent' "nothing listens on 127.0.0.1:$Port" }
        $tcp.ReceiveTimeout = 15000
        $tcp.SendTimeout = 15000
        $net = $tcp.GetStream()
        try {
            $ask = [Text.Encoding]::ASCII.GetBytes("CONNECT ${HostName}:443 HTTP/1.1`r`nHost: ${HostName}:443`r`n`r`n")
            $net.Write($ask, 0, $ask.Length)
            $head = & $readHead $net
        } catch { return & $say 'silent' "127.0.0.1:$Port closed without an answer" }
        if (-not $head) { return & $say 'silent' "127.0.0.1:$Port closed without an answer" }
        if ($head -notmatch '^HTTP/1\.[01] 200[ \r]') {
            return & $say 'foreign' ('the port answered the request for a tunnel with: ' + ($head -split "`r`n")[0])
        }
        if ($Validation) { $tls = New-Object Net.Security.SslStream($net, $false, $Validation) }
        else { $tls = New-Object Net.Security.SslStream($net, $false) }
        try {
            $shown = New-Object Security.Cryptography.X509Certificates.X509CertificateCollection
            if ($Certificate) { [void]$shown.Add($Certificate) }
            try {
                $tls.AuthenticateAsClient($HostName, $shown, [Security.Authentication.SslProtocols]::Tls12, $false)
            } catch {
                $e = $_.Exception
                while ($e.InnerException) { $e = $e.InnerException }
                return & $say 'untrusted' $e.Message
            }
            try {
                $ask = [Text.Encoding]::ASCII.GetBytes("OPTIONS * HTTP/1.1`r`nHost: $HostName`r`nConnection: close`r`n`r`n")
                $tls.Write($ask, 0, $ask.Length)
                $tls.Flush()
                $head = & $readHead $tls
            } catch { return & $say 'foreign' 'the tunnel closed without an answer' }
        } finally { $tls.Dispose() }
        $lines = @($head -split "`r`n")
        if (@($lines | Where-Object { $_ -match '^Server:\s*mcp-krb-bridge\s*$' }).Count -eq 0) {
            return & $say 'foreign' ("$HostName answered for itself: " + $lines[0])
        }
        if ($lines[0] -match '^HTTP/1\.1 200 ') { return & $say 'served' $lines[0] }
        if ($lines[0] -match '^HTTP/1\.1 403 ') { return & $say 'refused' $lines[0] }
        return & $say 'foreign' ('the relay answered: ' + $lines[0])
    } finally { $tcp.Close() }
}

function Remove-RelayEmptyKey {
    param([Parameter(Mandatory)][string]$Key)
    $read = Read-RelayKey $Key
    if ($read -and $read.Values.Count -eq 0 -and $read.SubKeys -eq 0) { Remove-Item -LiteralPath $Key }
}

# Takes this kit's values out of the browsers' policies, and a key with them
# when that leaves the key empty. A value that is not this kit's is not touched,
# and neither is a key that held none of them. Returns the browsers that had
# any. With -ListOnly it changes nothing and only returns them.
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

# Points this account's browsers at the relay and names the certificate to show
# it. Written for every browser the kit knows, installed or not, so that one
# installed later works without another run; a browser that is not there never
# reads its key. Returns, for each, whether it was set and anything to tell the
# person about it.
#
# The browsers show "managed by your organization" from then on. That label is
# these values and nothing else: the proxy rule, which also fixes the proxy
# setting in the browser's own pages, and the rule that the relay is shown this
# account's certificate without a question each time. Firefox has no such rule
# short of showing a certificate to every site that asks, so it is left to ask
# once per site.
function Set-RelayBrowserPolicies {
    param([Parameter(Mandatory)][string]$Domain,
          [Parameter(Mandatory)][int]$Port,
          [Parameter(Mandatory)][string]$ClientCn,
          [string]$PolicyRoot = 'HKCU:\Software\Policies',
          [string]$MachineRoot = 'HKLM:\Software\Policies')
    $n = Get-RelayNames
    $d = $Domain.ToLower()
    $root = $PolicyRoot.TrimEnd('\')
    $pac = Get-RelayPacUrl -Domain $d -Port $Port
    $proxy = [ordered]@{ ProxyMode = 'pac_script'; ProxyPacUrl = $pac } | ConvertTo-Json -Compress
    $pick = [ordered]@{
        pattern = "https://[*.]$d"
        filter  = [ordered]@{ ISSUER = [ordered]@{ CN = $ClientCn }; SUBJECT = [ordered]@{ CN = $ClientCn } }
    } | ConvertTo-Json -Compress -Depth 5
    $report = @()
    foreach ($browser in @($n.Chromium.Keys)) {
        if ((Get-RelayPolicyState -Browser $browser -PolicyRoot $root -MachineRoot $MachineRoot) -eq 'other') {
            $report += [pscustomobject]@{ Browser = $browser; Set = $false; Note = 'has a proxy policy that is not this kit''s and was left as it is' }
            continue
        }
        $key = Join-Path $root $n.Chromium[$browser]
        if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
        New-ItemProperty -LiteralPath $key -Name 'ProxySettings' -PropertyType String -Value $proxy -Force | Out-Null
        $list = Join-Path $key 'AutoSelectCertificateForUrls'
        if (-not (Test-Path -LiteralPath $list)) { New-Item -Path $list -Force | Out-Null }
        # The list is numbered values. An entry of this kit's from an earlier
        # run is taken out, and the new one goes after the highest number left.
        $next = 1
        $entries = Read-RelayKey $list
        foreach ($name in @($entries.Values.Keys)) {
            if ([string]$entries.Values[$name] -like ('*' + $n.ClientCn + ' *')) { Remove-ItemProperty -LiteralPath $list -Name $name }
            elseif ($name -match '^\d+$' -and [int]$name -ge $next) { $next = [int]$name + 1 }
        }
        New-ItemProperty -LiteralPath $list -Name ([string]$next) -PropertyType String -Value $pick -Force | Out-Null
        $note = ''
        if (Read-RelayKey (Join-Path (Join-Path $MachineRoot $n.Chromium[$browser]) 'AutoSelectCertificateForUrls')) {
            $note = 'a machine-wide policy lists the certificates to show, so this browser will ask which one to use for the relay'
        }
        $report += [pscustomobject]@{ Browser = $browser; Set = $true; Note = $note }
    }
    if ((Get-RelayPolicyState -Browser 'Firefox' -PolicyRoot $root -MachineRoot $MachineRoot) -eq 'other') {
        $report += [pscustomobject]@{ Browser = 'Firefox'; Set = $false; Note = 'has a proxy policy that is not this kit''s and was left as it is' }
    } else {
        $key = Join-Path $root ($n.Firefox + '\Proxy')
        if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
        New-ItemProperty -LiteralPath $key -Name 'Mode' -PropertyType String -Value 'autoConfig' -Force | Out-Null
        New-ItemProperty -LiteralPath $key -Name 'AutoConfigURL' -PropertyType String -Value $pac -Force | Out-Null
        $report += [pscustomobject]@{ Browser = 'Firefox'; Set = $true; Note = '' }
    }
    $report
}

# The whole step. Returns what it did: State 'on' with the particulars, or State
# 'unavailable' with the reason, in which case nothing was changed. A failure
# after the first change is thrown, once the browsers' policies, the task and
# the relay's unit have been taken away again.
function Install-BrowserRelay {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Domain,
          [Parameter(Mandatory)][AllowEmptyString()][string]$Distro)
    $d = $Domain.ToLower()
    $kit = '/opt/mcp-krb/install-browser-relay.sh'
    $no = { param($why) [pscustomobject]@{ State = 'unavailable'; Why = $why } }

    # -- what has to hold before anything is changed --------------------------
    # All of it only reads. Whatever goes wrong in here leaves the workstation,
    # and a relay that an earlier run set up, exactly as they were.
    $port = 0
    try {
        if (-not (Test-RelayDomain $d)) {
            return & $no "-Domain ('$Domain') is one label. The relay's certificate vouches for every name under its domain, so it is made for a domain of two labels or more"
        }
        if ($Distro -notmatch '^[A-Za-z0-9._-]+$') {
            return & $no "the name of the WSL distribution ('$Distro') is not one this step can put on a command line"
        }
        if (-not (Test-RelayDesktop)) {
            return & $no 'this run has no desktop. The relay is set up for one person, and Windows puts a question to that person on the way, so run setup.ps1 in their own session'
        }
        # Elevating with another account's password runs this script as that
        # account, and everything below is kept per account.
        $me = [Security.Principal.WindowsIdentity]::GetCurrent()
        $desk = Get-RelayDesktopOwner
        if ($desk -and $desk.Sid -ne $me.User.Value) {
            return & $no "this PowerShell runs as $($me.Name) and the desktop belongs to $($desk.Name). What the relay needs is kept per account, so run setup.ps1 as the person who uses the browsers"
        }
        if (-not (Test-Admin)) {
            return & $no 'the browsers are pointed at the relay by policy, and Windows lets only an elevated PowerShell write one. Run setup.ps1 from PowerShell opened as Administrator, as the person who uses the browsers'
        }
        $launcher = Get-RelayLauncher
        if (-not $launcher) {
            return & $no "this WSL has no wslg.exe (under $env:ProgramFiles\WSL). It is what keeps WSL running without a window, and it comes with the current WSL: run 'wsl --update', then setup.ps1 again"
        }
        $proxy = Get-RelayWindowsProxy
        if ($proxy) {
            return & $no "Windows sends this account's traffic through $proxy. A browser that is given the relay's proxy rule stops using Windows' own setting, so the browsers were left as they are"
        }
        $status = @(Invoke-WslScript -Distro $Distro -Script "[ -x $kit ] || { echo RELAY-NOT-INSTALLED; exit 0; }`n$kit --status`n")
        if ($status -contains 'RELAY-NOT-INSTALLED') {
            return & $no 'it comes with the MCP bridge, and this workstation has none (-McpUrl and -BaseUrl install it)'
        }
        # A relay that was set up before keeps its port while the port can
        # still be had, so the rule the browsers were given stays true. A relay
        # that is running holds the port itself, and is not asked to prove it.
        $listed = @($status | Where-Object { $_ -match '^PORT=\d{4,5}$' })
        if ($listed.Count -gt 0) {
            $was = [int]$listed[0].Substring(5)
            if ($status -contains 'UNIT=active' -or (Test-RelayPortFree $was)) { $port = $was }
        }
    } catch {
        return & $no "what it needs could not be looked at ($($_.Exception.Message))"
    }

    # -- from here on things change, and a failure undoes what points at it ---
    try {
        $have = Get-RelayClientCertificate
        $client = $have.Keep
        if (-not $client) { $client = New-RelayClientCertificate }
        foreach ($old in $have.All) {
            if ($old.Thumbprint -eq $client.Thumbprint) { continue }
            Remove-RelayCertificate -Thumbprint $old.Thumbprint -Store 'Cert:\CurrentUser\CA'
            Remove-RelayCertificate -Thumbprint $old.Thumbprint -Store 'Cert:\CurrentUser\My' -WithKey
        }
        $clientCn = $client.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
        $clientPem = ConvertTo-RelayPem $client
        Say "browser relay: this account's certificate for it is `"$clientCn`" (until $($client.NotAfter.ToString('yyyy-MM-dd')))"

        # Before the relay is started, so that WSL cannot stop under it.
        $task = Register-RelayKeepAlive -Distro $Distro -Launcher $launcher
        Say "browser relay: scheduled task `"$task`" keeps WSL running while you are logged on"

        $init = $null
        $tried = @()
        $said = @()
        for ($round = 0; $round -lt 3 -and -not $init; $round++) {
            if (-not $port) { $port = Get-RelayPort -Avoid $tried }
            $tried += $port
            $out = @(Invoke-WslScript -Distro $Distro -Script (Get-RelaySetupScript -Kit $kit -Port $port -Domain $d -ClientPem $clientPem))
            $said = @($out | Where-Object { $_ -and $_ -notlike 'INIT=*' -and $_ -notlike 'UNIT=*' -and $_ -notlike 'RELAY-*' })
            $told = @($out | Where-Object { $_ -like 'INIT=*' })
            if ($out -contains 'UNIT=active' -and $told.Count -eq 1) {
                $init = $told[0].Substring(5) | ConvertFrom-Json
            } elseif ($out -contains 'UNIT=down') {
                # It could not have that port inside WSL. Another one, then.
                $port = 0
            } else {
                throw "it could not be set up inside WSL. $($said -join ' ')"
            }
        }
        if (-not $init) {
            throw "it did not stay up inside WSL on any of the ports tried ($($tried -join ', ')). $($said -join ' ')"
        }
        if ([string]$init.client_sha256 -ne (Get-RelaySha256 $client.RawData)) {
            throw 'the relay inside WSL holds another certificate than the one this account has'
        }
        Say "browser relay: running inside WSL ($Distro) on port $port"

        $root = ConvertFrom-RelayPem ([string]$init.root_pem)
        $wrong = @(Test-RelayRoot -Certificate $root -Domain $d)
        if ($wrong.Count -gt 0) {
            throw "its top certificate is not one to trust: $($wrong -join '; '). Nothing was added to Windows' trusted roots"
        }
        if (-not (Test-RelayRootTrusted -Thumbprint $root.Thumbprint)) {
            Say 'browser relay: Windows now asks whether to trust the relay''s certificate, for this account only.'
            Say "  It vouches for names under $d and for nothing else, until $($root.NotAfter.ToString('yyyy-MM-dd'))."
            Say "  Its thumbprint (sha1) is $($root.Thumbprint). Answer Yes if the dialog shows the same."
        }
        try { [void](Add-RelayRootToStore -Certificate $root) }
        catch {
            throw "Windows did not add its certificate to this account's trusted roots: the question was answered No, or this session cannot show it ($($_.Exception.Message))"
        }
        foreach ($stale in @(Get-RelayRoots -NameLimit (Get-RelayNameLimitDer $d) -Except $root.Thumbprint)) {
            try {
                Remove-RelayCertificate -Thumbprint $stale.Thumbprint -Store 'Cert:\CurrentUser\Root'
                Say "browser relay: removed its earlier certificate ($($stale.Thumbprint)) from this account's trusted roots"
            } catch {
                Warn "browser relay: an earlier certificate of its own ($($stale.Thumbprint)) is still among this account's trusted roots."
                Warn '  Its key no longer exists, so it vouches for nothing. certmgr.msc removes it.'
            }
        }

        # The relay is asked about a name that no host has. It answers the
        # question itself, so no host of the realm takes part in the check. WSL
        # takes a moment to carry a new port over to Windows, and Windows a
        # moment to act on a new root, so those two answers are asked for again.
        $about = "relay-check.$d"
        $asked = $null
        for ($i = 0; $i -lt 8; $i++) {
            $asked = Test-BrowserRelay -Port $port -HostName $about -Certificate $client
            if ($asked.Result -ne 'silent' -and $asked.Result -ne 'untrusted') { break }
            Start-Sleep -Seconds 1
        }
        switch ($asked.Result) {
            'served'    { }
            'silent'    { throw "it runs inside WSL, but from Windows $($asked.Detail). WSL carries a port over to Windows unless localhostForwarding is switched off in .wslconfig" }
            'untrusted' { throw "the secure connection to it failed from Windows ($($asked.Detail)). Windows has to accept its certificate for names under $d, and it has to accept this account's" }
            'refused'   { throw 'it did not recognise this account''s certificate' }
            default     { throw "something other than the relay answers on port $port ($($asked.Detail))" }
        }
        $stranger = Test-BrowserRelay -Port $port -HostName $about
        if ($stranger.Result -ne 'refused') {
            throw "it did not refuse a caller that showed no certificate ($($stranger.Result): $($stranger.Detail)). It has to serve this account alone"
        }
        Say 'browser relay: it answers this account, and refuses a caller without the certificate'

        $browsers = @(Set-RelayBrowserPolicies -Domain $d -Port $port -ClientCn $clientCn)
        [pscustomobject]@{
            State = 'on'; Account = $me.Name; Domain = $d; Port = $port; Task = $task
            Root = $root.Thumbprint; Client = $client.Thumbprint; ClientCn = $clientCn; Browsers = $browsers
        }
    } catch {
        $why = $_.Exception.Message
        try { [void](Remove-RelayBrowserPolicies) } catch { }
        try { [void](Invoke-WslScript -Distro $Distro -Script "$kit --stop`n") } catch { }
        try { [void](Unregister-RelayKeepAlive) } catch { }
        throw $why
    }
}

$relayOn = $false
$relayFailed = $false
if ($SkipBrowserRelay) {
    Say 'browser relay: skipped (-SkipBrowserRelay). A relay that an earlier run set up is left as it is.'
} else {
    $relayDistro = if ($Manifest.wsl_distro) { $Manifest.wsl_distro } elseif ($distros.Count -gt 0) { $distros[0] } else { $WslDistro }
    try {
        $relay = @(Install-BrowserRelay -Domain $Domain -Distro ([string]$relayDistro))[-1]
        if ($relay.State -eq 'on') {
            $relayOn = $true
            $with = @($relay.Browsers | Where-Object { $_.Set } | ForEach-Object { $_.Browser })
            $Manifest.browser_relay = @{
                domain            = $relay.Domain
                port              = $relay.Port
                wsl_distro        = [string]$relayDistro
                task              = $relay.Task
                root_thumbprint   = $relay.Root
                client_thumbprint = $relay.Client
                browsers          = $with
            }
            foreach ($b in @($relay.Browsers | Where-Object { -not $_.Set })) { Warn "browser relay: $($b.Browser) $($b.Note)." }
            foreach ($b in @($relay.Browsers | Where-Object { $_.Set -and $_.Note })) { Warn "browser relay: $($b.Browser): $($b.Note)." }
            if ($with.Count -gt 0) {
                Say "browser relay: on for the Windows account $($relay.Account). Policies written for $($with -join ', ')."
            } else {
                Warn 'browser relay: it runs, but every browser has a proxy policy of its own, so none was pointed at it.'
            }
        } else {
            Say "browser relay: not set up, and nothing was changed for it: $($relay.Why)."
            $still = @(Remove-RelayBrowserPolicies -ListOnly)
            if ($still.Count -gt 0) {
                Warn "browser relay: the policies an earlier run wrote for $($still -join ', ') are still in place. uninstall.ps1 -BrowserRelayOnly -Yes removes them."
            }
        }
    } catch {
        $relayFailed = $true
        $Manifest.browser_relay = $null
        Warn "browser relay: NOT set up: $($_.Exception.Message)."
        Warn '  No browser is pointed at it, and its unit and the keep-alive task are gone again. Still in place for'
        Warn '  the next run: this account''s certificate for it, its certificates inside WSL and, if Windows was'
        Warn '  told Yes, its entry among this account''s trusted roots. uninstall.ps1 -BrowserRelayOnly -Yes removes those.'
    }
}

# Written last, once, so the manifest only ever describes a run that
# completed; a throw anywhere above leaves the previous manifest as it was.
$manifestPath = Join-Path $binDir 'mcp-krb-manifest.json'
try {
    Merge-InstallManifest -Path $manifestPath -Fragment $Manifest
    Say "install manifest: $manifestPath"
} catch {
    Warn "could not write $manifestPath - uninstall will not know what this run changed. $_"
}

Write-Host ''
Say 'Done. In a NEW terminal:'
Write-Host "    wsl kinit $IpaUser@$Realm" -ForegroundColor Green
Write-Host "    wslssh anything.$Domain" -ForegroundColor Green
Write-Host "    wslgit clone https://git.$Domain/<org>/<repo>.git" -ForegroundColor Green
if ($mcpDone) {
    Write-Host "    claude mcp list                  # internal-tools should be listed" -ForegroundColor Green
}
Write-Host ''
Say 'The reverse-bridge anchor sets itself up on your first wsl kinit, so a plain'
Say 'ssh to a shared host forwards your MCP socket automatically (VS Code too).'
Say 'Your existing `ssh`, keys, host aliases and known_hosts are untouched.'
Say 'Use `wslgit` for clone/fetch/pull/push; plain `git` still handles everything local.'
if ($mcpDone) {
    Say 'MCP calls use the same ticket as SSH: if they start failing, run `wsl kinit -R`.'
}
Write-Host ''
if ($relayOn) {
    Say 'Browsers: close and open each browser once. Edge, Chrome, Firefox and their relatives then'
    Say "sign in to https pages under $Domain with the ticket in WSL, for this Windows account."
    Say 'What that costs while it is on: the browsers show "managed by your organization" and their'
    Say 'proxy setting is fixed by policy, and WSL keeps running while you are logged on. Firefox'
    Say 'asks once per site which certificate to show: pick the one named "mcp-krb browser relay'
    Say 'client" and set "Remember this decision" to "Permanently".'
    Say 'uninstall.ps1 -BrowserRelayOnly -Yes takes the relay away again and leaves the rest.'
} elseif ($relayFailed) {
    # The warning stands above "Done." and the lines after it, where it is
    # easily missed, so the run does not end on a sentence that reads as if
    # all went well.
    Say 'Browsers: the browser relay was NOT set up in this run. The reason is in the [warn ] lines above.'
    Say 'Until a run sets it up, no Windows browser signs in to Kerberos pages.'
    if ($ffInWsl) { Say '"Firefox (WSL)" in the Start menu signs in to Kerberos pages.' }
} elseif ($ffInWsl) {
    Say 'Browsers: "Firefox (WSL)" in the Start menu signs in to Kerberos pages. A Windows browser'
    Say 'holds no ticket and cannot.'
} else {
    Say 'Browsers: none on this PC signs in to Kerberos-only pages, because a Windows browser holds'
    Say 'no ticket. The browser relay (it comes with -McpUrl and -BaseUrl) gives the Windows'
    Say 'browsers a way, and -WslFirefox installs Firefox inside WSL.'
}
