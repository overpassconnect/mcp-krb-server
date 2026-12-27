# Pester 5 tests for Install-BrowserRelay, the driver of the browser relay step
# of client/setup.ps1: what has to hold before it changes anything, the order
# it works in, and what it takes away again when something fails on the way.
#
# The driver itself runs for real. Everything it reaches the machine through is
# answered by this file instead: WSL, the certificate stores, the scheduled
# task, the browsers' policies and the relay are functions here that note what
# they were asked and answer as the test says. So no test in this file touches
# the PC it runs on, and BeforeAll refuses to go on when the driver calls
# something this file does not know, which is what a new call to the machine
# would be.
#
# BrowserRelay.Tests.ps1 tests the functions that are stood in for here, each
# on its own, against throwaway registry keys and certificate stores.

BeforeAll {
    $setup = Join-Path $PSScriptRoot '..\..\client\setup.ps1'
    $ast = [Management.Automation.Language.Parser]::ParseFile($setup, [ref]$null, [ref]$null)
    $functions = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false))

    # These run for real. They compute, and reach for nothing on the machine.
    $real = @('Install-BrowserRelay', 'Get-RelayNames', 'Test-RelayDomain', 'Get-RelaySha256', 'ConvertTo-RelayPem',
              'Test-RelayCertificateShape', 'ConvertFrom-RelayPem', 'Get-RelaySetupScript', 'Get-RelayDerLength',
              'Get-RelayNameLimitDer', 'Test-RelayRoot')
    foreach ($name in $real) {
        $found = @($functions | Where-Object { $_.Name -eq $name })
        if ($found.Count -ne 1) { throw "setup.ps1 does not have one function named $name" }
        . ([scriptblock]::Create($found[0].Extent.Text))
    }

    # These are answered here. $world is what the test says the machine is
    # like, and $world.Did is what was done to it, in order.
    function Say($m) { [void]$world.Said.Add([string]$m) }
    function Warn($m) { [void]$world.Said.Add('WARN ' + [string]$m) }
    function Start-Sleep { }
    function Test-RelayDesktop { $world.Desktop }
    function Get-RelayDesktopOwner { $world.DeskOwner }
    function Test-Admin { $world.Elevated }
    function Get-RelayLauncher { $world.Launcher }
    function Get-RelayWindowsProxy { $world.Proxy }
    function Test-RelayPortFree { param([int]$Port) $world.TakenPorts -notcontains $Port }
    function Get-RelayPort {
        param([int[]]$Avoid = @())
        foreach ($p in $world.Ports) { if ($Avoid -notcontains $p) { return $p } }
        throw 'the test has no port left to give'
    }
    function Invoke-WslScript {
        param([string]$Script, [switch]$AsRoot, [string]$Distro = '')
        if ($AsRoot) { throw 'the relay step runs nothing inside WSL as root' }
        [void]$world.Scripts.Add($Script)
        if ($Script -match ' --status\n') {
            [void]$world.Did.Add("WSL ($Distro) asked for the status")
            if ($world.WslDown) { throw 'WSL step failed (1): there is no such distribution' }
            return @($world.Status)
        }
        if ($Script -match ' --stop\n') {
            [void]$world.Did.Add("WSL ($Distro) told to stop the relay")
            return @()
        }
        if ($Script -match " --port (\d+) --domain '([^']+)' --client-cert - ") {
            $port = [int]$Matches[1]
            [void]$world.Did.Add("WSL ($Distro) told to set the relay up on $port for $($Matches[2])")
            if ($world.SetUpSays) { return @($world.SetUpSays) }
            if ($world.DownPorts -contains $port) {
                return @('the relay did not stay up', 'UNIT=down', 'RELAY-EXIT=4', 'RELAY-RAN')
            }
            return @("INIT=$($world.Init)", 'UNIT=active', 'RELAY-RAN')
        }
        throw "the test did not expect this script: $Script"
    }
    function Get-RelayClientCertificate { [pscustomobject]@{ Keep = $world.KeepCert; All = @($world.Certs) } }
    function New-RelayClientCertificate {
        [void]$world.Did.Add('certificate made')
        $world.NewCert
    }
    function Remove-RelayCertificate {
        param([string]$Thumbprint, [string]$Store, [switch]$WithKey)
        if ($world.KeepStale -and $Store -eq 'Cert:\CurrentUser\Root') { throw "Windows kept the certificate in $Store." }
        [void]$world.Did.Add("certificate $Thumbprint removed from $Store" + $(if ($WithKey) { ' with its key' }))
    }
    function Register-RelayKeepAlive {
        param([string]$Distro, [string]$Launcher)
        [void]$world.Did.Add("task registered for $Distro with $Launcher")
        'mcp-krb browser relay (somebody)'
    }
    function Unregister-RelayKeepAlive {
        [void]$world.Did.Add('task removed')
        $true
    }
    function Test-RelayRootTrusted { param([string]$Thumbprint) $world.Trusted -contains $Thumbprint }
    function Add-RelayRootToStore {
        param($Certificate)
        if ($world.Trusted -contains $Certificate.Thumbprint) { return $false }
        if ($world.AnswerNo) { throw 'The operation was canceled by the user.' }
        [void]$world.Did.Add("root $($Certificate.Thumbprint) trusted")
        $world.Trusted += $Certificate.Thumbprint
        $true
    }
    function Get-RelayRoots {
        param([byte[]]$NameLimit = $null, [string]$Except = '')
        $world.RootsAsked = @{ NameLimit = $NameLimit; Except = $Except }
        @($world.StaleRoots)
    }
    function Test-BrowserRelay {
        param([int]$Port, [string]$HostName, $Certificate)
        $which = if ($Certificate) { 'WithCert' } else { 'WithoutCert' }
        $answers = @($world[$which])
        $turn = [Math]::Min([int]$world[$which + 'Asked'], $answers.Count - 1)
        $world[$which + 'Asked'] = [int]$world[$which + 'Asked'] + 1
        if ($turn -eq 0) {
            [void]$world.Did.Add("relay on $Port asked about $HostName " + $(if ($Certificate) { 'with' } else { 'without' }) + ' the certificate')
        }
        [pscustomobject]@{ Result = $answers[$turn]; Detail = 'as the test says' }
    }
    function Set-RelayBrowserPolicies {
        param([string]$Domain, [int]$Port, [string]$ClientCn)
        if ($world.PoliciesFail) { throw 'Requested registry access is not allowed.' }
        [void]$world.Did.Add("policies for $Domain on $Port, showing $ClientCn")
        @([pscustomobject]@{ Browser = 'Edge'; Set = $true; Note = '' },
          [pscustomobject]@{ Browser = 'Firefox'; Set = $true; Note = '' })
    }
    function Remove-RelayBrowserPolicies {
        param([switch]$ListOnly)
        if ($world.UndoFails) { throw 'Requested registry access is not allowed.' }
        [void]$world.Did.Add('policies removed')
        @()
    }

    # The driver may call the functions above, the ones lifted for real, and
    # these of PowerShell's own that change nothing. Anything else would run for
    # real on the machine the tests run on, so the file stops here instead.
    $answered = @('Say', 'Warn', 'Start-Sleep', 'Test-RelayDesktop', 'Get-RelayDesktopOwner', 'Test-Admin', 'Get-RelayLauncher',
                  'Get-RelayWindowsProxy', 'Test-RelayPortFree', 'Get-RelayPort', 'Invoke-WslScript', 'Get-RelayClientCertificate',
                  'New-RelayClientCertificate', 'Remove-RelayCertificate', 'Register-RelayKeepAlive', 'Unregister-RelayKeepAlive',
                  'Test-RelayRootTrusted', 'Add-RelayRootToStore', 'Get-RelayRoots', 'Test-BrowserRelay',
                  'Set-RelayBrowserPolicies', 'Remove-RelayBrowserPolicies')
    $harmless = @('Where-Object', 'ForEach-Object', 'ConvertFrom-Json')
    $driver = @($functions | Where-Object { $_.Name -eq 'Install-BrowserRelay' })[0]
    $called = @($driver.Body.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true) |
                ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique)
    $unknown = @($called | Where-Object { ($real + $answered + $harmless) -notcontains $_ })
    if ($unknown.Count -gt 0) {
        throw "Install-BrowserRelay calls $($unknown -join ', '), which this file neither runs for real nor answers for"
    }

    function New-TestCert {
        param([string]$Subject)
        $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            $Subject, $key, [Security.Cryptography.HashAlgorithmName]::SHA256)
        $made = $req.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(90))
        [Security.Cryptography.X509Certificates.X509Certificate2]::new($made.RawData)
    }
    # A certificate with the shape of the relay's top certificate for a domain.
    function New-TestRoot {
        param([string]$Domain = 'example.internal', [string]$Tag = '0a1b2c3d')
        $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            "CN=mcp-krb browser relay root $Tag, O=mcp-krb browser relay", $key,
            [Security.Cryptography.HashAlgorithmName]::SHA256)
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $true, 1, $true))
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign, $true))
        $oids = New-Object Security.Cryptography.OidCollection
        [void]$oids.Add((New-Object Security.Cryptography.Oid '1.3.6.1.5.5.7.3.1'))
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509Extension]::new(
            '2.5.29.30', [byte[]](Get-RelayNameLimitDer $Domain), $true))
        $made = $req.CreateSelfSigned([DateTimeOffset]::Now.AddMinutes(-5), [DateTimeOffset]::Now.AddDays(729))
        [Security.Cryptography.X509Certificates.X509Certificate2]::new($made.RawData)
    }
    # The line the kit's script prints once the relay's certificates are made.
    function New-Init {
        param($Root, $Client)
        [ordered]@{
            directory = '/home/somebody/.config/mcp-krb/browser-relay'; realm = 'example.internal'; made = @('root', 'ca')
            root = '/home/somebody/.config/mcp-krb/browser-relay/root.crt'
            root_pem = (ConvertTo-RelayPem $Root) + "`n"; root_sha1 = $Root.Thumbprint.ToLower()
            root_sha256 = Get-RelaySha256 $Root.RawData; replaced_root_sha1 = $null; days_left = 729
            client_sha256 = Get-RelaySha256 $Client.RawData
        } | ConvertTo-Json -Compress
    }

    # A workstation on which the step goes through: nothing of the relay's is
    # there yet, and every question gets the answer that lets it go on.
    function New-World {
        $client = New-TestCert 'CN=mcp-krb browser relay client 0a1b2c3d'
        $root = New-TestRoot
        @{
            Did = New-Object Collections.ArrayList; Said = New-Object Collections.ArrayList; Scripts = New-Object Collections.ArrayList
            Desktop = $true; DeskOwner = $null; Elevated = $true; Launcher = 'C:\Program Files\WSL\wslg.exe'; Proxy = $null
            WslDown = $false; Status = @('UNIT=absent')
            TakenPorts = @(); Ports = @(21001, 21002, 21003, 21004); DownPorts = @(); SetUpSays = $null
            KeepCert = $null; Certs = @(); NewCert = $client
            Root = $root; Init = (New-Init -Root $root -Client $client)
            Trusted = @(); AnswerNo = $false; StaleRoots = @(); RootsAsked = $null; KeepStale = $false
            WithCert = @('served'); WithCertAsked = 0; WithoutCert = @('refused'); WithoutCertAsked = 0
            PoliciesFail = $false; UndoFails = $false
        }
    }

    # What was done to the machine apart from asking WSL how the relay stands.
    function Get-Changes { @($world.Did | Where-Object { $_ -notlike '*asked for the status' }) }

    # After a failure: the browsers' policies, the relay's unit and the task are
    # taken away, as the last things done, and no browser was pointed at the
    # relay on the way.
    function Assert-TakenAway {
        $did = @($world.Did)
        ($did[-3..-1] -join ' | ') | Should -Be 'policies removed | WSL (Ubuntu) told to stop the relay | task removed'
        @($did | Where-Object { $_ -like 'policies for *' }).Count | Should -Be 0
    }
}

Describe 'what has to hold before the relay step changes anything' {
    BeforeEach {
        $world = New-World
    }

    It 'is not set up for a domain of one label, and asks WSL nothing' {
        $got = @(Install-BrowserRelay -Domain 'internal' -Distro 'Ubuntu')[-1]
        $got.State | Should -Be 'unavailable'
        $got.Why | Should -Match 'one label'
        $world.Did.Count | Should -Be 0
    }

    It 'is not set up for a WSL distribution whose name cannot go on a command line' {
        foreach ($name in '', 'Ubuntu 24.04', 'Ubuntu;id', '$(id)', "Ubuntu'") {
            $got = @(Install-BrowserRelay -Domain 'example.internal' -Distro $name)[-1]
            $got.State | Should -Be 'unavailable'
            $got.Why | Should -Match 'command line'
        }
        $world.Did.Count | Should -Be 0
    }

    It 'is not set up by a run that has no desktop' {
        $world.Desktop = $false
        $got = @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1]
        $got.State | Should -Be 'unavailable'
        $got.Why | Should -Match 'no desktop'
        $world.Did.Count | Should -Be 0
    }

    It 'is not set up when PowerShell runs as another account than the one at the desktop' {
        $world.DeskOwner = [pscustomobject]@{ Sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'; Name = 'PC\somebody' }
        $got = @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1]
        $got.State | Should -Be 'unavailable'
        $got.Why | Should -Match 'the desktop belongs to PC\\somebody'
        $world.Did.Count | Should -Be 0
    }

    It 'is not set up from PowerShell that is not elevated' {
        $world.Elevated = $false
        $got = @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1]
        $got.State | Should -Be 'unavailable'
        $got.Why | Should -Match 'opened as Administrator'
        $world.Did.Count | Should -Be 0
    }

    It 'is not set up where WSL has no wslg.exe' {
        $world.Launcher = $null
        $got = @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1]
        $got.State | Should -Be 'unavailable'
        $got.Why | Should -Match 'wsl --update'
        $world.Did.Count | Should -Be 0
    }

    It 'is not set up on a PC whose Windows uses a proxy' {
        $world.Proxy = 'the proxy proxy.example:8080'
        $got = @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1]
        $got.State | Should -Be 'unavailable'
        $got.Why | Should -Match 'through the proxy proxy\.example:8080'
        $world.Did.Count | Should -Be 0
    }

    It 'is not set up where the kit''s bridge is not installed in WSL' {
        $world.Status = @('RELAY-NOT-INSTALLED')
        $got = @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1]
        $got.State | Should -Be 'unavailable'
        $got.Why | Should -Match 'comes with the MCP bridge'
        @(Get-Changes).Count | Should -Be 0
    }

    It 'is not set up when WSL cannot be asked, and that is no error' {
        $world.WslDown = $true
        $got = @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1]
        $got.State | Should -Be 'unavailable'
        $got.Why | Should -Match 'could not be looked at'
        @(Get-Changes).Count | Should -Be 0
    }

    It 'asks WSL only how the relay stands, as the person and not as root' {
        $world.Status = @('RELAY-NOT-INSTALLED')
        $null = Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu'
        $world.Scripts.Count | Should -Be 1
        $world.Scripts[0] | Should -BeExactly "[ -x /opt/mcp-krb/install-browser-relay.sh ] || { echo RELAY-NOT-INSTALLED; exit 0; }`n/opt/mcp-krb/install-browser-relay.sh --status`n"
    }
}

Describe 'the relay step when all is well' {
    BeforeEach {
        $world = New-World
    }

    It 'works in one order, and points the browsers at the relay last' {
        $null = Install-BrowserRelay -Domain 'Example.Internal' -Distro 'Ubuntu'
        ($world.Did -join "`n") | Should -Be (@(
            'WSL (Ubuntu) asked for the status'
            'certificate made'
            'task registered for Ubuntu with C:\Program Files\WSL\wslg.exe'
            'WSL (Ubuntu) told to set the relay up on 21001 for example.internal'
            "root $($world.Root.Thumbprint) trusted"
            'relay on 21001 asked about relay-check.example.internal with the certificate'
            'relay on 21001 asked about relay-check.example.internal without the certificate'
            'policies for example.internal on 21001, showing mcp-krb browser relay client 0a1b2c3d'
        ) -join "`n")
    }

    It 'returns what the manifest records' {
        $got = @(Install-BrowserRelay -Domain 'Example.Internal' -Distro 'Ubuntu')[-1]
        $got.State | Should -Be 'on'
        $got.Account | Should -Be ([Security.Principal.WindowsIdentity]::GetCurrent().Name)
        $got.Domain | Should -BeExactly 'example.internal'
        $got.Port | Should -Be 21001
        $got.Task | Should -Be 'mcp-krb browser relay (somebody)'
        $got.Root | Should -Be $world.Root.Thumbprint
        $got.Client | Should -Be $world.NewCert.Thumbprint
        $got.ClientCn | Should -Be 'mcp-krb browser relay client 0a1b2c3d'
        (@($got.Browsers | ForEach-Object { $_.Browser }) -join ',') | Should -Be 'Edge,Firefox'
    }

    It 'hands WSL the public half of this account''s certificate, whole' {
        $null = Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu'
        $script = [string]@($world.Scripts | Where-Object { $_ -like '*--client-cert*' })[0]
        $script.Contains("`n" + (ConvertTo-RelayPem $world.NewCert) + "`nMCPKRB_CLIENT_CERTIFICATE`n") | Should -BeTrue
        $script | Should -Not -Match 'PRIVATE KEY'
    }

    It 'goes on when the desktop is this account''s own' {
        $world.DeskOwner = [pscustomobject]@{ Sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; Name = 'me' }
        @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1].State | Should -Be 'on'
    }

    It 'keeps a certificate that is still good, and removes the others of its own with their keys' {
        $older = New-TestCert 'CN=mcp-krb browser relay client 99999999'
        $world.KeepCert = $world.NewCert
        $world.Certs = @($older, $world.NewCert)
        $got = @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1]
        $got.Client | Should -Be $world.NewCert.Thumbprint
        $world.Did | Should -Not -Contain 'certificate made'
        $world.Did | Should -Contain "certificate $($older.Thumbprint) removed from Cert:\CurrentUser\My with its key"
        $world.Did | Should -Contain "certificate $($older.Thumbprint) removed from Cert:\CurrentUser\CA"
        @($world.Did | Where-Object { $_ -like "certificate $($world.NewCert.Thumbprint) removed*" }).Count | Should -Be 0
    }

    It 'makes a new certificate when none is good any more, and removes the old one' {
        $old = New-TestCert 'CN=mcp-krb browser relay client 99999999'
        $world.Certs = @($old)
        $got = @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1]
        $got.Client | Should -Be $world.NewCert.Thumbprint
        $world.Did | Should -Contain 'certificate made'
        $world.Did | Should -Contain "certificate $($old.Thumbprint) removed from Cert:\CurrentUser\My with its key"
    }

    It 'tells the person the thumbprint and the limits before Windows asks' {
        $null = Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu'
        $said = $world.Said -join "`n"
        $said | Should -Match 'Windows now asks'
        $said | Should -Match ('thumbprint \(sha1\) is ' + $world.Root.Thumbprint)
        $said | Should -Match 'names under example\.internal and for nothing else'
    }

    It 'announces no question when the certificate is trusted already' {
        $world.Trusted = @($world.Root.Thumbprint)
        @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1].State | Should -Be 'on'
        ($world.Said -join "`n") | Should -Not -Match 'Windows now asks'
        @($world.Did | Where-Object { $_ -like 'root * trusted' }).Count | Should -Be 0
    }

    It 'removes the relay''s earlier top certificate once the new one is trusted' {
        $earlier = New-TestRoot -Tag '99999999'
        $world.StaleRoots = @($earlier)
        @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1].State | Should -Be 'on'
        $did = @($world.Did)
        $trusted = [array]::IndexOf($did, "root $($world.Root.Thumbprint) trusted")
        $removed = [array]::IndexOf($did, "certificate $($earlier.Thumbprint) removed from Cert:\CurrentUser\Root")
        $trusted | Should -BeGreaterThan -1
        $removed | Should -BeGreaterThan $trusted
    }

    It 'looks for earlier top certificates of this domain alone, and not for the one in use' {
        # The name of such a certificate does not say its domain, so the driver
        # asks for those that carry this domain's name limit.
        @(Install-BrowserRelay -Domain 'Example.Internal' -Distro 'Ubuntu')[-1].State | Should -Be 'on'
        [BitConverter]::ToString($world.RootsAsked.NameLimit) | Should -Be ([BitConverter]::ToString((Get-RelayNameLimitDer 'example.internal')))
        $world.RootsAsked.Except | Should -Be $world.Root.Thumbprint
    }

    It 'goes on when Windows keeps an earlier top certificate, and says so' {
        $world.StaleRoots = @(New-TestRoot -Tag '99999999')
        $world.KeepStale = $true
        @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1].State | Should -Be 'on'
        ($world.Said -join "`n") | Should -Match 'WARN .*still among this account''s trusted roots'
    }

    It 'keeps the port of a relay that is running, without asking Windows for it' {
        $world.Status = @('PORT=24680', 'UNIT=active')
        $world.TakenPorts = @(24680)
        @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1].Port | Should -Be 24680
    }

    It 'keeps the port on record of a relay that is not running, while Windows can have it' {
        $world.Status = @('PORT=24680', 'UNIT=inactive')
        @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1].Port | Should -Be 24680
    }

    It 'takes another port when the one on record is taken on Windows' {
        $world.Status = @('PORT=24680', 'UNIT=inactive')
        $world.TakenPorts = @(24680)
        @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1].Port | Should -Be 21001
    }

    It 'takes another port when WSL cannot have the first' {
        $world.DownPorts = @(21001)
        @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1].Port | Should -Be 21002
        @($world.Did | Where-Object { $_ -like '*told to set the relay up*' }).Count | Should -Be 2
        $world.Did | Should -Contain 'policies for example.internal on 21002, showing mcp-krb browser relay client 0a1b2c3d'
    }

    It 'asks again while Windows does not have the port yet, or does not trust the certificate yet' {
        $world.WithCert = @('silent', 'silent', 'untrusted', 'served')
        @(Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu')[-1].State | Should -Be 'on'
        $world.WithCertAsked | Should -Be 4
        $world.WithoutCertAsked | Should -Be 1
    }
}

Describe 'the relay step when something fails after the first change' {
    BeforeEach {
        $world = New-World
    }

    It 'gives up after three ports that WSL cannot have' {
        $world.DownPorts = @(21001, 21002, 21003, 21004)
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*did not stay up inside WSL on any of the ports tried (21001, 21002, 21003)*'
        @($world.Did | Where-Object { $_ -like '*told to set the relay up*' }).Count | Should -Be 3
        Assert-TakenAway
    }

    It 'tries no other port when the script failed for another reason, and passes on what it said' {
        $world.SetUpSays = @('install-browser-relay.sh: python3 has no ssl module', 'RELAY-EXIT=3', 'RELAY-RAN')
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*could not be set up inside WSL. install-browser-relay.sh: python3 has no ssl module*'
        @($world.Did | Where-Object { $_ -like '*told to set the relay up*' }).Count | Should -Be 1
        Assert-TakenAway
    }

    It 'stops when the script says the relay runs and tells nothing about its certificates' {
        $world.SetUpSays = @('UNIT=active', 'RELAY-RAN')
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*could not be set up inside WSL*'
        Assert-TakenAway
    }

    It 'stops when the relay inside WSL holds another certificate than this account''s' {
        $world.Init = New-Init -Root $world.Root -Client (New-TestCert 'CN=mcp-krb browser relay client 99999999')
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*holds another certificate*'
        @($world.Did | Where-Object { $_ -like 'root * trusted' }).Count | Should -Be 0
        Assert-TakenAway
    }

    It 'never puts a top certificate before Windows that is not the relay''s for this domain' {
        $world.Init = New-Init -Root (New-TestRoot -Domain 'other.internal') -Client $world.NewCert
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*not one to trust*Nothing was added*'
        @($world.Did | Where-Object { $_ -like 'root * trusted' }).Count | Should -Be 0
        ($world.Said -join "`n") | Should -Not -Match 'Windows now asks'
        Assert-TakenAway
    }

    It 'never puts something before Windows that is not one certificate' {
        $init = $world.Init | ConvertFrom-Json
        $init.root_pem = $init.root_pem + $init.root_pem
        $world.Init = $init | ConvertTo-Json -Compress
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*not one certificate*'
        @($world.Did | Where-Object { $_ -like 'root * trusted' }).Count | Should -Be 0
        Assert-TakenAway
    }

    It 'stops when Windows is answered No' {
        $world.AnswerNo = $true
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*did not add its certificate*'
        @($world.Did | Where-Object { $_ -like 'relay on * asked*' }).Count | Should -Be 0
        Assert-TakenAway
    }

    It 'stops when the relay never answers from Windows, after asking eight times' {
        $world.WithCert = @('silent')
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*localhostForwarding*'
        $world.WithCertAsked | Should -Be 8
        Assert-TakenAway
    }

    It 'stops when Windows never accepts the relay''s certificate' {
        $world.WithCert = @('untrusted')
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*secure connection to it failed*'
        $world.WithCertAsked | Should -Be 8
        Assert-TakenAway
    }

    It 'stops when the relay does not know this account''s certificate' {
        $world.WithCert = @('refused')
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*did not recognise this account*'
        $world.WithCertAsked | Should -Be 1
        Assert-TakenAway
    }

    It 'stops when something other than the relay answers on the port' {
        $world.WithCert = @('foreign')
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*something other than the relay answers on port 21001*'
        Assert-TakenAway
    }

    It 'never points a browser at a relay that serves a caller without the certificate' {
        $world.WithoutCert = @('served')
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*did not refuse a caller that showed no certificate*'
        Assert-TakenAway
    }

    It 'never points a browser at a relay whose answer to a caller without the certificate is unclear' {
        foreach ($answer in 'silent', 'untrusted', 'foreign') {
            $world = New-World
            $world.WithoutCert = @($answer)
            { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*did not refuse a caller that showed no certificate*'
            Assert-TakenAway
        }
    }

    It 'takes away what was written when the browsers'' policies fail part-way' {
        $world.PoliciesFail = $true
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*registry access is not allowed*'
        Assert-TakenAway
    }

    It 'still stops the relay and removes the task when the policies cannot be taken away' {
        $world.WithCert = @('refused')
        $world.UndoFails = $true
        { Install-BrowserRelay -Domain 'example.internal' -Distro 'Ubuntu' } | Should -Throw '*did not recognise this account*'
        (@($world.Did)[-2..-1] -join ' | ') | Should -Be 'WSL (Ubuntu) told to stop the relay | task removed'
    }
}

Describe 'what the run says about browsers at its end' {
    BeforeAll {
        # The last statement of setup.ps1, lifted like the functions: the
        # paragraph that goes by how the relay step ended. It is the last thing
        # on the screen, and the step's own warning is well above it by then.
        $closing = @($ast.FindAll({
            param($n)
            $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$relayOn'
        }, $false))
        if ($closing.Count -ne 1) { throw 'setup.ps1 does not end with one paragraph about browsers' }
        # The paragraph as one text, for a run whose relay step ended this way.
        function Get-Closing {
            param([bool]$On = $false, [bool]$Failed = $false, [bool]$Firefox = $false)
            $world.Said.Clear()
            $relayOn = $On; $relayFailed = $Failed; $ffInWsl = $Firefox; $Domain = 'example.internal'
            . ([scriptblock]::Create($closing[0].Extent.Text))
            $world.Said -join ' '
        }
    }
    BeforeEach {
        $world = New-World
    }

    It 'says that the relay was not set up when its step failed, and where the reason is' {
        Get-Closing -Failed $true | Should -Be ('Browsers: the browser relay was NOT set up in this run. The reason is in the [warn ] lines above. ' +
            'Until a run sets it up, no Windows browser signs in to Kerberos pages.')
    }

    It 'says so too where Firefox is installed inside WSL, and that this one still signs in' {
        $said = Get-Closing -Failed $true -Firefox $true
        $said | Should -Match '^Browsers: the browser relay was NOT set up in this run\.'
        $said | Should -Match 'no Windows browser signs in to Kerberos pages\. "Firefox \(WSL\)" in the Start menu signs in to Kerberos pages\.$'
    }

    It 'speaks of no failure when the relay is on, and when it was skipped or could not be had' {
        $on = Get-Closing -On $true
        $on | Should -Match '^Browsers: close and open each browser once\.'
        $on | Should -Match 'https pages under example\.internal'
        $on | Should -Not -Match 'NOT set up'
        Get-Closing -Firefox $true | Should -Match '^Browsers: "Firefox \(WSL\)" in the Start menu signs in to Kerberos pages\. A Windows browser holds no ticket and cannot\.$'
        Get-Closing | Should -Match '^Browsers: none on this PC signs in to Kerberos-only pages'
    }

    It 'is told of a failure where the step''s own warning is printed, and nowhere else' {
        $told = @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.TryStatementAst] }, $false) |
                  Where-Object { $_.CatchClauses.Count -eq 1 -and $_.CatchClauses[0].Body.Extent.Text -match 'Warn "browser relay: NOT set up: ' })
        $told.Count | Should -Be 1
        $told[0].CatchClauses[0].Body.Extent.Text | Should -Match '\$relayFailed = \$true'
        [regex]::Matches((Get-Content -Raw $setup), '\$relayFailed = \$true').Count | Should -Be 1
    }
}
