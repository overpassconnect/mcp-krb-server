# Pester 5 tests for client/uninstall.ps1.
#
# The script runs in a child powershell against a synthetic user-profile tree
# (its test-hook parameters), so `exit` in its error paths cannot take the test
# runner down with it, and nothing on the machine running the tests is touched.
# The wsl.exe stub records its arguments, which is how the -d assertion and the
# never---unregister assertion are made against what would really be executed.
#
# The browser relay's pieces are kept per Windows account and found by their
# names, so for them the script is pointed at throwaway places through its
# hooks: a registry key of the test's own in place of the policy keys, and
# certificate stores of the test's own. The one piece with no throwaway place is
# the scheduled task. No test registers one: the last Describe runs the script's
# own function for the relay in this process and answers for the task itself.

BeforeAll {
    $script:Script = Join-Path $PSScriptRoot '..\..\client\uninstall.ps1'

    function New-Tree {
        param([string]$Root)
        New-Item -ItemType Directory -Force (Join-Path $Root 'bin') | Out-Null
        $code = Join-Path $Root 'AppData\Roaming\Code\User'
        New-Item -ItemType Directory -Force $code | Out-Null
        Set-Content -Path (Join-Path $Root 'bin\ssh-dispatch.bat') -Value '@echo off'
        @(
            'function wslssh { ssh my-own-thing @args }'
            'function wslssh { wsl.exe -e ssh @args }   # Kerberos ssh via WSL (setup.ps1)'
            'function mcp-fetch { my own version }'
            'function mcp-fetch { wsl.exe -e mcp-fetch @args }   # Kerberos fetch via WSL (setup.ps1)'
        ) | Set-Content -Path (Join-Path $Root 'profile.ps1')
        @(
            '{'
            '    // the user''s own comment'
            '    "editor.fontSize": 14,'
            '    "remote.SSH.path": "C:\\Users\\x\\bin\\ssh-dispatch.bat",'
            '    "remote.SSH.useLocalServer": false,'
            '    "remote.SSH.enableDynamicForwarding": false'
            '}'
        ) | Set-Content -Path (Join-Path $code 'settings.json')
        Set-Content -Path (Join-Path $Root '.claude.json') -Value (
            '{"mcpServers":{"internal-tools":{"type":"stdio"},"other-server":{"type":"stdio"}},"unrelated":1}')
        # A wsl.exe stand-in that records exactly what would have run.
        Set-Content -Path (Join-Path $Root 'wsl-stub.cmd') -Encoding ascii -Value @(
            '@echo off'
            'echo %* >> "%~dp0wsl-args.log"'
        )
        $manifest = @{
            manifest_version         = 1
            written_by               = 'setup.ps1'
            created                  = @((Join-Path $Root 'bin\ssh-dispatch.bat'))
            created_dirs             = @((Join-Path $Root 'bin'))
            packages_installed       = @()
            packages_already_present = @()
            replaced                 = @{}
            prior_values             = @{
                (Join-Path $code 'settings.json') = @{
                    'remote.SSH.path'                    = $null
                    'remote.SSH.useLocalServer'          = 'true'
                    'remote.SSH.enableDynamicForwarding' = $null
                }
            }
            claude_registration      = 'internal-tools'
            wsl_distro               = 'Ubuntu-Test'
        }
        Set-Content -Path (Join-Path $Root 'bin\mcp-krb-manifest.json') `
            -Value ($manifest | ConvertTo-Json -Depth 6)
        $code
    }

    function Invoke-Uninstall {
        param([string]$Root, [string[]]$Extra = @())
        $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:Script,
                    '-UserProfile', $Root,
                    '-ManifestPath', (Join-Path $Root 'bin\mcp-krb-manifest.json'),
                    '-ProfilePath', (Join-Path $Root 'profile.ps1'),
                    '-WslCommand', (Join-Path $Root 'wsl-stub.cmd')) + $Extra
        $out = & powershell @psArgs 2>&1 | Out-String
        [pscustomobject]@{ Out = $out; Code = $LASTEXITCODE }
    }

    # A throwaway certificate store under CurrentUser, so the CA step runs
    # against a real Cert: drive without touching any store that decides trust.
    function New-TestStore {
        $name = 'McpKrbTest' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $s = New-Object Security.Cryptography.X509Certificates.X509Store($name, 'CurrentUser')
        $s.Open('ReadWrite')
        $s.Close()
        "Cert:\CurrentUser\$name"
    }

    # The Cert: drive refuses to delete a store under CurrentUser, and such a
    # store is a key under HKCU, so the key is what goes.
    function Remove-TestStore([string]$Store) {
        Remove-Item -Path ('HKCU:\Software\Microsoft\SystemCertificates\' + (Split-Path $Store -Leaf)) -Recurse -ErrorAction SilentlyContinue
    }

    # A self-signed certificate in that store, its public half only, as a CA
    # certificate arrives.
    function Add-TestCert {
        param([string]$Store, [string]$Subject)
        $rsa = [Security.Cryptography.RSA]::Create(2048)
        $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new("CN=$Subject", $rsa,
            [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $made = $req.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(1))
        $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($made.RawData)
        $s = New-Object Security.Cryptography.X509Certificates.X509Store((Split-Path $Store -Leaf), 'CurrentUser')
        $s.Open('ReadWrite')
        $s.Add($cert)
        $s.Close()
        $cert
    }

    # setup.ps1's own function for the browsers' policies, so that what
    # uninstall.ps1 is given to take out is what setup.ps1 writes.
    $setupAst = [Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot '..\..\client\setup.ps1'), [ref]$null, [ref]$null)
    $fromSetup = @('Get-RelayNames', 'Read-RelayKey', 'Test-RelayDomain', 'Get-RelayPacUrl', 'Get-RelayPacPrefix',
                   'Get-RelayPolicyState', 'Set-RelayBrowserPolicies')
    foreach ($fn in @($setupAst.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false))) {
        if ($fromSetup -contains $fn.Name) { . ([scriptblock]::Create($fn.Extent.Text)) }
    }

    # What the relay step leaves for one Windows account, made in throwaway
    # places, with something beside each piece that is not the kit's and has to
    # stay. The manifest in $Root gets the relay's record.
    function New-RelayFixture {
        param([string]$Root)
        $base = 'HKCU:\Software\McpKrbRelayTest-' + [guid]::NewGuid().ToString('N')
        $policies = Join-Path $base 'User'
        $machine = Join-Path $base 'Machine'
        New-Item -Path $machine -Force | Out-Null
        New-Item -Path (Join-Path $policies 'Vivaldi') -Force | Out-Null
        New-ItemProperty -LiteralPath (Join-Path $policies 'Vivaldi') -Name 'ProxyMode' -PropertyType String -Value 'direct' | Out-Null
        New-Item -Path (Join-Path $policies 'Google\Chrome') -Force | Out-Null
        New-ItemProperty -LiteralPath (Join-Path $policies 'Google\Chrome') -Name 'HomepageLocation' -PropertyType String -Value 'https://start.example/' | Out-Null
        $null = Set-RelayBrowserPolicies -Domain 'example.internal' -Port 23456 `
            -ClientCn 'mcp-krb browser relay client 0a1b2c3d' -PolicyRoot $policies -MachineRoot $machine
        $roots = New-TestStore
        $clients = New-TestStore
        $copies = New-TestStore
        $fx = [pscustomobject]@{
            Base      = $base
            Policies  = $policies
            Roots     = $roots
            Clients   = $clients
            Copies    = $copies
            Task      = 'mcp-krb browser relay test ' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            Root      = Add-TestCert -Store $roots -Subject 'mcp-krb browser relay root 0a1b2c3d (example.internal)'
            OtherRoot = Add-TestCert -Store $roots -Subject 'mcp-krb browser relay root 11112222 (other.internal)'
            RealmCa   = Add-TestCert -Store $roots -Subject 'Some Realm CA'
            Client    = Add-TestCert -Store $clients -Subject 'mcp-krb browser relay client 0a1b2c3d'
            LookAlike = Add-TestCert -Store $clients -Subject 'mcp-krb browser relay client 0a1b2c3d, O=somebody else'
            Hooks     = @()
        }
        # Windows may file a copy of such a certificate among the intermediate
        # authorities, so one is there to be found.
        $s = New-Object Security.Cryptography.X509Certificates.X509Store((Split-Path $copies -Leaf), 'CurrentUser')
        $s.Open('ReadWrite')
        $s.Add($fx.Client)
        $s.Close()
        $fx.Hooks = @('-PolicyRoot', $policies, '-RelayRootStore', $roots, '-RelayClientStore', $clients,
                      '-RelayCopyStore', $copies, '-RelayTaskName', $fx.Task)
        $manifestPath = Join-Path $Root 'bin\mcp-krb-manifest.json'
        $m = Get-Content -Raw $manifestPath | ConvertFrom-Json
        $m | Add-Member -NotePropertyName browser_relay -NotePropertyValue ([pscustomobject]@{
            domain = 'example.internal'; port = 23456; wsl_distro = 'Ubuntu-Relay'; task = $fx.Task
            root_thumbprint = $fx.Root.Thumbprint; client_thumbprint = $fx.Client.Thumbprint; browsers = @('Edge', 'Chrome')
        })
        Set-Content -Path $manifestPath -Value ($m | ConvertTo-Json -Depth 6)
        $fx
    }
    function Remove-RelayFixture($Fixture) {
        if (-not $Fixture) { return }
        Remove-Item -LiteralPath $Fixture.Base -Recurse -Force -ErrorAction SilentlyContinue
        foreach ($store in $Fixture.Roots, $Fixture.Clients, $Fixture.Copies) { Remove-TestStore $store }
    }
    # The values of one registry key, by name, or none when the key is gone.
    function Get-KeyValues([string]$Key) {
        $values = @{}
        if (Test-Path -LiteralPath $Key) {
            $item = Get-Item -LiteralPath $Key
            foreach ($name in $item.GetValueNames()) { $values[$name] = $item.GetValue($name) }
            $item.Close()
        }
        $values
    }

    # uninstall.ps1's own functions for the relay, for the last Describe. The
    # two that reach for the scheduled task are answered for here instead, and
    # so are Say and Warn, which note what was said. Everything else in that
    # Describe is the script's own code, run against the throwaway places.
    $uninstallAst = [Management.Automation.Language.Parser]::ParseFile($script:Script, [ref]$null, [ref]$null)
    $fromUninstall = @('Remove-RelayEmptyKey', 'Remove-RelayBrowserPolicies', 'Get-RelayClientCertificate',
                       'Remove-RelayCertificate', 'Get-RelayRoots', 'Remove-BrowserRelay')
    foreach ($fn in @($uninstallAst.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] }, $false))) {
        if ($fromUninstall -contains $fn.Name) { . ([scriptblock]::Create($fn.Extent.Text)) }
    }
    function Say($m) { [void]$said.Add([string]$m) }
    function Warn($m) { [void]$said.Add('WARN ' + [string]$m) }
    function Get-RelayKeepAlive { param([string]$Name) if ($Name -eq $RelayTaskName) { $registeredTask } }
    function Unregister-RelayKeepAlive {
        param([string]$Name)
        [void]$said.Add("UNREGISTERED $Name")
        $true
    }
}

Describe 'uninstall.ps1' {
    BeforeEach {
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N').Substring(0, 8))
        $codeDir = New-Tree -Root $root
        $settings = Join-Path $codeDir 'settings.json'
    }

    It 'defaults to a dry run that touches nothing' {
        $r = Invoke-Uninstall -Root $root
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'DRY RUN'
        (Join-Path $root 'bin\ssh-dispatch.bat') | Should -Exist
        (Get-Content -Raw $settings) | Should -Match 'remote\.SSH\.path'
        (Get-Content -Raw (Join-Path $root '.claude.json')) | Should -Match 'internal-tools'
    }

    It 'a null prior value removes the key; a string prior restores it verbatim' {
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes')
        $r.Code | Should -Be 0
        $after = Get-Content -Raw $settings
        $after | Should -Not -Match 'remote\.SSH\.path'
        $after | Should -Not -Match 'enableDynamicForwarding'
        $after | Should -Match '"remote\.SSH\.useLocalServer": true'
        # the user's own content and comments survive the restore
        $after | Should -Match 'the user''s own comment'
        $after | Should -Match '"editor\.fontSize": 14'
    }

    It 'removes what the manifest says the installer created, then the manifest' {
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes')
        $r.Code | Should -Be 0
        (Join-Path $root 'bin\ssh-dispatch.bat') | Should -Not -Exist
        (Join-Path $root 'bin\mcp-krb-manifest.json') | Should -Not -Exist
        (Join-Path $root 'bin') | Should -Not -Exist   # created_dirs, now empty
    }

    It 'a user-authored wslssh without the marker comment survives' {
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes')
        $r.Code | Should -Be 0
        $profile = Get-Content -Raw (Join-Path $root 'profile.ps1')
        $profile | Should -Match 'my-own-thing'
        $profile | Should -Not -Match 'Kerberos ssh via WSL'
    }

    It 'every function setup.ps1 writes has a marker uninstall knows' {
        # Each `function` line setup.ps1 appends to the profile carries a
        # marker comment, and uninstall.ps1 matches on those markers. A
        # function added to one without the other is invisible to uninstall,
        # which is how a shim outlives the kit that installed it.
        $setup = Get-Content -Raw (Join-Path $PSScriptRoot '..\..\client\setup.ps1')
        $written = [regex]::Matches($setup, '\$kept \+= "function [^"]*# ([^"(]*\(setup\.ps1\))"')
        $written.Count | Should -BeGreaterThan 1
        $known = Get-Content -Raw $script:Script
        foreach ($m in $written) {
            $known | Should -Match ([regex]::Escape("# " + $m.Groups[1].Value))
        }
    }

    It 'the mcp-fetch line goes, and a user-authored one stays' {
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes')
        $r.Code | Should -Be 0
        $profile = Get-Content -Raw (Join-Path $root 'profile.ps1')
        $profile | Should -Match 'my own version'
        $profile | Should -Not -Match 'Kerberos fetch via WSL'
    }

    It 'removes only the recorded entry from .claude.json' {
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes')
        $r.Code | Should -Be 0
        $cfg = Get-Content -Raw (Join-Path $root '.claude.json') | ConvertFrom-Json
        $cfg.mcpServers.PSObject.Properties.Name | Should -Not -Contain 'internal-tools'
        $cfg.mcpServers.PSObject.Properties.Name | Should -Contain 'other-server'
        $cfg.unrelated | Should -Be 1
    }

    It 'the WSL call carries -d with the distro from the manifest' {
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes')
        $r.Code | Should -Be 0
        $log = Get-Content -Raw (Join-Path $root 'wsl-args.log')
        $log | Should -Match '-d Ubuntu-Test'
        $log | Should -Match '-u root'
        $log | Should -Not -Match '--unregister'
    }

    It 'refuses to run without a manifest and removes nothing' {
        Remove-Item (Join-Path $root 'bin\mcp-krb-manifest.json')
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes')
        $r.Code | Should -Be 1
        (Join-Path $root 'bin\ssh-dispatch.bat') | Should -Exist
        (Get-Content -Raw $settings) | Should -Match 'remote\.SSH\.path'
    }

    It 'refuses a manifest that does not parse' {
        Set-Content -Path (Join-Path $root 'bin\mcp-krb-manifest.json') -Value '{broken'
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes')
        $r.Code | Should -Be 1
        (Join-Path $root 'bin\ssh-dispatch.bat') | Should -Exist
    }

    It 'reports .bak files instead of deleting them' {
        Set-Content -Path ($settings + '.bak') -Value 'old backup, maybe not ours'
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes')
        $r.Code | Should -Be 0
        ($settings + '.bak') | Should -Exist
        $r.Out | Should -Match 'left in place'
    }

    It 'no code path calls wsl --unregister' {
        # Static guard, same idea as the ipa-client-install test on the sh
        # side: every mention must be prose (comment or printed line).
        foreach ($line in (Get-Content $script:Script | Where-Object { $_ -match '--unregister' })) {
            $t = $line.Trim()
            ($t.StartsWith('#') -or $t.StartsWith('Say') -or $t.StartsWith('Warn')) |
                Should -BeTrue -Because "line looks executable: $line"
        }
    }

    It 'setup.ps1 records the CA it adds under the key uninstall.ps1 reads' {
        # The same parity as the profile markers: a CA setup.ps1 trusted under a
        # key uninstall.ps1 never reads would stay trusted after uninstall.
        $setup = Get-Content -Raw (Join-Path $PSScriptRoot '..\..\client\setup.ps1')
        $setup | Should -Match ([regex]::Escape("-Store 'Cert:\LocalMachine\Root'"))
        $setup | Should -Match ([regex]::Escape('$Manifest.trusted_cert_thumbprints += '))
        $known = Get-Content -Raw $script:Script
        $known | Should -Match ([regex]::Escape("`$CertStore = 'Cert:\LocalMachine\Root'"))
        $known | Should -Match ([regex]::Escape("-contains 'trusted_cert_thumbprints'"))
    }
}

Describe 'uninstall.ps1 and the realm CA in Windows'' trust store' {
    BeforeEach {
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N').Substring(0, 8))
        $null = New-Tree -Root $root
        $store = New-TestStore
        $ours = Add-TestCert -Store $store -Subject 'Kit Test Realm CA'
        $theirs = Add-TestCert -Store $store -Subject 'Already Trusted CA'
        $manifestPath = Join-Path $root 'bin\mcp-krb-manifest.json'
        $m = Get-Content -Raw $manifestPath | ConvertFrom-Json
        $m | Add-Member -NotePropertyName trusted_cert_thumbprints -NotePropertyValue @($ours.Thumbprint, 'not-a-thumbprint')
        Set-Content -Path $manifestPath -Value ($m | ConvertTo-Json -Depth 6)
    }
    AfterEach {
        Remove-TestStore $store
    }

    It 'takes out the CA the manifest records, and only that one' {
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes', '-CertStore', $store)
        $r.Code | Should -Be 0
        (Join-Path $store $ours.Thumbprint) | Should -Not -Exist
        (Join-Path $store $theirs.Thumbprint) | Should -Exist
        $r.Out | Should -Match 'not a certificate thumbprint'
    }

    It 'a dry run names the CA and leaves it trusted' {
        $r = Invoke-Uninstall -Root $root -Extra @('-CertStore', $store)
        $r.Code | Should -Be 0
        $r.Out | Should -Match $ours.Thumbprint
        (Join-Path $store $ours.Thumbprint) | Should -Exist
    }
}

Describe 'uninstall.ps1 and the browser relay' {
    BeforeEach {
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N').Substring(0, 8))
        $codeDir = New-Tree -Root $root
        $fx = New-RelayFixture -Root $root
        $manifestPath = Join-Path $root 'bin\mcp-krb-manifest.json'
        $wslLog = Join-Path $root 'wsl-args.log'
    }
    AfterEach {
        Remove-RelayFixture $fx
    }

    It '-BrowserRelayOnly without -Yes names the relay''s pieces and changes nothing' {
        $r = Invoke-Uninstall -Root $root -Extra (@('-BrowserRelayOnly') + $fx.Hooks)
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'DRY RUN'
        $r.Out | Should -Match 'policies of Edge, Chrome, Brave, Chromium, Firefox'
        $r.Out | Should -Match $fx.Root.Thumbprint
        $r.Out | Should -Match $fx.OtherRoot.Thumbprint
        $r.Out | Should -Match $fx.Client.Thumbprint
        $r.Out | Should -Match 'WSL \(Ubuntu-Relay\)'
        (Get-KeyValues (Join-Path $fx.Policies 'Microsoft\Edge')).ContainsKey('ProxySettings') | Should -BeTrue
        (Join-Path $fx.Roots $fx.Root.Thumbprint) | Should -Exist
        (Join-Path $fx.Clients $fx.Client.Thumbprint) | Should -Exist
        $wslLog | Should -Not -Exist
        (Get-Content -Raw $manifestPath) | Should -Match 'browser_relay'
    }

    It '-BrowserRelayOnly -Yes takes the kit''s values out of the browsers'' policies, and only those' {
        $r = Invoke-Uninstall -Root $root -Extra (@('-BrowserRelayOnly', '-Yes') + $fx.Hooks)
        $r.Code | Should -Be 0
        foreach ($gone in 'Microsoft', 'BraveSoftware', 'Chromium', 'Mozilla') { (Join-Path $fx.Policies $gone) | Should -Not -Exist }
        $chrome = Get-KeyValues (Join-Path $fx.Policies 'Google\Chrome')
        (@($chrome.Keys) -join ',') | Should -Be 'HomepageLocation'
        (Join-Path $fx.Policies 'Google\Chrome\AutoSelectCertificateForUrls') | Should -Not -Exist
        (Get-KeyValues (Join-Path $fx.Policies 'Vivaldi'))['ProxyMode'] | Should -Be 'direct'
        $fx.Policies | Should -Exist
    }

    It '-BrowserRelayOnly -Yes takes out the relay''s certificates for every domain, and no other certificate' {
        $r = Invoke-Uninstall -Root $root -Extra (@('-BrowserRelayOnly', '-Yes') + $fx.Hooks)
        $r.Code | Should -Be 0
        (Join-Path $fx.Roots $fx.Root.Thumbprint) | Should -Not -Exist
        (Join-Path $fx.Roots $fx.OtherRoot.Thumbprint) | Should -Not -Exist
        (Join-Path $fx.Roots $fx.RealmCa.Thumbprint) | Should -Exist
        (Join-Path $fx.Clients $fx.Client.Thumbprint) | Should -Not -Exist
        (Join-Path $fx.Copies $fx.Client.Thumbprint) | Should -Not -Exist
        (Join-Path $fx.Clients $fx.LookAlike.Thumbprint) | Should -Exist
    }

    It '-BrowserRelayOnly -Yes runs the relay''s own script in its distro, as the person and once' {
        $r = Invoke-Uninstall -Root $root -Extra (@('-BrowserRelayOnly', '-Yes') + $fx.Hooks)
        $r.Code | Should -Be 0
        $calls = @(Get-Content $wslLog)
        $calls.Count | Should -Be 1
        $calls[0] | Should -Match '^-d Ubuntu-Relay -e sh -c '
        $calls[0] | Should -Match '/opt/mcp-krb/install-browser-relay\.sh --uninstall'
        $calls[0] | Should -Not -Match '-u root'
    }

    It '-BrowserRelayOnly -Yes leaves the rest of the kit, and takes only the relay''s record out of the manifest' {
        $r = Invoke-Uninstall -Root $root -Extra (@('-BrowserRelayOnly', '-Yes') + $fx.Hooks)
        $r.Code | Should -Be 0
        (Join-Path $root 'bin\ssh-dispatch.bat') | Should -Exist
        (Get-Content -Raw (Join-Path $codeDir 'settings.json')) | Should -Match 'remote\.SSH\.path'
        (Get-Content -Raw (Join-Path $root 'profile.ps1')) | Should -Match 'Kerberos ssh via WSL'
        (Get-Content -Raw (Join-Path $root '.claude.json')) | Should -Match 'internal-tools'
        $m = Get-Content -Raw $manifestPath | ConvertFrom-Json
        $m.PSObject.Properties.Name | Should -Not -Contain 'browser_relay'
        $m.manifest_version | Should -Be 1
        $m.wsl_distro | Should -Be 'Ubuntu-Test'
        $m.claude_registration | Should -Be 'internal-tools'
        @($m.created).Count | Should -Be 1
    }

    It '-BrowserRelayOnly -Yes can be run again, and then finds nothing' {
        $null = Invoke-Uninstall -Root $root -Extra (@('-BrowserRelayOnly', '-Yes') + $fx.Hooks)
        $r = Invoke-Uninstall -Root $root -Extra (@('-BrowserRelayOnly', '-Yes') + $fx.Hooks)
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'none of its pieces is on Windows'
    }

    It '-BrowserRelayOnly needs no manifest, and then leaves WSL alone and says so' {
        Remove-Item $manifestPath
        $r = Invoke-Uninstall -Root $root -Extra (@('-BrowserRelayOnly', '-Yes') + $fx.Hooks)
        $r.Code | Should -Be 0
        (Join-Path $fx.Policies 'Microsoft') | Should -Not -Exist
        (Join-Path $fx.Roots $fx.Root.Thumbprint) | Should -Not -Exist
        (Join-Path $fx.Clients $fx.Client.Thumbprint) | Should -Not -Exist
        $r.Out | Should -Match 'no WSL distro is on record'
        $wslLog | Should -Not -Exist
        $manifestPath | Should -Not -Exist
    }

    It '-BrowserRelayOnly leaves a manifest it cannot read as it is' {
        Set-Content -Path $manifestPath -Value '{broken'
        $r = Invoke-Uninstall -Root $root -Extra (@('-BrowserRelayOnly', '-Yes') + $fx.Hooks)
        $r.Code | Should -Be 0
        (Get-Content -Raw $manifestPath).Trim() | Should -Be '{broken'
        (Join-Path $fx.Policies 'Microsoft') | Should -Not -Exist
    }

    It 'the whole uninstall takes the relay away too, and runs its script before the WSL side goes' {
        $r = Invoke-Uninstall -Root $root -Extra (@('-Yes') + $fx.Hooks)
        $r.Code | Should -Be 0
        (Join-Path $fx.Policies 'Microsoft') | Should -Not -Exist
        (Join-Path $fx.Roots $fx.Root.Thumbprint) | Should -Not -Exist
        (Join-Path $fx.Clients $fx.Client.Thumbprint) | Should -Not -Exist
        (Join-Path $fx.Roots $fx.RealmCa.Thumbprint) | Should -Exist
        $calls = @(Get-Content $wslLog)
        $relay = @($calls | Where-Object { $_ -match 'install-browser-relay\.sh --uninstall' })
        $relay.Count | Should -Be 1
        $relay[0] | Should -Match '^-d Ubuntu-Relay '
        $asRoot = @($calls | Where-Object { $_ -match '-u root' })
        $asRoot.Count | Should -BeGreaterThan 0
        [array]::IndexOf($calls, $relay[0]) | Should -BeLessThan ([array]::IndexOf($calls, $asRoot[0]))
        $manifestPath | Should -Not -Exist
    }

    It 'the whole uninstall as a dry run names the relay''s pieces and leaves them' {
        $r = Invoke-Uninstall -Root $root -Extra $fx.Hooks
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'browser relay: remove its proxy rule'
        (Join-Path $fx.Roots $fx.Root.Thumbprint) | Should -Exist
        (Get-KeyValues (Join-Path $fx.Policies 'Microsoft\Edge')).ContainsKey('ProxySettings') | Should -BeTrue
    }

    It 'a run for another profile than the account''s own does not look for the relay' {
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes')
        $r.Code | Should -Be 0
        $r.Out | Should -Match 'browser relay: not looked for'
        (Get-KeyValues (Join-Path $fx.Policies 'Microsoft\Edge')).ContainsKey('ProxySettings') | Should -BeTrue
        (Join-Path $fx.Roots $fx.Root.Thumbprint) | Should -Exist
        @(Get-Content $wslLog | Where-Object { $_ -match 'install-browser-relay' }).Count | Should -Be 0
    }

    It '-BrowserRelayOnly refuses a run for another profile than the account''s own' {
        $r = Invoke-Uninstall -Root $root -Extra @('-BrowserRelayOnly', '-Yes')
        $r.Code | Should -Be 1
        $r.Out | Should -Match 'kept per Windows account'
        $r.Out | Should -Match 'Nothing was removed'
        (Get-Content -Raw $manifestPath) | Should -Match 'browser_relay'
    }

    It 'refuses some of the relay''s hooks without the others, and removes nothing' {
        $r = Invoke-Uninstall -Root $root -Extra @('-Yes', '-PolicyRoot', $fx.Policies, '-RelayRootStore', $fx.Roots)
        $r.Code | Should -Be 1
        $r.Out | Should -Match 'come as a set'
        (Join-Path $root 'bin\ssh-dispatch.bat') | Should -Exist
        (Join-Path $fx.Roots $fx.Root.Thumbprint) | Should -Exist
        (Get-KeyValues (Join-Path $fx.Policies 'Microsoft\Edge')).ContainsKey('ProxySettings') | Should -BeTrue
    }

    It 'never removes a certificate by anything but its thumbprint, and never a whole store or key' {
        # Static guard: the relay's removals go through the two functions that
        # take one named value or one thumbprint.
        $text = Get-Content -Raw $script:Script
        $ast = [Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)
        $fn = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Remove-BrowserRelay' }, $false)
        $called = @($fn.Body.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true) |
                    ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique)
        foreach ($name in $called) {
            @('Remove-RelayBrowserPolicies', 'Get-RelayKeepAlive', 'Get-RelayClientCertificate', 'Get-RelayRoots', 'Say', 'Warn',
              'Unregister-RelayKeepAlive', 'Remove-RelayCertificate') | Should -Contain $name
        }
    }
}

Describe 'uninstall.ps1 and the task that keeps WSL running' {
    BeforeEach {
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N').Substring(0, 8))
        $null = New-Tree -Root $root
        $fx = New-RelayFixture -Root $root
        $wslLog = Join-Path $root 'wsl-args.log'
        $said = New-Object Collections.ArrayList
        # What uninstall.ps1 holds in variables of its own when it calls
        # Remove-BrowserRelay.
        $PolicyRoot = $fx.Policies
        $RelayRootStore = $fx.Roots
        $RelayClientStore = $fx.Clients
        $RelayCopyStore = $fx.Copies
        $RelayTaskName = $fx.Task
        $WslCommand = Join-Path $root 'wsl-stub.cmd'
        # The task as the scheduler hands one back. None is registered anywhere.
        $registeredTask = [pscustomobject]@{
            TaskName = $fx.Task; TaskPath = '\'
            Actions  = @([pscustomobject]@{ Execute = 'C:\Program Files\WSL\wslg.exe'; Arguments = '-d Ubuntu-Task -- sleep infinity' })
        }
    }
    AfterEach {
        Remove-RelayFixture $fx
    }

    It 'removes the task, and reads from it which distro the relay is in when nothing else says' {
        @(Remove-BrowserRelay -Act $true -Distro '')[-1] | Should -BeTrue
        $said | Should -Contain "UNREGISTERED $($fx.Task)"
        $calls = @(Get-Content $wslLog)
        $calls.Count | Should -Be 1
        $calls[0] | Should -Match '^-d Ubuntu-Task -e sh -c '
    }

    It 'takes the distro on record before the one the task names' {
        $null = Remove-BrowserRelay -Act $true -Distro 'Ubuntu-Relay'
        @(Get-Content $wslLog)[0] | Should -Match '^-d Ubuntu-Relay -e sh -c '
    }

    It 'reads no distro out of a task whose arguments are not the kit''s own' {
        $registeredTask.Actions[0].Arguments = '-d Ubuntu-Task -- sleep infinity; id'
        $null = Remove-BrowserRelay -Act $true -Distro ''
        $wslLog | Should -Not -Exist
        ($said -join "`n") | Should -Match 'WARN .*no WSL distro is on record'
        $said | Should -Contain "UNREGISTERED $($fx.Task)"
    }

    It 'names the task in a dry run and leaves it, with everything else' {
        @(Remove-BrowserRelay -Act $false -Distro '')[-1] | Should -BeTrue
        ($said -join "`n") | Should -Match 'remove the scheduled task'
        @($said | Where-Object { $_ -like 'UNREGISTERED*' }).Count | Should -Be 0
        $wslLog | Should -Not -Exist
        (Join-Path $fx.Roots $fx.Root.Thumbprint) | Should -Exist
        (Join-Path $fx.Clients $fx.Client.Thumbprint) | Should -Exist
    }

    It 'takes the browsers away first and the certificates last' {
        $null = Remove-BrowserRelay -Act $true -Distro ''
        $order = @($said | ForEach-Object {
            if ($_ -like '*remove its proxy rule*') { 'browsers' }
            elseif ($_ -like 'UNREGISTERED*') { 'task' }
            elseif ($_ -like '*WSL (Ubuntu-Task)*') { 'wsl' }
            elseif ($_ -like '*certificate for it, and its key*') { 'client' }
            elseif ($_ -like '*from this account''s trusted roots*') { 'root' }
        })
        ($order -join ',') | Should -Be 'browsers,task,wsl,client,root,root'
    }

    It 'is found by the task alone, when nothing else of the relay is left' {
        $null = Remove-BrowserRelay -Act $true -Distro ''
        $said.Clear()
        @(Remove-BrowserRelay -Act $false -Distro '')[-1] | Should -BeTrue
        $registeredTask = $null
        @(Remove-BrowserRelay -Act $false -Distro '')[-1] | Should -BeFalse
    }
}
