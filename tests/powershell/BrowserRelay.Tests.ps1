# Pester 5 tests for the browser relay step of client/setup.ps1 (step 7).
#
# setup.ps1 provisions a whole workstation when it runs, so the step's functions
# are lifted out of it through the parser and run on their own, as
# SetupRealmCa.Tests.ps1 does. They run against throwaway things only: a
# registry key of the test's own in place of the policy keys, certificate
# stores of the test's own under CurrentUser, certificates made in memory.
# Nothing that decides trust or steers a browser on the machine running the
# tests is touched.
#
# Not covered here, because it cannot be done without touching the machine:
# making the client certificate (New-SelfSignedCertificate writes to the real
# Personal store), registering the scheduled task, and the relay's two real
# answers over TLS. tests/python/test_browser_relay.py asks the relay those two
# questions from the other side.

BeforeAll {
    $setup = Join-Path $PSScriptRoot '..\..\client\setup.ps1'
    $ast = [Management.Automation.Language.Parser]::ParseFile($setup, [ref]$null, [ref]$null)
    $lifted = @($ast.FindAll({
        param($n)
        $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $n.Name -match 'Relay' -and $n.Name -ne 'Install-BrowserRelay'
    }, $false))
    if ($lifted.Count -lt 20) { throw 'the relay step''s functions are not in setup.ps1' }
    foreach ($fn in $lifted) { . ([scriptblock]::Create($fn.Extent.Text)) }

    # A certificate with the shape of the relay's top certificate, or off it in
    # the ways -With names. Its public half only, as the relay hands it over.
    function New-TestRoot {
        param([hashtable]$With = @{})
        $o = @{
            Domain = 'example.internal'; Name = ''; NotBefore = [DateTimeOffset]::Now.AddMinutes(-5); Days = 730
            Authority = $true; PathLength = 1; BasicCritical = $true
            Usage = [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::KeyCertSign; UsageCritical = $true
            Purposes = @('1.3.6.1.5.5.7.3.1'); NameLimit = $null; NameLimitCritical = $true; Issuer = $null
            Key = 'p256'; Hash = 'SHA256'
        }
        foreach ($k in $With.Keys) { $o[$k] = $With[$k] }
        if (-not $o.Name) { $o.Name = 'mcp-krb browser relay root 0a1b2c3d' }
        if ($null -eq $o.NameLimit) { $o.NameLimit = Get-RelayNameLimitDer $o.Domain }
        $subject = "CN=$($o.Name), O=mcp-krb browser relay"
        $hash = [Security.Cryptography.HashAlgorithmName]::new([string]$o.Hash)
        if ($o.Key -eq 'rsa') {
            $key = [Security.Cryptography.RSA]::Create(2048)
            $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
                $subject, $key, $hash, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } else {
            $curves = [Security.Cryptography.ECCurve+NamedCurves]
            $key = [Security.Cryptography.ECDsa]::Create($(if ($o.Key -eq 'p384') { $curves::nistP384 } else { $curves::nistP256 }))
            $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new($subject, $key, $hash)
        }
        $limited = $null -ne $o.PathLength
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new(
            [bool]$o.Authority, $limited, $(if ($limited) { [int]$o.PathLength } else { 0 }), [bool]$o.BasicCritical))
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            $o.Usage, [bool]$o.UsageCritical))
        if (@($o.Purposes).Count -gt 0) {
            $oids = New-Object Security.Cryptography.OidCollection
            foreach ($p in $o.Purposes) { [void]$oids.Add((New-Object Security.Cryptography.Oid $p)) }
            $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
        }
        if (@($o.NameLimit).Count -gt 0) {
            $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509Extension]::new(
                '2.5.29.30', [byte[]]$o.NameLimit, [bool]$o.NameLimitCritical))
        }
        if ($o.Issuer) {
            $made = $req.Create($o.Issuer, $o.NotBefore, $o.NotBefore.AddDays($o.Days), [byte[]](1, 2, 3, 4, 5, 6, 7, 8))
        } else {
            $made = $req.CreateSelfSigned($o.NotBefore, $o.NotBefore.AddDays($o.Days))
        }
        [Security.Cryptography.X509Certificates.X509Certificate2]::new($made.RawData)
    }

    # What Test-RelayRoot has against a certificate, as one text.
    function Get-Wrong {
        param($Certificate, [string]$Domain = 'example.internal')
        @(Test-RelayRoot -Certificate $Certificate -Domain $Domain) -join ' | '
    }

    # A self-signed certificate with any subject, its public half only.
    function New-TestCert {
        param([string]$Subject)
        $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            $Subject, $key, [Security.Cryptography.HashAlgorithmName]::SHA256)
        $made = $req.CreateSelfSigned([DateTimeOffset]::Now.AddDays(-1), [DateTimeOffset]::Now.AddDays(90))
        [Security.Cryptography.X509Certificates.X509Certificate2]::new($made.RawData)
    }

    # A throwaway certificate store under CurrentUser, and its removal: the
    # Cert: drive refuses to delete such a store, which is a key under HKCU.
    function New-TestStore {
        $name = 'McpKrbTest' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $s = New-Object Security.Cryptography.X509Certificates.X509Store($name, 'CurrentUser')
        $s.Open('ReadWrite')
        $s.Close()
        "Cert:\CurrentUser\$name"
    }
    function Remove-TestStore([string]$Store) {
        Remove-Item -Path ('HKCU:\Software\Microsoft\SystemCertificates\' + (Split-Path $Store -Leaf)) -Recurse -ErrorAction SilentlyContinue
    }
    function Add-ToTestStore {
        param([string]$Store, $Certificate)
        $s = New-Object Security.Cryptography.X509Certificates.X509Store((Split-Path $Store -Leaf), 'CurrentUser')
        $s.Open('ReadWrite')
        $s.Add($Certificate)
        $s.Close()
    }

    # Something that listens on a loopback port and answers one caller with
    # $Reply, or with nothing when $Reply is empty, and then hangs up.
    function Start-TestListener {
        param([string]$Reply)
        $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $shell = [PowerShell]::Create()
        [void]$shell.AddScript({
            param($listener, $reply)
            $client = $listener.AcceptTcpClient()
            try {
                $stream = $client.GetStream()
                $buffer = New-Object byte[] 4096
                [void]$stream.Read($buffer, 0, $buffer.Length)
                if ($reply) {
                    $bytes = [Text.Encoding]::ASCII.GetBytes($reply)
                    $stream.Write($bytes, 0, $bytes.Length)
                    $stream.Flush()
                    Start-Sleep -Milliseconds 200
                }
            } finally { $client.Close() }
        }).AddArgument($listener).AddArgument($Reply)
        [pscustomobject]@{ Port = $listener.LocalEndpoint.Port; Listener = $listener; Shell = $shell; Run = $shell.BeginInvoke() }
    }
    function Stop-TestListener($Started) {
        try { $Started.Listener.Stop() } catch { }
        try { $Started.Shell.Stop() } catch { }
        $Started.Shell.Dispose()
    }
}

Describe 'the proxy rule the browsers are given' {
    It 'sends https and wss addresses under the domain to the relay, and nothing else' {
        $url = Get-RelayPacUrl -Domain 'Example.Internal' -Port 23456
        $url | Should -Match '^data:application/x-ns-proxy-autoconfig;base64,[A-Za-z0-9+/=]+$'
        $rule = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($url.Substring($url.IndexOf(',') + 1)))
        $rule | Should -BeExactly ('/* mcp-krb browser relay */ function FindProxyForURL(url, host) { ' +
            'return (url.substring(0, 6) == "https:" || url.substring(0, 4) == "wss:") && ' +
            '(host == "example.internal" || dnsDomainIs(host, ".example.internal")) ? ' +
            '"PROXY 127.0.0.1:23456" : "DIRECT"; }')
    }

    It 'opens with the same mark whatever the domain and the port' {
        $prefix = Get-RelayPacPrefix
        (Get-RelayPacUrl -Domain 'example.internal' -Port 23456).StartsWith($prefix) | Should -BeTrue
        (Get-RelayPacUrl -Domain 'a.b.c.example' -Port 29999).StartsWith($prefix) | Should -BeTrue
        # The mark is a whole number of 3-byte groups, which is what keeps its
        # base64 form from depending on the text after it.
        ((Get-RelayNames).PacMark.Length % 3) | Should -Be 0
    }

    It 'is not built for a name that is no DNS domain of two labels' {
        { Get-RelayPacUrl -Domain 'x";alert(1);//.internal' -Port 23456 } | Should -Throw
        { Get-RelayPacUrl -Domain "example.internal'" -Port 23456 } | Should -Throw
        { Get-RelayPacUrl -Domain 'internal' -Port 23456 } | Should -Throw
        { Get-RelayPacUrl -Domain 'example..internal' -Port 23456 } | Should -Throw
    }

    It 'is not built for a port a program without privileges cannot have' {
        { Get-RelayPacUrl -Domain 'example.internal' -Port 443 } | Should -Throw
        { Get-RelayPacUrl -Domain 'example.internal' -Port 70000 } | Should -Throw
    }
}

Describe 'the check of the relay''s top certificate' {
    It 'builds the name limit byte for byte as OpenSSL writes it' {
        # The extension of a certificate the bridge made for example.internal:
        # names under the domain permitted, every IPv4 and IPv6 address
        # excluded. test_browser_relay_parity.py holds the bridge to the same bytes.
        $der = [BitConverter]::ToString((Get-RelayNameLimitDer 'Example.Internal')) -replace '-', ''
        $der | Should -Be ('3048A014301282106578616D706C652E696E7465726E616C' +
            'A130300A87080000000000000000' +
            '302287200000000000000000000000000000000000000000000000000000000000000000')
    }

    It 'writes the lengths of a long domain in the long form' {
        $domain = (('a' * 60 + '.') * 3) + 'internal'
        $der = Get-RelayNameLimitDer $domain
        $der[0] | Should -Be 0x30
        $der[1] | Should -Be 0x81
        $der.Length | Should -Be ($der[2] + 3)
        [Text.Encoding]::ASCII.GetString($der).Contains($domain) | Should -BeTrue
    }

    It 'builds the name limit of the longest domain byte for byte as OpenSSL writes it' {
        # 253 characters, the longest a DNS name can be, where every length
        # inside the extension is written in a longer form than for
        # example.internal. The hash is of the extension in a certificate the
        # bridge made for this domain: test_browser_relay_parity.py holds the
        # bridge to the same one.
        $longest = ('a' * 63), ('b' * 63), ('c' * 63), ('d' * 61) -join '.'
        $longest.Length | Should -Be 253
        Get-RelaySha256 (Get-RelayNameLimitDer $longest) | Should -Be '97252aedd04bdd3faf4c5d29429e42aca9b7a41bea01f11732ae54855722447e'
        Get-Wrong (New-TestRoot @{ Domain = $longest }) $longest | Should -Be ''
    }

    It 'has nothing against a certificate with the relay''s shape' {
        Get-Wrong (New-TestRoot) | Should -Be ''
        Get-Wrong (New-TestRoot) 'EXAMPLE.Internal' | Should -Be ''
    }

    It 'refuses one made for another domain, by its limit: its name says no domain' {
        Get-Wrong (New-TestRoot) 'other.internal' | Should -Be 'it is not limited to names under other.internal'
    }

    It 'refuses a name that is not exactly the relay''s' {
        Get-Wrong (New-TestRoot @{ Name = 'mcp-krb browser relay root' }) | Should -Match 'not the relay''s name'
        Get-Wrong (New-TestRoot @{ Name = 'mcp-krb browser relay root 0a1b2c3' }) | Should -Match 'not the relay''s name'
        Get-Wrong (New-TestRoot @{ Name = 'mcp-krb browser relay root 0a1b2c3d too' }) | Should -Match 'not the relay''s name'
        Get-Wrong (New-TestRoot @{ Name = 'mcp-krb browser relay root 0a1b2c3d (example.internal)' }) | Should -Match 'not the relay''s name'
        Get-Wrong (New-TestRoot @{ Name = 'mcp-krb browser relay signing 0a1b2c3d' }) | Should -Match 'not the relay''s name'
    }

    It 'refuses one that another certificate issued' {
        $key = [Security.Cryptography.ECDsa]::Create([Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        $req = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=Somebody Else', $key, [Security.Cryptography.HashAlgorithmName]::SHA256)
        $req.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true))
        $issuer = $req.CreateSelfSigned([DateTimeOffset]::Now.AddMinutes(-30), [DateTimeOffset]::Now.AddDays(800))
        Get-Wrong (New-TestRoot @{ Issuer = $issuer }) | Should -Match 'issued by another certificate'
    }

    It 'refuses one that is no authority, or one with no limit or another limit on what is below it' {
        Get-Wrong (New-TestRoot @{ Authority = $false; PathLength = $null }) | Should -Match 'not an authority with one authority below it'
        Get-Wrong (New-TestRoot @{ PathLength = $null }) | Should -Match 'not an authority with one authority below it'
        Get-Wrong (New-TestRoot @{ PathLength = 0 }) | Should -Match 'not an authority with one authority below it'
        Get-Wrong (New-TestRoot @{ PathLength = 2 }) | Should -Match 'not an authority with one authority below it'
        Get-Wrong (New-TestRoot @{ BasicCritical = $false }) | Should -Match 'not an authority with one authority below it'
    }

    It 'refuses a key that may do more than sign certificates' {
        $flags = [Security.Cryptography.X509Certificates.X509KeyUsageFlags]
        Get-Wrong (New-TestRoot @{ Usage = ($flags::KeyCertSign -bor $flags::CrlSign) }) | Should -Match 'something other than sign certificates'
        Get-Wrong (New-TestRoot @{ Usage = ($flags::KeyCertSign -bor $flags::DigitalSignature) }) | Should -Match 'something other than sign certificates'
        Get-Wrong (New-TestRoot @{ UsageCritical = $false }) | Should -Match 'something other than sign certificates'
    }

    It 'refuses one that is good for more than server certificates' {
        Get-Wrong (New-TestRoot @{ Purposes = @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2') }) | Should -Match 'not limited to server certificates'
        Get-Wrong (New-TestRoot @{ Purposes = @('1.3.6.1.5.5.7.3.3') }) | Should -Match 'not limited to server certificates'
        Get-Wrong (New-TestRoot @{ Purposes = @() }) | Should -Match 'not limited to server certificates'
    }

    It 'refuses one whose name limit is missing, optional, wider or without the IP addresses' {
        Get-Wrong (New-TestRoot @{ NameLimit = [byte[]]@() }) | Should -Match 'not limited to names under example\.internal'
        Get-Wrong (New-TestRoot @{ NameLimitCritical = $false }) | Should -Match 'not limited to names under example\.internal'
        Get-Wrong (New-TestRoot @{ NameLimit = (Get-RelayNameLimitDer 'internal') }) | Should -Match 'not limited to names under example\.internal'
        # Names under the domain permitted, and no address excluded.
        $name = [Text.Encoding]::ASCII.GetBytes('example.internal')
        $open = [byte[]](@(0x30, ($name.Length + 6), 0xA0, ($name.Length + 4), 0x30, ($name.Length + 2), 0x82, $name.Length) + $name)
        Get-Wrong (New-TestRoot @{ NameLimit = $open }) | Should -Match 'not limited to names under example\.internal'
    }

    It 'refuses one that lasts more than two years, or is not valid today' {
        Get-Wrong (New-TestRoot @{ Days = 1095 }) | Should -Match 'valid for more than two years'
        Get-Wrong (New-TestRoot @{ NotBefore = [DateTimeOffset]::Now.AddDays(-800) }) | Should -Match 'not valid today'
        Get-Wrong (New-TestRoot @{ NotBefore = [DateTimeOffset]::Now.AddDays(2) }) | Should -Match 'not valid today'
    }

    It 'refuses a key of another kind or on another curve, and a signature made with another hash' {
        # Everything else about these three is the relay's shape, so each
        # answer is the one complaint and nothing beside it.
        Get-Wrong (New-TestRoot @{ Key = 'rsa' }) |
            Should -Be 'its key is not an elliptic-curve key on P-256 | it is not signed with ECDSA and SHA-256'
        Get-Wrong (New-TestRoot @{ Key = 'p384' }) | Should -Be 'its key is not an elliptic-curve key on P-256'
        Get-Wrong (New-TestRoot @{ Hash = 'SHA384' }) | Should -Be 'it is not signed with ECDSA and SHA-256'
    }

    It 'refuses a key on the right curve that is not named as an elliptic-curve key' {
        # The name of the key's kind, changed by one byte inside a certificate
        # that is otherwise the relay's: 1.2.840.10045.2.1 becomes ...2.2.
        $bytes = [byte[]](New-TestRoot).RawData
        $hex = [BitConverter]::ToString($bytes)
        $at = $hex.IndexOf('06-07-2A-86-48-CE-3D-02-01')
        ($at -gt 0) | Should -BeTrue
        $hex.IndexOf('06-07-2A-86-48-CE-3D-02-01', $at + 1) | Should -Be -1
        $bytes[[int]($at / 3) + 8] = 0x02
        $odd = [Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
        $odd.PublicKey.Oid.Value | Should -Be '1.2.840.10045.2.2'
        Get-Wrong $odd | Should -Be 'its key is not an elliptic-curve key on P-256'
    }
}

Describe 'a certificate as text' {
    It 'goes to PEM with LF line ends, and comes back the same certificate' {
        $cert = New-TestRoot
        $pem = ConvertTo-RelayPem $cert
        $pem | Should -Match '^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE-----$'
        $pem.Contains("`r") | Should -BeFalse
        (ConvertFrom-RelayPem $pem).Thumbprint | Should -Be $cert.Thumbprint
        (ConvertFrom-RelayPem ($pem -replace "`n", "`r`n")).Thumbprint | Should -Be $cert.Thumbprint
    }

    It 'refuses text that is not one certificate' {
        $pem = ConvertTo-RelayPem (New-TestRoot)
        { ConvertFrom-RelayPem '' } | Should -Throw
        { ConvertFrom-RelayPem 'nonsense' } | Should -Throw
        { ConvertFrom-RelayPem ($pem + "`n" + $pem) } | Should -Throw
        { ConvertFrom-RelayPem ($pem + "`nand more") } | Should -Throw
        { ConvertFrom-RelayPem ($pem -replace 'CERTIFICATE', 'PRIVATE KEY') } | Should -Throw
        { ConvertFrom-RelayPem "-----BEGIN CERTIFICATE-----`nA`n-----END CERTIFICATE-----" } | Should -Throw '*not one certificate in PEM*'
    }

    It 'refuses a bundle, bytes after the certificate and a key store, each under the label of a certificate' {
        $cert = New-TestRoot
        $wrap = {
            param([byte[]]$bytes)
            "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($bytes) + "`n-----END CERTIFICATE-----"
        }
        (ConvertFrom-RelayPem (& $wrap $cert.RawData)).Thumbprint | Should -Be $cert.Thumbprint
        # Windows reads a certificate out of each of the first two.
        $bundle = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
        [void]$bundle.Add($cert)
        $p7 = $bundle.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pkcs7)
        { ConvertFrom-RelayPem (& $wrap $p7) } | Should -Throw '*something other than one certificate*'
        { ConvertFrom-RelayPem (& $wrap ([byte[]]($cert.RawData + @(0, 0, 0, 0)))) } | Should -Throw '*something other than one certificate*'
        # The opening of a PKCS #12 store: a sequence that begins with the number 3.
        { ConvertFrom-RelayPem (& $wrap ([byte[]](0x30, 0x08, 0x02, 0x01, 0x03, 0x30, 0x03, 0x02, 0x01, 0x00))) } |
            Should -Throw '*something other than one certificate*'
    }

    It 'knows the outer shape of one certificate' {
        $der = (New-TestRoot).RawData
        Test-RelayCertificateShape $der | Should -BeTrue
        Test-RelayCertificateShape ([byte[]]@()) | Should -BeFalse
        Test-RelayCertificateShape ([byte[]]($der + @(0))) | Should -BeFalse
        Test-RelayCertificateShape ([byte[]]($der[0..($der.Length - 2)])) | Should -BeFalse
        $other = [byte[]]$der.Clone()
        $other[0] = 0x31
        Test-RelayCertificateShape $other | Should -BeFalse
        # A length written in more octets than a certificate can need.
        Test-RelayCertificateShape ([byte[]](0x30, 0x84, 0x00, 0x00, 0x00, 0x04, 0x30, 0x02, 0x05, 0x00)) | Should -BeFalse
        # A length that says more than there is.
        Test-RelayCertificateShape ([byte[]](0x30, 0x82, 0xFF, 0xFF, 0x30, 0x02, 0x05, 0x00)) | Should -BeFalse
    }

    It 'hashes with SHA-256 in lower-case hex, as the bridge reports it' {
        Get-RelaySha256 ([Text.Encoding]::ASCII.GetBytes('abc')) |
            Should -BeExactly 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    }
}

Describe 'what is run inside WSL to set the relay up' {
    BeforeEach {
        $pem = ConvertTo-RelayPem (New-TestCert 'CN=mcp-krb browser relay client 0a1b2c3d')
    }

    It 'hands the certificate to the kit''s script on standard input, between two fixed lines' {
        $lines = @((Get-RelaySetupScript -Kit '/opt/mcp-krb/install-browser-relay.sh' -Port 23456 -Domain 'Example.Internal' -ClientPem $pem) -split "`n")
        $lines[0] | Should -BeExactly "/opt/mcp-krb/install-browser-relay.sh --port 23456 --domain 'example.internal' --client-cert - <<'MCPKRB_CLIENT_CERTIFICATE' || echo RELAY-EXIT=`$?"
        $lines[1] | Should -BeExactly '-----BEGIN CERTIFICATE-----'
        $lines[-3] | Should -BeExactly '-----END CERTIFICATE-----'
        $lines[-2] | Should -BeExactly 'MCPKRB_CLIENT_CERTIFICATE'
        $lines[-1] | Should -BeExactly 'echo RELAY-RAN'
    }

    It 'never lets a domain with a quote in it reach a script' {
        { Get-RelaySetupScript -Kit '/x' -Port 23456 -Domain "example.internal'; id; '" -ClientPem $pem } | Should -Throw
    }

    It 'never lets a certificate text with other lines in it reach a script' {
        { Get-RelaySetupScript -Kit '/x' -Port 23456 -Domain 'example.internal' -ClientPem ($pem + "`nMCPKRB_CLIENT_CERTIFICATE`nid") } | Should -Throw
        { Get-RelaySetupScript -Kit '/x' -Port 23456 -Domain 'example.internal' -ClientPem 'id' } | Should -Throw
    }
}

Describe 'the browsers'' policies' {
    BeforeEach {
        $base = 'HKCU:\Software\McpKrbRelayTest-' + [guid]::NewGuid().ToString('N')
        $user = Join-Path $base 'User'
        $machine = Join-Path $base 'Machine'
        New-Item -Path $user -Force | Out-Null
        New-Item -Path $machine -Force | Out-Null
        $cn = 'mcp-krb browser relay client 0a1b2c3d'
    }
    AfterEach {
        Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'are written for every browser the kit knows, installed or not' {
        $report = @(Set-RelayBrowserPolicies -Domain 'Example.Internal' -Port 23456 -ClientCn $cn -PolicyRoot $user -MachineRoot $machine)
        (@($report | Where-Object { $_.Set } | ForEach-Object { $_.Browser }) -join ',') | Should -Be 'Edge,Chrome,Brave,Vivaldi,Chromium,Firefox'
        (@(Remove-RelayBrowserPolicies -PolicyRoot $user -ListOnly) -join ',') | Should -Be 'Edge,Chrome,Brave,Vivaldi,Chromium,Firefox'
    }

    It 'give a Chromium browser the proxy rule and the certificate to show the relay' {
        $null = Set-RelayBrowserPolicies -Domain 'example.internal' -Port 23456 -ClientCn $cn -PolicyRoot $user -MachineRoot $machine
        $proxy = (Get-ItemProperty -LiteralPath (Join-Path $user 'Microsoft\Edge')).ProxySettings | ConvertFrom-Json
        $proxy.ProxyMode | Should -Be 'pac_script'
        $proxy.ProxyPacUrl | Should -Be (Get-RelayPacUrl -Domain 'example.internal' -Port 23456)
        $pick = (Get-ItemProperty -LiteralPath (Join-Path $user 'Microsoft\Edge\AutoSelectCertificateForUrls')).'1' | ConvertFrom-Json
        $pick.pattern | Should -Be 'https://[*.]example.internal'
        $pick.filter.ISSUER.CN | Should -Be $cn
        $pick.filter.SUBJECT.CN | Should -Be $cn
    }

    It 'give Firefox the proxy rule and nothing else' {
        $null = Set-RelayBrowserPolicies -Domain 'example.internal' -Port 23456 -ClientCn $cn -PolicyRoot $user -MachineRoot $machine
        $key = Get-Item -LiteralPath (Join-Path $user 'Mozilla\Firefox\Proxy')
        (@($key.GetValueNames() | Sort-Object) -join ',') | Should -Be 'AutoConfigURL,Mode'
        $key.GetValue('Mode') | Should -Be 'autoConfig'
        $key.GetValue('AutoConfigURL') | Should -Be (Get-RelayPacUrl -Domain 'example.internal' -Port 23456)
        @(Get-ChildItem -LiteralPath (Join-Path $user 'Mozilla\Firefox')).Count | Should -Be 1
    }

    It 'leave a browser alone that has a proxy policy of somebody else''s, for the account or for the machine' {
        New-Item -Path (Join-Path $user 'Vivaldi') -Force | Out-Null
        New-ItemProperty -LiteralPath (Join-Path $user 'Vivaldi') -Name 'ProxyMode' -PropertyType String -Value 'direct' | Out-Null
        New-Item -Path (Join-Path $machine 'BraveSoftware\Brave') -Force | Out-Null
        New-ItemProperty -LiteralPath (Join-Path $machine 'BraveSoftware\Brave') -Name 'ProxySettings' -PropertyType String -Value '{"ProxyMode":"system"}' | Out-Null
        New-Item -Path (Join-Path $machine 'Mozilla\Firefox\Proxy') -Force | Out-Null
        Get-RelayPolicyState -Browser 'Vivaldi' -PolicyRoot $user -MachineRoot $machine | Should -Be 'other'
        Get-RelayPolicyState -Browser 'Brave' -PolicyRoot $user -MachineRoot $machine | Should -Be 'other'
        Get-RelayPolicyState -Browser 'Firefox' -PolicyRoot $user -MachineRoot $machine | Should -Be 'other'
        Get-RelayPolicyState -Browser 'Edge' -PolicyRoot $user -MachineRoot $machine | Should -Be 'none'
        $report = @(Set-RelayBrowserPolicies -Domain 'example.internal' -Port 23456 -ClientCn $cn -PolicyRoot $user -MachineRoot $machine)
        (@($report | Where-Object { -not $_.Set } | ForEach-Object { $_.Browser }) -join ',') | Should -Be 'Brave,Vivaldi,Firefox'
        (Get-ItemProperty -LiteralPath (Join-Path $user 'Vivaldi')).ProxyMode | Should -Be 'direct'
        (Join-Path $user 'Vivaldi\AutoSelectCertificateForUrls') | Should -Not -Exist
        (Join-Path $user 'BraveSoftware') | Should -Not -Exist
        (Join-Path $user 'Mozilla') | Should -Not -Exist
        Get-RelayPolicyState -Browser 'Edge' -PolicyRoot $user -MachineRoot $machine | Should -Be 'ours'
    }

    It 'never write below the machine''s policies' {
        $null = Set-RelayBrowserPolicies -Domain 'example.internal' -Port 23456 -ClientCn $cn -PolicyRoot $user -MachineRoot $machine
        $null = Remove-RelayBrowserPolicies -PolicyRoot $user
        @(Get-ChildItem -LiteralPath $machine -Recurse).Count | Should -Be 0
        @((Get-Item -LiteralPath $machine).GetValueNames()).Count | Should -Be 0
    }

    It 'say so when a machine-wide policy lists the certificates to show' {
        New-Item -Path (Join-Path $machine 'Microsoft\Edge\AutoSelectCertificateForUrls') -Force | Out-Null
        $report = @(Set-RelayBrowserPolicies -Domain 'example.internal' -Port 23456 -ClientCn $cn -PolicyRoot $user -MachineRoot $machine)
        $edge = $report | Where-Object { $_.Browser -eq 'Edge' }
        $edge.Set | Should -BeTrue
        $edge.Note | Should -Match 'machine-wide'
        ($report | Where-Object { $_.Browser -eq 'Chrome' }).Note | Should -Be ''
    }

    It 'put the certificate rule after the entries a list already has, and keep those' {
        $list = Join-Path $user 'Google\Chrome\AutoSelectCertificateForUrls'
        New-Item -Path $list -Force | Out-Null
        New-ItemProperty -LiteralPath $list -Name '1' -PropertyType String -Value '{"pattern":"https://vpn.example","filter":{}}' | Out-Null
        New-ItemProperty -LiteralPath $list -Name '4' -PropertyType String -Value '{"pattern":"https://bank.example","filter":{}}' | Out-Null
        $null = Set-RelayBrowserPolicies -Domain 'example.internal' -Port 23456 -ClientCn $cn -PolicyRoot $user -MachineRoot $machine
        $key = Get-Item -LiteralPath $list
        (@($key.GetValueNames() | Sort-Object) -join ',') | Should -Be '1,4,5'
        $key.GetValue('1') | Should -Match 'vpn\.example'
        $key.GetValue('4') | Should -Match 'bank\.example'
        $key.GetValue('5') | Should -Match 'example\.internal'
    }

    It 'replace what an earlier run wrote, and do not add to it' {
        $null = Set-RelayBrowserPolicies -Domain 'example.internal' -Port 23456 -ClientCn $cn -PolicyRoot $user -MachineRoot $machine
        $null = Set-RelayBrowserPolicies -Domain 'example.internal' -Port 24000 -ClientCn 'mcp-krb browser relay client ffffffff' -PolicyRoot $user -MachineRoot $machine
        $key = Get-Item -LiteralPath (Join-Path $user 'Microsoft\Edge\AutoSelectCertificateForUrls')
        @($key.GetValueNames()).Count | Should -Be 1
        $key.GetValue($key.GetValueNames()[0]) | Should -Match 'client ffffffff'
        ((Get-ItemProperty -LiteralPath (Join-Path $user 'Microsoft\Edge')).ProxySettings | ConvertFrom-Json).ProxyPacUrl |
            Should -Be (Get-RelayPacUrl -Domain 'example.internal' -Port 24000)
    }

    It 'are taken out again, with the keys that held nothing else' {
        $null = Set-RelayBrowserPolicies -Domain 'example.internal' -Port 23456 -ClientCn $cn -PolicyRoot $user -MachineRoot $machine
        (@(Remove-RelayBrowserPolicies -PolicyRoot $user) -join ',') | Should -Be 'Edge,Chrome,Brave,Vivaldi,Chromium,Firefox'
        @(Get-ChildItem -LiteralPath $user).Count | Should -Be 0
        $user | Should -Exist
        @(Remove-RelayBrowserPolicies -PolicyRoot $user).Count | Should -Be 0
    }

    It 'are taken out without anything of somebody else''s going with them' {
        $chrome = Join-Path $user 'Google\Chrome'
        New-Item -Path (Join-Path $chrome 'AutoSelectCertificateForUrls') -Force | Out-Null
        New-ItemProperty -LiteralPath $chrome -Name 'HomepageLocation' -PropertyType String -Value 'https://start.example/' | Out-Null
        New-ItemProperty -LiteralPath (Join-Path $chrome 'AutoSelectCertificateForUrls') -Name '1' -PropertyType String -Value '{"pattern":"https://vpn.example","filter":{}}' | Out-Null
        New-Item -Path (Join-Path $user 'Google\Update') -Force | Out-Null
        New-Item -Path (Join-Path $user 'Mozilla\Firefox\Proxy') -Force | Out-Null
        New-ItemProperty -LiteralPath (Join-Path $user 'Mozilla\Firefox\Proxy') -Name 'Mode' -PropertyType String -Value 'manual' | Out-Null
        New-ItemProperty -LiteralPath (Join-Path $user 'Mozilla\Firefox\Proxy') -Name 'HTTPProxy' -PropertyType String -Value 'proxy.example:3128' | Out-Null
        $null = Set-RelayBrowserPolicies -Domain 'example.internal' -Port 23456 -ClientCn $cn -PolicyRoot $user -MachineRoot $machine
        $null = Remove-RelayBrowserPolicies -PolicyRoot $user
        $key = Get-Item -LiteralPath $chrome
        (@($key.GetValueNames()) -join ',') | Should -Be 'HomepageLocation'
        (@((Get-Item -LiteralPath (Join-Path $chrome 'AutoSelectCertificateForUrls')).GetValueNames()) -join ',') | Should -Be '1'
        (Join-Path $user 'Google\Update') | Should -Exist
        $firefox = Get-Item -LiteralPath (Join-Path $user 'Mozilla\Firefox\Proxy')
        $firefox.GetValue('Mode') | Should -Be 'manual'
        $firefox.GetValue('HTTPProxy') | Should -Be 'proxy.example:3128'
        (Join-Path $user 'Microsoft') | Should -Not -Exist
    }

    It 'are only listed, and not touched, with -ListOnly' {
        $null = Set-RelayBrowserPolicies -Domain 'example.internal' -Port 23456 -ClientCn $cn -PolicyRoot $user -MachineRoot $machine
        @(Remove-RelayBrowserPolicies -PolicyRoot $user -ListOnly).Count | Should -Be 6
        @(Remove-RelayBrowserPolicies -PolicyRoot $user -ListOnly).Count | Should -Be 6
        (Get-ItemProperty -LiteralPath (Join-Path $user 'Microsoft\Edge')).ProxySettings | Should -Match 'pac_script'
    }
}

Describe 'the proxy Windows itself uses' {
    BeforeEach {
        $base = 'HKCU:\Software\McpKrbRelayTest-' + [guid]::NewGuid().ToString('N')
        $keys = @{
            UserKey          = Join-Path $base 'User'
            UserPolicyKey    = Join-Path $base 'UserPolicy'
            MachineKey       = Join-Path $base 'Machine'
            MachinePolicyKey = Join-Path $base 'MachinePolicy'
        }
        New-Item -Path $keys.UserKey -Force | Out-Null
    }
    AfterEach {
        Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'is none when nothing is set, or when a proxy is set and switched off' {
        Get-RelayWindowsProxy @keys -SettingsOnly | Should -BeNullOrEmpty
        New-ItemProperty -LiteralPath $keys.UserKey -Name 'ProxyEnable' -PropertyType DWord -Value 0 | Out-Null
        New-ItemProperty -LiteralPath $keys.UserKey -Name 'ProxyServer' -PropertyType String -Value 'old.example:8080' | Out-Null
        Get-RelayWindowsProxy @keys -SettingsOnly | Should -BeNullOrEmpty
    }

    It 'is found when a proxy is switched on' {
        New-ItemProperty -LiteralPath $keys.UserKey -Name 'ProxyEnable' -PropertyType DWord -Value 1 | Out-Null
        New-ItemProperty -LiteralPath $keys.UserKey -Name 'ProxyServer' -PropertyType String -Value 'proxy.example:8080' | Out-Null
        Get-RelayWindowsProxy @keys -SettingsOnly | Should -Be 'the proxy proxy.example:8080'
    }

    It 'is found when a proxy script is set, by the account or by policy' {
        New-ItemProperty -LiteralPath $keys.UserKey -Name 'AutoConfigURL' -PropertyType String -Value 'http://wpad.example/proxy.pac' | Out-Null
        Get-RelayWindowsProxy @keys -SettingsOnly | Should -Be 'a proxy script (AutoConfigURL)'
        Remove-ItemProperty -LiteralPath $keys.UserKey -Name 'AutoConfigURL'
        Get-RelayWindowsProxy @keys -SettingsOnly | Should -BeNullOrEmpty
        New-Item -Path $keys.UserPolicyKey -Force | Out-Null
        New-ItemProperty -LiteralPath $keys.UserPolicyKey -Name 'AutoConfigURL' -PropertyType String -Value 'http://wpad.example/proxy.pac' | Out-Null
        Get-RelayWindowsProxy @keys -SettingsOnly | Should -Be 'a proxy script (AutoConfigURL)'
    }

    It 'counts the machine''s own setting only when policy makes the setting one for the whole PC' {
        New-Item -Path $keys.MachineKey -Force | Out-Null
        New-ItemProperty -LiteralPath $keys.MachineKey -Name 'ProxyEnable' -PropertyType DWord -Value 1 | Out-Null
        New-ItemProperty -LiteralPath $keys.MachineKey -Name 'ProxyServer' -PropertyType String -Value 'pc.example:3128' | Out-Null
        Get-RelayWindowsProxy @keys -SettingsOnly | Should -BeNullOrEmpty
        New-Item -Path $keys.MachinePolicyKey -Force | Out-Null
        New-ItemProperty -LiteralPath $keys.MachinePolicyKey -Name 'ProxySettingsPerUser' -PropertyType DWord -Value 0 | Out-Null
        Get-RelayWindowsProxy @keys -SettingsOnly | Should -Be 'the proxy pc.example:3128'
    }
}

Describe 'the relay''s port' {
    It 'is picked between 20000 and 29999, and is free' {
        $port = Get-RelayPort
        $port | Should -BeGreaterThan 19999
        $port | Should -BeLessThan 30000
        Test-RelayPortFree $port | Should -BeTrue
    }

    It 'is not one the caller has tried' {
        $first = Get-RelayPort
        Get-RelayPort -Avoid @($first) | Should -Not -Be $first
    }

    It 'is not free while somebody holds it, and never below 1024 or above 65535' {
        $held = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
        $held.Start()
        try { Test-RelayPortFree $held.LocalEndpoint.Port | Should -BeFalse }
        finally { $held.Stop() }
        Test-RelayPortFree 443 | Should -BeFalse
        Test-RelayPortFree 70000 | Should -BeFalse
    }
}

Describe 'the certificate stores of the account' {
    BeforeEach {
        $store = New-TestStore
    }
    AfterEach {
        Remove-TestStore $store
    }

    It 'take the relay''s top certificate once, and say whether this call added it' {
        $root = New-TestRoot
        Add-RelayRootToStore -Certificate $root -Store $store | Should -BeTrue
        (Join-Path $store $root.Thumbprint) | Should -Exist
        Add-RelayRootToStore -Certificate $root -Store $store | Should -BeFalse
        @(Get-ChildItem -LiteralPath $store).Count | Should -Be 1
    }

    It 'tell the relay''s top certificates by their name, and those of one domain by their name limit' {
        $inUse = New-TestRoot
        $earlier = New-TestRoot @{ Name = 'mcp-krb browser relay root 99999999' }
        $elsewhere = New-TestRoot @{ Domain = 'other.internal'; Name = 'mcp-krb browser relay root 11112222' }
        $realm = New-TestCert 'CN=Some Realm CA'
        $lookalike = New-TestCert 'CN=mcp-krb browser relay root 0a1b2c3d x'
        foreach ($c in $inUse, $earlier, $elsewhere, $realm, $lookalike) { Add-ToTestStore -Store $store -Certificate $c }
        $here = Get-RelayNameLimitDer 'Example.Internal'
        $stale = @(Get-RelayRoots -NameLimit $here -Except $inUse.Thumbprint -Store $store)
        $stale.Count | Should -Be 1
        $stale[0].Thumbprint | Should -Be $earlier.Thumbprint
        @(Get-RelayRoots -NameLimit $here -Store $store).Count | Should -Be 2
        @(Get-RelayRoots -Store $store).Count | Should -Be 3
        @(Get-RelayRoots -Except $inUse.Thumbprint -Store $store).Count | Should -Be 2
        @(Get-RelayRoots -NameLimit (Get-RelayNameLimitDer 'third.internal') -Store $store).Count | Should -Be 0
    }

    It 'do not take a certificate with the relay''s name and no name limit for one of a domain' {
        $bare = New-TestRoot @{ NameLimit = [byte[]]@() }
        Add-ToTestStore -Store $store -Certificate $bare
        @(Get-RelayRoots -NameLimit (Get-RelayNameLimitDer 'example.internal') -Store $store).Count | Should -Be 0
        @(Get-RelayRoots -Store $store).Count | Should -Be 1
    }

    It 'lose one certificate by its thumbprint, and it is no error when it is not there' {
        $one = New-TestCert 'CN=one'
        $two = New-TestCert 'CN=two'
        Add-ToTestStore -Store $store -Certificate $one
        Add-ToTestStore -Store $store -Certificate $two
        Remove-RelayCertificate -Thumbprint $one.Thumbprint -Store $store
        (Join-Path $store $one.Thumbprint) | Should -Not -Exist
        (Join-Path $store $two.Thumbprint) | Should -Exist
        Remove-RelayCertificate -Thumbprint $one.Thumbprint -Store $store
        Remove-RelayCertificate -Thumbprint $two.Thumbprint -Store $store -WithKey
        (Join-Path $store $two.Thumbprint) | Should -Not -Exist
    }

    It 'are never asked for anything that is not a thumbprint' {
        { Remove-RelayCertificate -Thumbprint '..\My\anything' -Store $store } | Should -Throw
        { Remove-RelayCertificate -Thumbprint '*' -Store $store } | Should -Throw
    }

    It 'tell the account''s certificate for the relay by its whole subject, and keep none that has no key' {
        $mine = New-TestCert 'CN=mcp-krb browser relay client 0a1b2c3d'
        $withMore = New-TestCert 'CN=mcp-krb browser relay client 0a1b2c3d, O=somebody else'
        $other = New-TestCert 'CN=my own certificate'
        foreach ($c in $mine, $withMore, $other) { Add-ToTestStore -Store $store -Certificate $c }
        $found = Get-RelayClientCertificate -Store $store
        @($found.All).Count | Should -Be 1
        $found.All[0].Thumbprint | Should -Be $mine.Thumbprint
        # What is in the store is the public half alone, so there is nothing to
        # keep using: setup.ps1 makes a new one in that case.
        $found.Keep | Should -BeNullOrEmpty
    }
}

Describe 'the question setup.ps1 asks the relay' {
    It 'finds a port silent when nothing listens on it' {
        $free = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
        $free.Start()
        $port = $free.LocalEndpoint.Port
        $free.Stop()
        (Test-BrowserRelay -Port $port -HostName 'relay-check.example.internal').Result | Should -Be 'silent'
    }

    It 'finds a port silent when it hangs up without a word' {
        $started = Start-TestListener -Reply ''
        try { (Test-BrowserRelay -Port $started.Port -HostName 'relay-check.example.internal').Result | Should -Be 'silent' }
        finally { Stop-TestListener $started }
    }

    It 'finds something else than the relay when the tunnel is refused' {
        $started = Start-TestListener -Reply "HTTP/1.1 403 Forbidden`r`nContent-Length: 0`r`n`r`n"
        try {
            $asked = Test-BrowserRelay -Port $started.Port -HostName 'relay-check.example.internal'
            $asked.Result | Should -Be 'foreign'
            $asked.Detail | Should -Match '403 Forbidden'
        } finally { Stop-TestListener $started }
    }

    It 'does not take a tunnel that speaks no TLS for the relay' {
        $started = Start-TestListener -Reply "HTTP/1.1 200 Connection established`r`n`r`n"
        try { (Test-BrowserRelay -Port $started.Port -HostName 'relay-check.example.internal').Result | Should -Be 'untrusted' }
        finally { Stop-TestListener $started }
    }
}
