# Security review - Claude Code ⇄ Kerberized MCP server (Python)

## Reporting a vulnerability

Report privately, not in a public issue or pull request. Email
security@overpassconnect.com with a description, affected version or commit, and
reproduction steps. You will get an acknowledgement, and a fix or a decision with reasons.
Please allow a reasonable window before any public disclosure.

Supported: the tip of the default branch. This repository has no tagged releases
yet; when it does, this line should name the supported ones.

Everything below this section is a security review (threat model, findings,
deployment checklist), not the reporting policy. It is meant to be read by
operators and reviewers.

---

Scope: the Python client bridge, the Python MCP server + SPNEGO
acceptor, the nginx/systemd deployment, provisioning, and the Windows
workstation SSH kit (`client/`, PowerShell + WSL2, for
non-domain-joined Windows 11). Environment: FreeIPA-enrolled Linux, MIT krb5,
nginx terminating TLS in front of the app.

Out of scope: the host that serves the client bundle, as a system. By
default that is the MCP host itself, and only the nginx location serving the
bundle is in scope ([NG1]); the bytes it hands out are not. With
`--no-serve-client` the bundle is served from another machine the operator
copied it to, entirely their own system, no part of which lives in this repo.
Either way nothing below reviews the served bytes. [SC1] states exactly what that
costs, and the cost is not small: whoever controls those bytes can serve
anything to a root shell at enrolment and no client-side control would notice.

Each finding carries a status: fixed (closed in code here), deployment
(the code assumes it - your operational checklist), or residual (understand and
accept, or apply the named compensating control). Severity reflects a
>$500M-enterprise threat model.

---

## Contents

- [Standards compliance (what we conform to, and where)](#standards-compliance-what-we-conform-to-and-where)
- [CRITICAL](#critical)
  - [[C1] Acceptor must not treat an incomplete context as authenticated](#c1-acceptor-must-not-treat-an-incomplete-context-as-authenticated)
- [HIGH](#high)
  - [[R1] Replay protection (RFC 4120 §3.2.3 MUST) stays ON](#r1-replay-protection-rfc-4120-323-must-stays-on)
  - [[K1] Keytab theft on process compromise → service impersonation](#k1-keytab-theft-on-process-compromise--service-impersonation)
  - [[SC1] `curl | sh` as root at enrollment → fleet-wide RCE on publisher compromise](#sc1-curl--sh-as-root-at-enrollment--fleet-wide-rce-on-publisher-compromise)
  - [[S1] A session id is never a bearer credential](#s1-a-session-id-is-never-a-bearer-credential)
- [MEDIUM](#medium)
  - [[C2] Explicit SPN (never the default acceptor name)](#c2-explicit-spn-never-the-default-acceptor-name)
  - [[C3] The principal is untrusted input](#c3-the-principal-is-untrusted-input)
  - [[C4] No information disclosure](#c4-no-information-disclosure)
  - [[S2] Authentication ≠ authorization (per-tool, by IPA group)](#s2-authentication--authorization-per-tool-by-ipa-group)
  - [[S4-EDITOR] Optional browser editor for `TOOL_GROUPS` (DISABLED BY DEFAULT)](#s4-editor-optional-browser-editor-for-tool_groups-disabled-by-default)
  - [[U1] Files sent to tools](#u1-files-sent-to-tools)
  - [[C6] Bound unauthenticated work](#c6-bound-unauthenticated-work)
  - [[CB1] Channel binding unenforceable behind TLS-terminating nginx](#cb1-channel-binding-unenforceable-behind-tls-terminating-nginx)
  - [[NG1] nginx hardening](#ng1-nginx-hardening)
  - [[CL1] Clients: no token over plaintext, no credential delegation](#cl1-clients-no-token-over-plaintext-no-credential-delegation)
  - [[BR1] The browser relay on a Windows workstation](#br1-the-browser-relay-on-a-windows-workstation)
- [Threat model: a malicious or tampered client](#threat-model-a-malicious-or-tampered-client)
  - [[D1] On-behalf-of forwarding to a downstream service](#d1-on-behalf-of-forwarding-to-a-downstream-service)
- [LOW / operational (DEPLOYMENT)](#low--operational-deployment)
- [CVE inventory (consulted)](#cve-inventory-consulted)
- [Deployment checklist (invariants the code depends on)](#deployment-checklist-invariants-the-code-depends-on)
  - [TLS / private ACME (FreeIPA)](#tls--private-acme-freeipa)
- [Architecture note (Python + MCP SDK)](#architecture-note-python--mcp-sdk)
- [The test suite](#the-test-suite)
  - [Three layers](#three-layers)
  - [Running the unit tests](#running-the-unit-tests)
  - [What is in each test file](#what-is-in-each-test-file)
  - [Traceability (standard or finding to test)](#traceability-standard-or-finding-to-test)
  - [Honest limits](#honest-limits)
- [Verified](#verified)

---

## Standards compliance (what we conform to, and where)

| RFC | Requirement | Where it lives |
|---|---|---|
| RFC 2743/2744 GSS-API | distinguish `GSS_S_COMPLETE` vs `GSS_S_CONTINUE_NEEDED` | `spnego_auth.authenticate` gates on `ctx.complete` - the basis of the [C1] fix |
| RFC 4120 Kerberos V5 | replay cache MUST (§3.2.3); ~5-min clock skew; AP-REQ/AP-REP | enforced by the system MIT krb5 the acceptor calls; rcache left on [R1] - proven live (a reused token is rejected "Request is a replay") |
| RFC 4121 krb5 GSS mechanism | the only mechanism we accept | mech pin in `spnego_auth` (`_ACCEPTED_MECHS`) |
| RFC 4178 SPNEGO | negotiation wrapper (krb5 only, single-leg) | accepted; multi-leg never treated as complete [C1] |
| RFC 4559 SPNEGO HTTP | `WWW-Authenticate: Negotiate` challenge; `Negotiate <base64>` header; §6 headers unprotected → TLS required | server issues the challenge and parses the header. The bridge refuses a non-`http(s)` scheme outright, and refuses `http://` except to `localhost`, `127.0.0.1` or `::1`, where the token never leaves the machine. Anything remote uses HTTPS. [CL1] |
| RFC 5929 / 9266 channel binding | (not implemented - see [CB1]) | residual; low relay risk on Linux/HTTP |

---

## CRITICAL

### [C1] Acceptor must not treat an incomplete context as authenticated
Status: fixed by construction. An acceptor that sets the context "complete"
and fills the username before the GSS handshake finishes (never checking
`GSS_S_CONTINUE_NEEDED`) enables an NTLM-multi-leg pre-auth bypass. The Python
acceptor (`spnego_auth.py`) cannot: it gates strictly on `ctx.complete` (the real
GSS status per RFC 2743/2744), pins the mech to krb5/SPNEGO, rejects NTLM tokens
up front, and validates the principal. A half-finished context is never
authenticated.

*Verified:* live on the lab host (valid SPNEGO + raw-krb5 → principal; garbage, NTLM,
no-header, replay all rejected) and by hermetic unit tests including an explicit
`INCOMPLETE`-context case.

*Deployment:* krb5-only (no `gss-ntlmssp`) is still recommended hygiene so
SPNEGO cannot even offer NTLM; it is no longer the sole thing standing between
you and a bypass.

---

## HIGH

### [R1] Replay protection (RFC 4120 §3.2.3 MUST) stays ON
Status: fixed by default. Do not set `KRB5RCACHETYPE=none`: it disables a
MUST-level control and makes a logged `Authorization` token replayable within the
~5-min skew window. The bridge mints a fresh token per request (unique
authenticator), so the cache stays on with no churn. Proven live: a reused token
is rejected with the GSS reason "Request is a replay". nginx omits the
`Authorization` header from its access log.

### [K1] Keytab theft on process compromise → service impersonation
Status: residual (accepted) and deployment. The service process reads the keytab
directly: `/etc/mcp-server/krb5.keytab` is `root:<svcgroup> 0640` and the service
account can read it, because the in-process acceptor needs it. There is no
keytab isolation. Code execution in the service process therefore yields the
keytab, and with it the ability to impersonate `HTTP/mcp.example.internal` from
anywhere on the network - not just from this host - until the key is rotated. This
is not contained; it is an accepted risk.

What genuinely reduces the likelihood today, and nothing more:
- The systemd sandbox is real and running (verified on the host):
  `MemoryDenyWriteExecute=yes` (works with CPython + gssapi under the full
  sandbox), `ProtectSystem=strict`, `NoNewPrivileges=yes`, `PrivateTmp=yes`,
  empty `CapabilityBoundingSet`, syscall filter. This raises the bar on turning a
  bug into code execution and blocks the usual escalation from there.
- nginx requires a valid Kerberos ticket before the app is reachable at all.
  An unauthenticated attacker cannot reach the process, so the exposure is to
  authenticated realm principals and to bugs in the acceptor path, not to the
  internet. (The two unauthenticated locations described in [NG1] serve static
  provisioning files and the ACME challenge; neither reaches the app.)

This acceptance assumes forwarding is off. If [D1] is enabled the prize grows:
the same stolen keytab additionally lets an attacker act as any user who has
called this server. Two bounds hold and one residual remains.

It holds that they cannot synthesise a ticket for a user who never authenticated
here, because protocol transition is off. It also holds that the KDC confines
them to the allowlisted targets, because [D1] refuses a forwarded TGT outright
(`is_narrow_evidence()`), so the credentials this process legitimately holds are
narrow evidence credentials that the realm's `servicedelegationtarget` list does
constrain. An earlier revision of this section said the opposite; it was written
before the discriminator was found, and it was wrong.

The residual: refusing to use a forwarded TGT is not the same as never receiving
one. MIT composes the credential during accept, so a caller who delegates puts
their TGT in this process's hands for the length of one request before it is
refused and dropped. An attacker with code execution here, not merely the keytab,
could harvest that. Two things bound it. The shipped client never delegates
([CL1], asserted by tests), so there is normally nothing to harvest; and a
delegating caller is by definition running modified software, which is a
different incident. Note the distinction from keytab theft: this residual needs
code execution on this host, while the paragraph above needs only the key file.

This is a decision worth making deliberately rather than inheriting, based on the
accurate version: the increment over "be this service" is bounded by what a
delegating caller could reach, in a fleet where no shipped client delegates.

Response to suspicion of compromise: rotate the keytab (`ipa-getkeytab` for
the SPN, which bumps the kvno and invalidates the stolen key), then restart the
unit. Treat any unexplained process compromise, host compromise, or backup/image
leak of `/etc/mcp-server/` as a rotation trigger. Do not wait for proof of use.

*Deployment:* one keytab contract, no alternatives - see checklist item 2. [K1]

> Optional future hardening (not deployed, not required): the standard answer
> to this residual is gssproxy, which holds the keytab out-of-process
> (`root:root 0400`) and hands the service only GSS operations over a socket, so
> process compromise buys the use of the credential while the process lives
> instead of the key itself. It is a real reduction and a real operational cost
> (a second daemon, its own mech.d plugin config, `GSS_USE_PROXY=1` in the unit,
> and a keytab custody model that differs from the one above). It has never been
> deployed here. If you pick it up, treat it as a new deployment mode with its own
> verification rather than a flag on this one.

### [SC1] `curl | sh` as root at enrollment → fleet-wide RCE on publisher compromise
Status: residual, accepted risk, not fixed. The label understates it; the finding
below states the full cost. The client kit is not signed. What protects it is TLS
and a CA pin; the rest is accepted.

Signing on the host that serves the files does not fix this. A signature
defends against a compromised publisher, so a signing key held by the publisher
defends against nothing the transport did not already cover, while costing a
duplicated verifier on every client and an out-of-band key to distribute. If you
want this closed, the key has to live somewhere the serving host cannot reach:
sign offline, or ship the client as a signed package in the base image.

What the clients actually do now.
- Artifacts are fetched over HTTPS from the publishing host. The scripts
  still never pipe a download to a shell: `install-bridge.sh` is written to a file and
  then executed, so there is no window in which a truncated download runs.
- The first download, `setup.sh` on Linux and `setup.ps1` on Windows, happens
  before the machine trusts the realm CA, while the publisher's certificate is
  issued by it, so it cannot rest on the system trust store. The provisioning
  page fetches the realm CA over plain HTTP and pins that download to it (`curl
  --cacert`, `curl.exe --cacert` on Windows) only when its SHA-256 matches the
  value delivered out of band. On Linux `--ca-cert-file` hands the same copy to
  `ipa-client-install`, which in its one-time-password mode otherwise fetches the
  CA over plain HTTP and checks nothing. macOS trusts the checked CA before its
  download, as it already did.
- On an enrolled Linux host the TLS leg is pinned to the realm CA
  (`/etc/ipa/ca.crt`), which `ipa-client-install` has just placed there. That
  narrows the hop from "any public CA" to "the CA this host was enrolled against".
  If the publisher's certificate does not chain to the realm
  CA, `setup.sh` announces it and retries on the system trust store, so at such a
  site that leg rests on public-CA TLS with no pin at all. That fallback does not
  arise when the MCP host serves the bundle, which is the default: its
  certificate is issued by the realm CA through FreeIPA's ACME service, so an
  enrolled machine fetching
  `install-bridge.sh` from it validates against the realm CA pin without the
  system-trust-store fallback. Proven live. The pin is no weaker in that
  arrangement, and in practice stronger than a publisher with a publicly issued
  certificate.
- On Windows, WSL is not enrolled and has no realm CA, so `client/setup.ps1`
  installs the realm CA into WSL's trust store and into Windows' machine trust
  store, and pins it by SHA-256 (`-CaSha256`). That hash, delivered out of band,
  is now the only out-of-band trust root anywhere in the Windows path, and it
  survives the removal.
- `JsoncEdit.ps1` is fetched on plain TLS, and its pinned digest was removed for
  the same reason the signing chain was: the digest was substituted by the
  publisher into a script the publisher serves, so it only ever proved that host
  agreed with itself. Against a network attacker it added nothing TLS did not
  already give, and against a compromised publisher it added nothing at all. The
  helper now gets exactly the trust `install-bridge.sh` gets before being executed as
  root. One trust level for everything from that host, stated once, honestly.

What is accepted, in exactly these terms: a compromised publisher can serve
anything. It serves `install-bridge.sh`, which runs as root, and it serves the bridge.
No client-side control would notice. The clients verify that they reached the host
they were told to reach, over TLS, and nothing whatsoever about what that host chose
to hand them. Beyond that we hope the publishing host is not compromised. That is
the entire control on this axis and it is written that way on purpose. When the MCP host serves the bundle, which is the default, the serving host is
the MCP host, so this is the same host [K1] already treats as security-critical;
it does not make the risk smaller.

What the remaining posture does still buy, and no more:
- a network attacker who cannot terminate TLS for the publishing host cannot
  substitute bytes;
- on enrolled Linux where the pin holds, an attacker holding a mis-issued public
  CA certificate for the publisher's name still cannot, because the realm CA pin
  excludes the public PKI from that hop;
- no `curl | sh`, so no partial-download execution.

Deployment obligations (yours, not the code's).
1. Treat the publishing host as a fleet-wide root-code-execution dependency. It is
   one. Give it the custody, patch cadence, access control and monitoring you give
   the KDC. This is the compensating control, and it is operational, not technical.
2. Deliver the realm CA's SHA-256 out of band (MDM, Intune parameter, kickstart,
   printed handout) for every workstation: it is `-CaSha256` on Windows, and on
   Linux and macOS the provisioning page checks the CA against it before the first
   download. Read it once from an enrolled host with `sha256sum /etc/ipa/ca.crt`.
   On Windows, unpinned means the CA is not installed, which makes the MCP step
   fail closed rather than trust-on-first-use.
3. If you serve the bundle from a separate host (`--no-serve-client` plus an exported
   copy), prefer one whose certificate chains to the realm CA, so the Linux pin
   actually holds instead of falling back. The default, the MCP host serving the
   bundle, satisfies this by construction, because the MCP host's certificate comes
   from the realm CA over FreeIPA ACME.

If you want real publisher-compromise protection, there are two options and both
move the trust root off the publishing host.
1. Sign offline, with a key that never touches the publisher: an airgapped or
   HSM-held key that signs artifacts before publication. This is what the removed
   chain was mistaken for.
2. Ship the client in a signed RPM in an internal dnf repo, via kickstart or the
   base image. Still the strongest option, because it moves the trust root onto
   the distro's existing package-signing chain, which is already operated, already
   has key custody, and is verified on every install with no parameter to pass and
   no second implementation to maintain.

### [S1] A session id is never a bearer credential
Status: fixed structurally, no session exists. The server runs the MCP SDK
in `stateless_http=True` mode, so there is no server-side session and no
`Mcp-Session-Id` acting as a bearer - every request is independently
Kerberos-authenticated by the ASGI middleware before the MCP layer runs. This is
strictly stronger than binding a session id to a principal (there is nothing to
steal or reuse), and it pairs exactly with the bridge's per-request tokens. The
bridge forwards an `Mcp-Session-Id` opaquely if it ever sees one and never treats
it as a credential; the server issues none and honours none. Verified
by the SDK smoke test (a `tools/call` succeeds and the tool reads the per-request
principal from the ASGI scope; no-auth/NTLM → 401).

---

## MEDIUM

### [C2] Explicit SPN (never the default acceptor name)
Status: fixed. `make_acceptor_creds` requires a hostbased SPN and acquires
acceptor creds for it only - a ticket for any other keytab principal is refused.

Narrowed by [D1] when on-behalf-of forwarding is enabled. The SPN is still
explicit and still the only one accepted. What changes is the credential's role:
with `MCP_DELEGATION` set it is acquired `usage='both'` rather than `usage='accept'`,
so it can also initiate outbound. Default remains `usage='accept'`, receive-only.
The delegation path also names an explicit ccache rather than inheriting the
ambient `KRB5CCNAME`, which would otherwise let the service initiate as whatever
principal happened to be cached in its environment.

### [C3] The principal is untrusted input
Status: fixed (validation) and deployment (downstream). Validated against a strict
allowlist regex; authorize on the full `user@REALM`. Note the regex intentionally
permits the `/` instance separator (legit `host/fqdn`), so a value like `../x@REALM`
is *syntactically* valid - any tool using `krbUser` in a path/SQL/shell must still
sanitize; prefer `principal` for decisions.

### [C4] No information disclosure
Status: fixed. GSSAPI/keytab/SPN detail and the principal are audited
server-side only; the client gets a bare 401/403.

### [S2] Authentication ≠ authorization (per-tool, by IPA group)
Status: fixed. Authorization lives in `server/authz.py` (who may call a tool)
and `server/delegation.py` (`TOOL_TARGETS`: what a tool may call onward). Both are
security-owned and carry no MCP dependency, so they are unit-testable on their
own. `TOOL_GROUPS` maps each tool to the
set of IPA groups whose members may call it (union; `ANY_AUTHENTICATED` for open
tools); a tool with no entry is denied. `authorize_tool()` resolves the caller's
groups via `ipa_groups()` and returns `(allowed, detail)`; the detail (matched
groups, or `no-group`/`no-policy`) is written to the audit log. `mcp_server.require()`
calls it as the first line of every tool and audits the decision either way.

`TOOL_TARGETS` is security-owned in-code policy and takes an operator overlay.
It works as two layers with one trust level between them. The in-code dict in
`delegation.py` is the reviewed floor and ships empty, because a real target is
a real hostname and this repo has none. At import, `delegation.py` runs
`TOOL_TARGETS.update(_targets_from_env(os.environ.get('MCP_DELEGATION_TARGETS')))`,
merging an operator overlay parsed from that environment variable. The overlay is
not a weaker channel: it arrives from a root-owned `EnvironmentFile` read by the
systemd unit, exactly like `MCP_DELEGATION` itself, and a collision with an
in-code row is fatal rather than resolved by precedence, so a deployment can
never silently redirect a target a reviewer approved. The full grammar, the caps,
and the fail-at-import behaviour are in [D1] under "Where targets come from".

The group lookup is now real rather than stubbed: `ipa_groups()` calls
`os.getgrouplist()` (nss → SSSD), with no subprocess. It fails closed (any error →
empty set → deny) and validates the local part against a strict regex before
touching nss (so junk never reaches the resolver). The allow path is now tested both
in isolation (`test_authz.py`: in-group allows, out-of-group / extra-groups /
unknown-tool deny, union, fail-closed lookup) and end-to-end through the SDK
(`test_mcp_server.py`: `restart_service` runs for an `mcp-operators` member, denied
otherwise).

SSSD decides how fresh that answer is. Its defaults reuse an answer for 90 minutes
and keep it on disk, so it survives a reboot: on a live deployment a user added to a
group stayed refused through a host restart, and a user removed from a group keeps
access for just as long. `run.sh` step 2b therefore writes
`/etc/sssd/conf.d/50-mcp-authz-nocache.conf`, which sets `entry_cache_timeout = 1`
for the IPA domain and `memcache_timeout = 0` (SSSD's in-memory cache), and
`verify.sh` check 11 confirms SSSD applied it. SSSD cannot switch its cache off
entirely; one second is the shortest timeout its maintainers recommend. The cost is
a few LDAP lookups against IPA for a tool call that comes more than a second after
the previous lookup of that user. One gap remains: while IPA is unreachable, SSSD
answers from its cache (offline mode), so a removal takes effect only once IPA
answers again. Closing it would mean asking IPA directly and denying when it does
not answer, which this code does not do.

Operating it (DX): the common change - who may call a tool - is a FreeIPA group
membership edit (add/remove the user in `mcp-operators` / `mcp-users` in the IPA web
UI), no code and no deploy; it applies at the user's next call. Only a
structural change (a new tool, or changing which group(s) a tool requires) edits
`TOOL_GROUPS`, which is a code review + deploy. Requires the server host to be
IPA-enrolled with SSSD resolving the relevant groups (`getent group mcp-operators`).

### [S4-EDITOR] Optional browser editor for `TOOL_GROUPS` (DISABLED BY DEFAULT)
Status: shipped, off by default. `server/authz_editor.py` adds an opt-in browser
editor for the per-tool policy. It was designed from a dedicated 19-agent CVE +
spec + threat review; the design decisions below are load-bearing.

- Disabled by default, and disabled means *absent*. `build_editor()` returns
  `None` unless `MCP_AUTHZ_EDITOR` is truthy and a valid `MCP_POLICY_ADMINS`
  allowlist is set (enabling with no valid admins logs and stays off - fail-closed).
  When off, the dispatcher is never installed, so the running server is
  byte-identical to before and `/admin/*` does not exist. No CVE/CSRF surface is
  added unless you deliberately turn it on.
- Reuses the proven auth, adds none. The editor sits behind
  `SpnegoAuthMiddleware`, so every request already passed the [C1] completeness
  gate, mech pin, and principal validation, and the principal is on the scope. It
  writes no new authentication code.
- Its own gate is code/config-pinned and separate from the policy it edits.
  Access is an exact-match principal allowlist (`MCP_POLICY_ADMINS`), not an IPA
  group (an IPA/KDC compromise must not mint a policy-admin) and not `admin@REALM`.
  Because the gate is not a `TOOL_GROUPS` entry, no edit can open the editor to
  others, add a policy-admin, or lock admins out of the editor.
- CSRF: Negotiate is ambient like a cookie, so the state-changing `PUT` enforces
  (fail-closed) an exact same-origin `Origin`, `Sec-Fetch-Site == same-origin` when
  present, and a strict `application/json` Content-Type checked from the header
  before the body is read (a JSON parser that ignores Content-Type cannot be relied
  on for this). There is no `GET`/simple-request path to the mutation and the app
  emits no CORS. The HTML is returned in-memory (no `FileResponse`) under a
  per-response nonce CSP.
- Persists data, never code. `PUT` writes a schema-validated JSON overlay
  (`authz.write_policy`: validate → atomic tmp+fsync+`os.replace` → apply), never
  rewrites `authz.py` (which would be RCE + a CODEOWNERS bypass). The reviewed
  in-code defaults remain the fail-safe floor: the overlay is merged *over* them,
  so a missing / corrupt / wiped file degrades to the reviewed defaults, never to
  open. A tool name is the one thing a file may get wrong, because a deploy can
  rename or remove a tool after the file was saved: the entry of a renamed tool
  follows it (`formerly` in `register_tool_policy()`), and the entry of a tool that
  is gone is left out until the next save drops it. Neither can open anything: a call
  to a name the code does not register is denied. The start-up event
  `authz_editor.enabled` says whether the file was taken (`policyLoaded`) and which
  entries moved or were left out (`loadDetail`). `PUT` accepts registered names only.
  `PUT` requires `If-Match` (428 if absent, 412 on mismatch) so concurrent
  admins can't lose-update. Every change emits a `policy.change` `{before, after}`
  audit event.
- Residuals (accepted, documented): (1) once enabled, the policy file is writable
  by the service, so an in-process RCE could persist a policy change across restart;
  the reviewed default remains the floor, and the max-hardening upgrade is to move the
  write into a separate privileged helper so the serving process keeps the file
  read-only. (2) The editor's unique power (remapping tool→group) is exactly what
  CODEOWNERS review catches, whereas *who-may-call* is already zero-code via IPA
  groups - so prefer leaving it off and only enable it where a live remap capability
  is genuinely wanted. A policy-admin is effectively root over the tool surface: keep
  the allowlist tiny.

Enabling it: uncomment the four `Environment=` lines + `StateDirectory` in
`mcp-server.service`, uncomment the `location /admin/` block in `nginx-mcp.nginx`
(it deliberately breaks the strict global CSP so the app's nonce CSP applies to that
page only), create the state dir, and restart. The admin's browser must trust the
host for Integrated Auth (as it must to reach the server at all). View at
`https://mcp.example.internal/admin/authz`.

On a workstation that is not joined to the realm, a browser left to itself has
no ticket to answer the challenge with and will prompt in a loop no matter what
is typed. The browser relay ([BR1]) signs the Windows browsers in, a browser
that runs where the credential is does the same (client/README.md, "Reaching a
Kerberos-only web page from Windows"), and `curl --negotiate` against
`/admin/authz.json` skips the browser entirely. The relay passes the browser's
own `Origin` and `Sec-Fetch-*` headers on as they are, so the defences listed
above see what they would see from a browser that held the ticket itself.

### [U1] Files sent to tools
Status: by design (server/uploads.py, tests/python/test_uploads.py). A tool that
receives a file opens a slot; the caller PUTs the bytes to `/uploads/<id>`; the
tool takes them on its next call.

- **The address is not a credential.** The PUT goes through SpnegoAuthMiddleware
  like any request, and a slot accepts bytes from, and gives them to, only the
  principal who opened it. Another principal gets the same 404 as an unknown id,
  so ids cannot be probed. A slot id in a log or a transcript is worth nothing.
- **One file, as declared.** Type (exact match against the tool's allowlist, no
  parameters), exact size (Content-Length required and equal; a longer body is
  cut off and discarded), and SHA-256 when given. A failed send leaves nothing
  and may be repeated until the slot expires.
- **Bounded.** Slots held in memory for a set time, a set number open per
  principal, a spool quota counted when a slot opens, a per-file cap the tool can
  only narrow; each a site.env key with a default (README). nginx lifts its 1 MB
  body cap for `PUT /uploads/` alone, to the per-file cap run.sh renders from the
  same value the server reads,
  and streams the body ([C6]); the server answers 401 from the headers, before
  reading any of it.
- **Never interpreted here.** Bytes land in the unit's private CacheDirectory
  (0700, files 0600, O_EXCL|O_NOFOLLOW), are never decoded, parsed or logged, and
  are deleted when taken, when the slot expires, and at every start.
- **Browsers.** Kerberos is ambient in a browser, so a request marked
  `Sec-Fetch-Site` cross-site or same-site is refused, and nothing answers a
  CORS preflight, which a cross-site PUT needs.
- **Residual.** A tool decides what it accepts; a careless tool that forwards a
  file unchecked is that tool's flaw. The spool shares the host's disk.

### [C6] Bound unauthenticated work
Status: fixed. Oversized/garbage tokens rejected before crypto; nginx rate/conn
limits; 1 MB body cap.

### [CB1] Channel binding unenforceable behind TLS-terminating nginx
Status: residual (low risk here). python-gssapi could pass channel bindings, but
the app never sees the TLS layer (nginx terminates it), and GSS binding is
fail-open. Relay risk is low on Linux/FreeIPA (the weaponized corpus is
Windows/SMB; a curl/MIT client derives its SPN from the URL host). *Option for max
assurance:* validate SPNEGO at nginx with a maintained module and require binding.

### [NG1] nginx hardening
Status: fixed, with one open item named at the end of this finding. TLS 1.2/1.3
+ modern ciphers, HSTS, `nosniff`, tight CSP (`default-src 'none'; frame-ancestors
'none'`); 1 MB body cap plus body/header timeouts; access log omits `Authorization`;
`X-Forwarded-For` overwritten, not appended; UNIX-socket backend; :80→:443.
Server-level `limit_req`/`limit_conn` are set as defaults so that any location which
declares none inherits them.

What the vhost serves, stated precisely. An earlier revision of this finding
said the vhost "serves no static files at all". That was wrong, and wrong in
the direction that matters, because both exceptions are unauthenticated by
construction. There are exactly two:

1. The ACME challenge path on :80. `location ^~ /.well-known/acme-challenge/`
   serves from the webroot and is exempted from the HTTPS redirect inside a
   `location` block, not by a server-level `return`. It must be reachable without
   a ticket because the CA has none. See the TLS/ACME subsection for the failure
   mode when this is got wrong: issuance succeeds and the first *renewal* silently
   fails.
2. The client-bundle location on :443, present by default. run.sh replaces the
   `{{CLIENT_LOCATION}}` marker with a static `location ^~ $CLIENT_PATH` (default
   `/client/`) serving the client bundle (the client files plus the provisioning page).
   `--no-serve-client` replaces the marker with nothing, in which case the only
   unauthenticated path left is the ACME challenge one above. When the block exists it is
   deliberately unauthenticated, and that is required rather than incidental:
   nginx does not gate the API, the SPNEGO check lives in the application behind
   `location /`, so a static location never reaches it, and a machine being
   provisioned has no Kerberos ticket yet. Anything it must fetch in order to get a
   ticket cannot itself demand one. The files are provisioning scripts, not secrets.
   [SC1] is the finding that prices what serving them costs.

The generated client block deliberately declares no `limit_req`/`limit_conn`, so
it inherits the tighter server-level values instead of being the one uncapped
unauthenticated path on the host. Do not add a limit there without meaning to
*replace* the server-level ones: nginx does not merge them.

Open item (not fixed): the client-distribution block does not carry the security
headers. `add_header` is not inherited into a location that declares any
`add_header` of its own, and the generated block sets `add_header Cache-Control
...`. That single line stops HSTS, `nosniff` and the CSP from applying, so the one
unauthenticated location on the host is served without them. The block is emitted
from the `CLIENT_BLOCK` heredoc in `server/install/run.sh` (section 7), not from
`nginx-mcp.nginx`, so it cannot be fixed by editing the vhost template. The fix is
to restate the three server-level `add_header` lines inside that heredoc alongside
the existing `Cache-Control`. Until that lands, this stays open. It is low
severity (static provisioning scripts, no credentials, no app surface) and it is
still a gap, so it is written down rather than rounded to fixed.

### [CL1] Clients: no token over plaintext, no credential delegation
Status: fixed. The bridge refuses a scheme that is not `http`/`https` outright,
refuses `http://` to any host other than `localhost`, `127.0.0.1` or `::1` (where
the token never crosses a wire), and requests GSS init flags without
`delegate_to_peer` - so a compromised server can never obtain a forwardable TGT.

This applies to all clients, not just the bridge. The Windows workstation kit
enforces the same posture two ways: `GSSAPIDelegateCredentials no` in the managed
`ssh_config` block, and `forwardable = false` in the generated `krb5.conf`. The
second is strictly stronger, not a duplicate - a non-forwardable TGT cannot be
delegated even by a misconfigured client. Note the consequence: it also forecloses
the *evidence-based S4U2Proxy* path (calling another service as the caller).
[D1] now ships this (off by default), so this is no longer hypothetical: a
workstation provisioned with the default cannot use it until `forwardable`
changes.

Both kits that write `krb5.conf` now expose that as a switch, off by default:
`setup.ps1 -Forwardable` and `setup-macos.sh --forwardable`. macOS previously
hardcoded `false` with no way to opt in, so a Mac could not use [D1] at all.

Linux does not go through either: `ipa-client-install` writes `krb5.conf` and
FreeIPA's default is `forwardable = true` (verified on three enrolled hosts), so
an enrolled Linux workstation can already forward. The asymmetry is worth stating
because it produces a confusing failure: in one fleet, provisioned one way, the
Linux users' on-behalf-of tools work and the Windows and macOS users' do not.
The refusal is a KDC `KDC_ERR_BADOPTION`, reported by the server as
`kdc-badoption:check-rule-target-and-caller-forwardable`, which names both
suspects because it cannot tell them apart.

`krb-put` sends a file or folder to a WebDAV folder with the user's own ticket, so
a path or URL that came from model output can publish a local file to any realm
host the user could write to by hand. The rules are the ones `--fetch` has, https
and realm hosts only with no redirect followed, plus what a write needs: a
symlink anywhere in the source stops the run before a packet moves, nothing is
written over without `--replace`, nothing at the destination is ever deleted, and
the destination must already exist. It runs only where the ticket is, so the
forwarded socket gives a shared host no way to send.

The git relay (`--git-listen`, used by `krb-git` from a host with no ticket)
keeps the same posture with one more surface, because it is an HTTP proxy that
git talks to. Every request git makes to it is re-issued from the workstation
over `https` to a host inside the realm suffix, with a fresh `Negotiate`
header; anything else is answered with a refusal before a connection is opened:
a `CONNECT` (nothing can be added inside a tunnel, so an `https://` remote is
mapped to `http://` on the shared host for the one invocation instead), a host
outside the suffix, and any 3xx from the host. An `Authorization` header git
was given is discarded rather than forwarded, and `WWW-Authenticate` is
stripped from replies so a 401 is final to git rather than a prompt. On the
shared host the port git is pointed at is loopback, and the forwarder behind
it refuses any connection whose uid, read from the kernel's TCP table, is not
its own, so the port carries the socket's `0600` across the one hop TCP adds.
`test_krb_git.py` covers each refusal.

### [BR1] The browser relay on a Windows workstation
Status: by design, with the residuals named at the end
(`client/bridge/mcp-krb-bridge.py --browser-listen`,
`client/install-browser-relay.sh`, step 7 of `client/setup.ps1`). What has been
run on a real workstation and what has not is under [Verified](#verified).

A Windows workstation is not joined to the realm and its ticket lives in WSL
([CL1]), so a Windows browser has nothing to answer a `Negotiate` challenge
with. The relay gives the browsers of one Windows account the use of the ticket
without moving it. It is a port on the PC's loopback, served from inside WSL by
the account that holds the ticket, and those browsers use it as their proxy for
`https://` addresses under the realm's domain. It ends the browser's TLS
connection with a certificate of its own, adds a fresh `Negotiate` header to
each request, and sends the request over https to the real host, whose
certificate is checked against WSL's trust store.

That is an interception of one account's realm traffic, on that account's PC,
by a process of the same person, and it is asked for. Everything below is about
keeping it to exactly that.

**What crosses to Windows.** Pages. The ticket stays in WSL, and so does every
token made from it: a token is put on the request inside WSL and leaves only
towards the realm host it was made for. The relay takes the `Negotiate`
challenge out of a host's answers, so the browser is never led to ask its user
for a password the realm did not give them. Windows gets no ticket and no
Kerberos configuration.

**Who can reach the port, and what stops them.**

| Who | What they could try | What happens |
|---|---|---|
| Another account on the PC, or a service | connect to the port; Windows' loopback is shared by every account | Each connection is asked for a TLS client certificate, and the relay serves the one certificate it was given at set-up. That certificate's key was made in the Windows key store of the browsers' account, cannot be exported, and never reaches WSL. A caller that shows none is told so on a page and nothing more; one that shows another fails the handshake. For a caller that has not shown it, the relay sends no request to a realm host and makes no token. |
| The same caller | take every connection the relay serves, so that the browser gets none | The relay serves 256 connections at once. When all are taken and another arrives, it closes the one it has waited for longest among those that have not shown the certificate, once that one has had a quarter of a second for what it is waited for. A connection that has shown the certificate is never closed to make room. Connections that are opened and left alone therefore keep nobody out. New ones that arrive without end can slow the browser; see the residual below. |
| The same caller | make the relay's memory grow with what it asks | What the relay remembers of hosts is held for the 256 used last: the certificates it made for them, and which of them it found untrusted. Of a request that comes without the certificate it keeps nothing. |
| A page on another site, in the user's own browser | make the browser send a request to a realm host, for the relay to sign | The relay reads the label every current browser puts on a request (`Sec-Fetch-Site`), which a page can neither set nor remove. A request that another site caused gets a ticket only when it is the user following a link. A request that changes something gets one only when it comes from the site itself, from the user, or from a page on a realm host, and one that carries no label at all gets a ticket for a read only. That is the line a `SameSite=Lax` cookie draws, and a browser that holds the ticket itself draws no such line. |
| A host outside the realm | be reached through the relay | The proxy rule sends realm https addresses to the relay and nothing else, and the relay refuses a tunnel to any other host. It is no open proxy. |
| A realm host | get more than a signed-in request | It receives a token for its own service name. The bridge never delegates ([CL1]), and an `Authorization` header that a page set itself travels as it is, with no ticket beside it. |
| A host whose certificate WSL does not trust | have the relay vouch for it | The relay does not answer for it. The tunnel is joined to the host unread, the browser meets the host's own certificate and warns as it would without a relay, and nothing can be added to such a tunnel, so it carries no ticket. |
| Somebody who takes the port first, while WSL is down | stand in for the relay | They hold no key under a certificate the browser trusts, so the browser's handshake fails and nothing is read or altered. They learn which realm host names the browser asked for, and realm pages do not load until the relay has its port again. At set-up the installer refuses a port on which anything but the relay answers. |
| Whoever reads the relay's signing key (`ca.key`, mode 0600, in the WSL home of the ticket's owner) | pose as a realm site | Only towards the one Windows account that trusts the relay, and only for names under the realm's domain. The same reader holds the ticket cache already, which is worth more. |

**The certificates.** Three levels, all made with the `openssl` command inside
WSL:

- The top certificate is what Windows is told to trust, in the Trusted Root
  store of one account (`Cert:\CurrentUser\Root`), never the machine's. Its key
  signs the certificate below it once and is kept nowhere.
- The signing certificate below it makes one certificate per realm host, when
  the host is first asked for, valid for seven days. Its key stays in WSL. The
  certificates it makes are held in the relay's memory, and no file of them is
  kept.
- Both authority certificates carry a critical name constraint that permits the
  realm's domain and excludes every IPv4 and IPv6 address, an extended key
  usage of server authentication alone, and a validity of two years. The limit
  is written into both because every verifier honours it on the lower one and
  some skip it on a certificate they were told to trust, which is also why the
  trusted certificate signs no site itself.

The realm's own CA is deliberately no part of this. A certificate under the
realm CA that could answer for every realm host would be believed by every
machine in the realm, and its key would sit on a workstation. The relay's own
authority is believed by one account on one PC and cannot name anything outside
the realm's domain.

`setup.ps1` does not take those limits on the word of the script that made the
certificate. Before Windows is asked to trust it, the installer reads the
certificate and refuses it unless it is exactly that shape: the relay's name,
self-issued, an authority with one level below it, a key that may sign
certificates and nothing else, server authentication only, the name constraint
for this domain byte for byte, two years at most, an elliptic-curve key on
P-256 signed with SHA-256. The domain is written in the constraint alone: a
certificate's name holds 64 characters, and a domain can be longer. The
installer then prints the thumbprint, and Windows puts its own question to the
person, which is their consent. Tests hold the bridge to the same bytes the
installer demands, for a short domain and for the longest a DNS name can be.

**The Windows half is per account, and fails closed.** Nothing is written for
the machine. What has to hold is only read first (an elevated PowerShell that
runs as the owner of the desktop, no proxy in Windows' own settings, a bridge
in WSL), and a workstation that does not qualify is left exactly as it was.
After that the order is fixed: the client certificate, the task that keeps WSL
running, the relay, the trusted certificate, a check that the relay answers
this account and refuses a caller without the certificate, and only then the
browsers' policies. A failure anywhere after the first change takes the
policies, the task and the relay's unit away again, so no browser stays pointed
at a relay that was not checked. A browser that already has a proxy policy from
somebody else is never touched.

**Removal does not depend on a record.** Each piece carries the kit's own name:
the mark at the head of the proxy rule, the subjects of the two certificates,
the task's name. `uninstall.ps1` finds them by those, so a set-up that failed
before it could write the install manifest leaves nothing behind that cannot be
taken out, and a policy that is not the kit's is never removed. Inside WSL the
signing key goes with the unit, so nothing that could still sign for a realm
name outlives the relay.

**Residual.**

- *Programs of the same account.* Any program that runs as the browsers'
  Windows account can use the client certificate's key, because Windows offers
  a key to its owner's programs without asking, and can therefore use the relay
  while a ticket is valid. This adds nothing to what such a program has without
  a relay: it can start `wsl.exe` and use the ticket directly. The certificate
  separates accounts and does not separate one account's programs. Its key is
  held by Windows' software key store, not by a TPM.
- *The relay sees the account's realm traffic in clear*, inside one process in
  WSL that runs as the ticket's owner. It keeps none of it. It logs refusals
  and failures; `--browser-log-requests` adds one line per request with the
  method, the host and the path without its query, and the kit's unit does not
  pass that flag.
- *Whoever reaches the port can add lines to the log*, one for each refusal. A
  caller that leaves during its handshake, or after it without a request, adds
  none, because browsers do both in ordinary use, and connections closed to
  make room are counted in one line a minute at most.
- *A tunnel to an untrusted host is granted before a certificate can be asked
  for*, since no TLS is ended on it. A caller without the certificate can in
  that way obtain a plain TCP connection to a port of a realm host that shows
  an untrusted certificate. On a PC that reaches the realm directly this is a
  connection the caller could open itself. Where only WSL reaches the realm (a
  VPN client inside WSL), it is one the caller did not have.
- *Availability.* The relay stops when WSL does. A scheduled task keeps WSL
  running while the person is logged on and brings it back within five minutes
  of a `wsl --shutdown`; in between, realm pages fail with the browser's proxy
  error and nothing else is affected.
- *A flood slows the browser.* Until it has shown the certificate, the browser
  is one unknown caller among others, and another account can keep new ones
  coming. While all connections are taken, a new one waits up to two seconds
  for a place and is then told that the port is full. Certificates are made one
  at a time and for any name under the domain, whether or not a host has it: a
  browser that needs a new one waits behind those asked for before it, and one
  that asks for a host whose certificate is ready does not. A handshake that
  takes longer than a quarter of a second can be closed to make room, and one
  in which a person answers Firefox's question about the certificate takes
  longer. A tunnel passed through unread never shows the certificate, so a
  flood can close it a quarter of a second after its last byte. A flood large
  enough can keep new connections waiting for as long as it lasts. Connections
  that have shown the certificate are not closed for any of it.
- *What the browsers show.* Each one reports that it is managed, and its proxy
  setting is fixed by policy.
- *Who is not served.* An account that cannot elevate itself, a run with no
  desktop (MDM, SYSTEM), and a PC whose Windows already uses a proxy get no
  relay. `-WslFirefox` is their way to a Kerberos page.
- *Channel binding.* [CB1] applies to these requests as to every other.

---

## Threat model: a malicious or tampered client

The client bridge runs as the developer, with the developer's own Kerberos
ticket: it is a convenience layer that holds no trust of its own. A dev who edits
`mcp-krb-bridge.py` (or writes their own client) gains nothing they didn't
already have: they can already `curl --negotiate` as themselves and run
arbitrary code as their own user. Security lives entirely on the server, which
sees the real Kerberos principal and applies per-user / per-tool authorization. A
tampered client can only ever act as that developer - it cannot impersonate
anyone else (Kerberos), bypass auth (every request needs a valid ticket it can't
forge for another user), or reach a tool the policy denies.

| A malicious client attempts… | Server response |
|---|---|
| Forge/replay a token, present NTLM, oversized/garbage token | rejected before real work - completeness gate [C1], mech pin, size cap [C6], replay cache [R1] |
| Call a tool the dev may not use | denied by default [S2]; the attempt is audited with the real principal (`tool.call … allowed:false`) |
| Injection via tool arguments | args are untrusted (as always): the SDK validates them against each tool's schema; the tool code must still sanitize; per-tool authz limits who can even try |
| Flood / DoS | nginx per-IP rate + connection limits, 1 MB body cap; residual crypto cost is rate-limited [D1] |
| Poison / forge audit entries | the audit is JSON-encoded (control chars/newlines escaped - no log injection), the principal is regex-validated, attacker-controlled fields (tool name) are length-capped, and no token or raw args are logged (nginx omits `Authorization`) |

Decisive property: because Kerberos attributes every request to the real
principal and every tool attempt is audited, a malicious dev cannot act
anonymously or as someone else - abuse is least-privileged, rate-limited, and
fully attributable. The residual insider risk (misusing what they *are*
authorized to do) is bounded by per-tool RBAC and the security-owned policy,
rather than by trusting the client.

### [D1] On-behalf-of forwarding to a downstream service

Status: implemented, off by default. `server/delegation.py` lets a tool call a
downstream Kerberized service as the caller, so the downstream attributes the
action to the real human rather than to this service account. It uses
evidence-based S4U2Proxy constrained delegation and does not use protocol transition.

The trap. With the acceptor
credential acquired `usage='accept'`, `delegated_creds` is always `None`, no
matter what the caller sends. That reads as proof the whole approach is
impossible, and it is not: acquired `usage='both'` with a `client_keytab`, MIT
composes a credential naming the caller from the ticket they already presented.
Measured against a live KDC, not inferred. If you are here because a probe told
you evidence-based delegation cannot work from Python, check which usage the
probe asked for.

What is enforced, and by whom:

| Property | Enforced by | Holds against a hostile client? |
|---|---|---|
| Cannot act for a user who never called | the KDC (their ticket is the evidence) | yes |
| Cannot be pointed at a caller-supplied target | `delegation.TOOL_TARGETS`, keyed by tool name | yes |
| Cannot reach a target the realm has not approved | the KDC (`servicedelegationtarget`), which applies because a forwarded TGT is refused | yes |
| Cannot be handed the caller's full TGT | `delegation.is_narrow_evidence()` | yes |
| Off unless deliberately enabled | `MCP_DELEGATION` unset means no evidence is ever requested | yes |

The attack, and why it is now closed. A caller who sets `GSS_C_DELEG_FLAG`
hands this server their full forwarded TGT instead of a narrow evidence
credential. The realm's `servicedelegationtarget` allowlist does not constrain a
TGT, so using one would reach anything that caller could reach. Demonstrated on a
live KDC against `ldap@ipa`, which no rule permits:

    client does NOT delegate   ldap@ipa.example.internal  ->  refused
    CLIENT DELEGATES           ldap@ipa.example.internal  ->  ticket issued

`delegation.is_narrow_evidence()` refuses that credential, so the allowlist
applies to everything we actually use. The check reads MIT's
`GSS_KRB5_GET_CRED_IMPERSONATOR` (OID `1.2.840.113554.1.2.2.5.14`, MIT >= 1.16):
one buffer naming the impersonator for an S4U2Proxy evidence credential, an empty
set for anything else, a forwarded TGT included. It compares that name against
this acceptor's own principal, so a credential composed by some other service
does not pass either.

A hostile client cannot have it both ways. MIT sets that field in exactly one
place, `kg_compose_deleg_cred()`, on the accept path taken when the caller did
not set the flag, and sets it from the local acceptor's name. Nothing off the wire
reaches it, so it cannot be forged. Setting the flag routes MIT down
`krb5_rd_cred()` instead, which never sets it. The client's one lever picks the
branch, and the branch that would hand us the dangerous credential is exactly the
branch that loses the marker.

Verified on the live host, same caller both times, `GSS_C_DELEG_FLAG` the only
difference. The last column is the check bypassed, which is what shows it is
doing real work rather than agreeing with something else:

    non-delegating  narrow=True   trigger_build ALLOWED   bypassed ldap@ipa -> refused
    DELEGATING      narrow=False  trigger_build REFUSED   bypassed ldap@ipa -> TICKET ISSUED

Classification was stable over 200 iterations with no misclassification either
way, and costs ~0.1 ms in memory with no KDC round trip.

It fails closed. MIT older than 1.16, a python-gssapi without
`inquire_cred_by_oid`, a non-MIT mech, or any error returns `False`, which denies
forwarding. On such a platform [D1] does not work at all; that is intended,
because the alternative is forwarding credentials we cannot classify.

Ruled out as discriminators, so nobody re-derives them: `ctx.actual_flags` is
byte-identical in both cases (`delegate_to_peer` appears either way), as are
`cred.name`, `cred.usage` and `cred.mechs`; `cred.lifetime` differs only by
elapsed clock. "Is there a krbtgt in the exported ccache" fails too, because the
narrow case also has one, whose client is the service rather than the caller.
Two earlier probes concluded no discriminator existed by printing only the server
side with caller and service sharing a host.

`delegation.TOOL_TARGETS` is still the control a reviewer can read. Treat it
accordingly. It is security-owned, and
`tests/python/test_tool_policy_invariant.py` now enforces by AST inspection that
every `forward_header` call passes a literal tool name, that the literal is
the calling tool's own name, that a forwarding tool still calls `require()`
first, and that no target row names a tool which cannot forward. Those tests
were added when the KDC stopped counting as a second gate; a failure there is a
security regression, not a stale assertion to update.

What it does not mean. A hostile client gains no access it did not already
have: the onward ticket is issued *as that caller*, so it reaches only what they
could reach directly from their own machine with their own ticket. The server
lends no privilege. What changes is what the server holds, which is a [K1]
question, not a client-privilege question.

The shipped client never delegates ([CL1]), so this does not arise with the
software in this repo, and a modified one is now refused rather than trusted.
That property stopped
being incidental the moment `-Forwardable` existed: it is now the only thing
keeping our own users on the narrow side of the mechanism, so
`tests/python/test_mcp_krb_bridge.py::NeverDelegates` asserts both the bridge's
declared GSS init flags and the flags on the context it actually builds.

What the check does not do. It stops this server from using a forwarded TGT.
It does not stop a caller from sending one: MIT composes the credential during
accept, so the process holds it briefly before we refuse it. An attacker who
already has code execution here could harvest whatever a delegating caller sent,
which is a [K1] question and not one this check can answer. Our clients do not
delegate, so in practice there is nothing to harvest.

Cost, stated plainly. Enabling this narrows [C2]: the acceptor credential is
acquired `usage='both'`, so the keytab becomes usable for outbound authentication
and not only inbound. It also raises what a stolen keytab is worth, which
interacts with [K1] above: the prize grows from "be this service" to "be this
service, and act as any user who has called it, against the allowlisted targets".
[K1] was accepted against the smaller prize, so re-read it before enabling this.
The bound that remains is real: without protocol transition an attacker still
cannot synthesise a ticket for a user who never authenticated here.

Where targets come from, and why not only from code. The in-code
`TOOL_TARGETS` ships empty and a test keeps it that way, because a real
target is a real hostname and this repo has none. An operator names them in
`site.env` as `MCP_DELEGATION_TARGETS=tool=svc@fqdn[,...]`, which
`delegation._targets_from_env()` parses once at import and merges into
`TOOL_TARGETS` with `TOOL_TARGETS.update(...)`. So the effective policy at runtime
is the in-code rows plus the operator overlay, and [S2] describes it as the same
security-owned control seen from the authorization side.

That is deliberately the same trust level as `MCP_DELEGATION` itself: a
root-owned `EnvironmentFile` read by the systemd unit. The thing this file exists
to prevent is a caller-chosen target, and a caller cannot reach `site.env`;
neither can a tool author editing tool code. The overlay cannot override an
in-code row (a collision is fatal, not resolved by precedence, so a deployment
can never silently redirect a reviewed target), cannot name one tool twice, is
capped in entry count, rejects a non-FQDN or shell-metacharacter target, and
every parse failure raises at import so a typo stops the service instead of
leaving it serving a policy nobody read. `run.sh` validates the same grammar at
install time, plus that each named tool actually calls `forward_header`, so the
usual outcome is a message on the installer's terminal rather than a unit that
will not start.

One shipped tool forwards: `trigger_build`. It is the copy-me template for
forwarding tools and it is inert as shipped: with no `MCP_DELEGATION` and no
target it raises `no-target-policy` rather than falling back to the service
identity. Its HTTP call is left a stub on purpose: minting the ticket is the part
this repo owns and the part that is hard to get right, while the downstream REST
shape is site-specific, and a half-guessed request would be a worse starting
point than none.

Prerequisites, all outside this code:
- a FreeIPA `servicedelegationrule` binding `HTTP/<mcp-host>` to a target list
- the caller's ticket must be forwardable. Without protocol transition the KDC
  hard-requires it; a non-forwardable caller is refused with the same opaque
  `KDC_ERR_BADOPTION` as a missing rule, so check all three causes when diagnosing
- `MCP_DELEGATION=1` in the unit, plus a target per forwarding tool, either an
  in-code `TOOL_TARGETS` row or an `MCP_DELEGATION_TARGETS` entry in `site.env`.
  With the switch on and no target, every forward still fails closed; `verify.sh`
  check 14 reports that half-enabled state as information rather than showing a
  green tick on a feature that refuses every call it is asked to make
- workstations provisioned with `setup.ps1 -Forwardable`. The switch is off by
  default, so a fleet that does not forward keeps non-forwardable tickets and
  is structurally immune to the TGT-handover case above

Protocol transition (`ok_to_auth_as_delegate`) stays off permanently. It lets a
service mint a ticket as any user without them ever authenticating, turning a
keytab into an impersonation oracle. It is the variant the literature warns about;
constrained delegation *without* it is the recommended form and is what this is.

---

## LOW / operational (DEPLOYMENT)

- Clock skew: enrollment uses `--no-ntp`, so time sync is not guaranteed -
  verify `chronyc tracking` on every host (Kerberos rejects >5-min skew). [R1]
- DNS/SPN: reach the server by the A-record FQDN matching the SPN (a CNAME
  breaks ticketing); consistent forward+reverse DNS.
- Keytab rotation: `ipa-getkeytab` without `-r` bumps the KVNO and
  invalidates outstanding tickets - use `-r` to retrieve; rotate deliberately.
- SELinux (RHEL): `setsebool -P httpd_can_network_connect 1` for the nginx→app hop.
- `mkhomedir`: enroll runs `pam-auth-update --enable mkhomedir` (Ubuntu needs it).

---

## CVE inventory (consulted)

| CVE / advisory | Component | Applicability | Handling |
|---|---|---|---|
| CVE-2024-37370 / -37371 | MIT krb5 < 1.21.3 GSS token handling | the acceptor uses system GSSAPI | ⚙ keep MIT krb5 patched |
| CVE-2024-3183 | FreeIPA/MIT krb5 TGS session-key | KDC-side | ⚙ strong keys / patched IPA |
| CVE-2023-25563…67 | gss-ntlmssp | only if installed | ⚙ do not install it (krb5-only) |
| CVE-2025-33073 | Windows SMB reflective Kerberos relay | not applicable (Linux/HTTP) | N/A |

python-gssapi itself is a thin binding over system MIT krb5; keep the OS krb5
stack patched, that is where the
residual native risk lives. The MIT krb5 CVEs above are deployment/patch-level
concerns, not code changes in this tree.

---

## Deployment checklist (invariants the code depends on)

1. Explicit SPN in `MCP_SPN`, matching the keytab and DNS A record. [C1][C2]
2. Keytab custody. One contract, no alternatives. Any other value is what
   caused the first-boot outage (`MissingCredentialsError … Minor (13): Permission
   denied`). [K1]

   | Path | Owner | Mode |
   |---|---|---|
   | `/etc/mcp-server` | `root:<svcgroup>` | `0750` |
   | `/etc/mcp-server/krb5.keytab` | `root:<svcgroup>` | `0640` |

   `KRB5_KTNAME` is set in the systemd unit itself. The service user must be
   able to read the keytab - that is what the group-read bit is for. Note that
   `0640` with owner `root` means root reads it too; the mode restricts the
   world, not the superuser. Do not
   "harden" it to `0600` or to `root:root`; that breaks the acceptor with an error
   that names nothing useful. `server/install/verify.sh` asserts these (never
   chmods).
3. Replay cache on. Do not set `KRB5RCACHETYPE=none`; the bridge's per-request
   tokens mean there is nothing to gain by turning it off. [R1]
4. krb5-only (no gss-ntlmssp) as hygiene. [C1]
5. No `Authorization` header in any log/APM/SIEM. [R1]
6. Client distribution is an accepted risk, not a control. There is no signature
   on the client kit. Artifacts come over HTTPS from the publishing host, pinned to
   the realm CA on enrolled Linux and to an out-of-band `-CaSha256` on Windows, and
   a compromised publisher can serve anything to a root shell. So: guard the
   publishing host like the KDC, and if you need actual publisher-compromise
   protection, ship the client as a signed RPM from an internal dnf repo instead
   (strongest), or sign offline with a key that never touches the publisher. [SC1]
7. systemd sandbox active (incl. `MemoryDenyWriteExecute=yes`); app binds the UNIX socket. [K1][S1]
8. Authz groups resolve on the server host. `verify.sh` check 11 derives the
   group names from `authz.TOOL_GROUPS` (so it cannot drift from the policy) and fails
   naming any group SSSD does not resolve on that host. Create them in IPA as POSIX
   groups: a non-POSIX group has no gid, so it looks correct in the web UI and stays
   invisible to `getent`, which is the lookup that actually decides. Membership stays
   human, because membership *is* the authorization decision. Until the groups resolve,
   `authorize_tool()` fails closed and every non-open tool denies everyone while the
   deployment still looks healthy. The same check confirms SSSD applied the
   one-second cache setting from `run.sh` step 2b; without it a membership change
   takes up to 90 minutes to reach the server, through a reboot. [S2]
9. Keep MIT krb5 patched. [CVE]
10. Delegation stays off unless evidence-based S4U2Proxy is deliberately enabled;
    protocol transition (`ok_to_auth_as_delegate`) stays off permanently. [D1]
11. Server deps installed from `server/requirements.lock.txt` (fully `==`-pinned)
    via an internal mirror / wheelhouse / RPM - internal VMs may lack PyPI. The
    wheelhouse must carry every locked package, not just the two direct deps
    `mcp` and `uvicorn`; a mirror stocked from `requirements.txt` alone leaves the
    install to resolve transitive deps from an index that is not there. The venv
    must be created with `--system-site-packages`, because `python3-gssapi` is an OS
    package (from `ipa-client`) while `mcp` and `uvicorn` are pip-only: an isolated
    venv yields a server that starts and then fails every SPNEGO handshake. Verify
    `MemoryDenyWriteExecute=yes` starts with this stack. The bridge stays stdlib.
12. Tool/auth separation: the authorization policy and group lookup live in `server/authz.py` (security-owned, no SDK dep) - put that file under CODEOWNERS, along with `server/delegation.py` for the forwarding side. The invariant that every `@mcp.tool` calls `require()` with its own name and has a `TOOL_GROUPS` entry is enforced by `tests/python/test_tool_policy_invariant.py`, which runs in the standard suite (`sh tests/run-tests.sh`). It parses `mcp_server.py` instead of importing it, so it cannot skip on a host without the MCP SDK, and it checks the reverse direction too (no `TOOL_GROUPS` key without a tool behind it, since `authz_editor` derives its `known_tools` allowlist from that dict). Deny-by-default still backstops a missing entry; the test is what makes a missing `require()` loud.
13. Authz editor stays off unless deliberately enabled ([S4-EDITOR]). `server/authz_editor.py` is disabled by default (no `MCP_AUTHZ_EDITOR`, no dispatcher, no `/admin/*`). If enabled: set `MCP_POLICY_ADMINS` to an exact, tiny principal allowlist (not an IPA group, not `admin@REALM`); give the service a writable `StateDirectory` for the JSON overlay (keeps `ProtectSystem=strict` on the code); uncomment the nginx `location /admin/` block (needed so the app's nonce CSP applies); and put `authz_editor.py` + `MCP_POLICY_ADMINS` under CODEOWNERS. The reviewed in-code `TOOL_GROUPS` remains the fail-safe floor.

14. Windows workstations (`client/setup.ps1`): the kit installs a `wslssh` command and must not alias or replace `ssh` - hijacking `ssh` routes every connection through WSL, where the user's keys, host aliases, `known_hosts` and agent do not exist. The Kerberos ticket cache is a 0600 file cache under the WSL user's `~/.krb5/` (not `/tmp`, wiped on the frequent WSL VM restart; not `/var/tmp`, a 1777 directory where another uid can squat a predictable filename). Workstations are never enrolled in the realm - they only request tickets, so there is nothing to revoke server-side. Because WSL is not enrolled it has no realm CA, so `-CaSha256` is the out-of-band pin that makes the CA install verifiable, and it is now the only out-of-band trust root left in this path. [SC1] The pinned CA also goes into Windows' machine trust store (`Cert:\LocalMachine\Root`): hashed against the pin again on the Windows side, recorded by thumbprint only when the run added it, and taken out by `uninstall.ps1`. That store is machine-wide, so trust in the realm CA reaches every Windows program on the PC and not only WSL; Windows programs that speak HTTPS to realm hosts cannot work without it. The `-Forwardable` switch is off by default and must stay off unless [D1] is deliberately in use. [CL1]

15. TLS certificates exist before nginx starts. The `listen 443` block names
    `{{CERTDIR}}/fullchain.pem` and `{{CERTDIR}}/privkey.pem`, so `nginx -t` fails
    hard if the files are absent - hence the two-phase bootstrap in the installer
    (HTTP-only vhost → issue → full vhost).

    `{{CERTDIR}}` is the directory, not the lineage name, and it is not reliably
    `/etc/letsencrypt/live/<fqdn>/`. The template says so in a comment for a
    reason: it is normally `/etc/letsencrypt/live/<MCP_CERT_NAME>/`, and
    `MCP_CERT_NAME` may differ from `MCP_HOST`. certbot also appends a `-0001` (then
    `-0002`, …) suffix to the lineage directory when a lineage of that name already
    exists, so the real path can be `/etc/letsencrypt/live/<name>-0001/`. And
    `--cert-mode existing --cert-path` points somewhere else entirely. Substituting
    the hostname alone here has already produced a vhost pointing at a directory
    nothing had ever written a certificate into. The path to use is the one the
    installer resolved, not one assumed from the FQDN.

    See the subsection below for the FreeIPA-specific issuance rules; they are not
    the public Let's Encrypt ones.

16. The entry points below are meant to be run rather than retyped. The deployment
    of this repo is two scripts and one manual step, each idempotent and safe to re-run:

    | Step | Command | Where |
    |---|---|---|
    | groups (once) | create each `authz.TOOL_GROUPS` name as a POSIX group | IPA web UI |
    | MCP host | `sudo sh server/install/run.sh --site-env /etc/mcp-server/site.env` | MCP host, already IPA-enrolled |
    | verify (closing item) | `sh server/install/verify.sh <fqdn>` | MCP host |

    `run.sh` restarts `mcp-server` unconditionally at the end of a run. It used
    to `systemctl enable --now`, which does nothing to an already-running unit and
    therefore left yesterday's process serving newly deployed code: unit active,
    every other check green, and the only symptom a newly added tool answering
    "Unknown tool". `verify.sh` check 13 catches that class directly by comparing
    the process start time against the mtime of the deployed code.

    Getting the `client/` scripts to the publisher is a plain file copy:
    there are no publish-time placeholders left in `client/`, so nothing has to be
    rendered, substituted or signed on the way.

    Who verifies it depends on which host serves it. By default the MCP host serves
    the bundle itself and `verify.sh` check 12 verifies it: it fetches the client files
    and the page and requires HTTP 200 unauthenticated, failing on a 401, because
    a machine being provisioned holds no ticket yet. With `--no-serve-client` a
    separate host serves an exported copy, it is outside this repo, and
    nothing here verifies what it serves. Either way [SC1] is
    the accepted risk: nothing signs those bytes, and whoever serves them runs
    code as root on every workstation that installs them.

    `verify.sh` runs 14 checks and is the last item of this checklist for a
    reason: every
    failure this review found was invisible to the operator - the ACME challenge
    401s while the cert still has 90 days, the policy denies everyone, the unit
    reports healthy while the acceptor rejects every handshake, the process serves
    code from last week. A broken install
    presents as a working one until a user hits it. The
    site values live in one file (`server/install/site.env.example` → `/etc/mcp-server/site.env`,
    gitignored); scripts hard-error on an empty required value rather than defaulting
    to a placeholder.

### TLS / private ACME (FreeIPA)

The issuer is the realm's own FreeIPA/Dogtag CA, not a public CA. Clients trust
it because `ipa-client-install` puts it in the trust store, which is also why no
client ever needs `-k` and no script may add one. Enable the responder once with
`ipa-acme-manage enable` on the IPA server; `ACME_DIRECTORY` in `site.env` points at
`https://<ipa-fqdn>/acme/directory`.

Three facts that cost real time to learn, recorded here so the next installer does
not rediscover them:

- `--key-type rsa` (with `--rsa-key-size 4096`) is mandatory. certbot 2.x
  defaults to ECDSA and the Dogtag ACME profile rejects it at finalize. The failure
  surfaces late, after the challenge has already validated, which makes it look like
  a server fault rather than a key-type mismatch.
- `certbot renew --dry-run` is a guaranteed false negative here. It forces the
  public Let's Encrypt *staging* endpoint, which rejects any `.internal` name with
  `rejectedIdentifier :: Domain name does not end with a valid public suffix (TLD)`.
  Do not read that as a broken renewal. Validate with `--dry-run --server
  "$ACME_DIRECTORY"`, or a one-time `--force-renewal` plus a certificate-serial diff.
- A reload on renewal is required. `certbot.timer` renews unattended,
  and without a hook nginx keeps serving the old certificate until a human reloads
  it. The installer passes `--deploy-hook 'systemctl reload nginx'` to `certbot certonly`,
  which certbot persists into the lineage's renewal conf as `renew_hook`. Verified by
  checking for that key, never by `renew --dry-run`, which forces the public staging
  endpoint and rejects `.internal` names outright.

One more, on the port-80 side: the ACME challenge location must be exempted from the
HTTPS redirect inside a `location` block, not left to a server-level `return`.
An MCP host that 308s `/.well-known/acme-challenge/` into the Kerberos-gated proxy
answers 401 to the CA, so issuance keeps working (the redirect did not exist at
first-run time) and the first *renewal* silently fails.

## Architecture note (Python + MCP SDK)

The server is the official MCP SDK (`mcp.server.fastmcp.FastMCP`, streamable HTTP)
wrapped by a self-contained SPNEGO ASGI middleware (`spnego_asgi.py`) that
reuses the KDC-proven acceptor (`spnego_auth.py`). The SDK owns the protocol; the
middleware owns security and runs before the MCP layer on every request. Tools are
`@mcp.tool()` functions that read the authenticated principal from the request
scope and never touch the acceptor, headers, or auth internals.

## The test suite

This section was `tests/TESTING.md`. It lives here now because a finding and the
test that proves it are the same subject, and splitting them meant the traceability
table drifted from the findings it pointed at.

### Three layers

Decreasing breadth, increasing fidelity:

| Layer | What | Where | Deps |
|---|---|---|---|
| Unit | control logic of the client bridge, the acceptor, the authz policy + editor, delegation, the server, and the tool→policy invariant | `tests/` - run `sh tests/run-tests.sh` | none (gssapi mocked) |
| Integration | real Kerberos: token mint, acceptor validation, replay rejection, full server flow | live on FreeIPA (the lab host), recorded under [Verified](#verified) | real KDC + keytab |
| Deployment | patch levels, krb5-only, keytab custody, TLS front | the [deployment checklist](#deployment-checklist-invariants-the-code-depends-on) and `verify.sh` | a real host |

### Running the unit tests

```sh
sh tests/run-tests.sh
# or, quietly, just the count and the result:
cd tests/python && python3 -m unittest discover -q
```

No test count is written down here, deliberately: a number pinned in prose goes
stale the moment a test is added or removed, and a stale count is worse than
none, because it invites a reader to trust it. Both forms above
print the number of tests they ran, and that printed number is the
authoritative one: a count written into prose goes stale the moment a test is added
or removed. If the two disagree, the runner is right and this line is the thing to
fix.

Hermetic: `tests/python/fake_gssapi.py` stands in for `python3-gssapi` (both the
initiator role for the client bridge and the acceptor role for the server), so the
suite runs anywhere with just `python3` (Windows, Linux, CI), no KDC.

### What is in each test file

- `test_mcp_krb_bridge.py` - the client (`client/bridge/mcp-krb-bridge.py`): the
  stdio↔HTTP framing, a fresh token per call, session/protocol header handling,
  and the [CL1] refusals (plaintext `http://` to a non-local host, no delegation).
- `test_krb_git.py` - git from a host with no ticket: the authenticating proxy
  (`--git-listen`) request by request with the upstream faked, covering the
  realm suffix, the https upgrade, CONNECT and redirect refusals, the dropped
  client `Authorization`, re-framing and keep-alive; the loopback forwarder's
  uid check; and the `krb-git` wrapper against a fake proxy, so what git was
  told can be read back (realm hosts mapped and routed, everything else left
  to git, the stored remote untouched). [CL1]
- `test_browser_relay.py` - the browser relay (`--browser-listen`) [BR1],
  request by request with the realm host faked, and then over real TLS on both
  sides: a tunnel for a realm host only, the client certificate (served with
  it, a page without it, a failed handshake with another), a fresh token per
  request, a redirect passed on and never followed, the `Sec-Fetch-Site` rules
  case by case, the `Negotiate` challenge kept from the browser, pass-through
  without a ticket for a host with an untrusted certificate, websockets, who is
  served when every connection is taken, what is kept for callers that have not
  shown the certificate, what the log holds of a handshake, and
  the certificates themselves (made by the real `openssl` command: the limit
  to realm names, a domain of any length up to the longest a DNS name can be,
  the signing key closed to other accounts, renewal). The parts that need
  `openssl` are skipped where there is none, and the ones about a port with
  every connection taken are skipped on Windows, where the relay never runs.
- `test_install_browser_relay.py` - the real `client/install-browser-relay.sh`
  and the real bridge against a throwaway home and a fake `systemctl`: values
  checked before anything is written, the unit and the certificates a set-up
  leaves, a relay that does not stay up reported as down, and what `--status`,
  `--start`, `--stop` and `--uninstall` each do. Linux only.
- `test_browser_relay_parity.py` - the four files that set the relay up agree:
  every relay function `uninstall.ps1` carries is `setup.ps1`'s to the letter,
  the names, printed lines and flags one side reads are the ones the other
  writes, and a certificate the bridge really makes has, byte for byte, what
  `setup.ps1` demands before it asks Windows to trust it. [BR1]
- `tests/powershell/` holds the Windows half, as Pester 5 tests that run on
  Windows PowerShell 5.1 in CI. `BrowserRelay.Tests.ps1` lifts the relay's
  functions out of `setup.ps1` and runs them against throwaway registry keys
  and certificate stores: the proxy rule, the check of the top certificate, the
  policies of each browser and the ones left alone, and the question put to the
  relay. `BrowserRelayInstall.Tests.ps1` runs the step itself with the machine
  answered for: what has to hold before anything changes, the order of the
  changes, what is taken away again after each kind of failure, and what the
  run's last paragraph says after one.
  `Uninstall.Tests.ps1` covers removal by name, with and without a manifest.
  No test writes the real stores, the real policies or a scheduled task. [BR1]
- `test_spnego_asgi.py` - the ASGI middleware (`server/spnego_asgi.py`) that puts
  the acceptor in front of the app: 401 + `WWW-Authenticate: Negotiate` on no
  credentials, NTLM and incomplete-context rejection, principal onto the scope.
- `test_spnego_auth.py` - the acceptor (`server/spnego_auth.py`): [C1] completeness
  gate, mech pin, NTLM/oversize/garbage/malformed-principal rejection, explicit SPN.
- `test_authz.py` - the security-owned policy (`server/authz.py`) in isolation (no
  SDK): the connection gate (realm + lookalike-realm spoofing), the per-tool
  IPA-group allow/deny matrix incl. the allow path [S2], union semantics, deny-by-
  default, and the nss/SSSD lookup boundary (strict input, fail-closed, local-part).
- `test_mcp_server.py` - the server (`server/mcp_server.py`) driven over real HTTP:
  per-tool authz [S2] both deny and allow paths end-to-end, [C1] at the server level.
- `test_authz_editor.py` - the optional, disabled-by-default policy editor
  (`server/authz_editor.py`) + the `authz.py` overlay layer [S4-EDITOR]: the
  disabled-by-default / policy-admin-allowlist gate, ambient-credential CSRF
  defenses (Origin/Sec-Fetch/Content-Type), method + If-Match/ETag semantics,
  schema validation + fail-safe, merge-over-defaults, and the dispatcher's
  lifespan passthrough.
- `test_uploads.py` - files sent to tools (`server/uploads.py`) [U1]: a slot
  bound to the principal that opened it (the same 404 for another principal and
  an unknown id), type, exact size and hash checks with nothing kept on refusal,
  single send and single take, expiry and the spool quota, private modes, the
  cross-site refusal, and that the server mounts it behind the middleware with
  nginx's cap equal to the server's. `test_uploads_sdk.py` sends a file through
  the real server: a site tool opens a slot, the bytes go in a PUT, a second tool
  takes them; and an unauthenticated or foreign PUT is refused.
- `test_delegation.py` - on-behalf-of forwarding: off by default, target
  allowlist, evidence handling, and every fail-closed path. `OperatorTargetOverlay`
  covers `MCP_DELEGATION_TARGETS` parsing: malformed entries, non-FQDN and
  shell-metacharacter targets, duplicate tools, the entry cap, and the refusal to
  let a deployment redirect an in-code reviewed target. `ForwardedTgtIsRefused`
  and `NarrowEvidenceCheck` cover the finding-8 control: a caller who sets
  `GSS_C_DELEG_FLAG` hands over a full TGT and is refused, a caller who does not
  still works (so the check cannot be "fixed" by refusing everything), and every
  unresolvable case fails closed (no credential, another acceptor's stamp, no
  expected impersonator, an MIT too old to answer, the OID call raising). The
  fake models both credential kinds rather than only the narrow one, because a
  fake that always produced narrow evidence would let a regression that accepts
  TGTs pass green. [D1]
- `test_tool_policy_invariant.py` - AST invariants over `mcp_server.py`, covering
  authorization and forwarding in one file. It enforces checklist item 12 in the
  standard suite instead of by human review: it `ast.parse()`s
  `server/mcp_server.py` and asserts, for every `@mcp.tool`, that `require()` is the
  first statement after the docstring and names *that* tool, and that the tool has a
  `TOOL_GROUPS` entry; plus the reverse, that no `TOOL_GROUPS` key lacks a tool
  behind it (a stale key becomes an editable phantom tool in the optional editor's
  `known_tools` allowlist). On the forwarding side it asserts that a
  `forward_header` call must pass a literal tool name (never one computable from
  a request), that the literal must be the calling tool's own name, that a
  forwarding tool must still `require()` first, and that no `TOOL_TARGETS` row may
  name a tool that cannot forward. [D1]
  It parses rather than imports on purpose: importing `mcp_server` pulls in
  `mcp.server.fastmcp`, so an import-based check would *skip* on every box without
  the SDK, which is exactly where nobody is watching.

### Traceability (standard or finding to test)

| Ref | Requirement | Covered by |
|---|---|---|
| [C1] RFC 2743 GSS completeness | `test_spnego_auth`: *incomplete context rejected*, *non-krb5 mech rejected*, *NTLM rejected*; `test_mcp_server`: *incomplete/NTLM → 401*. Integration: valid tokens → principal on the lab host. |
| [C2] explicit SPN | `test_spnego_auth`: *requires explicit SPN*. |
| [C3] untrusted principal | `test_spnego_auth`: *malformed principal rejected*, *service principal accepted*. |
| [C4] no reflection | `test_mcp_server`: *NTLM 401 not reflected*. |
| [C6] bound work | `test_spnego_auth`: *oversize/garbage rejected*. |
| [S1] session ≠ bearer | Closed structurally, not behaviourally: the server runs `stateless_http=True`, so no `Mcp-Session-Id` is ever issued or honoured server-side and there is no session-binding behaviour to test. What is tested: `test_mcp_server`: *authenticated initialize*, *tool call sees principal* (each request independently authenticated by the ASGI middleware, the tool reading the per-request principal off the scope), *no auth → 401*, *NTLM → 401*. Client side, `test_mcp_krb_bridge`: *session and protocol headers*, *close sends DELETE with session*, *close is a no-op without session* - the bridge forwards a session id opaquely and never treats it as a credential. |
| [S2] per-tool IPA-group authz | `test_authz`: full allow/deny matrix (in-group allows, out-of-group denies, unknown tool denied, union, extra groups ignored, fail-closed lookup). `test_mcp_server`: deny and allow paths end-to-end through the SDK. `test_tool_policy_invariant`: every tool actually *reaches* that matrix (leading `require()` with its own name, policy entry present, no phantom entries). |
| [S4-EDITOR] optional policy editor | `test_authz_editor`: disabled-by-default gate, policy-admin allowlist (separate from the editable policy), CSRF (Origin/Sec-Fetch/Content-Type), If-Match/ETag 412/428, schema-validation + fail-safe-to-last-good, merge-over-defaults, entries of renamed and removed tools at load, dispatcher lifespan passthrough. `test_verify_policy_groups`: `verify.sh` check 11 reads the file as the server does. |
| [U1] files sent to tools | `test_uploads`: owner-bound slots, declared type/size/hash, nothing kept on refusal, single use, expiry, quotas, Sec-Fetch-Site, mounted behind the middleware, nginx cap equal to the server's. `test_uploads_sdk`: open, PUT and take through the real server; 401 without a ticket, 404 for another principal. |
| [D1] on-behalf-of forwarding | `test_delegation`: off by default, target allowlist, `MCP_DELEGATION_TARGETS` overlay parsing and its refusal to redirect an in-code row, and the finding-8 control (`ForwardedTgtIsRefused`, `NarrowEvidenceCheck`) with every unresolvable case failing closed. `test_tool_policy_invariant`: literal tool names at `forward_header`, `require()` first, no target row for a non-forwarding tool. `test_mcp_krb_bridge::NeverDelegates`: our own client stays on the narrow side. |
| [CL1] no plaintext / no delegation | client tests: *http:// refused* (to a non-local host; loopback is deliberately allowed and the token never leaves the machine), *fresh token per call*, and `NeverDelegates`: *declared init flags exclude delegation* and *the context actually built requests none*. The second is not redundant: the first would miss a flag added at the call site rather than to `_INIT_FLAGS`. This row previously claimed a delegation test that did not exist; it was written when `-Forwardable` made the property load-bearing rather than incidental. |
| [BR1] the browser relay | `test_browser_relay`: realm-only tunnels, the client certificate, a token per request, the `Sec-Fetch-Site` rules, pass-through without a ticket, the certificates' limits, a port with every connection taken, the cap on what is remembered of hosts. `test_browser_relay_parity`: the installer's check and the bridge's certificate agree byte for byte, and `uninstall.ps1` carries `setup.ps1`'s own functions. `tests/powershell`: the top certificate refused unless it has every limit, policies written last and removed on failure, removal by name. Real browsers, the trust dialog and the scheduled task are covered by no test; see [Verified](#verified). |
| [SC1] client distribution | No test, because there is no control here to test. The client kit is unsigned by design; what protects it is HTTPS plus a CA pin, and both are properties of the transport and the operator's deployment rather than of code in this tree. [SC1] is an accepted risk, not a passing check: the finding carries the detail, rather than this row. |
| [NG1] nginx hardening | No unit test: it is a config, verified on the host. `verify.sh` checks 6, 9, 10 and 12 cover the ACME exemption, the unauthenticated challenge, the authenticated round trip and the client files. The open item (missing security headers on the client-distribution block) is not caught by anything automated; see the finding. |
| RFC 4559 §4 Negotiate challenge/header | `test_mcp_server`: *401 + WWW-Authenticate*; `test_mcp_krb_bridge`: *Authorization header is a `Negotiate ` token*. |
| RFC 4120 §3.2.3 replay MUST | Integration only (needs a real rcache) - proven live "Request is a replay". Not unit-testable with a mock. |
| RFC 5929/9266 channel binding | Not implemented [CB1]; not unit-testable. |

CVE traceability is the [CVE inventory](#cve-inventory-consulted) above. The
acceptor-completeness bypass ([C1], no CVE) is structurally impossible here, and
the only native dependency is the system MIT krb5 stack, tracked in that table.

### Honest limits

The mock acceptor can't reproduce a real replay cache, clock-skew rejection, or an
actual NTLM negotiation - those are integration/deployment (replay proven live;
NTLM prevented by krb5-only). These are tests of *our* code, not an audit of
python-gssapi or the system MIT krb5.

Session-binding behaviour is untestable because no session exists - see the
[S1] row above. The absence of those tests reflects the control working rather
than a coverage gap.

`test_tool_policy_invariant.py` reads the source of `mcp_server.py`, so it proves
the *shape* of the gate, not that the gate denies at runtime - the runtime proof is
`test_authz` plus `test_mcp_server`. The two are complementary: one asserts that
every tool is wired to the policy, the other that the policy decides correctly.

The relay's tests stop where Windows itself begins. The Python tests drive the
relay with Python's TLS client, which shows what the relay does and not what a
browser does with it. The PowerShell tests run the installer's functions
against throwaway stores and registry keys, and the step that ties them
together with stand-ins for the machine, so the trust dialog, a browser reading
its policy, a browser choosing the client certificate, and the registering of
the scheduled task are exercised by no test. Those are results from a real
workstation, and [Verified](#verified) says which of them exist.

The delegation tests exercise `is_narrow_evidence()` against a fake that models both
credential kinds, which proves the branching logic. It does not prove that MIT
krb5 really sets `GSS_KRB5_GET_CRED_IMPERSONATOR` where [D1] says it does. That part
is a live-KDC result, recorded in [D1], and it is the reason the finding shows the
measured output rather than only the argument.

## Verified

- Hermetic unit tests (`sh tests/run-tests.sh` - fake gssapi, no KDC): all
  passing. The runner prints the live count; no number is pinned here.
  They cover the client bridge, the acceptor
  (`spnego_auth`), the ASGI auth middleware (`spnego_asgi`), the authz policy and
  the optional editor, delegation ([D1], including the forwarded-TGT refusal), the
  tool→policy invariant (checklist item 12), and an SDK
  integration smoke test (skips if `mcp` absent) confirming a `tools/call` in
  stateless mode returns the per-request principal.
- Live on real FreeIPA (the lab host): the acceptor (`spnego_auth`, 6/6) against a
  real KDC, incl. real token validation and replay rejection. The acceptor is
  the Kerberos-critical code and is unchanged, so the SDK migration didn't
  disturb it. Also live: the [D1] narrow-evidence classification, both branches,
  200 iterations, no misclassification.
- Not exercised on the real KDC: the full SDK server (the SDK could not be
  pip-installed on the lab host - internal PyPI gap), real nginx front,
  an actual Claude Code session, and the privileged-tool allow path - all
  deployment-time. The SDK integration is proven hermetically.
- The browser relay ([BR1]), on one Windows 11 workstation in a workgroup, with
  the ticket in WSL. Step 7 of `setup.ps1` ran there as a whole, with the trust
  dialog answered by a person, the scheduled task and the policies under
  `HKCU`. Edge 159, Chrome 159, Brave 159 and Firefox 162, each with an empty
  profile and no window, then opened realm pages signed in, so each accepted
  the three-level chain with its name constraint. The first three showed the
  client certificate through `AutoSelectCertificateForUrls`. Firefox's question
  about it was met with Firefox's default settings and answered through its
  remote control: it came once for each site, came again after Firefox had been
  closed unless `Permanently` was chosen, and after a wrong answer the site
  showed Firefox's error page and no new question. A Firefox told to choose
  without asking took another personal certificate of the account at times, and
  the relay refused those connections. From Windows, with Windows' own TLS, the
  relay served a caller that showed the client certificate, told one without it
  so, gave one with another certificate nothing, and opened no tunnel for a
  name outside the domain.
- The same browsers through that relay while a program on the PC held all 256
  connections without the certificate, and again while it also opened about 200
  new ones a second. Every page came back signed in. Edge, Chrome and Brave
  sent 503 requests to realm hosts in those two runs and each was answered, the
  slowest after 2.2 seconds, against 1.2 with nobody else at the port. Firefox's
  question, answered after five seconds in the second run, came once and the
  page opened.
- The relay under callers without the certificate, on the same workstation, as
  a process of its own with a made-up domain and no ticket. With all 256
  connections taken and left alone, the holder of the certificate was served in
  about 50 ms. With 300 callers at a time, each asking for a name nobody had
  asked for before, it was served all 24 times it asked: after about one second
  for a host it kept using, after about six for one whose certificate had been
  let go of meanwhile. Of 800 made-up names, the second 400 added less than
  half a MiB to its memory, and none left a file.
- Not run on a real workstation: Vivaldi and Chromium, for which the policies
  are written; a second PC; and a set-up that fetches the kit from `-BaseUrl`.
  A policy key that a browser does not read leaves that browser as it was. No
  browser has been shown a certificate of the relay's authority for a name
  outside the domain (OpenSSL is seen to refuse one whenever that authority is
  made), and no hostile page has been opened in one.
