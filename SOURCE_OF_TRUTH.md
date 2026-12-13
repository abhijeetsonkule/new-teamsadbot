# Source of Truth — Microsoft Teams On-Premises AD Account Unlock & Password Reset Platform

| Document control | Value |
|---|---|
| Version | 2.1 — Practical implementation baseline |
| Date | 13 December 2026 (IST) |
| Supersedes | v1.0 and v2.0; all conflicting clauses superseded |
| Distribution | Git-safe engineering specification; local corporate evidence is a separate restricted file, never included in repository or AI handoff |
| Status | Specification prepared for owner review and implementation; not an implemented product, passed lab test, or production authorization |
| Product | TeamsADBot |
| Release deliverable | **One self-contained Windows x64 file: `TeamsADBot.exe`** |
| Authority | This document defines the implementation contract. Approved changes require a versioned decision record; no other document overrides it. |

## Start here — mandatory agent execution order

**Build core first; do not implement a governance platform.**

- P0: compile one WPF/SCM entry EXE and minimal official Agents SDK host with fixture status. Pin exact package versions from real restore (§4.1).
- P1–P2: core LDAP, scope/RBAC, status and unlock, durable audit intent and dedup. Test using synthetic data; live validation only with approval.
- P3: remote password reset via same EXE browser confirmation and one-time reveal (§15), separately authenticated Entra OID. No local custodian or password in Teams.
- P4: six-screen setup, vendor ngrok acquisition, SCM, native extraction ACLs, Teams ZIP, package as one EXE. P5: applicable lab/pilot gates only.
- External approvals block only affected live functionality, never source compilation or fixture tests. Keep the release switches OFF until accepted. No paid signing, employee GUID enrollment or custom SASL key-length P/Invoke as universal prerequisites. Do not build all supporting documents/test harnesses before working core.

## 1. Objective, scope and controlling decisions

Build a small, organization-agnostic IT engineer tool for on-premises Active Directory account status, unlock and password reset through Microsoft Teams personal chat. The target environment has approximately 10–12 authorized IT engineers, existing Teams accounts, an existing AD domain, and a domain-joined Windows 11 computer. No separate Windows Server, additional VM, public IP, inbound Internet firewall rule, external database, or Entra synchronization is required by this design.

The owner has selected Windows 11, ngrok and a single EXE distribution; simplicity and zero additional software subscription cost are explicit goals. The Windows edition must support traditional AD domain join (supported Windows 11 Pro, Enterprise or equivalent supported edition; “Standard” is understood to mean a normal workstation, not a Windows product edition). Retain all valid v1.0 scope, portability, wizard, least privilege, audit and verification requirements. The previously audited security and lifecycle corrections are incorporated below. Proposed defaults not expressly approved by the owner are labelled as defaults or release gates; they are not claims of existing infrastructure approval.

### 1.1 Allowed functionality (REQ-F01–F06)

| ID | Capability | Contract |
|---|---|---|
| F01 | `status <username>` | Read-only exact lookup and current account state |
| F02 | `unlock <username>` | Guarded unlock of eligible locked account; confirmation card, then verified write |
| F03 | `reset <username>` | Guarded administrator password reset, confirmation and approved temporary password handover |
| F04 | `help` | Command examples, operating boundaries and support guidance |
| F05 | Local manager | Setup, status, allowlist, settings, audit, diagnostics, maintenance and emergency disable |
| F06 | Conditional reset options | Unlock as part of reset; force password change at next logon only when separately enabled and delegated |

No other AD mutation is allowed. No user creation/deletion, enable/disable, group membership change, OU move, policy modification, access-control modification, password history editing, arbitrary LDAP write, arbitrary shell/PowerShell execution, or modification to Microsoft 365 passwords. No end-user self-service, OTP/SMS/email verification, user-facing portal, AI/LLM, chatbot natural language execution, ITSM replacement, remote desktop management, or unrelated automation. End-user identity verification and password handover to end users remain the responsibility of the organization's existing authorized helpdesk process. An optional ticket reference links to the existing process, not a new ticket system.

### 1.2 Strict implementation rules

- Source code, release EXE, fixtures, manifest templates and CI must contain no real organization domain, IP, tenant ID, operator ID, certificate fingerprint, employee inventory, secret or tunnel token. Local setup may import reviewed data, but never silently approve it.
- Never guess IDs, permissions, DC roles, tenant policy, authentication strength, test outcome, or deployment readiness. Mark missing evidence `PENDING`, blocked prerequisite `BLOCKED`, actual unsuccessful test `FAIL`, and supported result `PASS` with scope and timestamp.
- All AD requests use the native C# LDAP adapter, Kerberos only, signing and sealing. No LDAPS or ADWS dependency, no plaintext fallback, NTLM, simple bind, referral chasing, certificate bypass or automatic transport change.
- All writes require fresh authorization, eligible target, proven secure transport, durable audit intent, and post-action verification. Failure or uncertainty must be visible; never fabricate success.
- Source development and CI use synthetic fixtures or explicitly provisioned isolated lab AD. No hosted CI access to corporate DCs. No real AD changes until separate approvals and acceptance evidence exist.
- No dependency on paid SaaS, Docker, Kubernetes, IIS, Redis, MongoDB, SQL Server, Power Apps, SharePoint, Ubuntu or mandatory RSAT. Azure Bot Service and ngrok are the approved design candidates, subject to actual corporate authorization. Do not substitute another service without a decision record.
- Preserve mandatory security controls even when simplifying UI. No unnecessary microservices, queues external to SQLite, or complex dashboards.

## 2. Current evidence and its limits

The December 5–6, 2026 infrastructure reports supplied from the other projects are relevant evidence, not new tests of TeamsADBot. The Windows diagnostic context successfully authenticated to two DCs with Kerberos and LDAP signing/sealing options set, and performed RootDSE and domain reads. Both TCP 389 and TCP 88 were reachable. The actual negotiated encryption strength was not independently established by that report. Both DCs had unsuccessful trusted LDAPS handshakes in separate tests; one presented an untrusted self-issued certificate and one closed the connection before certificate observation. No trust repair is needed for the chosen Kerberos/SASL design. Exact environment observations are in the separate LOCAL_ONLY_ENVIRONMENT_EVIDENCE.md; do not share that file with external coding agents.

The separate Helpdesk project's previous LDAPS-only rule and Linux deployment do not apply to TeamsADBot v2.1. Its diagnostic methodology and no-production-mutation policy do apply. Domain MFA Manager acceptance material is useful for test design only: all 47 lab cases remained pending in the supplied handoff, and no Windows runtime, native authentication or EXE compilation was established by that handoff. None of its test results are counted as TeamsADBot tests.

**Current application status:** no TeamsADBot v2.1 build, real service identity test, delegated unlock/reset test, ngrok endpoint test, Teams integration, approved EXE installation test, or production approval is evidenced by this document. Existing reports justify proceeding with implementation, not enabling writes.

## 3. Canonical simplified architecture

```text
Microsoft Teams — private 1:1 chat, explicitly authorized IT engineers
       | Microsoft messaging infrastructure / HTTPS
Azure Bot Service — single tenant, Teams standard channel
       | HTTPS POST /api/messages
ngrok assigned HTTPS domain — outbound-established agent connection
       | HTTP on localhost only
Existing domain-joined Windows 11 x64 PC
  TeamsADBot.exe --service
    ASP.NET Core loopback endpoint (127.0.0.1:3978)
    Agents SDK authentication + tenant/actor authorization
    Typed command + confirmation + idempotency + per-target lock
    Policy guard + SQLite durable audit intent
    Native LDAP Kerberos-only signed/sealed session
    Same-DC read / bounded mutation / verification
    Audit finalization + Teams sanitized response
    Engineer-only authenticated browser reset/reveal route (separate auth; provider approval required)
  TeamsADBot.exe (interactive): setup / local manager
  Official ngrok.exe (setup downloads or detects approved installation; supervised child process)
  SQLite + encrypted local configuration + JSONL export
       | Kerberos SASL integrity/confidentiality, LDAP TCP 389
Configured writable domain controller (FQDN)
```

All inbound public application traffic is mediated by ngrok; no inbound firewall exposure of the workstation, LDAP, manager, local IPC, or diagnostics. The public URL itself is accessible to Internet clients and must be authenticated. HTTPS usually terminates at the ngrok edge; it is not automatically end-to-end TLS to the bot. Provider visibility and retention are approval requirements. Local loopback traffic is confined to the host. Only the bot endpoint and narrowly scoped engineer reset/OIDC endpoints in §15 are exposed; reset routes disabled until approved. No remote management or end-user portal. Azure Bot messaging is bidirectional at the application level, not a unidirectional transport.

### 3.1 Trust boundaries and responsibilities

| Boundary | Enforcement |
|---|---|
| Teams → bot | Official SDK channel token validation; tenant, channel, personal scope, actor OID, local roles |
| ngrok → loopback | Exact method/path, request size/time limits, no trust in forwarded identity or client IP |
| service → AD | Dedicated domain identity, Kerberos-only authenticated sealed LDAP, pinned configured DC FQDN, OU and target guard |
| local GUI → service | Windows authenticated local IPC, explicit role/SID checks, no exposed network manager |
| secrets → storage | Protected configuration; password payloads transient, never in logs/DB or Teams; approved authenticated HTTPS reveal only |
| audit → administrator | Restricted access, retention, export, durable intent, explicit limitations on immutability |

## 4. Supported technology stack and host requirements

| Component | Mandatory baseline |
|---|---|
| Host | Supported Windows 11 x64 Pro/Enterprise, domain joined, always-on during support hours |
| Runtime | C# / .NET 10 LTS, current approved security patch; self-contained `win-x64` |
| UI | WPF, same entry EXE as Windows Service, no browser-based management portal; narrowly scoped engineer reset page only |
| Messaging | Microsoft 365 Agents SDK for .NET, pinned supported release verified on .NET 10; ASP.NET Core hosting |
| Hosting | Kestrel Minimal API / official SDK endpoint adapter; `Microsoft.Extensions.Hosting.WindowsServices` |
| AD | `System.DirectoryServices.Protocols` with explicit Kerberos auth and signing/sealing |
| Storage | `Microsoft.Data.Sqlite`; native SQLite bundled; no network DB |
| Config | Windows DPAPI LocalMachine + AES-256-GCM authenticated envelope and strict NTFS ACLs |
| Logs | Structured minimal JSONL via System.Text.Json; Windows Event Log sanitized health events |
| Tunnel | Official pinned Windows x64 ngrok agent, acquired directly at setup or selected from existing approved install; never redistributed |
| Build | .NET SDK pinned in global.json; locked NuGet restore; Windows runner; reproducible input manifest |

.NET 8 and legacy Microsoft.Bot.Builder SDK are superseded as new-development baselines. Use the current supported Agents SDK API and sample patterns; never copy old CloudAdapter code into new SDK without proving compatibility. SDK and ngrok precise versions remain build-time verified and pinned in lock files, not invented here. See §4.1 for exact package identifiers and a compulsory compile-first task. No LLM service is involved.

Suggested initial workstation: 2–4 logical cores, 8 GB RAM (4 GB only after testing), 10 GB free storage initially, corporate DNS, accurate time, maintained Windows security updates and endpoint protection. Keep the machine awake while service availability is required, using approved power policy; no auto-changing domain GPO. Logoff must not stop the service; sleep, shutdown and loss of connectivity cause downtime. Existing manual AD support remains fallback. No high availability claim for a single PC.

### 4.1 Exact dependency and API contract (compile first)

Use `Directory.Packages.props` with `ManagePackageVersionsCentrally=true`. Resolve actual stable NuGet releases compatible with `net10.0-windows` on the Windows build runner; pin the exact resolved versions in `PackageVersion` entries and commit `packages.lock.json`. Do not insert invented numbers or floating versions in committed files. This is a finite restore/compile task, not a request for an administrator to choose package versions.

| Direct NuGet package ID | Project / purpose |
|---|---|
| `Microsoft.Agents.Hosting.AspNetCore` | App, official agent HTTP hosting |
| `Microsoft.Agents.Authentication.Msal` | App, bot outbound authentication |
| `Microsoft.Extensions.Hosting.WindowsServices` | App, SCM service lifetime |
| `System.DirectoryServices.Protocols` | Core, Windows native LDAP |
| `Microsoft.Data.Sqlite` | Core, SQLite and native provider |
| `System.Security.Cryptography.ProtectedData` | Core, DPAPI |
| `Microsoft.Identity.Web` | App, engineer-only Entra OIDC web authentication |
| `Microsoft.NET.Test.Sdk`, `xunit`, `xunit.runner.visualstudio` | Tests only |
| `Microsoft.AspNetCore.TestHost` | Integration tests only, compatible ASP.NET Core major version |

Use `Microsoft.AspNetCore.App` framework reference, WPF via `UseWPF`, not separate legacy ASP.NET or Bot Framework packages. SDK namespaces verified in official quickstart: `Microsoft.Agents.Builder`, `Microsoft.Agents.Builder.App`, `Microsoft.Agents.Builder.State`, `Microsoft.Agents.Core.Models`, `Microsoft.Agents.Hosting.AspNetCore`, `Microsoft.Agents.Storage`. Use `AgentApplication`, `AgentApplicationOptions`, `ITurnContext`, `ITurnState`, `ActivityTypes`, `IAgentHttpAdapter`, `IAgent`, `AddAgentApplicationOptions`, `AddAgent<T>`, `ProcessAsync`; register official authenticated hosting (`AddAgentAspNetAuthentication` per pinned SDK migration sample) and explicitly require bot authentication on `/api/messages`. Use `Microsoft.Identity.Web` for separate named OIDC/cookie schemes; never let the browser cookie authorize the bot route or bot JWT authorize browser reveal. Do not import `Microsoft.Bot.Builder`, `BotFrameworkAdapter` or legacy namespace examples. If the pinned release changes an API, consult that release's sample/source and compile a minimal authenticated echo host first. Transitive packages need no redundant direct references unless compilation establishes a reason. `MemoryStorage` is acceptable only for nonsecurity turn state; operation/confirmation truth is SQLite.

First coding task: restore and build a single entry WPF/SCM project plus authenticated SDK endpoint and synthetic status response; record exact package versions, namespaces, sample commit/URL and compile output in `PROJECT_STATUS.md`. No need for live tenant, ngrok or domain access to compile; fixture auth must be isolated from release configuration. Official references in §30. No Node.js runtime dependency; optional Microsoft test tools used only in development if needed.

## 5. Single EXE — non-negotiable distribution and installed layout

### 5.1 User-facing release contract

Exactly one user-distributed artifact is required: `TeamsADBot.exe`. No second installer, external MSI, ZIP containing dependencies, separate manager executable, manual .NET runtime install, PowerShell/RSAT prerequisite or separate user-distributed ngrok installer. Initial online setup acquires the official ngrok agent automatically; offline setup can select an existing administrator-approved agent path. Same EXE is copied to protected install location and used for both UI and service. A Teams app ZIP is generated locally by the EXE for mandatory Teams administrator upload; this is a generated output, **not a second software installation file**. Audit data, encrypted configuration, runtime extraction files and the ngrok child executable must exist on disk after install. Single downloadable EXE does not mean zero installed files or a literal single operating-system process.

Embed only application-owned assets, manifest template, icons and redistributable .NET/native dependencies. Never embed, repackage or re-sign ngrok. Setup checks a protected known installation first; if absent, with administrator consent downloads the pinned official Windows x64 release directly from the vendor over validated HTTPS, verifies approved SHA-256 and publisher signature where available, stages and installs it in the protected runtime directory. If the vendor does not publish a digest/signature, administrator-approved artifact hash from a trusted acquisition is required; a digest computed from an untrusted download alone is not provenance. Reject invalid/unexpected archives and unsafe paths. If download blocked, select an already installed approved absolute path or retry; do not require manual third-party distribution by this project. Do not execute unverified files. This preserves **one delivered application EXE**, not an offline dependency-free ngrok install. Development build and status fixtures do not depend on downloading ngrok. The official acquisition and terms acceptance are setup prerequisites for live Teams only. EDR/AV approval and testing are required; no exclusion or protection disablement is automatic.

### 5.2 Execution modes

| Invocation | Behavior |
|---|---|
| Double-click `TeamsADBot.exe` | Non-elevated launch; installed config absent → first-run wizard; present → role-filtered manager |
| `--service` | SCM-only background mode; no GUI or UAC; fail safely if setup incomplete |
| `--preflight` | Local read-only diagnostics, no AD writes, report to approved local folder |
| `--repair` | Explicit authorized maintenance; restore verified files, not domain/network configuration |
| `--uninstall` | Confirm, disable writes, drain, stop service/tunnel, remove binary/service; retain audit/config by default |
| `--version` / `--help` | Version/help only, no secrets |

No command-line password/token arguments. No external shell execution from Teams input. Install/repair/uninstall require UAC elevation and approved local administrator; daily manager/handover actions use role-specific access without automatically elevating. Use an explicit STA entry point (`Main`) for WPF; branch service mode before creating WPF Application; service mode uses supported Generic Host/Windows Service lifetime. One entry project references Core and UI/hosting libraries; no independent Service or Wizard executable. Verify actual SCM service behavior, not just console run with `--service`. Installed program path uses a quoted absolute path, not current working directory.

### 5.3 Installed paths and ACL model

```text
C:\Program Files\TeamsADBot\
  TeamsADBot.exe                 # same verified application EXE
  runtime\ngrok.exe              # verified vendor-acquired agent (or approved existing path)
  runtime\THIRD_PARTY_NOTICES.txt
C:\ProgramData\TeamsADBot\
  config.enc                     # versioned encrypted configuration
  audit.db                       # plus SQLite WAL/SHM when used
  logs\audit-YYYY-MM-DD.jsonl
  diagnostics\                   # redacted reports only
  backups\                       # encrypted approved local backup location or approved external path
  runtime-cache\                 # protected extraction cache, if required
  state\                         # non-secret service health/install metadata
  oidc-keys\                     # protected ASP.NET Core Data Protection keys for browser auth
```

Install files: administrator/SYSTEM modification only; service identity read/execute. Data root: administrator/SYSTEM full access; explicit service SID/account rights to read config, read/write necessary audit/log/state/cache subdirectories and protected OIDC key-ring directory (only when reset enabled), no ability to replace program binaries or change RBAC configuration. Separate ACL per path, not broad Modify on parent. Normal users cannot read encrypted config, SQLite, logs, tokens, or extraction cache. Role-filtered GUI uses authenticated local IPC for required data; no blanket ACL for all engineers. Audit backups and exports remain restricted. Verify effective ACLs, ownership, inheritance, reparse points and no untrusted writable DLL/search paths. Secure native extraction is a mandatory installation step, before first SCM start. Create `C:\ProgramData\TeamsADBot\runtime-cache\service` and `C:\ProgramData\TeamsADBot\runtime-cache\temp`, disable inherited broad permissions, grant SYSTEM/Administrators full control and only the exact service account Modify on these private directories. Do not share extraction directories with interactive GUI users. Set the service-specific registry `Environment` value (`REG_MULTI_SZ`) under `HKLM\SYSTEM\CurrentControlSet\Services\TeamsADBot` to include `DOTNET_BUNDLE_EXTRACT_BASE_DIR=C:\ProgramData\TeamsADBot\runtime-cache\service`, `TEMP=C:\ProgramData\TeamsADBot\runtime-cache\temp`, and `TMP=C:\ProgramData\TeamsADBot\runtime-cache\temp`; preserve unrelated entries. Set using elevated registry API after SCM registration and before first StartService; no machine-wide environment change. Native host reads extraction settings before managed Main, so setting them in C# Main is insufficient. Verify on actual Windows 11 SCM startup that the environment is honored and native SQLite loads; if not, block service activation, use documented supported service deployment correction, never silently widen ACLs. Interactive first-run uses its own protected per-user native extraction default; do not point it to service cache. Service cache cleanup only while stopped and after checking ownership/reparse points. Single-file native extraction is expected. GUI must not assume `Assembly.Location` works in bundled build; use verified resource streams and `AppContext.BaseDirectory` appropriately.

### 5.4 Build contract

A single Windows entry project (illustrative project file; pinned package references in central version file):

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>WinExe</OutputType>
    <TargetFramework>net10.0-windows</TargetFramework>
    <UseWPF>true</UseWPF>
    <StartupObject>TeamsADBot.App.Program</StartupObject>
    <RuntimeIdentifier>win-x64</RuntimeIdentifier>
    <SelfContained>true</SelfContained>
    <PublishSingleFile>true</PublishSingleFile>
    <IncludeNativeLibrariesForSelfExtract>true</IncludeNativeLibrariesForSelfExtract>
    <PublishTrimmed>false</PublishTrimmed>
    <PublishAot>false</PublishAot>
    <EnableCompressionInSingleFile>true</EnableCompressionInSingleFile>
    <DebugType>embedded</DebugType>
    <AssemblyName>TeamsADBot</AssemblyName>
  </PropertyGroup>
  <ItemGroup>
    <FrameworkReference Include="Microsoft.AspNetCore.App" />
    <ProjectReference Include="..\TeamsADBot.Core\TeamsADBot.Core.csproj" />
    <EmbeddedResource Include="Resources\**\*" />
  </ItemGroup>
</Project>
```

WPF startup generation and resource include configuration must be adjusted to ensure a single explicit entry point without duplicate Main or build items; this is a contract sketch, not a tested project file. Use `dotnet restore --locked-mode` with Windows RID inputs already locked; run Release tests; publish the **entry** project, not a service-only project:

```powershell
dotnet publish src/TeamsADBot.App/TeamsADBot.App.csproj `
  -c Release -r win-x64 --self-contained true `
  --no-restore -p:PublishSingleFile=true `
  -p:IncludeNativeLibrariesForSelfExtract=true `
  -p:PublishTrimmed=false -p:PublishAot=false `
  -o artifacts/publish/win-x64
```

Assert publish staging produces exactly one runtime delivery file; investigate any external file rather than deleting necessary dependencies. Release integrity: record SHA-256, source commit, exact versions, license notices and approved distribution channel. If signing is available, use enterprise CA/code-signing certificate or dedicated internal self-signed code-signing certificate explicitly trusted through approved GPO/endpoint policy; protect private key, verify trust and timestamp where supported. Public commercial Authenticode is optional, not a purchase prerequisite. An unsigned internal pilot is allowed only with written security/endpoint-policy approval of exact hash and trusted delivery channel; production unsigned distribution only if corporate policy explicitly permits and approves exact artifact. Never disable SmartScreen/Defender or import a root automatically. Test exact chosen artifact on clean Windows 11 without SDK/runtime, both modes, native SQLite, acquired ngrok, reboot/upgrade/uninstall. Minimal build/dependency/license receipt mandatory; SBOM automation optional after core MVP unless policy requires it. Never embed signing secrets.

## 6. Native AD connection — no LDAPS certificate dependency

### 6.1 Network and authentication contract (REQ-AD01)

| Requirement | Value |
|---|---|
| Directory transport | LDAP v3 over TCP 389 with SASL Kerberos confidentiality and integrity |
| Authentication | Explicit `AuthType.Kerberos`, integrated current Windows service security context |
| Signing | Enabled |
| Sealing | Enabled |
| Minimum password operation protection | AD DS requires >=128-bit SASL protection for password reset; use approved Kerberos AES policy and sealed bind, validate by controlled test (§6.2) |
| DC address | Approved FQDN, never IP for Kerberos binding |
| Referrals | Disabled (`ReferralChasingOptions.None`) |
| Simple bind / NTLM / anonymous business operation | Prohibited |
| LDAPS / ADWS / RSAT | Not required; optional RSAT only for manual admin work |
| DC selection | One administrator-approved writable DC, same DC for whole operation |
| Failover | No automatic failover in v2.1; explicit admin selection + new validation |

Network prerequisite checklist: corporate DNS (TCP/UDP 53 as required), Kerberos KDC (TCP/UDP 88 as required), LDAP TCP 389, Windows domain/secure-channel services and time synchronization according to existing domain policy; Microsoft authentication/messaging HTTPS and ngrok outbound connectivity to official documented endpoints. Do not change firewall or domain policy automatically. No TCP 636 or 9389 requirement for the application. Domain join alone does not prove encryption, permission, DNS/SPN, or actual service-account access.

### 6.2 Implementation contract

Use `LdapDirectoryIdentifier` configured with a fully qualified DC name and port 389; `LdapConnection` uses current process service identity (no explicit password supplied for directory operations). Set protocol v3, Kerberos authentication, signing, sealing, `SecureSocketLayer=false`, no referral chasing, bounded timeout. Bind and read RootDSE, verify expected naming context and returned `dnsHostName`, synchronized state and writable DC evidence. Never implement any fallback that drops encryption or switches to Negotiate/NTLM. A fresh authorized service session is needed after identity/config change. Dispose connection and response buffers deterministically. No credentials on the LDAP URL.

Illustrative adapter setup (compile and test against locked package; not a substitute for security validation):

```csharp
using System.DirectoryServices.Protocols;

var id = new LdapDirectoryIdentifier(approvedDcFqdn, 389, true, false);
using var ldap = new LdapConnection(id) {
    AuthType = AuthType.Kerberos,
    Timeout = TimeSpan.FromSeconds(10)
};
ldap.SessionOptions.ProtocolVersion = 3;
ldap.SessionOptions.SecureSocketLayer = false;
ldap.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
ldap.SessionOptions.Signing = true;
ldap.SessionOptions.Sealing = true;
ldap.Bind();
// Verify actual service identity, protection and RootDSE before business queries.
```

**Practical assurance contract:** require `AuthType.Kerberos`, LDAP v3, signing and sealing set before bind, successful authenticated bind and matching RootDSE; reject failures without fallback. Review existing Windows/KDC/service-account Kerberos encryption policy with AD administrator (AES128/AES256 permitted and weak mechanisms excluded for this service path); use available supported Kerberos diagnostics under actual service identity where useful. API flag readback or ticket encryption type alone is not proof of the LDAP session's exact key length. `LdapConnection` does not expose a supported managed negotiated SASL key-length property. Do not invent a runtime cipher API, write speculative P/Invoke, packet-capture code or add crypto infrastructure. AD DS enforces the minimum 128-bit encrypted transport for `unicodePwd` reset; controlled approved test-account reset over the exact sealed session plus successful readback and negative no-fallback tests is the practical validation, with security review of domain policy. Unlock/read still require sealed Kerberos and approved policy; reset acceptance does not prove every other connection. No per-request numeric cipher proof gate. Reject known unsafe policy, failed bind or seal, and any plaintext/NTLM/simple bind; never modify AD heuristics or domain policies. No new CA needed. If policy cannot be approved, restrict live operations; source build remains unblocked.

### 6.3 DC identity, search scope and directory data

Wizard may discover local domain via Windows domain APIs and DC locator (read-only) and prefill candidate DCs; administrator approves exact FQDN, base DN and OU list. Validate DC host belongs to intended domain and current naming context; use approved DNS resolution, not hardcoded IP or hosts-file changes. Do not disable IPv6 or modify DNS because an older report contained loopback addresses. On DC failure return unavailable; alternate requires local administrator validation and deliberate switch, never replay ambiguous writes to another DC.

Read only required attributes: objectGUID, objectSid, distinguishedName, objectClass/objectCategory, sAMAccountName, userPrincipalName, displayName (minimal), userAccountControl, msDS-User-Account-Control-Computed, lockoutTime, badPwdCount, pwdLastSet, accountExpires, adminCount, primaryGroupID, resolved security membership, resultant password policy reference and required expiry metadata. Exact filters with RFC 4515 escaping; binary GUID/SID values encoded correctly; no raw LDAP filters from chat. Limit search to approved OU(s), bounded result count/time; validate DN ancestry using parsed DN, not suffix substring. Require human user object, exclude computers, managed service accounts and trust objects. No directory export or autocomplete of all users.

Use exact sAMAccountName or UPN; normalize whitespace/case appropriately without guessing; ambiguous/multiple results → reject and ask exact identifier; no write. Do not assume Microsoft 365 UPN matches AD UPN. Once selected, immutable GUID/SID bind the action; re-resolve at execution and validate current scope. Treat missing critical attributes or unresolved membership as unknown and block sensitive actions.

## 7. Dedicated service identity and exact delegation

Use a dedicated nonprivileged ordinary domain account (locally configured, no hardcoded username) as the actual SCM service logon identity. Never LocalSystem as silent default, never current interactive administrator, Domain Admin, Enterprise Admin, Account Operator or service account reused from an unrelated privileged application. Setup administrator enters credentials locally only into protected UI for SCM registration; SCM/Windows manages service logon secret, no duplicate service password in application config, arguments or logs. Confirm real service process SID and service context after startup. gMSA is a future option only if supported and approved; not a prerequisite or assumed available on Windows 11.

Grant `Log on as a service` on designated PC, prohibit local interactive/RDP use as permitted by enterprise policy, deny unnecessary privileges. Do not deny network authentication to DCs in a way that breaks Kerberos/LDAP. Password rotation follows approved service account policy and a tested manager workflow; do not force Password Never Expires or User Cannot Change Password as blanket policy. If service password expires/rotates, fail closed and show administrator repair steps. Keep service unprivileged on workstation; no local administrators group membership. Configure SCM recovery and verify it does not start under different identity.

### 7.1 ADUC delegation procedure (domain administrator, change-controlled)

1. Select the explicitly approved user OU in AD Users and Computers (`dsa.msc`; RSAT on administrator workstation if needed). Never delegate domain-wide as convenience.
2. Right-click OU → Delegate Control → add dedicated service identity → create custom task to delegate → only descendant User objects (verify inheritance and scope).
3. Grant only needed read permissions for attributes and guard evaluation; standard inherited read access may suffice. Grant Reset Password extended right and Write `lockoutTime` for approved operations. Read status and policy attributes including `lockoutTime`, `pwdLastSet`, `userAccountControl`, `accountExpires`, `badPwdCount`, and required identifier/membership metadata. Read `pwdLastSet` is not Write `pwdLastSet`.
4. Do not grant Write `pwdLastSet` unless force-change option is explicitly approved; if approved, grant that property only and verify no unrelated rights. Reset password itself can cause server-managed password metadata changes; the application must not explicitly write any other property.
5. Review effective ACLs, inherited grants, nested groups, exclusions, protected identities and service account permissions. No generic write, all extended rights, create/delete child, write DACL/owner, group changes, enable/disable, OU moves, or policy changes.
6. Record independent administrator evidence of exact scope and effective rights; perform allowed and forbidden operation tests only on designated isolated lab objects. Do not attempt destructive negative tests on production users.

Least-privilege enforcement occurs at AD ACL and code guard, not either alone. AD delegation cannot itself distinguish every custom privileged identity; enforce policy inventory. Rights to Reset Password must not reach the service identity, privileged identities or outside approved OUs. Failure to prove effective boundaries blocks production writes.

## 8. Target eligibility and protected account guard (REQ-SEC01)

Before detailed status disclosure or any write, resolve target within approved user scope; default deny if classification is incomplete. Block built-in Administrator/Guest/krbtgt and renamed counterparts using domain SID + known RID (500, 501, 502) and appropriate well-known identifiers. Also block names `Administrator`, `Guest`, `krbtgt`, `DefaultAccount` as defense-in-depth, not primary guard. Block service account itself by SID/GUID (not UPN string comparison), operator self-reset/unlock by explicit mapped AD SID, machine/trust/managed-service accounts, emergency/break-glass, Tier-0, VIP/custom privileged accounts, and nonemployee/service identities in approved exclusion inventory. For current project an authorized IT engineer's own AD identity is blocked by default; use existing manual helpdesk workflow. Mapping may not be inferred from matching names. Every write-enabled operator must have an administrator-verified on-prem AD SID mapping (or documented, independently verified absence of an on-prem account); otherwise block writes, including unlock-only operations.

Deny membership in well-known privileged groups by stable SID/RID and recursive security membership, including primary group, nested/cross-domain groups where relevant, SID history/foreign security principal handling, domain/enterprise/schema admins, built-in administrators/account/server/backup/print/cryptographic operators, Group Policy Creator Owners, Cert Publishers, DNS administration and other locally delegated privileged groups. Resolve groups not covered by well-known SID using administrator-approved immutable SIDs. `adminCount > 0` is an additional conservative block, not a reliable sole indicator. Evaluate effective custom privileged access inventory (including privileged ACL delegation) independently; any missing required group/SID lookup, failed query, unresolved primary group or incomplete classification blocks writes. No localized display-name-only matching.

Scope policy default = `ApprovedOu` + approved employee OU classification + protected-account/privileged SID exclusions and all target guard checks. New ordinary employees in approved employee OUs become eligible automatically; no GUID entry needed. Optional `ExplicitGuidAllowlist` narrows the same scope for pilot or sensitive groups only; never expands OU eligibility. Mixed OUs require exclusions or narrower OUs; never derive eligibility from directory visibility alone. Exclusion always wins. Store inventory locally with access controls; do not commit employee data. No reset/unlock for disabled or expired accounts by default; status can show non-sensitive explanation for authorized eligible accounts. No “enable disabled account” workaround. For protected/out-of-scope return generic restricted/not-found message, no detailed status leak. Re-evaluate guard immediately before dispatch, including newly moved or promoted targets. A race with external changes cannot be eliminated entirely by app reads; least-privilege delegation, conservative scope and lab validation remain mandatory.

## 9. Teams authentication and operator roles (REQ-SEC02)

Use official Agents SDK authentication pipeline and documented Azure Bot channel authentication configuration. Verify trusted signature, issuer/audience, expiry and applicable channel service identity. In single-tenant setup validate tenant boundaries correctly; service-to-service JWT is not an end-user access token, so do not assume it contains operator identity or the same tenant claims as a user token. Extract authenticated Teams channel context and tenant, `activity.From.AadObjectId` or SDK equivalent, channel ID and conversation type. Require Microsoft Teams personal 1:1 chat in configured tenant; reject channel/group meetings, emulator, unauthenticated routes, missing OID/tenant, external users and guest identities unless an explicit future reviewed policy permits them. Guest/member status must be established through approved tenant onboarding inventory and supported identity data, not guessed from UPN suffix. Verify that the Teams tenant and app registration configuration match.

Authorize against local active `(tenantId, entraObjectId)` allowlist. UPN is secondary metadata; `From.Name` is display name, never an authorization key. Where UPN consistency is required, use trusted Teams member/tenant data; mismatches or unavailable mandatory verification deny access and require admin review. No broad Graph permissions by default; administrator supplies verified operator records. Existing tenant MFA/Conditional Access for Teams accounts is mandatory corporate control to confirm, not an app claim that every click invokes fresh MFA. Local role revocation applies immediately to new commands and outstanding confirmations. Do not rely only on Teams app visibility or client card controls.

| Role | Permissions |
|---|---|
| Ordinary employee / unknown sender | No access |
| Engineer | Read status, request/confirm unlock and reset if those action permissions enabled; handover only for authorized operations |
| Browser reset recipient | Same initiating engineer, authenticated Entra tenant/OID; not a separate role or custodian |
| Local configuration administrator | Setup, approved allowlist, delegation evidence, settings, emergency disable, export, maintenance; not automatically Teams operator or secret recipient |
| Service identity | Execute only guarded AD actions, no interactive app use |

Local manager authentication uses Windows integrated identity and local IPC. Named pipe server uses restrictive ACL, reject remote clients, identify caller by authenticated Windows token/SID and impersonation only for identity verification, then revert; AD operations remain service context. No identity supplied by client request is trusted. Roles can be combined only by explicit approved local mapping; administrator can manage configuration but cannot retrieve engineers' passwords by app role. Browser authorization uses Entra OID, not local SID; AD SID mapping remains for self-target guard. OS administrators remain a trusted host boundary and may control processes; no claim of protection against malicious host administrators. Maintain separate approvals for role changes; record old/new nonsecret values, actor SID, time and reason. No shared Teams engineer identities.

## 10. Command parsing and Adaptive Card UX

Only exact supported commands (case insensitive): `help`, `status <username>`, `unlock <username>`, `reset <username>`. `help` requires authorization too. Accept bounded plain text or documented Adaptive Card submissions; strip Teams bot mention safely if present; reject attachments, arbitrary JSON actions, ambiguous extra parameters and oversized content. Never log raw activity text, card input, body, headers or unknown command content. Do not parse a password from any Teams message. If a user accidentally submits a secret, discard it and return general guidance without echo; Teams retention remains outside app control. No command concatenation, dynamic scripting, wildcard searches or unrestricted AD operations.

Use Teams-compatible validated Adaptive Cards (v1.4 baseline, upgrade only after actual client tests). Provide clear text fallback, accessible labels, neutral statuses, concise UTC/IST timestamps, request reference, and action buttons. Never present secrets in card text, inputs, URLs, data or message updates. An opaque non-authorizing reset operation reference is permitted. Example status card for synthetic user:

```json
{
  "type": "AdaptiveCard", "version": "1.4",
  "body": [
    {"type":"TextBlock","text":"Active Directory Account Status","weight":"Bolder"},
    {"type":"FactSet","facts":[
      {"title":"Account","value":"Test User (testuser)"},
      {"title":"Enabled","value":"Yes"},
      {"title":"Locked","value":"Yes"},
      {"title":"Password expired","value":"No"},
      {"title":"Account expired","value":"No"},
      {"title":"Bad password count","value":"5 (queried DC only)"},
      {"title":"Password last set","value":"2026-12-01 09:00 UTC"},
      {"title":"Scope","value":"Eligible"}
    ]},
    {"type":"TextBlock","text":"On-premises AD only. Request: example-reference","wrap":true}
  ]
}
```

Status display includes effective lockout (not historical timestamp alone), disabled, account expired, password expired, force-change required, bad password count on queried DC, last-set timestamp, scope and observation timestamp. Show configured DC label only if approved for Teams data disclosure; full hostname/IP, DN, group membership, SIDs and GUIDs remain local. Unknown values display `Unknown` rather than zero or false. Escape display content, strip control characters, prevent Markdown injection, enforce card size and no untrusted URLs. Detailed status denied for protected/out-of-scope targets.

### 10.1 Confirmation card (unlock/reset)

Present exact resolved username/display name, action, eligible account state, effect (on-prem AD only), optional ticket/reason and expiry. Unlock uses `Confirm`/`Cancel`; reset uses `Open secure reset` (browser) and `Cancel`. Reset options are displayed and selected on the authenticated browser page before the single final confirmation; no custom password field in Teams or browser in MVP. Unlock card uses server-bound `Action.Submit`; reset card uses `Action.OpenUrl` to the fixed configured HTTPS origin with opaque operation reference only (not a bearer token). Example reset card, synthetic placeholder URL:

```json
{
  "type":"AdaptiveCard","version":"1.4",
  "body":[{"type":"TextBlock","text":"Reset password: Test User (testuser)","weight":"Bolder","wrap":true},
          {"type":"TextBlock","text":"Open secure reset, sign in if prompted, confirm and reveal once. On-prem AD only.","wrap":true}],
  "actions":[{"type":"Action.OpenUrl","title":"Open secure reset","url":"https://example.invalid/reset/example-reference"},
             {"type":"Action.Submit","title":"Cancel","data":{"action":"cancel","operationId":"example-reference"}}]
}
```

Do not accept Teams `confirm_reset` as a mutation path. Validate browser actor, flags, expiry and operation binding server-side. GET, URL preview and crawler requests never mutate AD. The authenticated browser POST is the single final confirmation and execution path for reset (§15). All claims and target identity are server-owned.

Activity handling must support actual Teams message and submit/invoke variants used by the chosen SDK; use correct acknowledgment/response contract and validate in Teams desktop/mobile. No assumption that an Adaptive Card is ephemeral. On completion, replace or disable card when supported; server single-use enforcement remains authoritative even when old cards remain visible. Show request status on duplicate rather than re-running.

## 11. Status calculation and password policy

### 11.1 AD status mapping (REQ-AD02)

| State | Authoritative calculation |
|---|---|
| Disabled | `userAccountControl` ACCOUNTDISABLE (0x0002) |
| Locked | `msDS-User-Account-Control-Computed` LOCKOUT (0x0010), not simply lockoutTime > 0 |
| Last lockout time | `lockoutTime` converted safely from Windows file time; may persist after automatic unlock |
| Password expired | Computed PASSWORD_EXPIRED (0x800000) plus relevant policy/force-change semantics |
| Force change | `pwdLastSet == 0` with applicable account/policy handling |
| Account expiry | `accountExpires` interpreted correctly; zero and max sentinel as never, otherwise UTC comparison |
| Last password set | `pwdLastSet` converted with special zero and malformed value handling |
| Bad password count | `badPwdCount` is DC-specific, not domain aggregate |
| Eligibility | Target guard, scope, exclusions, disabled/expiry policy and action-specific gates |

Never infer unlocked from nonzero historical timestamp or infer password correctness from `pwdLastSet`. Treat malformed/missing required state as unknown and fail closed for writes. Capture pre/post snapshots on the same DC; do not claim replication to other DCs. Use correct file-time range, UTC storage and local display conversion. Account may relock from stale cached credentials or another client; clearly distinguish current verified state, later relock and unknown.

### 11.2 Password generation and policy

Read domain default password policy and resultant fine-grained policy when available using native LDAP and approved read rights. Do not hardcode corporate policy into source. Record policy retrieval status and observation time. Effective AD policy and server password filters remain authoritative. Default generated length 16 (proposed); never below known effective minimum, use configurable bounded length (e.g. 16–64, increase approved cap if required by effective policy), cryptographic `RandomNumberGenerator`, unbiased selection, required character classes and cryptographic shuffle; exclude predictable username/name substrings where feasible, no weak templates or sequential password counters. Do not store password hash, history, raw candidate or random seed. If policy unknown, block reset until policy is understood/approved; never weaken policy. Server may reject candidate due to history/custom filters. Permit at most 2 new generated candidates after a definitive rejection proven not to have changed AD; never retry after timeout, uncertain commit or generic connectivity failure. Each attempt is audited without secret.

No custom password entry in Teams. Generated passwords only for MVP. Optional custom entry is deferred, requires a separate approved secure workflow and tests; no alternate local reset bypass.

## 12. Common request lifecycle, concurrency and error states

### 12.1 Security pipeline for every request

1. For the Teams channel accept only POST `/api/messages` with expected JSON content type, bounded payload (initial 256 KiB, adjust only after actual SDK/Teams test), bounded request time, SDK channel JWT validation before trusting payload. Invalid auth → HTTP 401/403 with generic body; malformed → 400; unsupported path (except explicitly allowed §15 browser routes, handled by their own auth pipeline) → 404/405. Do not reflect unauthenticated identity claims. Valid channel but denied operator → sanitized private denial as appropriate to protocol, audit; no AD lookup.
2. Validate tenant/channel/personal scope/actor role/current allowlist version. Validate request ID and rate limits. Use server time UTC. Never use untrusted forwarded headers for authorization.
3. Parse typed command. Create correlation ID and durable audit request metadata. Resolve exact target and eligibility, capture pre-state. `status` performs no mutation, audits result and responds. `help` returns static permitted commands, no AD access.
4. For unlock/reset create server-side confirmation record; opaque cryptographically random operation ID (at least 128-bit), bound to tenant, actor OID, conversation ID, immutable target GUID/SID, action, permitted flags, config revision, created/expiry and activity ID. Proposed expiry 5 minutes. No password stored in confirmation. Cancel/expire consumes request; stale card cannot execute. Confirmation state persisted in SQLite for restart-safe deduplication.
5. On unlock Teams submission or reset authenticated browser POST authenticate anew (separate auth schemes; browser OID must equal initiating Teams OID), validate binding, check expiry, atomically claim `AWAITING_CONFIRMATION → CONFIRMED` using conditional SQLite transaction; second click or redelivery returns existing status. Different actor/tenant, wrong Teams conversation where applicable, target or changed critical settings → block, require new request. Use unique provider activity key scoped by tenant/channel/conversation/activity ID and operation ID; don't assume global uniqueness. No passwords in idempotency keys. Browser POST uses operation ID and conditional claim, not a fabricated provider activity key.
6. Acquire per-target GUID lock; one active mutation per target, bounded queue (initial 20), bounded concurrent operations (initial 4, validate under load). Re-read target on selected writable DC, validate same immutable identifiers, current OU/privileges/flags/policy/service state and current authorization. If meaningful target identity/state changed since confirmation, expire/reconfirm; if action is unlock and account is already unlocked, no-op (never suppress a requested password reset just because account is unlocked). Check emergency and specific action switch immediately before dispatch. No automatic action after restart if confirmation or operation is stale.
7. For reset require live authenticated initiating engineer browser session and approved provider data-handling route before AD mutation. No custodian or separate workstation login. Persist audit intent and exact requested flags/attempt, transactionally mark `EXECUTING` before dispatch. If SQLite/required audit unavailable, no AD write. Record which operation might be dispatched. Execute bounded LDAP modification using a fresh secure connection as needed but same selected DC. Do not allow automatic library retries for ambiguous writes.
8. Read post-state with bounded timeout; no fixed 500 ms sleep dependency. Persist outcome, verification status and sanitized error code; JSONL exported from durable audit outbox. Send only sanitized Teams response; for reset return one-time secret to same authorized browser response only (§15). On notification failure keep existing result and retry safe status notification only within bounded SDK policy; never replay AD modification.
9. On crash/restart reconcile incomplete `EXECUTING` as `OUTCOME_UNKNOWN` until approved same-DC evidence resolves what can be resolved. Do not resume mutation or generate another password automatically. Expire volatile secret handover; human incident workflow if needed. A new reset requires independent authorized request/confirmation and review of uncertain prior result.

### 12.2 State model

```text
REQUESTED → AWAITING_CONFIRMATION → CONFIRMED → EXECUTING
                  |                      |           |
           CANCELLED / EXPIRED       BLOCKED     SUCCESS_VERIFIED
                                                 SUCCESS_UNVERIFIED
                                                 PARTIAL_SUCCESS
                                                 OUTCOME_UNKNOWN
                                                 FAILED
REQUESTED/CONFIRMED → NO_OP (where applicable)
```

Terminal operation states are immutable as historical observations; reconciliation adds new event/reconciled state without overwriting original evidence. Separate `delivery_status` (`NOT_REQUIRED`, `PENDING`, `DELIVERED`, `FAILED`, `EXPIRED`, `UNKNOWN`) and `handover_status` from AD operation status. `FAILED` = definitive no-write rejection or clearly failed precondition; `OUTCOME_UNKNOWN` = write dispatch may have committed, no blind retry; `SUCCESS_UNVERIFIED` = AD accepted write, required readback unavailable/inconclusive; `PARTIAL_SUCCESS` = confirmed subset of requested AD effects; handover failure is separate and must not change AD outcome; `SUCCESS_VERIFIED` = requested AD effects verified to extent technically observable, not proof of password login or domain-wide replication. `NO_OP` = no mutation required. Never convert unknown or failed Teams delivery into a second write.

Suggested initial limits: status 30/minute/operator, confirmations 5/minute/operator, resets 10/hour/operator, total writes 30/hour/system, one active write per target; approved adjustment by local admin, log change. Rate-limit invalid/public requests separately, bounded queue and response size; use backoff for network throttles. Reset throttles must persist across service restart; quota handling must not starve health or emergency controls. An operation in progress is reconciled on emergency stop; no new writes dispatch after disable. Acknowledge Teams requests within supported protocol deadline; longer operations use safe background execution tied to durable state and sanitized follow-up. Prove actual platform timing rather than inventing a Teams timeout guarantee.

## 13. Account unlock workflow (REQ-AD03)

Pre-action: exact target, guard, scope, current computed LOCKOUT flag, disabled/expired state, DC and encryption verification; already unlocked → audit `NO_OP` with reason `ALREADY_UNLOCKED`, no LDAP modification. If locked, show confirmation. Revalidate at confirm and immediately before write as in §12. Execute LDAP `ModifyRequest` Replace `lockoutTime` with string/integer representation `0` on target DN freshly resolved from immutable GUID. No other explicit modification. LDAP assertion/control support, if used, must be proven on lab AD; do not assume optimistic concurrency primitives are available. Capture LDAP result safely.

Post-read same DC: confirm stored `lockoutTime == 0` and effective computed lockout clear (if concurrent relock occurs, report accurately with timestamp), `badPwdCount` informational only. If accepted but readback fails, report accepted/unverified; if rejected definitively, report failed; timeout after dispatch → unknown. Do not claim nonzero lockoutTime always means locked. Verify no unintended application write. Return sanitized card: request ID, action, username, before/after state, observed time, AD outcome and caveat about relock/replication. No password or secret. Audit every branch including no-op and denial.

## 14. Password reset workflow (REQ-AD04)

Phase A: authorized `reset` command resolves target, guard and policy, checks reset enabled and handover available; show Teams link to authenticated browser confirmation with target and optional reset flags. Defaults: auto-unlock true if separately permitted; force-next-logon false until approved (v1.0 true default replaced for portability/remote-user safety and because delegation is unverified). Explain impact on remote/cached credentials and separate M365 accounts. No end-user password verification in bot.

Phase B: authenticate browser user, bind POST confirmation to original Teams intent and revalidate; generate password only after all security/audit/handover checks and claim, within service memory. Use LDAP administrator reset (`Replace` of `unicodePwd` with password surrounded by double quotes encoded UTF-16LE bytes); LDAP library provides required BER wrapping for attribute value. Never log the modify request. Only optionally include `pwdLastSet=0` if enabled and specifically requested, and `lockoutTime=0` if approved auto-unlock and target requires it. No old-password delete/add change flow. Use single ordered LDAP ModifyRequest on same DN for requested attributes only where lab confirms AD accepts and applies the batch atomically; prove order for password reset and `pwdLastSet=0`. If not supported, document change-controlled sequential implementation with explicit step receipts and partial-success behavior; do not silently split or re-run password reset. No extra property writes or force change via `pwdLastSet=-1`.

Phase C: LDAP success is evidence that DC accepted password reset, `unicodePwd` is not readable. Post-read `pwdLastSet` and computed flags (if force-change requested, confirm zero; otherwise expected server-updated metadata or report inconclusive when timestamp not distinguishable). Verify `lockoutTime=0` and unlocked only when auto-unlock requested and applicable; if not requested, report observed state, not require zero. Record same-DC result. Do not attempt user login from app to verify password (may trigger lockout, change metadata or fail due to force-change); approved isolated test user interactive login is a separate acceptance test. Do not claim password works merely from timestamp. LDAP rejection → sanitized policy/permission code; network ambiguity → unknown with no retry. Preserve the accepted password transiently only for the originating browser response; if unverified or uncertain, follow controlled reconciliation and do not release a password as definitely valid. If password changed but secret delivery unavailable, record distinct handover failure and require manual support; no automatic reset. New reset after failure only through a new authorized transaction after review.

## 15. Remote engineer password reset and one-time handover (REQ-HO01)

**Default proposed workflow for v2.1:** no physical access to the bot workstation, custodian, separate vault, remote desktop, additional server or end-user portal. Same EXE hosts a minimal engineer-only browser page. Teams remains the entry point, and the initiating authorized engineer can complete the operation from their own laptop or phone. No temporary password in Teams messages, cards, URLs, logs or DB. This proposed security architecture requires actual corporate approval; it is not proof the existing tenant or ngrok plan permits credential traffic. Status/unlock do not depend on browser handover approval.

### 15.1 Operator experience and exact protocol

1. Engineer sends `reset <username>` in private Teams chat. Service verifies Teams actor/tenant, action enabled, target guard and policy; creates durable 5-minute confirmation intent with random reference, immutable target, actor OID, tenant, conversation and allowed flags. Send `Open secure reset` link on configured ngrok HTTPS origin. No password generated or AD mutation yet. Link reference is a lookup key, **not authentication**.
2. Engineer opens link on own device. If not signed in, redirect to Microsoft's real single-tenant Entra OIDC sign-in (authorization code + PKCE, state, nonce and validated issuer/audience/expiry). No password collection or imitation Microsoft sign-in page. Separate approved Entra web app registration is the default; may reuse existing bot registration only if security/admin approves and pinned SDK integration proves isolated auth schemes. Web app needs sign-in only, no Graph or AD application permissions; existing tenant MFA/Conditional Access applies per policy. No new subscription implied. App redirects to exact approved HTTPS callback, not user-controlled URL.
3. Require authenticated browser `(tid, oid)` exactly equal initiating Teams actor, active engineer allowlist, current reset permission and original operation binding. Wrong user, forwarded link, expired/cancelled request or revocation → reject without information leak or write. GET and callback never mutate AD. Show target and approved toggle options, `Confirm reset & reveal` POST with antiforgery token. No second Teams confirmation; browser POST is final explicit approval.
4. On POST, atomically claim operation and perform §12/14 guard, audit and same-DC verification. If the connection is already cancelled before LDAP dispatch, do not write; after dispatch, persist/reconcile outcome independently of browser disconnect. Generate password only in memory. Only after durable outcome commit and a final current actor authorization check, for accepted, verified reset, return password **once in the same authenticated HTTPS response**, with deliberate show/copy control, masked initially, no automatic clipboard, no persistent browser storage. No later retrieval endpoint; no second reveal on refresh, duplicate POST or retry. Clear transient buffer after response construction/send; runtime/browser copies cannot guarantee erasure. If outcome unknown or required readback not confirmed, do not present password as valid. Show sanitized result and manual fallback. Teams receives sanitized status only (using approved SDK conversation reference/follow-up, or user can check status if proactive delivery unavailable). No automatic retry of mutation on response loss.
5. Record AD outcome separately from browser response outcome; HTTP response sent is not proof human received/read secret. If delivery lost/unknown or browser closes after dispatch, report unknown/expired and manual support or explicitly authorized new reset after reconciliation. No password recoverable from storage. Engineer delivers password to verified end user via existing approved process. Browser expires/revokes access; old card and link are useless after consumption.

### 15.2 HTTP/authentication and data-handling boundary

Only allowed public routes: `POST /api/messages` (official SDK bearer auth); `GET /reset/{operationId}` (OIDC challenge or authenticated confirmation), `POST /reset/{operationId}` (cookie + antiforgery + same actor + claim), exact `/signin-oidc` callback (OIDC middleware, GET/POST per configured response mode); optional fixed sign-out endpoint only if needed. All other routes including local manager, metrics, logs, diagnostics and database are denied. Browser routes not enabled until G09. Cookie auth cannot authorize Teams endpoint; bot tokens cannot authorize browser route. Use explicit schemes, Secure/HttpOnly cookies, appropriate SameSite settings for OIDC middleware, short session, protected Data Protection key ring under service SID with explicit DPAPI at-rest protection and restrictive ACLs, no saved OAuth tokens unless necessary. Use known configured external HTTPS origin and validated forwarding from loopback proxy, never trust arbitrary Host/forwarded identity; ensure HTTPS redirect/callback generation correct. CSRF protection on mutation; rate limits and no open redirect. CSP with no external scripts/resources (nonce for any local script), `frame-ancestors 'none'`, no third-party analytics, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`. No AD temporary password, reusable bearer token or secret-retrieval credential in URL/query/HTML comments; protocol-defined short-lived OIDC authorization code/state must be handled by middleware and never logged. No secrets in analytics, diagnostics, crash dump or error body; browser response is the sole intended credential disclosure. Auto-hide on short timer (e.g. 30 seconds), clear DOM on navigation where possible; cannot prevent screenshot or browser memory capture. Use no custom crypto or fake OTP.

**ngrok Free caveat:** its HTTPS edge may see plaintext HTTP contents including reveal response and authentication metadata. Disabling inspection is not end-to-end secrecy. Security and provider account owner must explicitly approve this data path, inspect capture/retention settings and actual client behavior. Free browser interstitial may appear; document expected hostname and warning and test normal desktop/mobile OAuth redirects, without bypass headers or tricks. If provider policy prohibits password traffic, or browser sign-in fails, keep reset OFF; do not fall back to Teams plaintext, anonymous secret links or local custodian. A pre-existing approved enterprise vault or provider-supported end-to-end TLS alternative is a future separately approved design, not a mandatory paid dependency. The bot and unlock path can still work if approved. Never claim the proposed remote workflow is proven before tests.

### 15.3 Handover state

`NOT_REQUIRED`, `PENDING`, `RESPONSE_SENT`, `FAILED`, `EXPIRED`, `UNKNOWN`; no durable password or recoverable ciphertext. Single-use transaction, original actor and TTL are authoritative. Audit OID/tenant and status, not payload or auth tokens. No physical host access or Windows SID needed for browser authentication; AD SID mapping for self-target guard remains separate. Local manager only shows sanitized handover status; never displays secrets in MVP.

## 16. Six-screen first-run setup wizard

Keep UI simple; advanced choices collapsed, safe defaults, clear Back/Next/Cancel/Retry. No AD mutations or auto-repair in setup. Show completed/failed/pending checks separately; a failed test cannot be bypassed to activate writes. Saving draft encrypted config is allowed if incomplete, service starts in disabled state or not at all; no false healthy indication.

| Screen | Inputs / actions | Validation / output |
|---|---|---|
| 1. Active Directory & host | Domain/DC auto-detect candidates; approve FQDN/base DN/OU; service account and local SCM setup credentials; host prerequisite summary | Supported OS/x64/domain join, DNS, time, network, writable DC evidence, Kerberos read under wizard identity clearly labelled preliminary; schedule actual service-context test |
| 2. Microsoft Teams | Tenant ID, app registration/client ID, client secret, secret expiry, Teams app ID, developer/privacy/terms approved URLs | GUID syntax, required fields, supported single tenant config; real SDK token acquisition and channel endpoint test later; no fake token generation |
| 3. ngrok | Account-assigned HTTPS hostname, auth token, approved provider use | Official vendor acquisition/existing agent integrity, hostname format, loopback availability, outbound connectivity, approved inspection settings, endpoint probe; no new domain purchase |
| 4. Authorized engineers | OID, tenant, UPN metadata, active/role/action permissions, mapped AD SID for self-target guard | No duplicate OID, no unapproved tenant/guest, verified inventory, at least one operator to activate read-only, explicit mappings and permission validation |
| 5. Security & audit | Scope/exclusions, password length, force-change/auto-unlock switches, browser reset Entra web app IDs/secret/redirect and provider approval, ticket requirement, retention/backup location, rate limits | Required protection, local administrator review, delegation evidence, policy observation, disk/ACL check; writes default OFF |
| 6. Install & verify | Review settings and approvals, elevate, acquire/verify ngrok, create protected native extraction paths/environment, register service under dedicated identity, create config/database, generate Teams package | Verify ACLs, service mode/identity, actual Kerberos and security preflight, ngrok health, endpoint path, Teams admin handoff, local report; default read-only/off until separate gates |

Auto-detect only nonsecret values locally; imported values remain reviewable candidates. Credentials never displayed after save or exported. Credentials for SCM entered once per install/rotation; bot secret and ngrok token entered securely. Preserve draft on retry without duplicating service entries. No mandatory RSAT installation or AD CS setup. If setup cannot complete, tell administrator exact blocker and owner, not automatically install roles or change domain settings.

### 16.1 Install transaction

Precheck local admin, approved artifact/embedded application resource integrity, adequate disk, existing service/path ownership; acquire installer mutex. Stage verified files in protected path; set ACLs before secrets; write encrypted configuration atomically; initialize/migrate SQLite; register service with quoted binary path, dedicated identity, auto-start and appropriate service SID/permissions. Apply and verify service-specific native extraction environment and ACLs (§5.3) before starting SCM service. Use native SCM APIs or supported secure method (not shell arguments with password). Configure restart-on-crash bounded policy. Start service in write-disabled mode and validate identity, data access and preflight. Generate Teams ZIP locally (destination chosen by admin, no secrets). On failure disable writes, stop newly created processes, rollback new files/service safely, preserve audit and pre-existing installation; report exact step and recovery options. No success if service installed under wrong identity. Verify actual restart/logoff behavior and service control access.

## 17. Configuration contract and secret storage

Canonical versioned typed config; strict validation, reject unknown security-sensitive fields and invalid defaults. Example synthetic values only (empty required deployment fields make configuration incomplete by design):

```json
{
  "schemaVersion": 3,
  "revision": 1,
  "activeDirectory": {
    "domainFqdn": "example.invalid",
    "domainControllerFqdn": "dc01.example.invalid",
    "baseDn": "DC=example,DC=invalid",
    "approvedUserOus": ["OU=Employees,DC=example,DC=invalid"],
    "serviceAccountSid": "",
    "serviceAccountUpn": "",
    "port": 389,
    "authentication": "KerberosOnly",
    "signingRequired": true,
    "sealingRequired": true,
    "kerberosPolicyReviewRequired": true,
    "automaticFailover": false
  },
  "azureBot": {"appId":"", "tenantId":"", "appSecret":"", "secretExpiryUtc":null},
  "teams": {"appId":"", "developerName":"", "websiteUrl":"", "privacyUrl":"", "termsUrl":""},
  "tunnel": {"provider":"Ngrok", "assignedHttpsOrigin":"", "authToken":"", "agentPath":"", "agentVersion":"", "agentSha256":""},
  "security": {
    "readOnlyEnabled":false, "unlockEnabled":false, "resetEnabled":false,
    "generatedPasswordLength":16, "forceChangeAllowed":false,
    "forceChangeDefault":false, "autoUnlockOnResetDefault":true,
    "ticketRequired":false,
    "confirmationSeconds":300, "browserSessionMinutes":15,
    "customProtectedGroupSids":[], "protectedObjectGuids":[],
    "protectedAccountSids":[], "eligibleEmployeeGuids":[],
    "eligibilityMode":"ApprovedOu",
    "rateLimits":{"statusPerMinutePerEngineer":30,"confirmPerMinutePerEngineer":5,"resetPerHourPerEngineer":10,"writesPerHour":30}
  },
  "authorizedEngineers": [],
  "handover": {"mode":"AuthenticatedBrowser", "approved":false, "webAppClientId":"", "webAppClientSecret":"", "webAppSecretExpiryUtc":null, "redirectUri":"", "providerDataPathApproved":false},
  "audit": {"retentionDays":90, "backupEnabled":true, "backupPath":"", "timeZoneId":"India Standard Time"}
}
```

Each engineer record requires tenant ID, OID, verified UPN metadata, active flag, permitted actions, member/guest verification reference, optional mapped AD SID, role and notes (sanitized local only). Store administrator approval references and scope evidence separately within protected local records. No service account password field; SCM owns it. Browser registration fields are mandatory only for reset activation; they must not block read-only or unlock startup. `eligibilityMode` is `ApprovedOu` or `ExplicitGuidAllowlist`; both enforce the same exclusions. `kerberosPolicyReviewRequired` is fixed true, not a user bypass. No `IgnoreSslCertificateErrors`, transport fallback switch or unrestricted LDAP options. Fixed constraints cannot be changed by JSON edits. Unknown IDs remain blank until local setup; never use placeholder GUID as live identity. Version and schema migration must preserve restrictions; stale critical configuration invalidates confirmations.

### 17.1 Encryption implementation

Use random 256-bit data key, AES-GCM nonce unique per write (96-bit random), authenticated tag (128-bit), AAD binding schema/version/application context, protect data key using DPAPI LocalMachine. Envelope stores version, wrapped key, nonce, ciphertext, tag only, never plaintext. Strict NTFS ACL mandatory because machine-scope DPAPI alone does not isolate local identities. Atomic replace via secure temp in same protected directory, validate tag/decryption and schema before commit, safe rollback to previous encrypted copy. Fail closed on corruption, wrong host or key unwrap failure; no plaintext export. Separate protected keys for any audit integrity feature. Secrets never in environment-wide settings, appsettings plaintext, telemetry, command arguments or Git; child-specific process environment may carry ngrok token transiently only if supported by pinned agent, with tightly restricted process access. If agent needs a credential file, require approved restrictive local file protection and deletion/rotation strategy; do not silently persist plaintext token. Minimize memory lifetime, no claim of perfect managed-memory erasure. Azure bot secret, optional browser web app secret, ngrok token and SCM password rotation tested as applicable. DPAPI data is host bound; recovery uses secure reprovisioning, not simply copying config to another machine.

## 18. ngrok runtime, public endpoint and cost controls

Use exactly one official ngrok account-assigned development domain; no custom domain or paid add-on required by design. Free plan documentation currently lists one assigned stable dev domain, monthly request/data limits (20,000 HTTP requests and 1 GB outbound at review; recheck before deployment), and browser warning for some HTML traffic. These are external service terms, not guaranteed forever; Azure Bot requests must be tested as actual server-to-server JSON requests, no undocumented interstitial bypass. No auto-upgrade or spending without approval. Quota exceeded/endpoint unavailable → clear outage, manual AD fallback. Record usage where available using approved dashboard, and forecast consumption; do not enable paid telemetry/API or request credentials solely for quota monitoring.

Agent supervisor launches pinned verified vendor-acquired or approved existing binary directly (no shell), maps approved HTTPS hostname to `http://127.0.0.1:3978`, uses explicit protected config, never token in arguments. Validate exact ngrok version/config syntax in CI and lab; disable local request inspector/replay (`web_addr: false`, and supported inspection-off setting for pinned version); ensure no listener on 4040. Disable dashboard full capture/any optional body logging by approved account configuration. Provider default metadata may persist; document approved data handling and do not claim zero provider visibility. Use sanitized structured lifecycle messages only; no raw child stdout/stderr, HTTP body or credential dumping. Authenticate provider account with existing approved corporate controls, restrict access and rotate token. Network egress requirements follow pinned ngrok agent documentation (typically outbound TLS 443 plus DNS/required control endpoints); verify actual corporate proxy and allowlist, no bypass.

Kestrel binds only `127.0.0.1:3978`, no wildcard, no public local health route; only §15 explicitly approved browser routes in addition to bot endpoint. Restrict public method/path and body size at app, optional free provider policy if supported (not mandatory dependency). Do not treat ngrok URL secrecy/IP as authorization. Supervisor starts after local host ready, confirms agent connectivity and known endpoint with sanitized approved probe, monitors process exit/heartbeat and bounded exponential backoff (e.g. 2–60s + jitter); prevent duplicate agents, orphan processes and restart storms. Own child process lifetime (Windows Job Object or equivalent tested cleanup); no separate ngrok install/service for user to manage. On shutdown stop accepting work, drain and stop agent. A tunnel connect alone does not prove Microsoft endpoint auth; separate real Teams message test required. Agent upgrades only with signed product release or approved repair and verified version, no uncontrolled self-update.

## 19. Azure and Teams administrator handoff (one time)

A regular engineer without Azure/Teams administrative approval cannot guarantee deployment. No bypass of tenant restrictions. Required approvers: authorized Azure subscription/app registration operator, Teams application administrator, security/network owner and AD delegation owner; roles can be held by different individuals. Existing Microsoft 365/Teams license required. Azure Bot standard Teams channel messaging is targeted at no additional charge; verify actual subscription/region/channel and no unrelated paid Azure resources. No cloud compute instance, Graph mail permissions, AI service or Power Apps connector required.

1. Authorized administrator creates or approves single-tenant Entra application and Azure Bot resource with matching app ID and tenant. Use supported single-tenant client-secret configuration; securely transfer client ID, tenant ID, secret and expiry to local setup (never email/chat plaintext or Git). Verify token acquisition using actual SDK settings. Record owner/rotation schedule, minimal permissions, existing MFA/CA policy and no unnecessary application permissions.
2. After ngrok assigned hostname is active, configure exact `https://<assigned-ngrok-host>/api/messages` as Azure Bot messaging endpoint. Validate certificate is provider-managed HTTPS; do not use HTTP public URL. Enable Microsoft Teams channel. No changes to Microsoft 365 directory synchronization.
3. Setup generates `TeamsADBot-AppPackage.zip` containing `manifest.json`, color icon 192×192, outline icon 32×32 with required transparency, at ZIP root. Use currently accepted Teams manifest schema and validate exact generated package; stable Teams app ID distinct from bot ID where desired, not regenerated on upgrade. Version monotonically increases; real approved developer/privacy/terms URLs required; no dummy URLs in production package. No secrets, operator list or internal host data in ZIP.
4. Upload custom app through Teams Admin Center Manage apps. Determine tenant's actual app-centric/unified management mode; if migrated, restrict availability to explicitly approved IT engineers/security group; use legacy permission policies only where still applicable. Do not change global policy for unrelated apps. Verify general employee/guest cannot use; install for pilot operators only. Bot local allowlist remains independent security gate.
5. For browser reset, authorized Entra administrator configures single-tenant web app registration (or explicitly approved shared registration), exact `https://<assigned-ngrok-host>/signin-oidc` redirect, securely enters web app secret and expiry, restricts access to engineers where supported; confirms tenant MFA/CA and separate cookie/bot bearer schemes. No extra Graph permissions. This is a one-time additional registration/configuration, no new VM or paid service.
6. Test real authorized private Teams chat, denied nonmember, wrong scope, actual confirmation handling, cards and response timing; capture redacted evidence. Confirm no app assignment to general users and no production mutations during initial read-only pilot. Resolve registration/approval issues through authorized admin only.

### 19.1 Manifest template (schema version is a build-time verified variable)

```json
{
  "$schema":"<approved Microsoft Teams schema URL>",
  "manifestVersion":"<matching supported schema version>",
  "version":"2.1.0",
  "id":"<stable Teams app ID>",
  "developer":{"name":"<approved organization>","websiteUrl":"<approved HTTPS URL>","privacyUrl":"<approved HTTPS URL>","termsOfUseUrl":"<approved HTTPS URL>"},
  "icons":{"color":"color.png","outline":"outline.png"},
  "name":{"short":"AD Assistant","full":"On-Premises Active Directory Operations Bot"},
  "description":{"short":"Authorized AD account support","full":"Inspect, unlock and reset eligible on-premises AD accounts with verified authorization."},
  "accentColor":"#004B87",
  "bots":[{"botId":"<Microsoft App ID>","scopes":["personal"],"supportsFiles":false,"isNotificationOnly":false,
    "commandLists":[{"scopes":["personal"],"commands":[
      {"title":"status","description":"status <username> - Show eligible AD account status"},
      {"title":"unlock","description":"unlock <username> - Confirm account unlock"},
      {"title":"reset","description":"reset <username> - Confirm password reset"},
      {"title":"help","description":"Show commands and safeguards"}
    ]}]}],
  "validDomains":[]
}
```

Template placeholders are intentionally not valid live inputs. Build generator validates official schema, length/format/icons, supported card and required manifest fields/permissions (identity only if required by chosen schema/feature); do not request extra capabilities. Add no tabs, messaging extensions or meeting scopes. Validate `Action.OpenUrl` behavior and allowed domains for the chosen Teams schema; list only exact assigned hostname if required. Never include a secret or bearer link in manifest. Actual generated manifest validated and uploaded in tenant; template alone is not evidence of installability.

## 20. Durable SQLite audit and JSONL export (REQ-AUD01)

SQLite is the authoritative local event and transaction ledger, not an inherently immutable or independently non-repudiable store. Use parameterized statements, foreign keys enabled, WAL where tested on local NTFS, FULL synchronous durability for intent/outcome transactions, bounded busy timeout, versioned migrations, restrictive ACL, no network share for live DB. Audit all business actions, denied authenticated requests, state changes, admin settings, service lifecycle, delivery and handover outcomes. For unauthenticated traffic use bounded sanitized security events without trusting submitted identity; coalesce floods safely. Never let an attacker fill DB via unbounded rejected requests. Store UTC ISO 8601, display in selected time zone (IST default); preserve UTC for ordering. Use typed events, not arbitrary inbound JSON. SQLite persistence of intent is required BEFORE dispatch. JSONL is asynchronous derivative output, not a parallel independent transaction with AD.

### 20.1 Canonical schema baseline

The following DDL defines the essential fields/relationships. Implement versioned migrations, CHECK/enum constraints, parameterized queries and transaction tests. Extend only via controlled versioned changes; do not remove required fields. Nullable actor/target fields are intentional for requests without resolved identities.

```sql
PRAGMA foreign_keys = ON;
CREATE TABLE operations (
  operation_id TEXT PRIMARY KEY,
  correlation_id TEXT NOT NULL,
  provider_activity_key TEXT UNIQUE,
  created_utc TEXT NOT NULL,
  updated_utc TEXT NOT NULL,
  expires_utc TEXT,
  actor_tenant_id TEXT,
  actor_oid TEXT,
  actor_upn TEXT,
  conversation_key TEXT,
  actor_windows_sid TEXT,
  target_guid TEXT,
  target_sid TEXT,
  target_username TEXT,
  target_dn TEXT,
  dc_fqdn TEXT,
  action_type TEXT NOT NULL CHECK(action_type IN ('CHECK_STATUS','UNLOCK','RESET_PASSWORD','HELP','UNAUTHORIZED_ACCESS','CONFIG_CHANGE','SYSTEM')),
  state TEXT NOT NULL CHECK(state IN ('REQUESTED','AWAITING_CONFIRMATION','CONFIRMED','EXECUTING','SUCCESS_VERIFIED','SUCCESS_UNVERIFIED','PARTIAL_SUCCESS','OUTCOME_UNKNOWN','FAILED','BLOCKED','NO_OP','EXPIRED','CANCELLED')),
  config_revision INTEGER NOT NULL,
  requested_flags_json TEXT,
  pre_status_json TEXT,
  post_status_json TEXT,
  ticket_reference TEXT,
  reason_code TEXT,
  started_utc TEXT,
  completed_utc TEXT,
  verification_status TEXT,
  response_delivery_status TEXT,
  handover_status TEXT,
  handover_recipient_oid TEXT,
  error_code TEXT,
  error_message TEXT,
  app_version TEXT NOT NULL
);
CREATE TABLE activity_receipts (
  activity_key TEXT PRIMARY KEY,
  operation_id TEXT REFERENCES operations(operation_id),
  received_utc TEXT NOT NULL,
  disposition TEXT NOT NULL
);
CREATE TABLE audit_events (
  event_id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_guid TEXT NOT NULL UNIQUE,
  operation_id TEXT REFERENCES operations(operation_id),
  correlation_id TEXT NOT NULL,
  timestamp_utc TEXT NOT NULL,
  timestamp_local TEXT NOT NULL,
  event_type TEXT NOT NULL,
  actor_tenant_id TEXT,
  actor_oid TEXT,
  actor_windows_sid TEXT,
  target_guid TEXT,
  outcome TEXT NOT NULL,
  details_json TEXT NOT NULL,
  app_version TEXT NOT NULL
);
CREATE TABLE audit_export_outbox (
  event_guid TEXT PRIMARY KEY REFERENCES audit_events(event_guid),
  created_utc TEXT NOT NULL,
  exported_utc TEXT,
  attempt_count INTEGER NOT NULL DEFAULT 0,
  last_error_code TEXT
);
CREATE INDEX idx_operations_target ON operations(target_guid,created_utc);
CREATE INDEX idx_operations_actor ON operations(actor_oid,created_utc);
CREATE INDEX idx_operations_state ON operations(state,updated_utc);
CREATE INDEX idx_audit_time ON audit_events(timestamp_utc);
CREATE INDEX idx_audit_operation ON audit_events(operation_id,event_id);
CREATE INDEX idx_outbox_pending ON audit_export_outbox(exported_utc,created_utc);
```

Use additional persistent rate-limit data or derive counters from indexed audit/operation records; enforce expiry and single-use using conditional updates. `activity_receipts` deduplicates each inbound activity independently of confirmation ID (including separate confirm/cancel submissions). Audit state transition, event and outbox insertion occur in one local transaction. On restart maintain durable dedup records at least beyond card lifetime and accepted retry window (proposed 7 days, not shorter than required); maintain correlation across admin-approved retention. Do not store channel JWT, raw Teams activity ID where unnecessary (derive scoped hash/key), or full conversation transcript. For browser-completed reset follow-up, persist only the minimal SDK conversation routing reference required for approved sanitized notification, protected locally and subject to retention; otherwise provide status on next authenticated command. Only sanitized bounded ticket reference and enumerated reason or reviewed short sanitized reason; never free-form secrets. Schema version and migrations tested against backup; not production approval.

### 20.2 Audit event model and redaction

Event types include `AUTH_DENIED`, `COMMAND_ACCEPTED`, `TARGET_RESOLVED`, `GUARD_BLOCKED`, `CONFIRMATION_CREATED`, `CONFIRMATION_EXPIRED`, `CONFIRMATION_CANCELLED`, `DUPLICATE_IGNORED`, `WRITE_INTENT`, `WRITE_RESULT`, `POST_VERIFY`, `NO_ACTION_ALREADY_UNLOCKED`, `RECONCILIATION`, `RESPONSE_DELIVERY`, `HANDOVER_READY`, `HANDOVER_RESPONSE_SENT`, `HANDOVER_EXPIRED`, `HANDOVER_UNKNOWN`, `CONFIG_CHANGE`, `ROLE_CHANGE`, `SERVICE_START`, `SERVICE_STOP`, `TUNNEL_HEALTH`, `BACKUP`, `RESTORE`, `AUDIT_EXPORT`, `EMERGENCY_DISABLE`. Store attempt number, requested effect, actual observed pre/post values, LDAP result classification, DC, app/config version and timing when applicable. Unknown or unavailable values null plus reason; never invent target DN for unauthorized requests. Status JSON strictly typed, e.g.:

```json
{"accountFound":true,"locked":true,"disabled":false,"accountExpired":false,"passwordExpired":false,"badPwdCount":5,"pwdLastSetUtc":"2026-12-01T09:00:00Z","forceChangeRequired":false,"observedUtc":"2026-12-13T01:00:00Z"}
```

Passwords (including custom/generated), bot secrets, tunnel tokens, session keys, raw JWT, user password hashes, LDAP modify values, credentials, raw exceptions, raw card bodies, environment dumps and raw HTTP headers are excluded by allowlisted serialization; do not rely on regex alone. Use safe error code mapping (e.g. `AUTH_INVALID`, `TARGET_RESTRICTED`, `POLICY_REJECTED`, `AD_ACCESS_DENIED`, `AD_CONNECTION_FAILED`, `WRITE_OUTCOME_UNKNOWN`, `AUDIT_UNAVAILABLE`, `HANDOVER_UNAVAILABLE`). Sanitize any permitted diagnostic text, bound length, remove control characters, protect CSV formula injection on export. Unit/integration secret canary scan covers SQLite including WAL, JSONL, logs, crash/debug traces, config temp files, Teams payloads, installer output, backups, provider capture and Git. Prevent debug builds or verbose HTTP request logging in release. No telemetry by default.

### 20.3 JSONL, retention and integrity

Export daily UTF-8 JSONL `audit-YYYY-MM-DD.jsonl` using UTC date, one typed object per event, stable event GUID and timestamp. Durable outbox retries failed export with bounded backoff; flush and mark exported after successful write, tolerate duplicate event GUID after crash between append and acknowledgement (consumers dedup). Recover truncated final line safely with evidence/alert; never delete history silently. Export gap and lag displayed locally; if durable DB unavailable or audit backlog/disk limit reached, block new mutations. Proposed initial retention 90 days with approved company retention overriding it; no purging while incident/legal hold applies. Authorized manual archive/export and optional existing SIEM ingestion; no mandatory SIEM. Local logs are tamper-resistant through ACLs and append-only application interface, not immutable against host administrators. If company requires stronger integrity, use approved external append-only retention or signed/hash-chained export with separately protected anchors; do not claim local hashes alone provide non-repudiation. Correlate with existing DC Security logs where approved (4724 reset attempt, 4767 unlock, 4740 lockout, 4738 account change); DC audit policy/availability must be confirmed and not modified by app.

## 21. Local management dashboard and operator UX

One EXE opens a simple WPF manager after installation. No complex analytics or external web console. Non-elevated role-filtered UI; administrative actions require approved local role and elevation where necessary. Use background asynchronous checks, no password blocking UI threads. Display actual health, timestamp and reason, never fabricate connected state.

| Area | Required actions / data |
|---|---|
| Overview | Service running/stopped, actual service identity verified, AD secure bind status, selected DC, ngrok connectivity, Teams last verified message, audit health, per-action enabled flags, last check UTC/IST |
| Service | Start/stop/restart by authorized admin; safe drain; emergency disable immediately available; no default write enable |
| AD & policy | Reviewed domain/DC/OU settings, secure read-only test, scope/exclusions, policy snapshot, delegation approval status; no trust/DNS/firewall repair |
| Operators | Add/edit/revoke approved OID/tenant, role, optional mapped SID, AD self-target mapping; audit changes; duplicate checks |
| Credential handover | Sanitized status only; no reveal, bulk export or password display in local manager |
| Audit | Search/filter by request ID, date, actor, target, outcome; local CSV/JSONL export with access control, redaction, formula protection |
| Diagnostics | Consolidated preflight, version, disk, ACL, service, Kerberos, tunnel, sanitized errors and repair instructions |
| Maintenance | Secret rotation, backup/restore, verified upgrade/repair/uninstall, retention settings |

No configuration secret display after save; masked entry for rotation only. Local IPC allowlist methods with typed DTOs, input bounds, current SID authorization and no arbitrary file access/process start. Never expose audit DB or manager through ngrok. On authorization revocation, deny any future browser request, prevent new disclosure and invalidate outstanding confirmations. Already disclosed credentials cannot be recalled. Manager is not a general AD admin console. The emergency switch can be implemented with durable local configuration state and service notification; do not require Teams connectivity to disable writes.

## 22. Consolidated local preflight and readiness gates

Use `--preflight` or wizard button to gather read-only diagnostics from intended Windows 11 host and actual service context, with single redacted report. Do not repeatedly request production DC login, certificate repair or discovery script execution for already documented metadata. Still verify changed/host-specific prerequisites at installation and after relevant changes. No writes, password validation attempts against employee accounts, automatic software install, domain policy modification or network repair. Every check records observed/expected, `PASS/FAIL/BLOCKED/PENDING/SKIPPED`, timestamp, identity scope, diagnostic version and responsible owner. Distinguish wizard interactive context from service. Redact domain/private data for sharing; detailed report local only.

| Gate | Required evidence before activation |
|---|---|
| G01 Host | Supported Windows 11 x64 domain joined, protected paths, power/network/time, approved one EXE install, native cache and SCM startup verified |
| G02 Service | Actual dedicated SCM identity, no elevated grants, correct service/ACL access, reboot/logoff proof |
| G03 AD secure transport | Correct DC/FQDN/domain, Kerberos-only sealed/signed bind, approved domain Kerberos policy and negative no-fallback test; controlled test reset for reset gate, no invented key-length runtime API |
| G04 Target policy | Exact permitted OUs, approved OU default, optional pilot IDs, exclusions, effective group/primary/recursive guard, self-mapping |
| G05 Delegation | Independent administrator review and isolated test proving reset/unlock and denial of unrelated rights; optional pwdLastSet separate |
| G06 Audit | Durable intent/outcome, disk failure handling, redaction and retention/backup approval |
| G07 ngrok | Provider/account approval, official acquisition verification, stable assigned host, actual connection, inspection settings, free limits |
| G08 Teams | Approved single tenant IDs, token/tenant validation, admin app assignment, genuine personal chat, denied user tests |
| G09 Handover | Approved remote engineer browser OIDC workflow and ngrok credential data-path approval, identity/CSRF/expiry/revocation/no-leak tests; required for reset only |
| G10 Release | Locked build, approved EXE distribution and hash, clean Windows 11 install, required stage-specific tests passed with evidence |
| G11 Operational | Recovery runbook, manual fallback, incident owner, monitored quota/certless AD security, basic tested backup/restore (advanced DR drill optional unless policy requires) |
| G12 Owner approval | Explicit written pilot/production approval and action-specific enablement, scope and date; never inferred |

Read-only pilot requires authorized host/Teams/transport/guard/audit setup, no mutation rights used and writes OFF. Unlock activation requires applicable gates and designated lab unlock acceptance; reset remains OFF independently until reset/handover gates pass. Force-change option separately approved/tested. For production, all gates applicable to the enabled feature must pass and non-applicable items documented by approver (no waiver of security gates). No `force`, hidden override, auto-enable after update or approval inferred from test counts. Store approvals and gate report locally with version and scope; changes to identity/DC/tenant/agent/critical configuration invalidate affected gates. Present clear blocker list and remediation owner. Initial state of all new-product gates is PENDING/BLOCKED, even with prior diagnostic evidence.

## 23. Reliability, failure handling and operating runbook

| Failure | Required behavior |
|---|---|
| PC shutdown/sleep/reboot | Unavailable while offline; SCM auto-start on reboot; no mutation resume; manual helpdesk fallback |
| Service crash | Bounded SCM recovery; reconcile incomplete operations; no blind replay |
| ngrok disconnected / quota exhausted | Safe outage, reconnect/backoff, quota warning, no paid upgrade; operator uses manual workflow |
| Internet/Microsoft service down | No incoming commands; preserve recorded AD outcomes, retry notification only if safe |
| DC unavailable/DNS/SPN/time error | Fail closed, no plaintext/NTLM or automatic DC failover; approved admin diagnosis |
| Kerberos encryption unverified | Writes blocked, no transport downgrade |
| AD permission/policy rejection | Sanitized specific failure, only definitive password rejection may allow bounded new candidate |
| Readback fails after accepted write | `SUCCESS_UNVERIFIED`; same-DC controlled read reconciliation |
| Timeout/disconnect after possible dispatch | `OUTCOME_UNKNOWN`; no automatic retry or failover |
| Account relocks / concurrent admin change | Report observed state and timestamp; fresh authorization for new action |
| DB unavailable/disk full | No new writes; health alert; reconcile pending prior operations |
| JSONL export fails | Durable outbox retained; alert, bounded backlog threshold; no duplicate AD writes |
| Config corrupt / DPAPI failure | Disabled startup; no unsafe defaults; restore/reconfigure locally |
| Bot secret or service credential expires | Notify admin, fail closed; rotate securely, rerun affected gates |
| Handover missing/expired | Block reset before write if unavailable; after accepted reset record failed delivery, no auto-reset |
| Operator compromised/revoked | Local immediate revocation and write-disable; incident review of audit/DC logs |
| Duplicate button / delivery retry | Existing operation status only; single write claim |
| Wrong tenant / role / channel | Reject before any AD lookup; sanitized audit |
| Concurrent same target writes | Serialize; fresh guard/confirmation; never queue indefinitely |
| Host compromise | Disable service/tunnel, revoke secrets, isolate host under incident procedure, review AD changes and rebuild |

Startup order: validate install/config/ACL → recover ledger → enforce disabled/action gates → bind loopback SDK → verify actual service identity and AD secure read → start verified ngrok → expose health locally. Shutdown: stop accepting writes, invalidate pending confirmations, drain bounded in-flight operation, persist unknown if needed, clear volatile secrets, flush audit, stop agent, stop service. Suggested network timeout 10 s, bounded post-read retries up to 5 s on same DC (read retries only), graceful shutdown 30 s subject to lab validation; do not leave hung requests indefinitely. Alert through local manager and sanitized Windows Event Log; no additional monitoring service required. Track last successful AD read, Teams receipt, outbox lag, service uptime and expiry dates, distinguish stale state from current health.

Remote employees: reset affects on-prem AD only. Off-network cached credentials, VPN/DC access, non-domain-joined endpoints and separate M365 accounts may require existing helpdesk procedures. Force-change may affect remote login/VPN; explain before confirmation and only enable if approved. Application never claims to update local Windows or cloud passwords or automatically correct remote login problems.

## 24. Backup, restore, upgrade and uninstall

- Daily consistent SQLite backup using supported backup API or safe checkpoint/stop procedure; never copy a live WAL DB blindly. Encrypt backups at rest with approved key handling, verify integrity and restore test. Include approved audit archives, sanitized settings/role mapping, version and backup manifest; exclude transient passwords, dumps and plaintext credentials. No backup to unauthorized cloud/Git. Backup retention aligned with audit policy.
- DPAPI machine-bound config may be restorable only on original host with keys available. Replacement PC requires fresh approved setup, SCM identity provisioning, bot/ngrok secret rotation/re-entry, verified operator/OU policy restore and revalidation; do not copy DPAPI blob and assume portable decrypt. Preserve stable Teams app registration and assigned ngrok endpoint where approved; never run two active writers using same tunnel/DB. Proposed RPO 24h and RTO 2h for this single-host small deployment subject to owner approval; actual DR drill measures them. Existing manual workflow covers downtime.
- Upgrade only from verified, policy-approved single EXE; backup DB/config, disable writes, drain, stop service and ngrok, stage and validate new binary/resource hashes, migrate with transaction, restart read-only, re-run affected gates. Preserve service identity, ACL, audit, Teams ID and config. No automatic dependency updates. Rollback compatible binaries/config/DB using tested backup; preserve post-upgrade audit evidence and never overwrite new records silently. Downgrade unsupported schema → block and explain. Do not roll back AD password by restoring local data.
- Uninstall explicitly confirmed by local admin; disable writes, stop/remove service and child processes, remove protected program files and own shortcuts, optionally remove only app-created rights with separate approval, retain audit/config by default. Revoke/rotate bot secret and ngrok token and remove Teams assignment or Azure resource only by authorized administrators; app does not alter AD delegation automatically. Data deletion requires approved retention/incident review; no password storage cleanup claim beyond transient memory. Verify no orphan tunnel/service or public path remains.

## 25. Canonical repository, engineering hygiene and AI-agent handoff

```text
TeamsADBot/
├── SOURCE_OF_TRUTH.md             # approved Git-safe spec, no corporate environment appendix
├── AGENTS.md                     # scope, authority, safety and workflow rules
├── README.md                     # build/install quickstart and current status
├── PROJECT_STATUS.md             # exact completed/pending/blocked/test evidence
├── IMPLEMENTATION_PLAN.md        # phase and dependencies
├── DECISION_LOG.md               # approved changes and alternatives
├── CHANGELOG.md
├── SECURITY.md
├── CONTRIBUTING.md
├── .editorconfig / .gitignore
├── global.json / Directory.Packages.props / Directory.Build.props
├── TeamsADBot.sln
├── src/
│   ├── TeamsADBot.Core/          # library, no separate EXE
│   │   ├── Configuration/        # typed schema, DPAPI/AES-GCM, validation
│   │   ├── ActiveDirectory/      # ILdapAdapter, factory, native Kerberos, models, guard, policy
│   │   ├── Security/             # RBAC, password generation, operation authorization
│   │   ├── Operations/           # commands, lifecycle, idempotency, per-target lock, reconciliation
│   │   ├── Audit/                # schema/migrations, typed audit, outbox, redaction
│   │   └── Handover/             # volatile secret store, recipient policy
│   └── TeamsADBot.App/           # sole entry project, produces TeamsADBot.exe
│       ├── Program.cs            # explicit STA entry + --service branch
│       ├── Hosting/              # Kestrel, WindowsServiceWorker, health
│       ├── Bot/                  # SDK adapter, auth, router, card factory
│       ├── Tunnel/               # ngrok supervisor, verified vendor acquisition/existing path
│       ├── Ipc/                  # named pipe Windows identity and typed manager APIs
│       ├── Setup/                # six WPF pages, service controller, package generator
│       ├── Manager/              # local dashboard (sanitized status only)
│       └── Resources/            # icons, manifest template, dependency notices; NO ngrok binary
├── packaging/                    # pinned resource manifest, build/sign script, package checks
├── tests/
│   ├── TeamsADBot.UnitTests/
│   ├── TeamsADBot.IntegrationTests/ # synthetic LDAP/SDK/audit failures; Windows tests
│   ├── LabAcceptance/             # canonical cases + verifier; no real corp evidence
│   └── ReleaseAcceptance/         # clean PC installation and approved artifact tests
├── docs/
│   ├── ARCHITECTURE.md / THREAT_MODEL.md / FUNCTIONAL_SPEC.md
│   ├── CONFIGURATION_SCHEMA.md / AD_DELEGATION_GUIDE.md
│   ├── TEAMS_ADMIN_HANDOFF.md / NETWORK_REQUIREMENTS.md
│   ├── INSTALLATION_GUIDE.md / OPERATIONS_RUNBOOK.md / TROUBLESHOOTING.md
│   ├── DISASTER_RECOVERY.md / TEST_PLAN.md / ACCEPTANCE_CRITERIA.md
│   └── EVIDENCE_TEMPLATE.md
└── .github/workflows/             # build, tests, security, approved release
```

Implementation may split Core into libraries for testability but never add a second required runtime application executable or alter stack without approved decision. Vendor-acquired ngrok is the only external installed executable dependency as explained §5. Supporting docs derive from SOT and never override it. Repository tree is a target layout; initially create only README, AGENTS, SOURCE_OF_TRUTH, PROJECT_STATUS, DECISION_LOG, source/tests and build files. Do not generate every listed document before implementing P0/P1. Use stable requirement IDs, interface contracts, locked package graph, deterministic synthetic fixtures, conventional commits and clear status. Every completed phase updates Git commit SHA, actual commands, OS/runtime, counts, results, evidence path/hash, failed/skipped tests and next blocker in PROJECT_STATUS. No claims of push, live build, EXE compile, signing or test unless tool evidence exists. Keep raw corporate diagnostics/employee IDs/private host data, credentials and logs outside repository; `.gitignore` is not sole control, run secret scanning and review staged diff. No unapproved repository changes or production changes. This document delivery itself does not initialize/push a Git repository.

CI uses Windows runners, locked restore, analyzers, unit/integration tests, vulnerability scanning, secret scanning, license inventory and release hash; SBOM automation optional after MVP unless policy requires; no corporate AD/Teams credentials or real user data in hosted CI. Pin trusted actions/SDK/agent, document third-party license conditions. Unsigned development artifacts allowed; approved internal unsigned pilot/production only as §5.4 permits. Retest exact distributed artifact. Required evidence includes exact source SHA, artifact hash, signer/version, environment, UTC, commands, test report and reviewer. Build success or synthetic tests do not equal production approval.

## 26. Implementation phases — core first, no governance bottleneck

| Phase | Build work | Exit criterion |
|---|---|---|
| P0 Compile-first | Single WPF/SCM entry, exact NuGet IDs, locked restore, minimal authenticated SDK echo + fixture status | Windows build and one EXE publish receipt; no live access needed |
| P1 Core | Typed AD adapter + mock, scope guard, status/unlock/reset primitives, configuration, SQLite intent/idempotency | Unit tests, mock end-to-end, no real AD changes |
| P2 Teams status/unlock | JWT/RBAC, personal scope, commands/cards, confirmation, same-DC unlock and audit | Mock integration, approved read-only then test-account unlock if local prerequisites available |
| P3 Remote reset | Same EXE browser OIDC, same actor, CSRF, one-time confirmation/reveal, typed password reset | Synthetic browser workflow, negative auth/replay/no-secret-log tests; actual approved test reset only when gates met |
| P4 Setup & package | Six-screen wizard, SCM identity, native cache environment, ngrok official acquisition, local manager, Teams ZIP | Clean Windows 11 installation, reboot, repair and uninstall; exact one distributed EXE |
| P5 Pilot/release | Approved tenant, local preflight, lab negative tests, recovery and explicit action enable | Applicable §22 gates and §27 tests; no implied production approval |

P0–P4 source development and fixture tests are not blocked by enterprise credentials, signatures, ngrok account, lab access or external approvals. Do not substitute fake live success: actual integration is BLOCKED/PENDING until access exists. A small core commit and `PROJECT_STATUS.md` update precede each next phase. Prioritize working status/unlock before remote reset, then setup polish. Keep mandatory security tests, but execute parametrized groups rather than building an acceptance verifier framework before core functionality. Defer fancy dashboard graphs, SIEM connectors, automated SBOM, DR exercise automation, optional custom password UI, HA, advanced statistics, elaborate documentation generation and nonessential telemetry to post-MVP unless company policy requires. Basic audit, recovery, privilege tests, one-time handover and protected config remain mandatory before relevant real writes. No new features outside §1. Current baseline is specification, not implementation.

## 27. Mandatory acceptance matrix (initial status: PENDING)

Each row is an acceptance obligation, not a passed result or a fixed count requirement. Expand parameterized cases as needed, keep IDs stable. Evidence record must include case ID, expected behavior, prerequisites, actual observed result, UTC start/end, build SHA and EXE hash where applicable, lab ID/identity scope, sanitized evidence reference, reviewer and separate approval reference. `PASS` only from actual test evidence, `FAIL` actual failed execution, `BLOCKED` unmet prerequisite, `PENDING` not executed, `N/A` only reviewed non-applicable optional feature; mandatory security cases cannot be waived. A simple checklist/test report is sufficient for MVP; validate IDs, evidence and statuses manually or by a small script. Do not build a dedicated verifier before core functionality. Tests of a verifier are not functional tests. Rows are scenario groups, not a demand for 79 separate test projects. Run relevant tests in each phase; production gates remain action-specific.

| ID | Scenario / expected outcome |
|---|---|
| AD01 | Actual service context on approved Windows 11 binds to selected DC via Kerberos-only; correct domain/RootDSE |
| AD02 | Verify Kerberos-only signed/sealed bind under service context, administrator-approved AES policy, negative no-fallback and controlled AD test reset; no runtime numeric key-length API required |
| AD03 | Broken SPN, KDC, DNS, wrong domain, known unsafe policy or failed sealing fails closed; no NTLM/simple/plaintext fallback |
| AD04 | Writable DC verified; RODC/wrong DC rejected; no automatic failover after timeout |
| AD05 | Exact sAM/UPN search; ambiguous or missing user rejected without write |
| AD06 | LDAP filter injection, malformed Unicode/GUID/DN and oversized input safely rejected/escaped |
| AD07 | Computed lockout vs nonzero historic timestamp, auto-unlock policy, malformed/missing attributes correctly handled |
| AD08 | Disabled, expired, password-expired, pwdLastSet=0 and never-expiry flags parsed accurately |
| AD09 | Bad password count explicitly DC-specific; file-time conversion and UTC/IST correct |
| AD10 | Default/resultant policy read, unknown policy reset blocked, minimum length and complexity honored |
| AD11 | Locked test account unlock: exact lockoutTime write, same-DC readback confirms unlocked |
| AD12 | Already unlocked returns NO_OP, zero LDAP modifications |
| AD13 | Reset test account: correct quoted UTF-16LE Replace; accepted and same-DC metadata verified |
| AD14 | Approved test user can log in with new password (isolated test outside runtime); old credential testing only if lab-approved |
| AD15 | Reset with auto-unlock on/off validates conditional requested effects, no unconditional zero requirement |
| AD16 | Force-change default off; disabled toggle rejected; approved enabled case verifies pwdLastSet=0 and next-logon behavior |
| AD17 | Password policy/history/custom filter rejection sanitized, bounded retry only after definitive no-write rejection |
| AD18 | Same-DC readback unavailable → accepted/unverified; no false password proof or replication guarantee |
| AD19 | LDAP timeout after dispatch → unknown; no replay, no new candidate or alternate DC retry |
| AD20 | Concurrent relock/external change correctly reported; fresh authorization for subsequent action |
| SEC01 | Renamed built-in Administrator/Guest/krbtgt blocked via SID; names not sole control |
| SEC02 | Privileged direct, nested, primary and custom group membership blocked; localized names not relied on |
| SEC03 | adminCount, service identity, machine/trust/gMSA, emergency and VIP exclusions blocked |
| SEC04 | Self-target with mapped identity blocked; missing mapping/classification fails closed as required |
| SEC05 | Target moved outside approved OU/promoted between confirmation and dispatch denied |
| SEC06 | Unresolved membership/incomplete attributes/duplicate GUID scope errors fail closed |
| SEC07 | Effective rights allow only approved test reset/unlock; deny unrelated pwdLastSet when not delegated |
| SEC08 | Lab negative permissions: user create/delete, group changes, enable/disable, OU moves, ACL/policy changes denied |
| SEC09 | Config tampered or unknown security flags rejected; no bypass option |
| SEC10 | Host ACL tests: normal Windows user cannot read config/audit/secrets or replace executable/extraction payload |
| SEC11 | No local administrator/domain admin rights for service; wrong SCM identity prevents writes |
| SEC12 | Secret canary absent from SQLite/WAL/JSONL/config temp/Teams/logs/export/backup/CI and all HTTP except intended one-time authenticated browser response |
| TE01 | Genuine Microsoft-issued channel authentication works for approved single-tenant Azure bot |
| TE02 | Invalid signature, wrong audience/issuer, expired token and missing auth rejected before AD access |
| TE03 | Wrong tenant/channel/group chat/guest/external/missing OID rejected; no display-name auth |
| TE04 | Authorized OID allowed; unauthorized, disabled or revoked engineer denied including outstanding card |
| TE05 | UPN mismatch/missing mandatory identity evidence handled per policy; no guessing |
| TE06 | Four commands and actual Teams desktop/mobile cards, text fallback, correct scope |
| TE07 | Confirm/cancel/expiry behavior; tampered target/flags, other actor/conversation rejected |
| TE08 | Duplicate activity, repeated button, concurrent confirms and reboot replay cause at most one write |
| TE09 | Teams notification failure does not retry mutation; status visible via approved recovery path |
| TE10 | Manifest schema/icons/version valid, generated ZIP installs only via approved tenant process |
| TE11 | General employee not assigned app; local RBAC still denies forged or otherwise delivered activity |
| TE12 | Actual ngrok server-to-server endpoint receives Teams activity within supported timing, no HTML warning issue |
| HO01 | Same Teams tenant/OID can authenticate to browser; forwarded link, other actor, wrong tenant, cookie/bot scheme confusion denied |
| HO02 | GET, URL preview, unauthenticated, expired, revoked, wrong actor or CSRF-invalid POST causes zero writes |
| HO03 | Valid browser POST confirms once, reveals once; repeated POST/refresh/restart never discloses/replays |
| HO04 | Exact OIDC callback, state/nonce/PKCE, cookie security, trusted external origin, no open redirect; no public manager/diagnostics |
| HO05 | Response lost after dispatch/consume → delivery unknown, no automatic reset or repeated disclosure |
| HO06 | Actual Teams desktop/mobile → normal ngrok browser warning if shown → Microsoft sign-in → confirm/reveal; provider data handling approved |
| HO07 | No Teams password input/output or bearer-only secret link; no cache/storage/body capture, secret only intended browser response |
| AU01 | Durable intent committed before LDAP write; DB failure blocks dispatch |
| AU02 | Accepted write + DB failure/restart leaves auditable uncertain state; reconciliation no blind retry |
| AU03 | SQLite uniqueness/transactions, rate limits persistent, per-target lock and bounded queue tested |
| AU04 | Unauthorized request without target can be audited; raw payload absent |
| AU05 | Typed state/outcome/delivery/handover distinctions correct; pre/post and app/DC metadata recorded |
| AU06 | JSONL outbox retry, duplicate event ID dedup, partial line recovery, rotation and UTF-8 |
| AU07 | Disk full, DB busy/corruption, backlog limit and retention hold behave safely |
| AU08 | CSV export formula injection prevented, role restricted, UTC/IST and approved retention tested |
| AU09 | Local audit integrity limitation documented; approved DC events correlated where available |
| PK01 | Locked restore, supported SDK/runtime, zero unresolved critical vulnerabilities, license and dependency record; SBOM if required |
| PK02 | Exactly one delivered `TeamsADBot.exe` with verified SHA-256 and approved signing/distribution policy; no .NET SDK/runtime, RSAT or manual agent install required |
| PK03 | Clean supported Windows 11 x64 first-run GUI, STA WPF and service mode from same executable |
| PK04 | Official ngrok acquisition/existing path version/hash verified; protected install; no redistributed agent; denied download safe fallback |
| PK05 | SCM uses exact dedicated identity, starts after reboot/logoff; service no GUI, correct ACLs, service-specific pre-start extraction environment and native SQLite load |
| PK06 | Interrupted/failed install rolled back safely; repair does not change AD/network policy |
| PK07 | ProgramData config DPAPI/AES roundtrip, wrong host/tamper fails, atomic revision |
| PK08 | Manager access and emergency write-disable works without Teams; no auto-enable after restart |
| PK09 | Uninstall stops/removes service and child, preserves audit by default, no orphan listeners |
| PK10 | Verified approved upgrade and rollback, schema migration and preservation of identity/IDs/audit tested |
| NET01 | Loopback only 3978, no 0.0.0.0/4040/manager exposure; only explicit bot and reset/OIDC routes; unsupported paths rejected |
| NET02 | ngrok hostname stable across restart, token safe, local inspector and dashboard full capture disabled as approved |
| NET03 | Internet/tunnel outage and recovery/backoff, no orphan process, quota exhaustion handled without auto-spend |
| NET04 | Existing corporate proxy/egress approved; no new inbound firewall rule or domain purchase needed |
| OPS01 | Basic backup consistency and test restore; replacement-host runbook; measured DR exercise optional unless policy requires |
| OPS02 | Bot/browser/ngrok/SCM credential rotation with affected gate revalidation, no secret logs |
| OPS03 | Single-PC outage and manual helpdesk fallback, remote cached credential/M365 distinction documented |
| OPS04 | Load test with 10–12 engineers and concurrent status/write requests; no duplicate or unauthorized write, bounded latency/resources |
| OPS05 | Read-only pilot followed by explicit separate unlock/reset enable approvals; no implicit production activation |

## 28. Release definition of done and approval record

A production release for a given enabled feature is complete only when all applicable acceptance cases for that feature have evidence, required approvers have reviewed exact artifact and scope, and all applicable G01–G12 gates for that feature are satisfied. Deliver exactly one approved `TeamsADBot.exe` to operator; internal build receipts, checksums, test reports, signing (if used), dependency/license record and approved Git-safe docs are engineering evidence, not extra required install files. Generated local Teams ZIP is an administrator handoff artifact. A working prototype or partial mock test is not a production release. Record release version, source SHA, EXE hash, supported Windows build, pinned .NET/SDK/ngrok versions, test counts by status, remaining risks and sign-offs. Never label a spec, uncompiled package, synthetic lab or unsupported ngrok plan as production ready.

### 28.1 Decisions still requiring explicit local approval/evidence

| Item | Proposed/default | Responsible owner / current state |
|---|---|---|
| Actual Windows 11 host | Existing approved domain-joined PC | IT owner; not yet validated |
| Service identity and OU delegation | Dedicated ordinary account, minimum rights | AD administrator; pending |
| Secure Kerberos strength evidence | Kerberos-only sealed bind, approved domain AES policy and controlled AD test | AD/security; prior report read-only; pending |
| Target scope/exclusion and operator mappings | Approved OU default, optional pilot GUID list, stable SIDs/OIDs | AD/IT owner; pending |
| Temporary password handover | Same initiating engineer via authenticated browser reset/reveal | Product owner + security; decision required |
| Force password change | Disabled by default | Owner/AD admin; optional approval required |
| ngrok account/data handling/acquisition | Free assigned domain, official agent downloaded/detected at setup | Account owner/security; pending |
| Azure/Teams IDs and app availability | Single tenant and selected engineers | Microsoft 365/Azure admin; pending |
| Audit retention/backup and limits | 90 days / daily backup / proposed rate limits | Security/IT owner; pending |
| Code signing and release approval | Enterprise/internal signature if available or expressly approved hash-based internal distribution | Release owner; pending |

These are genuine external prerequisites, not requests to repeatedly perform discovery. Development with fixtures can proceed while approvals are pending. Do not activate live writes while pending relevant gates.

## 29. v1.0 requirement traceability and revision decisions

| Original v1.0 section | v2.1 disposition |
|---|---|
| 1 Non-negotiable constraints | §§1,6–9,12,14–15,20; scope preserved, transport replaced, secrets strengthened |
| 2 Four-layer architecture | §§3,18–19; ngrok only, Windows PC, same-DC Kerberos and durable lifecycle |
| 3 Tech stack | §§4–6; .NET 10/Agents SDK, same EXE WPF/SCM, SQLite/JSONL retained |
| 4 Least privilege | §§6–8; exact delegated rights, effective ACL, stable SID guard and no certificate dependency |
| 5 Wizard/config | §§5,16–17,21–22; six screens, actual service account, ACL, setup/manager bundled |
| 6 Bot commands/cards | §§9–15; four commands retained, corrected lockout, server-bound confirmation, secure handover |
| 7 Audit | §20; durable SQLite intent/outbox, no immutable claim, nullable unknown actor/target, rich lifecycle |
| 8 Azure/Teams | §§18–19; free target, current admin management, actual endpoint auth, manifest generation |
| 9 Repository | §25; single entry project corrects old service-only publish, supporting docs and CI |
| 10 Build/acceptance | §§5,22,26–28; approved single EXE, lab, failure/negative and recovery gates |

Explicit superseded clauses: mandatory LDAPS/CA, Cloudflare/Azure Relay, Windows Server-only host, .NET 8/Bot Framework SDK, `lockoutTime > 0` as effective lockout, fixed 500 ms delay, default LocalSystem installation, admin-only config ACL incompatible with service, blanket never-expire account policy, group-name-only protection, Teams custom password/ephemeral disclosure, force-change true default, parallel audit dual-write as atomic/immutable, service-only EXE publishing, and legacy permission policy as universal tenant procedure. v2.1 additionally supersedes local-only handover, embedded ngrok, mandatory commercial signing, runtime SASL key-length proof, default employee GUID enrollment and ambiguous native extraction setup. These changes are intentional, not omitted requirements. Optional RSAT remains for manual administration. No source code changes, live tests, approvals or actual compiled EXE are delivered with this specification.

## 30. Authoritative external references (reviewed 13 December 2026)

Use official current documentation and pin exact implementation versions; references support design decisions, not local deployment success. External terms and SDK behavior must be rechecked at implementation/release.

- Microsoft AD password attribute/protocol (SASL encryption alternative): https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/6e803168-f140-4d23-b2d3-c3a8ab5917d2
- Microsoft password modification guidance: https://learn.microsoft.com/en-us/troubleshoot/windows-server/active-directory/change-windows-active-directory-user-password
- Microsoft LDAP signing: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing
- Microsoft SASL security: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/284923c1-6a5b-4510-b97a-631963c0c3bd
- Microsoft .NET lifecycle: https://learn.microsoft.com/lifecycle/products/microsoft-net-and-net-core
- Microsoft single-file deployment: https://learn.microsoft.com/en-us/dotnet/core/deploying/single-file/overview
- Microsoft Windows Service hosting: https://learn.microsoft.com/en-us/dotnet/core/extensions/windows-service
- Microsoft Agents SDK migration: https://learn.microsoft.com/en-us/microsoft-365/agents-sdk/bf-migration-dotnet
- Microsoft Agents SDK authentication: https://learn.microsoft.com/en-us/microsoft-365/agents-sdk/microsoft-authentication-library-configuration-options
- Microsoft Agents SDK .NET releases: https://github.com/microsoft/Agents-for-net/releases
- Microsoft Teams app-centric management: https://learn.microsoft.com/en-us/microsoftteams/app-centric-management
- Microsoft Teams custom app settings: https://learn.microsoft.com/en-us/microsoftteams/teams-custom-app-policies-and-settings
- Microsoft Teams retention: https://learn.microsoft.com/en-us/purview/retention-policies-teams
- ngrok free plan: https://ngrok.com/docs/pricing-limits/free-plan-limits
- ngrok agent configuration: https://ngrok.com/docs/gateway/agent/config/v3
- ngrok data visibility: https://ngrok.com/docs/gateway/security-dev-productivity/what-data-ngrok-can-see
- ngrok traffic inspection: https://ngrok.com/docs/obs/traffic-inspection/http-requests
- ngrok terms/redistribution: https://ngrok.com/tos
- Microsoft Agents SDK quickstart and namespaces: https://learn.microsoft.com/en-us/microsoft-365/agents-sdk/quickstart?pivots=dotnet
- Microsoft Entra web sign-in: https://learn.microsoft.com/en-us/entra/msidweb/getting-started/quickstart-webapp
- Microsoft Identity Web packages: https://learn.microsoft.com/en-us/entra/msidweb/getting-started/packages
- ngrok browser warning: https://ngrok.com/docs/faq/browser-warning
- ngrok official downloads: https://ngrok.com/download

## Revision 2.1 decision record and first-agent instructions

| Change | Binding decision |
|---|---|
| UX | Teams status/unlock; reset starts in Teams and completes in same engineer's authenticated browser, one confirmation and reveal; no custodian |
| Distribution | One application EXE; ngrok official setup acquisition/existing path, not embedded; online prerequisite explicitly acknowledged |
| Signing | Internal trusted signature preferred; approved unsigned internal distribution possible subject to policy; no commercial purchase requirement |
| AD assurance | Kerberos signing/sealing and reviewed AES policy; controlled reset evidence; no unsupported per-connection key-length API |
| Eligibility | Approved employee OUs with protected exclusions by default; optional pilot GUID list |
| SCM | Explicit per-service extraction/temp registry environment and ACLs before process starts; actual clean Windows startup test |
| Dependencies | §4.1 exact direct package IDs, official API references, compile-first and locked actual versions |
| Complexity | Core compile and status/unlock first; staged testing; optional governance automation deferred |
| Privacy | Separate local evidence file, no private domain/host/IP in this Git-safe spec |

Agent: read §§1,4.1,5,6,8,9,12–15,26 first; implement P0 then P1 with synthetic data. Do not wait for production approvals to build. Use remaining sections as detailed reference when reaching the relevant phase. Maintain only a concise project status and decision log initially; additional docs generated only as needed. Do not request historical discovery again. No source, EXE, tests or approvals are claimed delivered with this document. Proposed browser handover/provider data path and signing policy remain explicit owner/security decisions; no live reset until approved.

**End of canonical v2.1 specification.**
