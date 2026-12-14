# Decision log
- P0 only: fail closed on every HTTP call until official channel token validation and RBAC are verified. This is a deliberate incomplete compile-first foundation, not a change to the SOT.
- Local Git only: no destination repository/account selected for this project. No remote mutation attempted.
- Candidate versions are not restored or approved dependency locks. The first real Windows restore must confirm them and resolve any vulnerabilities/API mismatches before claiming P0 passed.
- Source-only handoff at current turn end; no five-hour unattended execution or automatic deployment.

- P0 continuation: prepare optional manual GitHub-hosted Windows CI instead of guessing a destination or uploading corporate data. It may consume existing Actions quota; use only an approved repository/runner. No deployment. Process-mode smoke is explicitly not SCM acceptance. SDK remains compile-first, closed auth remains in force, no source phase advancement before required evidence.

- 2026-12-13: permit narrowly scoped workflow-file push trigger on main for initial P0 CI bootstrap because initial manual dispatch is unavailable through the connected interface. Retain manual dispatch, read-only CI permissions, 30-minute job timeout, no credentials, no deployment. This does not change the application specification, enable writes, or authorize a paid upgrade.

- 2026-12-13: P0 JWT registration uses the pinned Agents SDK's public Azure Bot Service issuer and metadata constants with explicit ASP.NET JWT validation; no generic tenant-user token acceptance, no token saving. Synthetic signing keys/metadata are confined to the test assembly and never become configuration or a runtime bypass. Do not activate until actual supported single-tenant Microsoft channel identity, service URL and activity validation are established. Preserve the existing all-deny release host. CI exports dependency lock candidates as base64 build evidence; review before committing them. No changes to Source of Truth.

- P1: use official System.DirectoryServices.Protocols 10.0.14 (https://www.nuget.org/packages/System.DirectoryServices.Protocols/10.0.14); explicit one-time candidate lock refresh in disposable Windows CI, then locked build and candidate review before updating Git locks. Keep old locks in history. Native session factory not connected to HTTP host; independent transport and writable DC approval required. Ledger retains unknown outcomes as target write blocks until approved reconciliation is implemented.

- P1: run #5 candidate LDAP dependency graph accepted for development pinning, not production supply-chain approval. Synthetic coordinator uses default-only reset without optional attributes and no secret return; native writes stay disconnected until classification and integration gates. Unknown outcomes remain blocked. P1 exit still pending.

- P1 scoped read: conservative single-valued DN parser; reject ambiguous syntax, unknown/foreign group memberships, SID history and partial membership rather than infer eligibility. Actual tokenGroups/read rights and local privileged ACL inventory require independent lab/administrator evidence. Native reader not registered. No new dependencies.

- P1: keep native reset dispatch explicitly denied until real same-actor browser handover exists; do not wire synthetic reset into live AD. Native unlock candidate requires current approval and committed intent proof. Domain default only when resultant PSO read rights independently verified; no fallback to guessed policy. No live activation.

- P1: count persisted intents including failed/uncertain attempts; fixed initial quotas and pending-outbox cap. Exporter preserves truncated evidence instead of silent repair. Backoff scheduling, ACLs and full event detail pending. No production permission.

- Bind reset options to the original operation, default missing legacy flags to false/false only. Reject unsupported optional reset effects rather than ignore them. Persist only typed status data, never password or raw LDAP details. Native reset remains disabled.

- Configuration §17.1: use actual Windows DPAPI and built-in AES-GCM, not custom key management. Pin ProtectedData 10.0.7 candidate from existing test lock graph. Machine scope requires separate strict NTFS ACLs; no file persistence or activation wired until those controls exist. Feature evaluation requires independent local evidence, with reset provider approval separate from unlock. No production approval.

- Correct platform-specific DPAPI test methods using explicit SupportedOSPlatform annotations rather than disabling platform analysis. Preserve runtime OS checks; Windows CI remains mandatory. Do not advance the next P1 slice until corrected result. Candidate locks not approved or committed on failed compile.

- Pin actual Run #12 lock graph. Draft validation deliberately accepts only disabled features and empty engineer inventory; protected store requires actual NTFS verification and exclusive local ownership before production. Preserve encrypted prior revision, never silently fall back on corruption. No live writes.

- Configuration ACL verification is deliberately conservative and separate from writable audit/cache policy. Reject unexpected ACEs and service write permissions, require admin/SYSTEM ownership and inherited read-only service grants. Structural descriptor checks are not proof of effective rights, parent safety or service group membership. Actual provisioning and SCM acceptance belong to later installer/lab gates.

- P1 reset-engine completion work separated from P3 live handover: native request primitive remains unregistered, only accepts server-owned exact approval evidence. Optional attribute batch requires independent lab proof; no automatic sequential fallback. Durable dispatch receipt commits before native send. Actual OIDC, authorization and response outcome integration required before activation.

- P1 exit interpreted according to plan §3 development criteria, not production activation: isolated native primitives plus synthetic core workflows verified; P3 handover and P4/P5 real environment acceptance remain separate. P2 uses trusted channel context distinct from service JWT claims, local verified member inventory and exact tenant/OID, strict parser and no Teams reset confirmation. No live host wiring.

- P2: separate trusted runtime policy and fixture router from SDK host until actual channel context is verified. Teams reset is initiation/cancel only. Store exact immutable binding and initial snapshot locally; changed observed state requires new confirmation except already-unlocked no-op. Combined durable help/status quota 30/min is conservative; no production activation.

- Render only typed allowlisted response fields; omit browser link until approved origin is supplied by protected local configuration. SDK message adapter is candidate only, trusted context must come from authenticated channel route; no invoke or mention acceptance assumed. No production registration.

- P2: resolve SDK fixture compiler error using existing pinned SDK namespace from passing reference fixture; do not skip integration cases or alter authentication. Keep P2 exit pending until actual successful tests. P3 withheld; no live Teams/AD or production activation.

- P2 development exit per plan §4 synthetic workflow, not live tenant acceptance. P3 browser identity separate from channel bearer; recover conversation from original server-owned row only, require current actor/tenant/revision and explicit approval, claim final flags atomically. Conservative optional flags require atomic-batch evidence. Handover status separate from AD result; no secret in ledger and no live routes until actual approvals.

- P3: no credential result DTO or retrieval endpoint; use a trusted single in-process response callback after committed verified outcome and final current authorization, clear caller-owned buffer after callback. Callback may not retain it. Separate response failure from AD result; no retry. Known outstanding JSONL export failure blocks dispatch. No production registration or provider approval assumed.

- Browser route candidate uses explicit cookie scheme and real ASP.NET Core antiforgery, not a Boolean supplied by the browser. Test-only login is confined to the test assembly; no alternative production authentication. Fixed HTTPS host required, no query string or retrieval route; no secret response logging. OIDC challenge registration, DPAPI key storage and proxy handling required before activation. No production approval.

- P3 compile recovery: resolve missing StreamWriter namespace explicitly in shared endpoint source, rather than changing target framework, implicit-using policy or removing reveal code. Keep HTTPS fixture and locked build mandatory; defer OIDC dependency work until compilation and fixture result are verified. No production activation.

- P3: preserve real HTTPS transport and cookie/antiforgery test. Diagnose TLS failure as fixture infrastructure pending confirmation, not a verified certificate defect. Use explicit server certificate extensions, user-key import on Windows, aligned localhost host and SHA-256 pin; no global trust or production validation changes. Keep test mandatory, defer OIDC and phase transition until correction verified.

- P3: pin official ASP.NET Core OpenIdConnect 10.0.16 as candidate, no change to existing bearer default; separate confidential single-tenant web app required (no bot registration reuse). Middleware owns state/nonce/PKCE; no token persistence. DPAPI CurrentUser key ring requires externally proven service-owned writable ACL; no provisioning claimed. One-time CI lock refresh must be reviewed and locked-only restored before phase exit. No live activation.

- P3: remediate GHSA-jhxf-6qff-p2jg with direct central Microsoft.Bcl.Cryptography 10.0.16 pin in consuming projects, verify actual generated lock resolutions, never suppress NU1903. Retain one-time lock refresh until CI succeeds; review full graph and bundled runtime patch before release. No claim of all-vulnerability clearance or production readiness.

- Use exact CI-generated reviewed lock candidates, no force-evaluate on subsequent builds. Native browser interface verifies matching modification plan; generic Teams reset remains rejected. Startup recovery assumes exclusive process ownership and never resumes pending confirmations or retrieves a lost secret. Pending handover becomes unknown/expired while known AD result is preserved. No live activation or all-vulnerability clearance implied.

- P3: reset must be enabled and have fixed approved HTTPS origin before lookup; only server-owned policy supplies card URL. No proactive Teams delivery available in inactive host; use SOT §15 sanctioned status command fallback and owned terminal card outcome, no password in Teams. Joined fixture uses synthetic sign-in only, not proof of real OIDC or provider acceptance. Keep release host closed.

- P3: fix terminal owned-operation response by projecting existing durable handover state, not inferring human receipt or changing AD result. Preserve actor/conversation/revision checks and no retry. Add targeted regression; keep full HTTPS fixture mandatory. Do not start P4 until synthetic P3 gate verified.

- P3 synthetic exit per plan §5. P4 wizard draft-only; no SCM password or feature approval switches. Proposed engineer entries explicitly inactive/unverified and same tenant, with proposed permissions only. First save requires elevated administrator and pre-existing structurally protected root; no overwrite until installer/manager ownership verified. DNS suffix is not proof of domain join; no live activation.

- P4: use native Windows NetGetJoinInformation and DsGetDcNameW (Microsoft Learn documentation reviewed) for nonsecret local candidate discovery, not DNS suffix as evidence. Explicit administrator-selected DC only, no automatic runtime failover. TCP and signed/sealed Kerberos RootDSE preliminary check under wizard identity is not a service-context or delegation approval. No live probing from CI; no AD write or feature activation.

- P4 ngrok: require independently approved archive and extracted executable hashes plus publisher/version/config/ACL evidence; no wizard-entered hash alone as approval. Accept official bin.equinox.io Windows x64 ZIP only; reject redirects and unexpected archive layout. Use documented v2 tunnel inspection config candidate for v3 agent, require actual config-check before launch, restrict hostname to approved assigned .ngrok-free.app (other assigned suffixes require explicit review). Child-only token environment; no plaintext token file or CLI argument. Launch spec is not process supervision; owned lifetime and health checks pending.

- P4: correct namespace resolution without changing acquisition or launch approval policy. Add local synthetic staging tests before advancing to process ownership/supervision. No real binary or token used; fixture path verifier does not establish production ACLs. No security bypass or phase transition.

- P4 supervisor: cap launches at five per invocation, no auto restart after exhaustion, do not treat PID as healthy. A factory exception or unconfirmed cleanup latches the instance against relaunch; only confirmed cleanup permits retry. Keep raw process output out of lifecycle state. Native Job Object atomic launch and cross-process ownership are mandatory separate gates, not inferred from fixture success. No live host registration.

- P4: native ownership candidate uses documented JOB_LIST attribute, suspended creation and membership verification before execution rather than starting an unowned process. No breakaway, bounded cleanup queries, uncertainty throws; kill-on-close is fallback, not evidence of confirmed cleanup. Native fixture is harmless PowerShell sleep only. Do not treat native API success as proof of all crash scenarios or actual ngrok provider readiness. Separate protected cross-process lease and validated factory required before activation.

- P4: use pre-provisioned protected exclusive lease with durable dirty marker; a process crash or uncertain cleanup blocks automatic relaunch across instances until administrator reconciliation. Clear only before dispatch or after confirmed job cleanup. Revalidate exact binary/config while holding read-sharing handles; no live launch without independent approvals and protected effective access. Port 4040 listener blocks operation even if unrelated. Actual endpoint probe remains injected/unimplemented; native factory is not registered. No claim of tested power-loss guarantees.

- P4: separate read-only program/config/cache-parent from service-writable logs/state/private cache/temp; admin-only backup/diagnostics by default until reviewed. Create new directories with protected security descriptor at creation, never modify existing install ownership. No broad service Modify on ProgramData root; resolve audit.db WAL/SHM access without weakening config protection or changing canonical paths silently. Merge only three owned SCM environment names, preserve unrelated entries; actual registry application and service verification remain pending. No live activation or destructive rollback.

- P4: stage service disabled (not auto-start) until audit storage, verified service identity/effective ACL, configuration and target SCM preflight gates can be proven. Native SCM API receives SecureString transient unmanaged password, no shell/CLI/config credential. Refuse pre-existing service and preserve all data on rollback; delete only newly created handle on failure. Read back disabled own-process binary/account SID, DACL, service SID and REG_MULTI_SZ. Bounded restart and actual activation remain separate; no production readiness claim.

- P4: proceed with independent Teams ZIP checklist item while preserving audit storage and service activation blockers. Pin documented schema 1.25 for candidate, retain personal scope and empty validDomains per SOT; verify browser action behavior and full schema before release. Use original code-generated icons, no secret inputs, explicit public metadata review and no overwrite. Version monotonicity only against user-supplied prior version; no claim of upgrade-history enforcement or tenant acceptance.

- P4: manager opens on expected install footprint or explicit --manager/--preflight; footprint is not proof of ownership. Preflight is interactive local read-only WPF, with protected checks withheld for non-elevated users. Named SCM running/stopped state is observation only; all readiness gates pending, no activation. No privileged control or audit IPC until separate authorized boundary. Audit WAL/SHM and effective permissions remain blocked; no automatic repair.

- P4: emergency stop candidate uses protected config-root one-byte marker, fail closed on absent/invalid/unreadable state, sticky local observation and no clear API. Administrator callback requires real local authorization and audited ownership before UI wiring. Check again after durable dispatch claim; already-dispatched requests may finish and must be reconciled. Do not claim cross-process stop on failed persistence, or atomic cancellation of LDAP. No live activation or automatic marker provisioning.

- P4: initialize new emergency marker to STOP=1, not zero. Explicit ACL at creation, no replacement or reset API, exact canonical protected parent, separate approval and exclusive installer ownership. Interrupted initialization is fail-closed. No real activation or manager control until audited local integration and effective access are verified.

- P4: audit CSV preparation is bounded (90 days/1000 rows), typed allowlist only, reject overflow/corrupt data, formula neutralization and current administrator SID rechecks; PREPARED receipt is not file delivery. No public route or arbitrary output path. Local IPC/auth, protected file saving, configured zone and complete maintenance acceptance remain pending.

- P4: enforce compile gate after failed run #43; fix missing UInt32.TryParse out parameter and parse exact canonical ledger UTC Z timestamps. Add negative SID and interval regression coverage, preserve authorization/receipt behavior and locked packages; no next feature until corrective CI evidence.

- P4 backup candidate: 16 MiB image limit; use supported SQLite backup in memory, read-only rehearsal and purpose-bound machine DPAPI. No plaintext snapshot file or live restore. Same-host only, not approved DR/key policy; protected persistence, manifest, archives, actual role/maintenance boundary and recovery remain pending.

- P4: retain xUnit analyzer enforcement; fix assertion overload instead of suppressing analyzer or removing test. Advance only after corrective CI.

- P4: SQLite deserialize requires rollback-mode header on copied image. Use documented normalization only after supported BackupDatabase, known header and magic validation; live WAL unchanged and full read-only integrity rehearsal remains mandatory. No bypass or live restore.

- P4: use canonical admin-only backup directory, receipt-derived pending/final names, no overwrite/delete, explicit ACL at creation, hash readback, linked durable persistence receipt. Partial/orphan files require reconciliation. Independent key/retention policy and effective access approval mandatory; not a portable DR or complete backup manifest.

- P4: fix missing Windows-only helper contracts rather than suppress CA1416 or broaden platform support. Retain protected file ACL and all tests; compile gate remains closed pending corrective CI.

- P4: existing admin-only diagnostics directory for redacted CSV reports, explicit policy and effective parent approval, 2 MiB bound, protected staging and linked receipt. CSV is restricted plaintext, not encrypted; no arbitrary path or external delivery. Partial/orphan files require reconciliation.

- P4 local manager: first protocol allows only bounded read-only overview, exact current peer SID and approved role recheck; fixed versioned binary frame, no request-supplied identity or path. Native local-only pipe transport, role store, first-instance ownership, client and audited controls require separate validation. No live listener enabled.

- P4: fixed named pipe, native remote rejection and first-instance flag, 1–32 exact approved client SIDs, service/SYSTEM server rights only, client rights exclude create-instance, bounded one-shot connection and current approval recheck. Actual client/server authentication, listener lifecycle and effective-token proof remain required before wiring.

- P4: non-elevated overview client only, exact local pipe access, bounded I/O and freshness window, server PID plus exact ACL and independent installed-SCM proof required. Existing SCM ACL restricts ordinary users; no unapproved widening. Actual proof provider, role policy, integration and lab acceptance pending.

- P4: installed-service proof requires current SCM process identity, protected canonical on-disk artifact, pinned live process and dedicated non-admin token with service SID. Existing ordinary-user SCM/file rights block native proof until approved mechanism; no ACL widening. Hash is not memory attestation. Native acceptance and approved role/installation state pending.

- P4 role integration review: preserve separate explicit local SID mapping and Teams engineer authorization, audited role changes, current-role recheck and role/elevation separation. No ordinary-user config access or service-writable RBAC storage. Existing schema/layout unchanged pending review of protected role storage and independent server proof. See evidence/p4-local-manager-integration-review.md.

- P4: explicit separate local SID roles, immutable revisioned snapshots, deny stale policy, enum reasons, full approval binding and unique approval receipt; allow empty revoked snapshot (no pipe). Durable intent only; protected role storage/atomic activation and audited outcome remain required, no schema/layout change or implicit recovery bypass.

- P4: prioritize canonical fresh executable staging while role persistence design remains blocked. Use bounded 512 MiB streaming copy of actual current EXE, approved hash, exact protected parent/file ACL, no overwrite or automatic rollback. Partial artifacts require reconciliation; actual exclusive ownership, UAC transaction and SCM validation still required.

- P4: protected global mutex must be newly created, reject existing/squatted name, synchronous same-thread ownership and readback. Connect protected fresh staging steps; 128 MiB preliminary reserve, fail closed and preserve uncertain partial files. Full installer transaction/rollback/lock continuity and native acceptance remain required.

- P4: fresh config must be revision 1, schema 3 and disabled, exact approved service SID plus independently resolved UPN/account, protected encrypted same-directory creation with no overwrite. Keep mutex and current approval through final config verification. No layout/schema change, plaintext export or activation; native service-context proof and audit/SCM transaction remain open.

- P4: stage fresh empty audit.db under installer mutex with explicit admin/SYSTEM-only ACL; preserve canonical path and ServiceRead parent. No implicit DB recreation, existing sidecar adoption, deletion or journal downgrade. Final service rights and actual WAL/SHM lifecycle proof required before SCM startup; staging is not service readiness.

- P4: correct namespace resolution explicitly, retain sidecar protection and compile-first gate. Final service-effective DB/WAL/SHM permission design remains blocked; no scope or layout change.

- P4: candidate per-file data read/write only on three ledger files, unchanged ServiceRead parent; exact protected DACL and required sidecars guard SCM registration. Persistent WAL lifecycle remains a design/test dependency, not approved readiness. See evidence/p4-audit-storage-acceptance.md. No root broadening or journal downgrade.

- P4: test public NO_CKPT_ON_CLOSE alternative in isolated fixture only; exact persistent-WAL wrapper unconfirmed. Keep FULL and FK enabled, explicit checkpoint, no dependency, permission or layout change. Actual token, concurrent/process restart and recovery proof required before operational use.

- P4: tested locked-provider NO_CKPT_ON_CLOSE supports disposable fixture lifecycle. Use explicitly retained connections only for fresh provisioning candidate, SQLite-generated sidecars, exact per-file ACLs under held installer mutex and approval; do not adopt existing sidecars. Keep operational opens unchanged until effective token and checkpoint strategy verified. No ACL broadening, schema/layout change or registration.

- P4: explicit retained ledger instance uses common Open with current approval, required existing sidecars, no implicit initialization, FULL/FK/schema/WAL checks, soft 1000-page autocheckpoint and 16 MiB journal size limit, exclusive explicit checkpoint. No hard disk quota or proven lease/identity; normal fixture opens unchanged, actual host composition and effective service acceptance pending.

- P4: test actual NTFS access with restricted elevated CI runner identity (disable Administrators and maximum privileges) in disposable fixture, no account or system permission changes. This does not establish intended SCM identity, separate ordinary-user denial or host acceptance. Fail on missing fixture prerequisites; no silent skip.

- P4: restricted runner NTFS fixture passed. Integrate retained audit ACL provisioning as separately approved stage after initial audit DB, before final verification under the same mutex. No cleanup-capable ordinary DB open after retained provisioning. Partial failure requires reconciliation; no readiness inference, actual service identity and cross-process proof outstanding.

- P4 compile-first: correct omitted private method parameter rather than removing or weakening retained-audit approval. Defer SCM integration until corrective CI passes. No scope or security change.

- P4: keep one installer mutex through disabled-only SCM registration; independent effective ACL/storage/logon evidence remains required, no inferred approvals. Final proof inside newly-created-handle rollback boundary, staged files preserved for reconciliation; no startup or complete installation claim. Native and intended identity acceptance outstanding.

- P4: proposed bounded crash recovery delays 30s/120s, then no action; reset after quiet day, no non-crash recovery, arbitrary commands or reboot. Exact timing chosen since specification does not prescribe it. Native SCM needs SERVICE_START on installer create handle for configuring restart actions; no actual start call. Actual crash/logoff/reboot and identity/no-replay lab proof mandatory.

- P4: installed SCM startup requires local protected preflight and initial disabled draft; direct installed-image console smoke denied. Retained probe uses write-intent transaction and rollback, no audit business mutation or replay. Keep closed auth/loopback only. Actual SCM timing, independent artifact/identity approval, service-token/DPAPI/extraction and running proof remain mandatory; no startup success claim.

- P4: distinguish SCM running from disabled application startup using local durable process-bound receipt, two-minute development acceptance window; independent SCM/process/artifact/identity proof still required. No external readiness route, service activation or live AD; receipt is service-writable evidence, not attestation. Preserve pre-host startup timeout risk for lab review.

- P4: reuse pinned process handle for GetProcessTimes and existing approved image/SCM/token proof; require held installer mutex and elevated administrator, protected initial configuration/STOP and retained receipt. Recheck identity and freshness before/after lookup; service-writable evidence is not attestation. Native controller/start/rollback and target lab acceptance remain pending.

- P4: separately approved first-start trial before crash recovery configuration; one native start, bounded polling and actual pinned receipt, disable then stop on every trial exit. Leave disabled/stopped on success; no auto-start or write activation. No hard bound on native RPC duration. Do not delete uncertain running service; preserve data. Native/lab and approval provider proof outstanding.

- P4: final auto-start optional and separately approved; demand-start once after trial, set automatic only after fresh process-bound proof, verify final configuration and receipt. Distinct RunningWriteDisabled result, not complete installation. Recovery races, actual identity and stop/rollback remain lab gates; no hard RPC deadline or production activation.

- P4: preliminary wizard review uses separately supplied release digest and observed local prerequisites, never synthesizes independent effective-access, logon or deployment approvals. Keep installation blocked until trusted approval acquisition and actual installer entry are connected. No live operation, no credential collection for SCM yet.

- P4: independently approved dedicated-account SERVICE logon probe, one attempt per installer invocation, before SCM create; verify actual nonadmin token, access grants/denials and retained transaction under synchronous impersonation. No employee credential checks, rights grant, inferred approvals or actual SCM identity acceptance. Account lockout risk and intended host validation remain mandatory.

- P4: use protected local version-one administrator-attested approval record (ten written owner references, exact local scope, 30-minute default/max one hour) rather than new signing infrastructure. Reference IDs are not authenticated automatically; actual written review and native/lab proof mandatory. Bind ExclusiveInstaller to held mutex. WPF entry may invoke write-disabled installer only after protected record, current review and explicit confirmation. No G01–G12 activation, no Git/private scope disclosure. Approval-linked durable audit pending.

- P4: correlate installer intent/outcome with protected local approval ID and actual administrator SID, after fresh ledger creation and before logon/SCM. Durable outcome inside new-handle rollback boundary; attempt reconciliation receipt on failure without renewed installation approval, only under held mutex/current admin and safe storage. No secret or configuration digest in audit. Pre-ledger failures and cross-resource commit uncertainty remain explicit; not an atomic SCM/SQLite transaction or full acceptance.

- P4: retain strict schema-3 AD configuration; candidate version-one local role record uses separate AES-GCM/DPAPI purpose and proposed local-roles.enc.pending / local-roles.enc names under protected data root. Stage only revision-one explicit bootstrap with approved actor, stopped SCM observation, held mutex and protected ACL. No active-role reader or promotion before durable approval/activation receipts and recovery checks. Names chosen by implementation, not prescribed by SOT; actual ownership/effective rights and lab proof remain mandatory.
