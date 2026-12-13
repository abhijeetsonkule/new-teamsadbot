# P0 public reference review
- https://learn.microsoft.com/en-us/microsoft-365/agents-sdk/quickstart?pivots=dotnet — agent registration and HTTP adapter pattern.
- https://learn.microsoft.com/en-us/dotnet/api/microsoft.agents.hosting.aspnetcore.iagenthttpadapter.processasync — adapter signature.
- https://learn.microsoft.com/en-us/microsoft-365/agents-sdk/bf-migration-dotnet — explicit ASP.NET authentication; do not assume helper methods exist in package.
- https://github.com/microsoft/Agents-for-net/releases — stable candidate 1.6.150 reviewed, exact source/API compatibility not compiled.
- https://www.nuget.org/packages/Microsoft.Agents.Hosting.AspNetCore — 1.6.150 candidate metadata.
- https://www.nuget.org/packages/Microsoft.Agents.Authentication.Msal — corresponding candidate version; exact graph not restored.
- https://www.nuget.org/packages/Microsoft.Extensions.Hosting.WindowsServices — 10.0.12 candidate metadata.
- https://www.nuget.org/packages/Microsoft.Data.Sqlite — 10.0.14 candidate metadata.
Test package versions are provisional known version candidates, not independently restored or verified in this session. Recheck current versions and API signatures on Windows before committing release locks. Do not bypass authentication or warnings to obtain a build.
- https://learn.microsoft.com/en-us/dotnet/api/microsoft.agents.hosting.aspnetcore.servicecollectionextensions.addagentapplicationoptions?view=m365-agents-sdk — explicit options registration added to P0 source, not compiled.
- https://docs.github.com/en/actions/tutorials/build-and-test-code/net — Windows CI bootstrap pattern; no live run performed.
- https://github.com/actions/checkout/commit/11bd71901bbe5b1630ceea73d27597364c9af683 and https://github.com/actions/upload-artifact/commit/ea165f8d65b6e75b540449e92b4886f43607fa02 — public commit references checked; independent supply-chain approval pending.
- P0 channel JWT candidate references: https://github.com/microsoft/Agents-for-net/blob/v1.6.150/src/samples/EmptyAgent/AspNetExtensions.cs and https://learn.microsoft.com/en-us/microsoft-365/agents-sdk/bf-migration-dotnet. Uses pinned SDK authentication constants and ASP.NET JwtBearer validation pattern; intentionally narrows accepted issuer to public ABS and retains all-deny host pending actual channel identity validation. Synthetic test metadata is not production configuration.
