# Sideys

**Domain-based VPN split tunneling for Windows.**

[Русская версия](README.ru.md)

Sideys routes selected domains outside an existing VPN while leaving other traffic to the system's normal routing policy. It is designed to work independently of the VPN client, using Windows IP routing rather than an extra driver, system proxy or browser extension. Development and testing have used hidemy.name / OpenVPN.

## Features

- Select domain groups, additional hosts and explicit IP addresses using a WPF interface.
- Observe Windows DNS cache changes, use an incremental DNS index with independent checks, and update native IP routes.
- Handle CNAME dependencies, shared IP addresses and network changes conservatively.
- Persist route ownership in a write-ahead journal and recover owned routes after interruption.
- Keep local rules and settings separate from the bundled catalog.

## Download

Download the ready-to-run Windows ZIP from [GitHub Releases](https://github.com/Baszil/Sideys/releases/latest). Extract all files into one folder and run `Sideys.exe`; .NET Framework 4.8 and administrator rights are required. No Visual Studio is needed for the packaged build. The executable is not Authenticode-signed.

## Build from source

Requires Windows, Visual Studio 2022 Build Tools or Visual Studio with .NET desktop development and the .NET Framework 4.8 targeting pack. Git for Windows is needed for repository operations.

1. Run `Build.cmd` and approve elevation when requested.
2. Run `Run.cmd` (or `bin\Release\Sideys.exe`).
3. Keep the existing VPN connected, select the intended physical adapter and domain groups, and enable bypass in Sideys.
4. Disable bypass or close Sideys normally when finished.

User data lives in `%LOCALAPPDATA%\RouteMyHide` for compatibility with earlier versions. Do not manually delete the ownership journal or downgrade to a pre-RC15 build while that journal exists. `catalog.json` is the bundled default, not the user's live rules.

## Windows 1.x — performance

The first public release uses the RC17 networking engine without algorithm changes. The ordinary WPF benchmark of RC17 on 9 December 2026 met both CPU targets:

| Metric | RC17 |
| --- | ---: |
| CPU after warm-up | 0.586% |
| CPU from enable through end | 0.855% |
| Focused regression | 6 passed, 0 failures, 0 skips |
| Owned routes removed | 95 |

CPU is expressed as a percentage of one logical processor (20 logical processors on the test PC). The test used 45 s OFF, 30 s warm-up and 120 s active measurement; enable-to-end actually lasted 157.2 s. Combined system-service CPU could not be established in this run. See [verified results](docs/RC17-validation.md) and [development notes](RC17_DEVELOPMENT.md).

## Limitations

IP routing is not a per-request domain firewall. Shared IPs, application-specific DNS/DoH, missed observations and changing DNS answers constrain precision. Native IPv6 and extended real-world stability remain unverified. Earlier browser tests did not conclusively establish Ozon, Wildberries and the AliExpress home page. A VPN client's own kill switch or routing policy may restrict bypass; Sideys does not disable those protections.

## Android

An Android edition is planned, not implemented in this repository yet. The rule catalog and domain-matching semantics can be shared, but Android needs a separate networking design. Windows remains the baseline.

## Repository

`Core/` contains rule and catalog logic; `Windows/` contains the Windows networking engine; the root contains the WPF app and build scripts. `RC17_Complete.cmd` is retained for focused regression and benchmark reproduction, not required for normal use.

Historical tags `rc13`, `rc14`, `rc14-profile-fix01`, `rc15`, `rc16` and `rc17` refer to imported source snapshots, not the original granular development commits. See [Git workflow](docs/Git-workflow.md). Licensed under the [MIT License](LICENSE). See [release workflow](docs/Release.md) for versioning and publication.
