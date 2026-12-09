# Windows releases / Выпуск Windows

The only application-version declaration is `internal const string Version = "1.0.0";` in `AssemblyInfo.cs`. Change that value for future releases (three numeric components). Assembly and file versions append `.0`; the UI, logs, verification scripts and release tag derive from the same value. The manifest's assembly identity is separate and stays fixed for compatibility. Historical RC test names and tags remain as historical evidence.

1. Before applying an update, synchronize a clean local `main` (`git pull --ff-only`). The MIT `LICENSE` from GitHub must be present. Do not replace `.git`.
2. Apply the source update. Run `Git_CommitPush.cmd`, review the diff, commit and push. The Git allowlist includes the release workflow and LICENSE.
3. Run `Git_Release.cmd` and confirm the version tag. It verifies clean `main`, matching remote commit, license and workflow. No tag is overwritten.
4. [Actions](https://github.com/Baszil/Sideys/actions) builds the tagged source on Windows with MSBuild and checks EXE metadata. [Releases](https://github.com/Baszil/Sideys/releases/latest) receives the portable ZIP and SHA-256 only after a successful build. If the run fails, inspect it and rerun the failed job; do not move an existing published tag. A source change requires a new version/tag.

No local runtime data, reports, PDBs, settings, VPN profiles or build cache are packaged. No VPN or route tests run in CI. The EXE is unsigned. RC17 benchmark results are historical; they are not a new measurement of the release binary.

Версия задаётся одной строкой в `AssemblyInfo.cs`. Для будущего релиза меняется только её числовое значение, затем `Git_CommitPush.cmd` и `Git_Release.cmd`. Сервер GitHub сам соберёт EXE, сверит метаданные, упакует пять необходимых файлов и опубликует ZIP с SHA-256. Старые теги и результаты испытаний не удаляются. Сборка не запускает программу и не меняет маршруты.
