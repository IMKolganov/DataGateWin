# DataGateWin — notes for Claude

## Layout (single UI)

- `src/DataGateWin.UI/` — the only UI (WinUI 3, builds `DataGateWin.exe`). All UI work goes here.
- `src/DataGateWin.Core/` — UI-free logic (auth, IPC client, VPN servers, profiles, update policy). **Must not reference WinUI/WPF types**; inject UI behavior through interfaces (e.g. `IUpdatePrompter`).
- `src/DataGateWin.CrashReporting/`, `src/DataGateWin.Installer/` (WPF installer, git submodule).
- `tests/DataGateWin.Tests/` — xUnit; many tests read source files by repo-relative path (`src/...`, `scripts/...`), update them when moving files.
- `engine/` — native C++ engine. `scripts/` — build/release (`Build-Engine.ps1`, `Build-Release.ps1`). `tools/` — locale tooling.
- The old WPF UI (`DataGateWin.UI` submodule) was removed. Do not reintroduce it.

## Build / test

```powershell
dotnet build src/DataGateWin.UI/DataGateWin.UI.csproj -c Debug -p:Platform=x64
dotnet test tests/DataGateWin.Tests/DataGateWin.Tests.csproj -c Debug
```

## Localization

Strings live in `src/DataGateWin.UI/Localization/Strings.*.xaml` (`x:String`). The WPF installer reuses them; its csproj converts `x:String` → `sys:String` into `obj/` at build time.

## Rules and gotchas (learned the hard way)

### UI (unpackaged WinUI 3)
- Never use `{ThemeResource ...}` in XAML or resolve a missing theme key: unpackaged WinUI FailFasts (`0xC000027B`). Take colors from `UiThemeBrushes` / `NewYearTheme`; `XamlControlsResources` is merged in code (`App`), not in `App.xaml`.
- Load images from loose files (`AppIcon.TryAssignBrandMark`), never `ms-appx:///` for brand marks.
- Do not mutate `MergedDictionaries` or `ComboBox.Items` while a selection is being processed (runtime language switch crashed this way). `NewYearResources` adds/removes one merged dictionary on a theme toggle; keep that the only such place.
- `UiCompact` sets every `Button`/`ComboBox`/`TextBox` to 28 px at runtime. A control that needs its own size (round bell, hero buttons) must be tagged `Tag="hero"`, otherwise it is squeezed.
- Negative margins on children of an `Auto` grid are clipped by the layout slot; do not hang decorations above their parent that way.
- The holiday look is `NewYearTheme.IsActive` (Dec–Feb and the Settings switch). Anything painted by hand must also be repainted on `NewYearTheme.Changed`.

### Auth / network
- Google sign-in listens on a loopback port (`GoogleAuth:RedirectPort`, default 51723). Windows can reserve that port (Hyper-V/WSL/Docker excluded ranges, check with `netsh int ipv4 show excludedportrange protocol=tcp`), so `GoogleAuthService` searches for a free one. Do not map every `HttpListenerException` to "run as administrator".

### Localization
- Add new keys to `Strings.en.xaml` (English is the fallback for every other locale) and `Strings.ru.xaml`; keep key names identical across files. UI texts are never hard-coded in C#.

### Tests
- Many tests read source files; after moving or renaming files run the whole suite. Fake secrets in fixtures (`BEGIN PRIVATE KEY`, `Bearer ...`) trigger GitGuardian false positives; keep them obviously fake and never commit real keys, tokens or `appsettings` with secrets.

### Running the app
- `DataGateWin.exe` and the installer require administrator rights (UAC). A non-elevated shell cannot stop, click or inspect them; ask the user to close elevated windows. Never kill processes you did not start.
- The installer installs from a `DataGateWinBuild*` folder that sits beside **its own** folder or in the parent. To test a local build run `publish\Installer\DataGateWin.Installer.exe`, not the copy inside `DataGateWinBuild.v*\Installer`, otherwise it downloads the latest GitHub release.
- It stops only `DataGateWin.exe` / `engine.exe` that live in the install directory, so dev builds started from `bin\` have to be closed by hand.

## Git, submodule and releases

- Branches: `develop` is the integration branch, `main` is released code. Features go through PRs into `develop`.
- `src/DataGateWin.Installer` is a submodule: commit and push there first (own branch + PR into its `develop`), then commit the new pointer here. Never leave the pointer on a commit that is not on the remote.
- The installer's assembly/file version must equal the app version (`InstalledBuild.IsSameAsInstaller` compares them). Bump both together (`DataGateWin.Core`, `DataGateWin.UI`, `DataGateWin.CrashReporting`, `DataGateWin.Installer` csproj).
- Release flow: bump versions, PR `develop` -> `main`, then `scripts/Build-Release.ps1 -Version X.Y.Z` (the script default may be stale, always pass it), `SHA256SUMS.txt` (`hash  name` lines, CRLF), GitHub release `DataGate Win X.Y.Z` tagged `X.Y.Z` on `main` with `DataGateWin.Installer.exe`, `DataGateWin.vX.Y.Z.zip`, `SHA256SUMS.txt`, notes in English (Changes / Downloads / Upgrade, like 1.0.23). Finish with a "Sync released X.Y.Z into develop" merge. `scripts/Release-Smoke-FromZip.ps1` is the gate that the ZIP starts (needs an elevated shell).
- Commit/push/merge/release only when the user asks.
