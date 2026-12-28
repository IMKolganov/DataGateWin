# AGENTS.md — DataGateWin

Instructions for AI coding agents (Codex, Copilot, Cursor and others). The single source of truth is [`CLAUDE.md`](CLAUDE.md): repository layout, build/test commands, UI and localization rules, git/submodule workflow and the release procedure. Read it before changing code.

Short version:

- UI work goes in `src/DataGateWin.UI` (WinUI 3); UI-free logic in `src/DataGateWin.Core` (no WinUI/WPF types).
- Build: `dotnet build src/DataGateWin.UI/DataGateWin.UI.csproj -c Debug -p:Platform=x64`; test: `dotnet test tests/DataGateWin.Tests/DataGateWin.Tests.csproj -c Debug`.
- No `{ThemeResource}` in XAML (unpackaged WinUI FailFast); UI strings only in `Strings.*.xaml`.
- Never commit secrets. Commit, push, merge and release only when asked.
