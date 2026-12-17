# Lagaam

Lagaam is a local proxy between AI coding agents (Claude Code, Kiro, Cursor) and AWS.
The agent holds placeholder credentials; every AWS API call is verified, classified,
checked against Cedar policies (allow / deny / ask) and only then re-signed with real
role credentials and forwarded.

Status: work in progress, built during WeMakeDevs x AWS Winter Hacks (Dec 17-20, 2026).
See [docs/DESIGN.md](docs/DESIGN.md).
