# Contributing to RelayVault

Use the [development quickstart](README.md#try-the-release-candidate-offline) in a new virtual environment. Use a disposable home outside the checkout. Never attach credentials, actual work histories, private vaults, unredacted logs or live configuration to a pull request.

Start with a synthetic failing test and explain the expected operator outcome. For persistence changes exercise historical fixtures, interruption, rollback and concurrent access. For detector changes include a positive, a benign near match and an exact round trip. For protocol changes update the client matrix and test discovery, rejection and success over a real transport. Keep local CLI, MCP and REST contracts aligned. Preserve verified historical artifacts.

Run the [release checks](docs/RELEASE.md). Provider runs cost money and require separate authorization. Update the trust assumptions, compatibility notes and limitations when they change. Distinguish tool execution, simulated responses, live model behavior and user outcomes. Follow the [security reporting process](SECURITY.md) for sensitive findings.
