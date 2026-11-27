# SetupVPS

SetupVPS runs on a Windows operator's PC and provisions a fresh Ubuntu or Debian VPS over SSH. The desktop and console wizards share one installer. The server runs 3x-ui, Xray and PostgreSQL. A new installation publishes the first VPN port. The operator creates inbounds and clients afterwards.

## Start here

- For an operator, use the [English quick start](README.md) or [русскую инструкцию](README.ru.md). For guided setup or recovery with an assistant, use the repository [setup-vps skill](.agents/skills/setup-vps/SKILL.md).
- For changes to the installer, desktop app, networking or server tools, start with the relevant section of the [architecture map](docs/architecture.md). The [operator reference](docs/reference.md) and its [Russian edition](docs/reference.ru.md) cover flags, recovery, routing and storage.
- Follow the user's language. Use concise Russian by default. Use fictional aliases and documentation IPs such as `my-vps` and `203.0.113.10` in examples.

## When changing the project

- Keep installation and resume logic in `setup_vps.py`. The desktop adapts prompts and progress in `desktop_install.py`. Keep new operator-facing text bilingual with `setup_i18n.tr` and update both READMEs when the workflow changes.
- Keep each installation's key, host identity, ports, usernames and state together. Verify the new SSH login from the PC before closing the old path and verify again after applying the firewall. Preserve compatibility with saved profiles and interrupted operations.
- A new VPS keeps the panel's default routes. When managing inbounds, preserve rule order and existing clients' credentials. Include new server-side dependencies in `provision.SERVER_ASSETS` and check the executable build if its payload changes.
- Work on the repository for installer changes. Use a live VPS only for the operation and target the user requested. Keep real credentials, SSH keys, state files and installation logs out of patches and examples.

Run the suite from the repository root. Use the desktop virtual environment for the Qt tests.

```powershell
python -X utf8 -B -m unittest discover -s tests -q
```
