# SetupVPS

SetupVPS provisions a fresh Ubuntu or Debian VPS from a Windows or Debian/Ubuntu desktop over OpenSSH. It installs 3x-ui, Xray and PostgreSQL, exposes the panel through an SSH tunnel and publishes the first VPN port. The operator creates inbounds and clients afterwards.

## Start here

- Find the module for a change in the [architecture map](docs/architecture.md). For requirements, flags, storage and recovery, see the [operator reference](docs/reference.md) or [русский справочник](docs/reference.ru.md).
- For guided setup, use the [English quick start](README.md), [русскую инструкцию](README.ru.md) or the [setup-vps skill](.agents/skills/setup-vps/SKILL.md). Follow the user's language. Use concise Russian by default.

## Where changes belong

| Change | Implementation |
| --- | --- |
| Installation and resume | `setup.cmd` (Python 3.9+) and the PySide6 desktop (Python 3.10+ from source) share `setupvps.installer.install`. `setupvps/desktop/install.py` adapts prompts and maps installer phases and `SETUPVPS` JSON events to progress. |
| Server payload | `setupvps/server/provision.py` runs standalone during bootstrap and recovery. Keep VPS modules compatible with system Python 3.8+. Check its 3x-ui and Xray pins alongside the image tags in `setupvps/server/compose.yaml`. Use `SERVER_ASSETS` for shipped files and `TOOL_FILES` for in-place management updates. |
| Management | `setupvps/desktop/backend.py` syncs differing SetupVPS tools on connect and restores a missing management socket. Preserve the running stack and verify the observed files under the installation lock before switching. The desktop sends signed requests through the SSH-forwarded `/run/setup-vps-desktop.sock` to `setupvps/server/vps_desktop.py`, which shares operations with the CLI. `setupvps/server/panel_api.py` handles 3x-ui sessions. Keep remote work off the UI thread and the busy indicator active through refresh. |
| Language | Use `setup_i18n.tr` for Russian and English text, or the standalone `tr` in `provision.py`. Russian Windows defaults to Russian, all other display languages to English. Desktop preferences use `QSettings("SetupVPS", "Desktop")`. Update both READMEs when a workflow changes. |

## Behavior to preserve

- **Unattended installation.** Collect required inputs before **Start installation**. Once the user starts or retries setup, handle package waits, the VPS reboot, SSH reconnection and final checks automatically. Progress is informational. A successful run must finish without another click, repeated credentials or a user monitoring the screen. Test this with a protected SSH key and no running agent. Keep identity and service checks automatic and report actual failures clearly.
- **SSH cutover** starts with provider `root` or passwordless `sudo`. The new SSH user elevates with `su -`. Reuse the UUID, keys, pinned host identity, usernames and ports on resume, including for legacy profiles. Prove the new login from the PC before closing provider access. Keep timer and boot rollback armed until a fresh login succeeds through the firewall. Check `ssh.service` and `ssh.socket` for the next boot, then confirm the installation ID and changed boot ID. Mark the profile verified after testing the alias, panel isolation and tunneled URL. [Recovery](docs/reference.md#recovery)
- **Package preflight** checks resources and required downloads before SSH cutover. Wait for first-boot jobs and APT, dpkg and debconf locks. Retry safe transfers once after 60 seconds on transient network failures. Optional Speedtest failures produce a warning outside the login details.
- **The four ports** serve public SSH, public VPN, the VPS loopback panel and the PC tunnel endpoint. PostgreSQL stays on the private Docker bridge. `ingress.py` filters before Docker DNAT. `vps_ports.manage` edits the marked Compose mappings under `/var/lib/setup-vps/install.lock` and maintains Fail2ban's port list. Open the firewall after container verification and close it before recreation. Verify PostgreSQL identity during recovery.
- **A new installation** keeps panel routing defaults. Trojan uses TCP without TLS and picks a free TCP port if the first VPN port is occupied in automatic mode. Extend `vps_trojan.ROUTE_CHOICES` for new presets. Russian preselects `ru-route`, English `none`. Keep existing rules for `none`. Selected rules take precedence panel-wide, skip effective duplicates and preserve unrelated rule order.
- **Client credentials** survive attachment to additional inbounds. After an uncertain write, verify record identity and assignments before retrying. Deleting a local inbound keeps client accounts and closes its managed mapping when no other local inbound uses the same port and transport. Remote-node deletion preserves the main VPS ports. [Management commands](docs/reference.md#connections)
- **Windows profiles** at `%USERPROFILE%\.ssh\vps-setup\<alias>.state` save generated passwords under per-user DPAPI. “Remember” also saves the provider password or key passphrase and the new SSH key passphrase. Local rollback archives the profile and keys. The provider controls VPS deletion. Diagnose failures from the alias's latest installation log (`.install.log` on current versions). Keep `receipt()` output (**LOGIN DETAILS** / **ДАННЫЕ ДЛЯ ВХОДА**) out of logs.

## Verification

For the Linux amd64 desktop, build the `.deb` on Debian 12 with `packaging/build-deb.sh VERSION`. The desktop CI installs the same package on Debian 12/13 and Ubuntu 24.04 and runs `packaging/check-installed.sh` with X11 and Wayland. Real Secret Service tests use a private D-Bus session and a disposable keyring. The OpenSSH authentication fixture listens on loopback.

GitHub Actions runs the Windows desktop tests, builds `SetupVPS.exe` and runs its self-test on Windows Server 2022 x64. Manual release checks use **Windows 11 x64**. The build preceding the package reorganization passed the PySide6 UI tests and the packaged self-test on Windows 11.

Run from the repository root. Install `requirements-desktop.txt` in a Python 3.10+ virtual environment for offscreen Qt tests.

```powershell
python -X utf8 -B -m unittest discover -s tests -q
git diff --check
```

For an architectural check, run `/path/to/deslop-please --lang python` from the repository root. On Linux or WSL, unpack the release archive for your CPU into a temporary directory. The binary runs without Rust or the desktop dependencies. [deslop-please v0.2.0 binaries and checksums](https://github.com/deterministic-machines/deslop-please/releases/tag/v0.2.0)

Linux tests cover the server, workstation and desktop logic. Report platform skips and label checks that used fixtures. Check DPAPI, Windows OpenSSH and the launchers on Windows. `desktop.cmd` runs from source. For packaging or payload changes, build with `SetupVPS.spec` on Windows and run `dist\SetupVPS.exe --self-test`. [Build instructions](README.md#run-or-build-the-app-from-source)

Use a live VPS only for the requested operation and target. Keep credentials, SSH keys, state files, client links and real logs out of patches. Use examples such as `my-vps` and `203.0.113.10`.
