# SetupVPS architecture

A Windows process owns the SSH identity and installation state. The console and PySide6 front ends call the same Python installer. It sends the provisioner and its assets over SSH to the VPS. Once setup is verified, the operator can manage clients, inbounds and ports through the desktop or the server tools.

## Entry points and ownership

| Area | Start with | Responsibility |
| --- | --- | --- |
| Console wizard | [setup.cmd](../setup.cmd), [setup_vps.py](../setup_vps.py) | Windows launcher, interactive questions and CLI flags. `install` coordinates keys, SSH, uploads, resume and verification. `receipt` formats local login details. `rollback_local` archives the local profile. |
| Desktop wizard | [setup_desktop.py](../setup_desktop.py), [desktop_ui.py](../desktop_ui.py), [desktop_forms.py](../desktop_forms.py), [desktop_widgets.py](../desktop_widgets.py) | Qt entry point, VPS cards, dialogs, form validation and theme. `QSettings("SetupVPS", "Desktop")` persists language and theme. [desktop_notifications.py](../desktop_notifications.py) handles Windows notifications. |
| Desktop installation and management | [desktop_install.py](../desktop_install.py), [desktop_backend.py](../desktop_backend.py) | `run_install` supplies `DesktopAuth` to `setup_vps.install`. Milestones from the installer and provisioner drive the desktop progress bar. The backend reads the same saved profiles, manages SSH tunnels and checks the server tools when connecting. |
| Output and languages | [setup_log.py](../setup_log.py), [setup_i18n.py](../setup_i18n.py) | `RunLog` tracks the current stage and masks known secrets. Installation and operation logs have separate suffixes. Translation selection also reaches the provisioner and server utilities. |
| VPS installation | [provision.py](../provision.py), [ingress.py](../ingress.py), [vpn_security](../vpn_security), [compose.yaml](../compose.yaml) | Bootstrap, OS packages, SSH cutover, rollback, Docker build, firewall and Fail2ban. `SERVER_ASSETS` maps delivered files to their VPS destinations. `VERSION`, `COMMIT` and `XRAY_VERSION` identify the pinned components. |
| Live operations | [vps_desktop.py](../vps_desktop.py), [vps_ports.py](../vps_ports.py), [vps_trojan.py](../vps_trojan.py), [vps_client.py](../vps_client.py), [vps_delete.py](../vps_delete.py), [panel_api.py](../panel_api.py) | The desktop sends signed requests through an SSH tunnel to `/run/setup-vps-desktop.sock`. Its handlers share the operations used by `vps-port`, `vps-trojan`, `vps-client` and `vps-delete`. |
| Distribution | [desktop.cmd](../desktop.cmd), [requirements-desktop.txt](../requirements-desktop.txt), [SetupVPS.spec](../SetupVPS.spec), [desktop_askpass.cs](../desktop_askpass.cs) | The launcher runs from a local virtual environment. PyInstaller embeds the Python runtime, UI, server payload, icon and compiled OpenSSH helper in `dist\SetupVPS.exe`. Both entry points use the PC's OpenSSH client. |

## Installation boundaries

1. **Bootstrap.** On the PC, the wizard binds an unused alias to the IP and a new installation ID. It creates an Ed25519 key and generated passwords. The first connection uses the provider account. The VPS must allow `root` or passwordless `sudo`. The provisioner checks OS, disk space and required downloads before changing access.
2. **Switch SSH.** The provisioner starts a temporary SSH listener on the new port. The PC proves it can sign in as the new user. A rollback timer protects the SSH and firewall changes until a fresh connection through the firewall succeeds. Account for both `ssh.service` and `ssh.socket`, including the unit that will bind at the next boot.
3. **Update and reboot.** The wizard waits for first-boot package jobs and locks, upgrades packages, records state and requests a reboot. It checks the installation ID and boot ID after reconnecting. Transient download retries and optional Speedtest failures are handled at their specific stages.
4. **Start the panel.** The provisioner builds the pinned panel with Xray and starts the Compose `postgres` profile in `/root/3x-ui`. PostgreSQL stays on the Docker bridge. The VPS binds the panel port to loopback. The first VPN port is published for a future inbound.
5. **Verify from the PC.** Check the effective SSH alias, panel isolation and the full panel URL through the tunnel before marking the profile `verified`. [panel_probe.py](../panel_probe.py) helps resolve ambiguous reachability checks. The login block is available on the operator's PC even when the server is offline.

## State and recovery

- **Windows.** `%USERPROFILE%\.ssh\config` holds the managed alias and panel forwarding. `%USERPROFILE%\.ssh\vps-setup\<alias>.state` holds the installation state and generated credentials under Windows DPAPI. Per-installation keys and host-key records live under `instances\`. `logs\` holds separate `.install.log` and `.operation.log` files. `latest_install_log` recognises older installation logs as well.
- **VPS.** `/etc/setup-vps-install-id` identifies the instance. `/var/lib/setup-vps` holds port data, locks and recovery journals. The Compose project lives in `/root/3x-ui` with database files in `pgdata/` and Xray logs in `logs/`. The server stores the durable state needed to verify a resumed operation.
- **Interrupted setup.** Keep the original alias, Windows account and installation identity. Resume probes the saved key and access state, including the interval after the provider login stops working. The SSH alias is written near the end of setup, so a missing alias can still have a resumable local profile. [Recovery details](reference.md#recovery)
- **Port and client changes.** Track four separate ports for public SSH, public VPN, the VPS loopback panel and the PC tunnel endpoint. Follow `vps_ports.manage` for the journaled update of Docker and firewall rules. When selected, `ru-route` takes precedence over conflicting panel rules and preserves the relative order of unrelated rules. `vps-client attach` reconciles saved links after partial success. `vps-delete` verifies the selected panel record before removing it. Inbound removal preserves client accounts and port publications. [Management commands](reference.md#connections)

## Verification

The [tests](../tests) directory includes focused coverage for console launch, desktop UI and localization, SSH/socket cutover, reboot and access recovery, package locks, download retries, firewall and client operations. The root [AGENTS.md](../AGENTS.md) gives the full suite command. After a Windows build, `dist\SetupVPS.exe --self-test` exercises Qt startup and the presence of bundled assets locally. Verify a live deployment separately when the task calls for one.
