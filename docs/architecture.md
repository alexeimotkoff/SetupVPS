# SetupVPS architecture

A Windows process owns the SSH identity and installation state. The console and PySide6 front ends call the same Python installer. It sends the provisioner and its assets over SSH to the VPS. Once setup is verified, the operator can manage clients, inbounds and ports through the desktop or the server tools.

## Where to find the code

| Area | Files | Responsibility |
| --- | --- | --- |
| Console | [setup.cmd](../setup.cmd), [setup_vps.py](../setup_vps.py) | Windows launcher, arguments and interactive prompts. |
| Workstation installer | [installer.py](../setupvps/installer.py), [profiles.py](../setupvps/profiles.py), [log.py](../setupvps/log.py) | Both front ends call `installer.install`. It orchestrates SSH access, resume and verification. `profiles.py` owns the saved state, DPAPI and managed SSH configuration. `RunLog` records progress and masks secrets. |
| Desktop | [setup_desktop.py](../setup_desktop.py), [desktop](../setupvps/desktop) | The desktop package starts Qt and handles native notifications. `ui.py` owns the main window, `forms.py` the dialogs and `widgets.py` the reusable controls. `install.py` adapts the shared installer. `backend.py` manages profiles and SSH tunnels and checks the installed tools. |
| Server installation | [provision.py](../setupvps/server/provision.py), [compose.yaml](../setupvps/server/compose.yaml), [vpn_security](../setupvps/server/vpn_security) | The standalone provisioner handles bootstrap, rollback and recovery. The Compose template and firewall, Fail2ban and log rotation configuration travel with it. |
| Server management | [server](../setupvps/server) | `vps_desktop.py` serves the local management socket. Its handlers share the port, inbound and client operations used by the `vps-*` commands. `panel_api.py` handles 3x-ui sessions and can run alone over SSH to check access to the panel. `setup_i18n.py` supplies the language and argument parser for both platforms. |
| Distribution | [desktop.cmd](../desktop.cmd), [requirements-desktop.txt](../requirements-desktop.txt), [SetupVPS.spec](../SetupVPS.spec) | The Windows source launcher uses a local virtual environment. PyInstaller bundles Qt, the server files, the icon and the compiled OpenSSH helper into `dist\SetupVPS.exe`. |

The `setupvps` package sits beside the launchers so the extracted source archive runs directly. PyInstaller uses the same relative resource paths. The workstation reads its server files from `setupvps/server/`. `SERVER_ASSETS` maps their wire names to installation paths, and `TOOL_FILES` selects the subset used for in-place updates. On the VPS the installed Python tools import their siblings from the active release directory. [Python Packaging User Guide](https://packaging.python.org/en/latest/discussions/src-layout-vs-flat-layout/) · [PyInstaller runtime paths](https://pyinstaller.org/en/stable/runtime-information.html#using-file)

## Installation boundaries

1. **Bootstrap.** On the PC, the wizard binds an unused alias to the IP and a new installation ID. It creates an Ed25519 key and generated passwords. The first connection uses the provider account. The VPS must allow `root` or passwordless `sudo`. The provisioner checks OS, disk space and required downloads before changing access.
2. **Switch SSH.** The provisioner starts a temporary SSH listener on the new port. The PC proves it can sign in as the new user. A rollback timer protects the SSH and firewall changes until a fresh connection through the firewall succeeds. Account for both `ssh.service` and `ssh.socket`, including the unit that will bind at the next boot.
3. **Update and reboot.** The wizard waits for first-boot package jobs and locks, upgrades packages, records state and requests a reboot. It checks the installation ID and boot ID after reconnecting. Transient download retries and optional Speedtest failures are handled at their specific stages.
4. **Start the panel.** The provisioner builds the pinned panel with Xray and starts the Compose `postgres` profile in `/root/3x-ui`. PostgreSQL stays on the Docker bridge. The VPS binds the panel port to loopback. The first VPN port is published for a future inbound.
5. **Verify from the PC.** Check the effective SSH alias, panel isolation and the full panel URL through the tunnel before marking the profile `verified`. [panel_api.py](../setupvps/server/panel_api.py) helps resolve ambiguous reachability checks. The login block is available on the operator's PC even when the server is offline.

## State and recovery

- **Windows.** `%USERPROFILE%\.ssh\config` holds the managed alias and panel forwarding. `%USERPROFILE%\.ssh\vps-setup\<alias>.state` holds the installation state and generated credentials under Windows DPAPI. Per-installation keys and host-key records live under `instances\`. `logs\` holds separate `.install.log` and `.operation.log` files. `latest_install_log` recognises older installation logs as well.
- **VPS.** `/etc/setup-vps-install-id` identifies the instance. `/var/lib/setup-vps` holds port data, locks and recovery journals. The Compose project lives in `/root/3x-ui` with database files in `pgdata/` and Xray logs in `logs/`. The server stores the durable state needed to verify a resumed operation.
- **Interrupted setup.** Keep the original alias, Windows account and installation identity. Resume probes the saved key and access state, including the interval after the provider login stops working. The SSH alias is written near the end of setup, so a missing alias can still have a resumable local profile. [Recovery details](reference.md#recovery)
- **Port and client changes.** Track four separate ports for public SSH, public VPN, the VPS loopback panel and the PC tunnel endpoint. Follow `vps_ports.manage` for the journaled update of Docker and firewall rules. When selected, `ru-route` takes precedence over conflicting panel rules and preserves the relative order of unrelated rules. `vps-client attach` reconciles saved links after partial success. `vps-delete` verifies the selected record and keeps client accounts when deleting an inbound. Its deletion journal records the local inbound's managed TCP or UDP mappings. Once removal is confirmed, it closes unused mappings through `vps_ports.manage` and retries interrupted cleanup before the next management operation. [Management commands](reference.md#connections)

## Verification

The [tests](../tests) directory includes focused coverage for console launch, desktop UI and localization, SSH/socket cutover, reboot and access recovery, package locks, download retries, firewall and client operations. The root [AGENTS.md](../AGENTS.md) gives the full suite command. After a Windows build, `dist\SetupVPS.exe --self-test` exercises Qt startup and the presence of bundled assets locally. Verify a live deployment separately when the task calls for one.
