# SetupVPS

English · [Русский](README.ru.md)

SetupVPS prepares a fresh Ubuntu or Debian VPS from a Windows, Debian or Ubuntu workstation. Base setup updates the OS, creates a key for SSH access, configures the firewall and protects SSH with Fail2ban. Use the local shortcut, for example `ssh my-vps`, to sign in. If you want to create VPN connections, install 3x-ui during setup or add it later.

## Choose how to set up your VPS

Have the VPS IP address, SSH port, username and password or private key from your hosting provider ready. The initial account must be `root` or have passwordless `sudo`. The workstation uses OpenSSH Client. If Windows cannot find `ssh`, add **OpenSSH Client** in **Optional features**.

If your provider filters incoming connections, allow the TCP port labelled `SSH` in the wizard’s output. When installing 3x-ui, also allow the first VPN port labelled `Xray TCP`.

<details>
<summary><strong>1. Desktop app for Windows, Debian and Ubuntu</strong> — install the app and follow the wizard</summary>

### Quick start

**On Debian 12/13 or Ubuntu 24.04 LTS (amd64)**, download [setupvps_amd64.deb](https://github.com/alexeimotkoff/SetupVPS/releases/latest/download/setupvps_amd64.deb) from the latest release. Open a terminal in the download folder and run `sudo apt install ./setupvps_amd64.deb`. Start **SetupVPS** from the applications menu or run `setupvps` as your desktop user. The app uses your session keyring. Managing a configured VPS with a passphrase-protected key requires `ssh-agent`. Continue at step 2.

1. **On Windows**, open the latest GitHub release. Under **Assets**, download **SetupVPS.exe** and double-click it. The executable includes Python, the interface and the installer. [Latest release](https://github.com/alexeimotkoff/SetupVPS/releases/latest) · [Download SetupVPS.exe](https://github.com/alexeimotkoff/SetupVPS/releases/latest/download/SetupVPS.exe)
2. Click **Set up VPS → Install from scratch**. Enter the provider's IP, give the VPS an unused local name such as `my-vps`, and enter the provider's password or select its private key file. Keep `root` and port `22` if they match your provider's details. **Description** is an optional label of up to 20 characters.
3. Choose a new OS username, for example `vpsuser`, different from the provider account. On **Applications**, leave all boxes clear for SSH only, select **Docker Engine and CLI** to run your own containers, or choose **3x-ui** for VPN management. 3x-ui checks Docker automatically. With 3x-ui selected, leave the VPN port and panel path blank to choose them automatically. Select **Ookla Speedtest CLI** independently if you want it. The SSH key passphrase is optional.
4. Click **Start installation**. After the OS update, setup automatically reboots the new VPS, verifies SSH access and continues. SSH and services are unavailable during the reboot. The app saves the SSH host key on first contact and checks it on subsequent connections. When setup finishes, select the VPS and click **Connect**. Use **SSH console** to open a shell. If you installed 3x-ui, click **Open 3x-ui** and sign in with **3x-ui username** and **3x-ui password** on **Login details**.
5. To connect your first device through 3x-ui, open **Inbounds → Create Trojan** and leave the port on automatic. Under **Panel routing**, **None** keeps your current rules. Choose **ru-route** to apply its blocking rules to all inbounds. The Russian interface preselects **ru-route**, the English interface **None**. Import the resulting link or scan its QR code in a compatible client. If your provider filters connections, allow the TCP port shown for the new inbound.

### Manage a configured VPS

All profiles support SSH and offline login details. 3x-ui adds panel access, clients, inbounds and VPN port management.

| What you want to do | Where to go |
| --- | --- |
| Install or retry Speedtest | Click **Add applications** and choose **Ookla Speedtest CLI**. Setup checks `speedtest --version` without starting a measurement or accepting a license. |
| Install 3x-ui later | Select the configured VPS and click **Add applications**. Choose 3x-ui, review its settings and start installation. If the PostgreSQL download times out, the wizard can retry through a mirror using the Docker Hub digest. After an interruption, repeat the addition for the same profile. |
| Add another device | **Clients → Add client**. Pick the inbound and name the device, for example `phone`. Select an existing client for **Attach to inbounds** or **Links and QR codes**. |
| Remove an inbound or client | Select its row under **Inbounds** or **Clients**, click the trash icon and confirm. Deleting a local inbound closes its published port when the last inbound using that port and transport (TCP or UDP) is removed. Client accounts stay available. Deleting a client revokes its access through all assigned inbounds. |
| Publish or close a port | In **Ports**, choose the port number and TCP or UDP. Changing a Docker port mapping briefly interrupts active connections. |
| View credentials or connect by SSH | **Login details** works offline. The eye reveals a field, the copy icon copies it, and **Copy setup output** copies all login details. **SSH console** opens a separate terminal. |
| Check resources and services | Select **Server health** on a configured VPS. Readings refresh every 5 seconds while open. Choose 10, 30 or 60 seconds, or **Manual**. [Read-only checks](docs/reference.md#server-health) use SSH even when Docker or the panel is down. |
| Inspect pending changes | Before connecting, choose **Diagnostics → Inspect** on the VPS card. **Connect**, refresh and `vps-port list` may recover automatically. [Preview and recovery](docs/reference.md#diagnostics) |
| Protect 3x-ui data | Disconnect from the VPS. Above the tabs, select **Back up VPS data**, choose a `.svbackup` file, enter a password twice and confirm the VPN outage. Use **Verify file** offline. Keep the SSH profile separately in a `.setupvps` file. |
| Restore to a configured VPS | On the target card select **Restore to this VPS**. Review the address, contents and replacement warning. Test VPN access before choosing undo or acceptance under **Restore status**. |
| Replace a lost VPS | Choose **Set up VPS → Restore from server backup**. Supply the `.svbackup`, password, clean VPS address and provider login. Select **Check VPS**, review the plan and choose **Install and restore**. [Compatibility and retries](docs/reference.md#server-data) |
| Rotate an SSH key | **Login details → Rotate SSH key**. Review fingerprints, confirm the new login and [back up the updated profile](docs/reference.md#key-rotation). |
| Upgrade 3x-ui and Xray | Use **Login details → Upgrade 3x-ui and Xray → Check** while connected or offline. SetupVPS pauses an active connection for the upgrade or rollback and reconnects afterwards. If the new panel fails to start, use **Check** again to find a rollback copy. [Back up first and plan for downtime](docs/reference.md#stack-upgrade). |
| Change a password on the VPS | **Login details → Change password on VPS**. Select the OS user, root or the 3x-ui administrator. Enter a password twice or generate one. The app [changes and verifies it on the server](docs/reference.md#password-change) and saves it on this PC. |
| Reconnect after a 3x-ui password or path change | Open **Login details → Update 3x-ui connection details**. Enter the changed fields and click **Verify and save**. [Recovery instructions](docs/reference.md#panel-access) |
| Refresh or disconnect | When you connect to a VPS with 3x-ui, the app automatically [updates the SetupVPS tools](docs/reference.md#server-tools) when they differ. The tools adapt to the installed 3x-ui version. Docker and 3x-ui keep running. Lists refresh after changes. Use the refresh icon beside the VPS name if highlighted. The disconnect icon closes the app's SSH connection and panel tunnel. |
| Resume an interrupted installation | Click **Retry installation** below the log to continue setup or add the same applications. Use **Back to settings** to correct a password or change an option. If you left the screen, select the same VPS and click **Resume installation** or **Add applications**. |
| Back up access to one VPS | Choose **Create backup** at the top of the profile or right-click it in **My VPS**. Keep the `.setupvps` password separately. Back up server files, clients and databases separately. [Contents and limitations](docs/reference.md#backup) |
| Check a file before reinstalling | **Restore from file → Verify backup** checks the file offline. Close the dialog after the check. The original profile will be reported as a local conflict. [Check access separately](docs/reference.md#verify-backup) |
| Restore a Windows or Linux profile | On a new PC or after **Remove from this PC**, choose **Restore from file**, verify the backup and confirm. To test access separately, select **Login details → Verify connection**. [Handling conflicts](docs/reference.md#restore) |
| Remove a local profile | Right-click the VPS and choose **Delete VPS…**. This archives its local keys and settings. The server keeps running until you delete it separately in the provider's control panel. |

If the app cannot confirm creation, reconnect or refresh and check clients and their assignments or inbounds and open ports before trying again. A repeated name can create another client. Automatic port selection can publish another port. The warning stays with this installation until dismissed or the app exits.

**Retry installation** reuses the passwords and passphrases you entered, even with **Remember passwords and passphrases on this PC** unchecked. In that case the app keeps them in memory only until setup finishes or you leave the progress screen. If the profile or SSH keys have changed, check the original files before continuing.

**Remember passwords and passphrases on this PC** saves the provider password or its key's passphrase and the new SSH key's passphrase for this profile. Windows encrypts the profile using DPAPI. Linux encrypts it with a key stored in your desktop Secret Service keyring. Unlock that keyring when prompted. Keep a backup of the keyring together with your SSH files to restore profiles and rollback archives. This lets the wizard fill them in when resuming. The profile always saves the generated OS user and root passwords. A new 3x-ui installation keeps the OS username and generates separate panel and database passwords. Older profiles keep their original password. If you change a password on the server yourself, the profile still shows the saved value.

The globe beside the theme button switches between English, Russian and the system language. With that default, a Russian desktop uses Russian and other languages use English. The theme button offers system, light and dark modes. While setup runs, scroll up to read earlier output or return to the bottom to follow it. On Windows, SetupVPS sends a notification after VPS setup and after installing applications from a server profile.

### Run or build the app from source

Download **Source code (zip)** from the same release and choose **Extract All**, or clone the repository. With Python 3.10 or later installed, double-click `desktop.cmd` to run the interface from source. It prepares a local `.venv` and launches the app.

To build your own standalone executable, open PowerShell in the folder containing `SetupVPS.spec`. The build also uses the Windows .NET Framework 4.x compiler (`csc.exe`).

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-desktop.txt "PyInstaller>=6.16,<7"
.\.venv\Scripts\python.exe -m PyInstaller --noconfirm SetupVPS.spec
```

Run `dist\SetupVPS.exe` or copy that file to another Windows PC with OpenSSH Client.

For a Linux source run, install `python3-venv`, `openssh-client`, `libsecret-tools`, a Secret Service provider such as `gnome-keyring`, and `libxcb-cursor0` on your desktop. In the project directory run:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-desktop.txt
python setup_desktop.py
```

To build the common amd64 `.deb`, use Debian 12 and the build dependencies listed in the [desktop workflow](.github/workflows/desktop-build.yml). From the active environment run `python -m pip install 'PyInstaller>=6.16,<7'` and `packaging/build-deb.sh 0~local1`. The package appears in `dist/`.

</details>

<details>
<summary><strong>2. Console wizard for Windows</strong> — set up the server with <code>setup.cmd</code></summary>

### Quick start

1. Install Python 3.9 or later on your PC. Under **Assets** in the latest release, download **Source code (zip)** and choose **Extract All**. Open the folder containing both `setup.cmd` and `setup_vps.py`. Keep its files together. [Latest release](https://github.com/alexeimotkoff/SetupVPS/releases/latest) · [Python for Windows](https://www.python.org/downloads/windows/)
2. Type `powershell` in the folder's address bar and press **Enter**. Run `.\setup.cmd` for a provider password or use the example below with your own values for a provider-issued key. Press **Enter** for the default language (Russian on Russian Windows, English otherwise), or type `en` or `ru`.
3. Enter the provider details, an unused local alias such as `my-vps`, and a new OS username such as `vpsuser`. In the numbered application list, press **Enter** for SSH only or enter `1` for 3x-ui, `2` for Ookla Speedtest CLI or `3` for Docker. Combine numbers with commas. Only 3x-ui asks for a VPN port and panel path. Press **Enter** to choose each automatically.
4. Enter the new SSH key passphrase once, or press **Enter** for no passphrase. Enter the provider password or key passphrase when prompted. Setup saves the host key automatically on first contact and stops if it changes.
5. At **LOGIN DETAILS**, find the SSH command and run it in PowerShell, for example `ssh my-vps`. If you double-clicked `setup.cmd`, the window closes after a successful installation. Run `.\setup.cmd --credentials-by-alias my-vps` with your own alias to view the saved details. With 3x-ui installed, keep SSH open, paste the full panel URL from the same block into a browser on this PC, and sign in with the **3x-ui password**.

**If the provider supplied a key**, replace the example IP, alias, account and key path. Add `--initial-port` if the provider uses a port other than `22`.

```powershell
.\setup.cmd 203.0.113.10 --alias my-vps --bootstrap-user ubuntu --bootstrap-key "C:\Keys\provider.key"
```

For a new installation started with arguments, append `--apps none` for SSH only or choose `--apps docker`, `--apps speedtest`, `--apps 3x-ui` or `--apps "3x-ui,speedtest"`. Omitting `--apps` in this mode keeps the original 3x-ui default. Speedtest defaults to off. Scripts can still use `--speedtest` or `--no-speedtest`.

**To add applications later**, run `.\setup.cmd --alias my-vps --add-apps` on the same PC. Select entries from the catalog, or press **Enter** to exit. Use `.\setup.cmd --alias my-vps --add-apps 3x-ui` to choose the panel directly. Use `.\setup.cmd --alias my-vps --add-apps speedtest` to install Speedtest. The wizard reuses the saved SSH connection.

**Docker first, panel later.** Select `--apps docker` during setup or use `.\setup.cmd --alias my-vps --add-apps docker`. Docker alone creates no panel or VPN port. Later, run `.\setup.cmd --alias my-vps --add-apps 3x-ui --vpn-port 443 --check-tcp 443` if you own the service on TCP 443 and want the PC to check it. If another container publishes 443, use the replacement port shown in the summary and allow it in the provider firewall. [Docker, service checks and reboot choices](docs/reference.md#docker)

Initial setup reboots the VPS automatically. To pause before rebooting, pass `--reboot defer`. Run the same command with the same IP and alias without that flag to continue. If the VPS has already rebooted after the OS update, setup skips the reboot.

**To create your first device connection with 3x-ui**, in the SSH window run `su -` and enter the new root password from **LOGIN DETAILS**. Run `vps-trojan create`. At the routing prompt, enter `0` to keep the panel rules or `1` for `ru-route`. **Enter** selects `1` for Russian output and `0` for English. Enter the panel password when asked, then scan the QR code or import the link in a compatible client. For a second device run `vps-client add` on the VPS.

To remove an inbound or revoke a client, run `vps-delete inbound` or `vps-delete client` in the SSH root shell. Select the record and confirm. For a local inbound, SetupVPS also closes its unused port in the VPS firewall and Docker. Check the published ports with `vps-port list`.

**To resume**, repeat the original command on the same PC under the same Windows account, with the same IP and alias. To view login details offline, run `.\setup.cmd --credentials-by-alias my-vps` locally. The reference covers port management, tool updates and all wizard options. [Command-line options](docs/reference.md#cli) · [Recovery](docs/reference.md#recovery) · [Inbounds, clients and ports](docs/reference.md#connections)

</details>

<details>
<summary><strong>3. With an AI assistant</strong> — use the project's <code>setup-vps</code> skill</summary>

### Quick start

1. On your Windows PC, extract **Source code (zip)** from the release or clone the repository. Install Python 3.9 or later for the console wizard. Open the project folder in Codex so the project skill is available. [Latest release](https://github.com/alexeimotkoff/SetupVPS/releases/latest)
2. In a chat opened in the project, try **“Use `$setup-vps` to help me set up a fresh VPS. Call it `my-vps` with SSH only. I'll enter the password in my terminal.”**
3. Give the assistant your VPS IP, the provider's SSH port and username, and your chosen new username. It will prepare the wizard command for your VPS. Review the target and run it in your own PowerShell window. Enter passwords and passphrases there. If you use a provider key, supply its file path and keep its contents private.
4. When **LOGIN DETAILS** appears, follow the SSH command there and, if you installed 3x-ui, open the panel URL on the same PC. If the wizard stops, ask the assistant to help resume the same profile and give it the failed stage from the installation log. Keep the login details, client links and QR codes private.

With another assistant, open the skill file directly and ask it to follow the steps for this project. [SetupVPS skill instructions](.agents/skills/setup-vps/SKILL.md) · [Project skills in Codex](https://developers.openai.com/codex/skills/)

</details>

## Technical details

| Component | How it works |
| --- | --- |
| VPS requirements | A fresh Ubuntu 20.04 LTS or later or Debian 11 or later on `amd64` or `arm64`, with systemd. Installing 3x-ui requires a compatible Docker Engine and space for its images and build. [Full requirements](docs/reference.md#requirements) |
| SSH and firewall | Each VPS gets its own Ed25519 key and SSH port. The wizard tests the new login before disabling SSH password authentication and direct root login. UFW and nftables allow SSH and published VPN ports. A separate provider firewall must also allow the new SSH port and any published VPN ports. |
| Panel and VPN | With 3x-ui selected, Docker runs 3x-ui, Xray and PostgreSQL. The panel listens on a loopback port on the VPS. SSH forwards a local port on your PC to it. The first VPN port is published for an inbound you create later. The built-in Trojan profile uses TCP without TLS. Closing the SSH tunnel closes panel access. Configured VPN connections continue to work. [Ports and routing](docs/reference.md#machine-setup) |
| Installation and recovery | Setup updates the installed OS release and automatically reboots the new VPS. During APT downloads it shows the source and transfer progress. After three minutes without progress or a transient network error, it waits 60 seconds and retries once. Package lock waits are reported separately. An optional Speedtest failure is logged as a warning. If `security.ubuntu.com` has a network failure, the wizard checks for a configured Ubuntu country mirror automatically. Debian uses its own repositories. [Recovery and rollback](docs/reference.md#recovery) |
| Files on Linux | SSH aliases live in `~/.ssh/config`. Profiles, keys, logs and rollback archives are under `~/.ssh/vps-setup/`. The profile encryption keys live in your desktop keyring. |
| Files on Windows | SSH aliases live in `%USERPROFILE%\.ssh\config`. Under `%USERPROFILE%\.ssh\vps-setup\`, `<alias>.state` holds the encrypted profile, `instances\` holds the keys, `logs\` holds the logs, and `rollback\` holds archived profiles. Desktop preferences are stored in `HKEY_CURRENT_USER\Software\SetupVPS\Desktop`. |

For implementation work, start with the repository instructions and the map of the Windows wizard, server provisioner and management tools. [AGENTS.md](AGENTS.md) · [Architecture](docs/architecture.md)
