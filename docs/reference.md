# SetupVPS reference

[Quick start](../README.md) · English · [Русский](reference.ru.md)

- [Requirements](#requirements)
- [Command-line options](#cli)
- [Add applications to a configured VPS](#add-apps)
- [Profile backup](#backup)
- [If installation is interrupted](#recovery)
- [Connect to the VPS and open the panel](#panel)
- [Update the server tools](#server-tools)
- [Add an inbound and manage its port](#connections)
- [What the wizard configures](#machine-setup)

<a name="requirements"></a>

## Requirements

| Where | What you need |
| --- | --- |
| Linux desktop | Debian 12/13 or Ubuntu 24.04 LTS, amd64. Install the `.deb` with APT and run SetupVPS as your logged-in user. Unlock the Secret Service keyring for profile access and use the session SSH agent for protected keys. |
| Windows PC | For the console wizard from source, install Python 3.9 or later. Select **Add python.exe to PATH** if offered. For the desktop app from source use Python 3.10 or later. The standalone exe includes Python. [Python for Windows](https://www.python.org/downloads/windows/) |
| SSH client | Linux uses `openssh-client`. Windows uses OpenSSH Client. If Windows cannot find `ssh`, open **Optional features** from Start and add **OpenSSH Client**. [OpenSSH on Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse) |
| VPS | Ubuntu 20.04 LTS or later, or Debian 11 or later, on `amd64` or `arm64`, with systemd, system Python 3.8+. Use a fresh OS or a supported host with an existing Docker service. A new Engine installation needs 28+ packages. The wizard installs the required packages. Debian 10 with its stock repositories is unsupported. |
| Memory and storage | For the 3x-ui build, with less than 4 GiB of available VPS memory, the wizard requires at least 2 GiB of active swap and can create and verify a swap file before changing SSH. Allow 1 GiB for sources and 6 GiB for Docker image storage. If these share a filesystem, allow 7 GiB, or 9 GiB if the swap file will also go there. The wizard checks `/boot` for kernel and initramfs space before SSH cutover and again before upgrading packages. |
| Outbound network | Base setup needs the OS package repositories. Installing 3x-ui also needs GitHub and the image and build dependency registries. An IPv6-only VPS needs NAT64 or a configured proxy to reach IPv4-only services. |
| Provider access | Have the VPS IP, initial SSH port, username and initial password or private key ready. Check the provider's welcome email or control panel. The provider account needs `root` access or passwordless `sudo`. |

The original 3x-ui workflow, including reboot, panel access through the SSH tunnel and a Trojan connection, was tested on Ubuntu 20.04.6 and Debian 11.11 (`amd64`). Unit tests have also passed on Ubuntu 22.04, 24.04, 26.04, 26.10 and Debian 12 and 13.

<a name="cli"></a>

## Command-line options

Double-click `setup.cmd` to answer the wizard's questions. In the application catalog, press **Enter** for base setup only or type `1` for 3x-ui, `2` for Ookla Speedtest CLI or `3` for Docker. Separate multiple choices with commas. The desktop **Applications** step starts with all boxes clear. Speedtest can be selected independently.

To use options, open PowerShell in the extracted folder. For a new installation started with arguments, omitting `--apps` installs 3x-ui for compatibility. For example, `.\setup.cmd 203.0.113.10 --alias my-vps --apps none` prepares an SSH-only VPS. The wizard rejects unknown IDs and panel options supplied without 3x-ui, such as `--apps none --vpn-port 443`, before changing the server.

| Option | Purpose |
| --- | --- |
| `--lang ru` / `--lang en` | Choose the output language and skip the language prompt. A noninteractive command defaults to the system language. |
| `host` | IP of the new VPS. Enter the address immediately after `.\setup.cmd`. |
| `--alias my-vps` | Short server name on this PC. Required when starting setup with arguments. |
| `--description "Backup server"` | Optional local profile description, up to 20 characters. Omitting it keeps an existing description. |
| `--apps IDS` | Use `none` for SSH only, or combine `3x-ui`, `speedtest` and `docker` with commas. Repeated IDs have no effect. |
| `--reboot now` / `--reboot defer` | Initial setup defaults to `now`. Use `defer` to pause before rebooting. For OS updates on an already configured VPS, omitting the flag prompts in a terminal and defers in a noninteractive session. |
| `--check-tcp PORT` | Allow the PC to test a specific service on this VPS during this run. Repeat for up to 16 TCP ports. |
| `--add-apps [IDs]` | Add applications to the configured `--alias`. Supply comma-separated IDs or omit the value to choose interactively. |
| `--username vpsuser` | New OS username, also used to sign in to 3x-ui when installed. Use up to 32 lowercase ASCII letters, digits, underscores or hyphens, starting with a letter or underscore. Choose a name distinct from `root` and the provider account. The wizard asks for it if omitted on a new installation. |
| `--initial-port 22` | Provider's SSH port for the initial login. Defaults to `22`. |
| `--bootstrap-user root` | Provider's username for the initial login. Defaults to `root`. |
| `--bootstrap-key "C:\Keys\vps.key"` | Provider-issued private key for the initial login. |
| `--vpn-port 24443` | First public VPN TCP port for 3x-ui. The wizard chooses an available port if omitted. |
| `--speedtest` / `--no-speedtest` | Legacy options to include or skip Speedtest during setup. Skipping preserves installed packages. New profiles skip it by default. Using both flags, `--apps none --speedtest` or `--apps speedtest --no-speedtest` stops setup before any VPS changes. |
| `--apt-security-mirror` / `--no-apt-security-mirror` | On Ubuntu, the first flag selects the configured official country mirror immediately. The second disables automatic fallback. The explicit choice is saved until setup completes. Debian ignores both flags. |
| `--panel-path /team/desk/` | 3x-ui panel path. Use ASCII letters, digits, `-`, `_`, `.` or `~` and a single `/` between segments. Spaces and whole segments `.` or `..` are invalid. Use `/` for the root path. The default is 20 random ASCII letters. |
| `--list-aliases` | Show known SSH aliases on the PC. |
| `--credentials-by-alias my-vps` | Show SSH details and saved passwords offline. The panel URL appears for 3x-ui. |
| `--credentials --alias my-vps` | Alternative form for displaying the same login details. |
| `--update-tools --alias my-vps` | Install the server tools from this version on an already configured VPS and show their versions. |
| `--rollback-local --alias my-vps` | Release the alias and archive the local installation data. |
| `--archive-legacy-key` | With `--rollback-local`, also archive a dedicated key from an older wizard after verifying ownership. |
| `-h`, `--help` | Show built-in help. |

<a name="provider-key"></a>

### First login with a provider key

Open the `setup.cmd` folder in File Explorer, type `powershell` in the address bar and press **Enter**. Replace the sample IP, alias, provider username and key path below. For an initial port other than `22`, add `--initial-port` followed by its number.

```powershell
.\setup.cmd 203.0.113.10 --alias my-vps --bootstrap-user ubuntu --bootstrap-key "C:\Keys\vps.key"
```

In this mode the wizard asks for the new username. To specify the VPN port and panel path yourself, append options such as `--vpn-port 24443 --panel-path /team/desk/`. Otherwise the wizard chooses both.

<a name="add-apps"></a>

### Add applications to a configured VPS

Select the configured profile and click **Add applications** to see installed and available apps. Choose one or both applications. Only 3x-ui has settings for the VPN port and panel path. In PowerShell, run one of these commands on the PC that holds the profile.

```powershell
.\setup.cmd --alias my-vps --add-apps
.\setup.cmd --alias my-vps --add-apps 3x-ui
.\setup.cmd --alias my-vps --add-apps speedtest
.\setup.cmd --alias my-vps --add-apps "3x-ui,speedtest"
```

The first opens the catalog. Press **Enter** for an empty selection and exit without changes. The remaining commands select applications directly. All use the saved SSH user, key, port and pinned host identity. The wizard checks the installation ID, installs the requested additions and verifies their access. This requires neither provider credentials nor another base OS upgrade, SSH cutover or reboot.

<a name="docker"></a>

### Docker, service checks and reboot choices

Choose **Docker Engine and CLI** or use `--apps docker`. To check a previous installation or add Docker, use `.\setup.cmd --alias my-vps --add-apps docker`. Docker alone needs no panel credentials, tunnel, PostgreSQL, Xray or VPN publication. Setup uses the local socket, checks startup at boot and leaves Docker group membership and the daemon configuration alone. A stopped service may be started. The 3x-ui installer checks Compose and Buildx even if Docker was selected separately. If the package plan would replace an existing runtime, install compatible missing components in a maintenance window and retry.

Before setup, check the provider firewall and keep console access. On a host with Docker or existing filtering rules, SetupVPS keeps the host policy and confines panel filtering to the loopback binding and the `svps3xui0` bridge. The operator’s rules must allow the new SSH login and intended VPN traffic. A failed login leaves rollback armed. Review packages held back for this transaction in the log and plan their security updates separately.

Choose only services you control in **Allow TCP checks from this PC**, or pass `--check-tcp 443 --check-tcp 8443`. Each check opens and closes a TCP connection without sending application data. The log distinguishes unreachable and unverified endpoints. A lost or missing result for a previously reachable service pauses work at a safe boundary. Container health, restart counters, networks and bindings are checked separately. Without approved endpoints, external access remains unverified. Checks end with this run. Repeat the options when resuming.

To add 3x-ui later, run `.\setup.cmd --alias my-vps --add-apps 3x-ui --vpn-port 443`. For a Docker conflict on a new TCP publication, the installer displays the requested and replacement ports and saves the effective value on both machines. Use it in the provider firewall. A regular listener on an explicit port requires another choice. Existing deployments and exact restores retain their ports.

Initial setup and its retries automatically reboot the VPS after the OS update. SSH and services are unavailable during the reboot. Check your containers’ restart policies first. To pause before rebooting, pass `--reboot defer` in the console. Resume the same profile or rerun the command with the same IP and alias without that flag. Setup checks the pinned SSH identity, installation and boot ID. If the VPS has already rebooted, setup skips the reboot.

For OS updates on an already configured VPS, the app offers **Reboot now** and **Defer reboot**. Connecting or adding applications never reboots the server. If the package step stopped before the update completed, retry that step even after a manual reboot.

Speedtest needs no panel, Docker, extra ports, tunnels or services. A connected desktop checks `speedtest --version` and recognises an existing Ookla CLI, including manual installations. Offline it shows saved verification results. Setup never accepts a license or starts a speed measurement. If verification fails, SSH and the panel remain available. Retry with **Add applications** or `--add-apps speedtest`.

If interrupted, repeat the addition for the same alias. The wizard checks what was installed, reuses the saved ports and credentials, and completes pending checks. After 3x-ui is verified, reconnect with `ssh my-vps` to use its panel forward, and find the URL in **Login details**. Existing application data and SSH access are preserved.

<a name="backup"></a>

## Profile backup

Create the backup **in advance**, while your Windows account or unlocked Linux keyring can still open the source profile. An encrypted `.state` file alone cannot restore access after an OS reinstall. Back up the database, panel clients and files on the VPS separately.

1. Select **Create backup** at the top of the profile on any tab, or right-click the VPS in **My VPS** and choose the same action. Both work offline.
2. Choose a `.setupvps` file outside `.ssh`. Enter a unique password of at least 12 characters twice. Store it separately in a password manager. A forgotten backup password cannot be recovered.
3. Optionally select the remembered provider password, provider key passphrase or VPS key passphrase. All start unchecked. If prompted, enter the SSH key passphrase to validate the key. Entering it for validation leaves it out of the archive.
4. Click **Create backup**. Keep the file on separate, protected storage. Repeat after changing credentials, panel path or keys, adding apps or completing an interrupted operation.

The archive contains the alias, description, address, installation UUID, OS login, user and root passwords, available panel password and path, PostgreSQL password, app settings, ports and tunnel parameters, setup and verification checkpoints, original dedicated Ed25519 pair and saved server identity. A pending password change retains both values. Legacy shared passwords stay shared.

Keep the original OpenSSH file intact, including its LF line endings and final newline. The exporter checks for duplicate public identities in other instance directories and refuses revoked server keys. During setup, before SSH cutover, only the provider host key may have been recorded.

Provider key files, workstation paths, unrelated keys, full SSH configuration, logs and system encryption keys stay out. Supply any provider key separately when resuming. For early or shared keys (layout 3), transfer the original pair separately to `~/.ssh` with owner-only access. If the keys or server pin are missing, recover the originals from a trusted source before retrying export.

<a name="verify-backup"></a>

### Verify a backup before replacing the PC

Open **Restore from file**, select the file, enter its password and click **Verify backup**. The offline check authenticates the file, validates the saved installation, checks the key pair and host identity records and looks for local conflicts. Enter the original SSH key passphrase if asked. A shared key must be present locally to check it. A missing component or unsupported version needs attention before you erase the source computer.

On the original PC, a conflict with the existing profile is expected. A successful integrity check cannot prove that the destination can write to its credential store or that the VPS still accepts these credentials. For a full rehearsal, use a clean account. Close the dialog to finish without installing anything.

<a name="restore"></a>

### Restore on the same or a new computer

After **Remove from this PC**, use the original backup in the same account, even if an older version created the file and removed the profile. Start at step 2. Verification and cancellation leave the local archive in place. On confirmation, SetupVPS preserves each completed removal under `~/.ssh/vps-setup/rollback/completed-*/`, including credentials newer than the backup. The restored profile uses the credentials in the selected file. If SetupVPS cannot confirm a completed removal, check access to the original credential store and finish any interrupted rollback. Keep the recovery files intact.

1. After an OS reinstall or a move, install a current SetupVPS desktop on the replacement computer. The same procedure works within Windows or Linux and in both directions between them. Unlock Secret Service on Linux. Keep the original profile until you have checked the new one.
2. Transfer the trusted `.setupvps` file. Choose **Restore from file** in the sidebar, even when the list is empty. Select the file, enter its password and click **Verify backup**. Enter the SSH key passphrase separately if prompted. For a password error, check the keyboard layout and file. If the file is damaged or the password is lost, create a fresh backup on the original PC.
3. Review the alias and apps. Click **Restore**. SetupVPS rechecks the file, rebuilds the managed SSH section and protects the profile with the destination account’s DPAPI or Secret Service. Connections, setup and unfinished operations require separate actions. An installation interrupted before writing its alias stays at that checkpoint.
4. A matching name, UUID, server address, SSH alias, key or file blocks restoration. Keep a newer profile safe from an older backup. Use a clean account or keep the existing profile. For a tunnel conflict, close the program using the port and review `LocalForward` and `DynamicForward`, including in included files. Finish other profile operations. After interruption, retry with the same file. If files changed in the meantime, investigate before removing anything.

The encrypted restore record ties each new file to its local file ID. After a sudden stop, SetupVPS can finish a partial key only if the ID and every byte already written match. If it cannot prove ownership, it leaves the file alone. A local host-key revocation also blocks import. Verify the server identity with your provider before proceeding.

A legacy profile without an instance key directory needs the original pair in `~/.ssh`. SetupVPS checks the saved public identity and creates a dedicated host pin. If setup stopped before saving a key and server identity, first recover that material on the original PC.

### Verify access after restoring

For a completed installation, use **Login details → Verify connection**. First resolve any pending password change separately. Close other tunnels on the saved port. This optional diagnostic starts fresh SSH with the saved key, verifies the host key, OS username and installation UUID and, for 3x-ui, tests the tunnel and a fresh panel login. Normal SSH and panel access logs or a short-lived login session may be created. The diagnostic does not update tools or change server settings.

- If the host key or installation differs, stop and check the identity with the provider. Keep the original pins and keys.
- If SSH or 3x-ui is unavailable, keep the profile and retry later. A network failure says nothing about file integrity. When the tunnel check fails, SetupVPS requires a fresh reply from the same SSH session before confirming SSH access. It sends no panel password in this case.
- After a panel rejection or a path change, use [Update 3x-ui connection details](#panel-access) with the current values. Create a new backup afterwards.
- A successful key login leaves the root and OS user passwords unverified. An older backup can also predate changes to apps or ports. Prefer a fresh export from the current workstation.

<a name="recovery"></a>

## If installation is interrupted

After a transient network failure, the wizard waits **60 seconds** and retries the download once. This covers APT indexes and packages, 3x-ui sources and dependencies, the PostgreSQL image and optional Speedtest. The log shows the wait. A second failure for a required download stops the wizard. A Speedtest failure produces a warning. Signature and checksum failures require immediate attention.

During APT downloads, the wizard reports the mirror and transfer progress. Three minutes without progress triggers the same retry. When a minimal image first needs Python, APT uses a three-minute timeout per HTTP or HTTPS connection. Applying packages with dpkg can take longer and runs to completion.

On Ubuntu, setup starts with the VPS's configured APT sources. After a network failure reaching `security.ubuntu.com`, it retries using an official country mirror if one is configured for that release. It uses a temporary copy of the sources with their original signature settings. If there is no eligible mirror, setup retries the original source. A signature error stops the operation. Debian uses its own sources.

**To resume on the same VPS**, check the stage, error and log path at the end of the output. Resolve the cause, then run the wizard from the same PC and workstation account. Enter the previous IP, alias, initial SSH port and provider username. If you originally passed command-line options, repeat the command. Resume uses the application plan and progress saved on the PC and VPS, along with the original key, ports and passwords. An explicit empty list means base setup only. Older profiles without an application list retain the original 3x-ui plan. To extend a verified profile, use **Add applications**.

The original provider login can stop working before the local SSH alias is written. Run the same wizard command even if `ssh my-vps` does not resolve yet. If `su` asks for the new root password, you can view the saved value privately in another PowerShell window with `.\setup.cmd --credentials-by-alias my-vps`.

If an older profile is missing the panel path, take it from the last working URL and append it to the command, for example `--panel-path /team/desk/`. The wizard checks the path against the 3x-ui configuration and verifies access.

If connectivity drops during SSH cutover or UFW activation, a four-minute timer on the VPS stops the unfinished change and restores previous access. A reboot triggers recovery at startup. After the PC confirms the new login through the active firewall, the wizard cancels the timer and proceeds.

Before cutover it saves the current UFW and nftables rules and the kernel settings UFW applies. Recovery commands have time limits. If UFW hangs or fails, the wizard still attempts to restore SSH and the firewall snapshot. The recovery service retries after failure.

Before using APT, the wizard checks whether the VPS uses `systemd-resolved` for DNS. It starts the service if stopped and enables it at boot if needed, including on resume. The log records this. Before package operations it waits for queued first-boot jobs such as `guestfs-firstboot` and `cloud-final`. If debconf is locked, it shows the filename and waits for the lock. The checks also cover installing Python itself.

For a setup that includes 3x-ui, it also checks Docker Engine, Compose and Buildx, including on images with a preinstalled Docker client. If APT would replace an existing `nftables`, `ufw`, `iptables` or `openssh-server` package to install missing dependencies, the wizard stops and names the package.

If local data has already been saved, open PowerShell in the SetupVPS folder and run `.\setup.cmd --credentials-by-alias my-vps` with your alias. An interrupted-installation status means verification is pending. For 3x-ui, the panel URL and ports appear once saved.

If the console closes immediately, open the `setup.cmd` folder in File Explorer. Type `powershell` in the address bar and press **Enter**. Run `.\setup.cmd` there to keep the error on screen. Paste `%USERPROFILE%\.ssh\vps-setup\logs` into Explorer's address bar to open the logs.

**To start over with a fresh OS**, close the SSH connection first. In PowerShell in the wizard folder, run the following with your alias. This guide uses `my-vps` as an example.

```powershell
.\setup.cmd --rollback-local --alias my-vps
```

This releases the alias and archives the keys and saved installation data on the PC. Back up any required server data, reinstall the OS from the provider's control panel, then start `setup.cmd` again.

<a name="panel"></a>

## Connect to the VPS and open the panel

For SSH only, run `ssh my-vps` or use **Connect** and **SSH console** on the desktop. Base profiles have an SSH alias and the OS user and root passwords. A new 3x-ui installation reuses the OS username and generates a separate 36-character password before setup or addition. A retry uses the saved password. Older profiles without it keep using the OS password, even during an interrupted addition. Setup never rotates an existing administrator password. Use a current client on every PC. Earlier clients cannot open a profile with separate credentials. Follow these steps to open the panel.

1. On your PC, open the folder containing `setup.cmd` in File Explorer. Type `powershell` in the address bar and press **Enter**. Display the saved panel URL and password with your alias. These details are available even when the VPS is offline.

   ```powershell
   .\setup.cmd --credentials-by-alias my-vps
   ```

2. In the same window run the SSH command from the first step of the saved login details. To connect by IP, copy the complete command from the section for IP access with a panel tunnel. The line includes the key path, port and tunnel options.

   ```powershell
   ssh my-vps
   ```

3. **Leave the SSH window open.** On the same PC, paste the entire panel URL beginning with `http://127.0.0.1` into a browser. Include the port and path. Use **3x-ui username** and **3x-ui password**.
4. When finished, type `exit` in the SSH window. Panel access requires an active tunnel. Reconnect with `ssh my-vps` and open the same URL next time. Configured VPN connections continue working when you close SSH.

For a tunnel without a shell, run `ssh -N my-vps` in PowerShell. The window stays blank while the tunnel is active. Press **Ctrl+C** to close it.

<a name="password-change"></a>

### Change a password on the VPS

1. On the PC with the current profile, select a configured VPS and open **Login details → Change password on VPS**. The app needs the saved SSH key and working root access through `su -`. For 3x-ui it also needs the current panel password and path. If you already changed either in the panel, [update the saved details](#panel-access) first.
2. Select the OS user, root, or the 3x-ui administrator if installed. Enter a unique password twice or click **Generate password** for 36 random characters. Custom passwords use 12 to 64 printable ASCII characters without spaces or colons.
3. Click **Change on VPS**. The desktop closes its connection, verifies the new login and saves the result under **Login details**. Reconnect and use the new password. Update any other copies of the profile securely before using them.

The OS action changes one Linux account with `chpasswd` and verifies it through PAM. Changing root also updates the existing SetupVPS management key. Changing the OS user on an older shared-password installation preserves the old panel password. The 3x-ui action uses the local authenticated panel API and verifies a fresh session. The SSH login stays key-based. The SSH key, usernames, database password, ports, clients and routing stay unchanged.

Before applying the change, the desktop protects both values in the profile. If the result is uncertain after a disconnect or a save failure, reopen the same profile and choose **Finish password change → Verify and finish**. The app checks whether the new password already works before applying the pending change. The new value remains available in a masked field. Keep this profile until verification succeeds. Other operations and older clients cannot use the pending profile.

<a name="panel-access"></a>

### Reconnect after changing the 3x-ui password or path

If you already changed the administrator password or base path in 3x-ui, open **Login details → Update 3x-ui connection details** on the saved VPS. This works over SSH even when the inventory fails. Enter the current password, the path after the port (for example `/team/desk/`), or both. Leave an unchanged field empty. **Cancel** discards your input.

**Verify and save** checks the pinned SSH host, user and installation, compares the path with the panel database, and signs in with a new session. Success updates the protected profile and any existing SetupVPS settings digest. It closes the old desktop session. Click **Connect** again. The OS account, panel settings, client data and network configuration stay unchanged.

A failed check keeps the original profile. If the connection or save fails, retry with the same details to finish an interrupted digest update. Refresh the profile list if another process edited the profile. A rejected login can also mean the panel requires a second factor. This dialog supports the saved username and password sign-in only.

<a name="diagnostics"></a>

## Inspect pending changes

Select a configured 3x-ui profile before connecting. Choose **Diagnostics → Inspect**. The app uses a separate pinned SSH process and verifies the user and installation. It runs the bundled reader in memory, even with older tools on the server. With current tools, root can run `vps-port inspect` directly. **Connect**, a list refresh and `vps-port list` may update tools or recover operations automatically.

Compare the previous and proposed mappings, Compose, the publication file, Docker and the firewall. The report checks active services, the live nftables table against its saved snapshot and the managed UFW file blocks. It does not probe network reachability. Missing readings mean unknown. Repeat after a busy lock clears. The reader opens the existing lock without creating it, uses read-only SQL, and never starts Docker or runs a recovering list. Normal SSH, su and database access may still generate system audit records.

To proceed, allow interruption and choose **Recover** or run `vps-port recover --confirm`. VPN sessions and panel access may drop. A new locked read determines what is pending. Port rollback runs first. An interrupted removal stays closed until the original database and panel are verified. Legacy port records require the original container. Deletion cleanup only closes unused local transports and keeps shared mappings, remote-node ports and explicit reopens. It never resends deletion. A live panel process can keep a SQL guard active. After a lost reply inspect again. For a database mismatch, edited block or corrupt journal, preserve the files and verify the original installation before retrying.

<a name="server-data"></a>

## Back up and recover server data

Keep the [connection profile](#backup) (`.setupvps`) separately. A `.svbackup` contains confidential application data, including client credentials and private certificate keys. A replacement server requires a clean supported OS and provider access. Without 3x-ui, the archive holds only installation metadata and available versions. Back up your own Docker containers, images, networks and volumes separately.

1. Select the configured VPS, disconnect active sessions, and run [Diagnostics](#diagnostics) for 3x-ui. Resolve any pending changes first. Schedule downtime and stop other writers. The panel and VPN stop during capture. PostgreSQL keeps running.
2. Choose **Server data → Back up VPS data**, select a new file on this PC and enter a unique password of at least 12 characters twice. Store the password separately. It cannot be recovered. Confirm the interruption. The app reads back the encrypted temporary file and checks the contents before replacing any existing copy.
3. Use **Verify file** or **Restore from file → Check .svbackup** without a profile. Check the installation ID, versions, inventory and published ports. Keep multiple dated copies on independent storage. A successful file check cannot prove the services will start.
4. Choose one path below. Only use trusted backups. Save any existing target data separately.
   - **New VPS**. Choose **Set up VPS → Restore from server backup**. Select the file and enter its password. Once the file passes verification, provide the new IP, provider username, password or key and SSH port if needed. Select **Check VPS**. Setup pins the host key, saves a local profile, prepares packages and checks resources, sources and ports. Review the address and plan, then select **Install and restore** within five minutes. Cancelling here leaves the provider login intact. Resume with the saved profile. It derives the OS username and applications from the file and creates a new profile, keys, passwords and installation ID. Neither the old server nor a `.setupvps` is required. Start with a clean OS without a panel.
   - **Configured VPS**, including the original. Match the applications, OS username, 3x-ui and Xray versions, PostgreSQL 16 schema and managed Compose template. Continue with step 5. The wizard performs that step automatically on a new VPS.
5. On the **target** card choose **Server data → Restore to this VPS**. Select the file, enter its password and choose **Check**. Review the source, target and VPN publications. Confirm only when ready to replace the target database, certificate and settings directories and managed VPN ports. The app checks both sides again, closes VPN ingress, stops 3x-ui, imports into a separate database, checks the rows and switches databases and files. It checks private bindings, panel login and the Xray process before reopening VPN ingress.
6. Reboot the target, reconnect through SSH and the panel tunnel, run diagnostics and check server health, certificates, client credentials, assignments and routes. Test real TCP and UDP traffic from outside the guest. Check that the panel and PostgreSQL are unreachable publicly. Add a test client and verify a new backup. Repeat this isolated drill quarterly and after upgrades, without redirecting production traffic.
7. Open **Restore status**. **Undo restore** returns to the previous target data and discards changes made since the switch, except for the administrator password and panel path verified in the target profile. **Keep new data** permanently removes the previous database and files. Confirm one of these before another restore. After a lost reply check the target first. If interrupted during replacement, use **Undo restore** again after SSH and Docker return. Preserve the journal and staging directory if rollback fails. Avoid manual database or Compose edits.

When restoring to a different installation, SetupVPS updates a managed Trojan inbound’s share address to the new public IP if the panel still uses the address that SetupVPS generated. A manually edited address stays in place. With a private management IP, the original external address is retained. Check the advertised endpoint before distributing links, especially behind NAT.

After a failure, choose **Retry** on the progress screen. After reopening the app, resume the interrupted installation or choose **Resume restore** on the same profile. Select the original archive and enter its password again. Setup compares the saved stage with the VPS checkpoint. If you lose the reply after undo on a new VPS, open **Restore status**. SetupVPS matches the rollback record against the installation, archive, import plan and original database before clearing the pending operation without another import. Keep the profile and avoid concurrent changes. If the IP changed, use **Clients → Links and QR codes** to refresh connections. Update DNS manually. SetupVPS does not switch traffic.

Clean installations use the tested 3x-ui 3.12.0 and Xray 26.11.9 pair or 3x-ui 3.11.0 and Xray 26.10.21. Other builds or schemas cannot be deployed automatically. Existing v1 archives require no conversion. [VPS card](server-data/en-card.png) · [Wizard](server-data/en-choice.png) · [Plan](server-data/en-plan.png)

### Format and limits

Version 1 uses scrypt and AES-256-GCM over a bounded manifest and payload, with an authenticated header and a size and SHA-256 digest per file. The logical snapshot includes public application tables, sequences, users, clients, assignments, inbounds and Xray settings. The file set covers the managed Compose template, TCP/UDP list, ingress rules, Trojan ownership, `db` and `cert`. It excludes the live PostgreSQL directory, logs, recent IP histories, chart history, transient traffic receipts, runtime locks and container IDs. The target retains its SSH identity, local environment and database credentials, private panel endpoint, administrator password and panel identity. The app derives the new mappings and firewall from the checked ports. It never executes archived SQL or Compose services.

Supported for local 3x-ui 3.11.0 and 3.12.0 with matching schemas. Remote nodes, external certificate paths and custom services are outside this format. Maximum database size is 128 MiB, file input 24 MiB and combined serialized payload 48 MiB. Leave additional free space for staging and rollback. Backup, import and rollback can interrupt active VPN sessions. Use the original installation for any pending journal recovery.

<a name="server-health"></a>

## Check server health

Select **Server health** on a configured VPS. Each check opens a separate SSH session using the saved key, host key, user, installation ID and root access. You can check a server with no panel or a failed inventory. **Refresh** starts a new check. **Cancel** stops it. Closing the window or choosing another profile discards late replies.

While the window is visible, the app requests fresh readings every 5 seconds by default. Choose 5, 10, 30 or 60 seconds, or **Manual**. The app remembers your choice on this PC. It skips ticks while another task is running or a modal dialog is open. Slow SSH connections can extend the time between readings. Cancellation or a failed check pauses the timer for this window. Select an interval to resume.

| Reading | What it means |
| --- | --- |
| System | Debian or Ubuntu release, CPU architecture, running kernel and uptime. The check time uses your PC clock. |
| Resources | CPU activity over one second excludes idle and I/O wait. RAM shows total minus available memory. Swap shows used and total space or no swap. Disk usage is used space divided by used plus available space. Separate filesystems for the panel project and Docker appear when detected. |
| Services | SSH confirms this login. UFW reports its current status. On a VPS with an existing firewall policy, the app lists the `setup-vps-ingress` service separately. Fail2ban and Docker report systemd unit state. These checks cannot prove external reachability or protection against a particular attack. |
| Applications | Only verified applications are probed. Docker reports its server version. 3x-ui and Xray show processes. PostgreSQL uses the existing container health check. Image tags identify the selected images. Exact binary versions, including Xray, can be unavailable. Speedtest shows the executable and package version without running the CLI. |
| Panel | The binding comes from Docker. Loopback means the expected port is published on 127.0.0.1. The tunnel indicator covers only the panel SSH process owned by this app on this PC. Neither check tests panel login or external connectivity. |
| Operations | Reboot checks the OS marker and the setup boot record. Access, installation and management check saved statuses and pending journals. A missing marker alone cannot rule out a required reboot or an interrupted operation. |

The probe runs in memory. It never uses **Connect** or the management inventory, updates tools, repairs pending work or starts services. Each external probe has two seconds, the remote collector has 30 seconds and the SSH process has 40 seconds. Local key unlocking takes place separately. A slow or unsupported check can leave other results available. **Unknown** and **Unavailable** do not confirm a healthy component. A failed or cancelled refresh marks earlier data as stale. Close the window to discard it.

<a name="server-tools"></a>

## Update the server tools

When you connect to a VPS with 3x-ui, the desktop compares the SetupVPS tools with its bundled copy. It automatically installs that copy if the files differ. Matching files stay in place. The update leaves Docker, 3x-ui, Xray, PostgreSQL, OS packages and the panel configuration alone. The containers keep running. SSH-only profiles skip this step.

For operations that differ across panel releases, the tools read the installed 3x-ui version and compare the numbers. Each operation uses the most recent behavior introduced at or before that version. For example, 3.3.1 uses the Xray settings route introduced in 3.3.0. Versions below the first known release use its behavior. Versions above the last change use the latest behavior, as does a missing or unreadable version.

An unlisted version never blocks a command. The tools still check actual replies and record identities before making changes. SetupVPS tries Compose commands in order using read-only checks. It never repeats a write just to try a different API or command.

SetupVPS verifies the management socket if present and restores it if missing. It rechecks the files under the installation lock and tests the new tools on the VPS before switching. If another update intervenes, reconnect to check again. If the VPS has extra tool modules, SetupVPS preserves them and asks you to update the desktop.

Keep all administrator PCs on the same current SetupVPS release. Each PC supplies its own copy. File hashes show differences only, so an older desktop can replace newer tools.

For manual maintenance, open PowerShell on the same PC in the folder for the desired SetupVPS version. Supply the alias of a completed installation.

```powershell
.\setup.cmd --update-tools --alias my-vps
```

Updates follow the installed applications. On an SSH-only VPS the command requires no panel API. For 3x-ui, the wizard checks the SSH host key and installation ID, updates `vps-port`, `vps-trojan`, `vps-client`, `vps-delete`, `vps-desktop` and their shared modules, and enables the local desktop management socket. It verifies file checksums and shows the first 12 characters of each SHA-256 hash before and after the update. The panel and its inbounds keep running. Repeat the command if it was interrupted.

In an SSH shell, you can choose the language for an individual server command, for example `SETUPVPS_LANGUAGE=en vps-port list`.

For older installations, the wizard first checks the saved public IP, `qrencode` and the SetupVPS firewall files. If components are missing, it lists them before replacing any installed utilities.

<a name="connections"></a>

## Add an inbound and manage its port

These operations require 3x-ui on the selected VPS.

### Create a Trojan inbound with one command

Connect to the VPS over SSH, run `su -`, and enter the `root` password from your login details. To create `trojan-connection` with automatic port selection, run the command without a port number.

```sh
vps-trojan create
```

The command first tries the port shown for the first VPN connection in your login details. If a local 3x-ui inbound already uses it, including a disabled inbound, it chooses a random available TCP port from 10001–31999. The desktop **Create Trojan** button does the same when the port is set to automatic. The link and QR code contain the actual port. For a specific port, enter it in the desktop dialog or run `vps-trojan create 24443`.

If `trojan-connection` is taken, the command uses the first available name in the sequence `trojan-connection2`, `trojan-connection3`, and so on. The name appears in the link and QR code. Generated client names follow the same rule. Inbound and client names are checked separately and case-insensitively.

Enter the 3x-ui password from your login details. The new client has no expiry date, traffic quota or IP count limit. Its record includes a UUID, Trojan password, subscription ID and Hysteria Auth. Trojan uses its own password. Sniffing is enabled. The metadata-only and route-only switches are off.

At the routing prompt, enter `0` to keep the panel's current rules or `1` for `ru-route`. **Enter** accepts the displayed default, `1` in Russian and `0` in English. For scripts, pass `--routes none` or `--routes ru-route` to `vps-trojan create`. Selecting `none` also keeps routing applied by earlier installations.

If the port is unpublished, the command adds a Docker port mapping and allows the port through the VPS firewall. Allow the same TCP port in the provider's firewall if applicable. Route changes restart Xray. A new Docker port mapping briefly interrupts active connections.

Scan the QR code in your client app or import the `trojan://…` link. It contains the public IP entered in the wizard. For a VPS behind NAT, you can specify the external address using `--public-ip` when creating the inbound. Treat the link and QR code as credentials.

To show the link and QR code again, run the following as `root` on the VPS, replacing `24443` with the inbound's port.

```sh
vps-trojan show 24443
```

If creation was interrupted, retry with the same port and routing choice. For example, if you chose **None**, run `vps-trojan create 24443 --routes none`. This lets the tool finish the inbound it already created using the same client. While assigning the name, the panel may temporarily show a disabled record marked `[setup-vps]`.

An ordinary creation failure preserves existing clients' routes. The firewall opens the new port after confirming Xray is listening inside the recreated container. If an administrator edited the same route during rollback, the command reports the conflict.

This inbound uses **TCP** and **Security → None** in 3x-ui. Trojan adds no transport encryption on the way to the VPS. The generated link was tested with sing-box 1.14.4. Xray-core 26.11.9 rejects this public-IP profile when reading its configuration. [Xray-core configuration check](https://github.com/XTLS/Xray-core/blob/v26.11.9/infra/conf/xray.go#L263-L267)

### Add a client to an existing inbound

In the SSH window run `su -`, then `vps-client add`. Enter the 3x-ui password from your login details. The command lists enabled inbounds, including ones created manually in the panel.

1. Choose an inbound by number. To attach a client to multiple inbounds, enter comma-separated numbers such as `1,2`. A single available option is selected automatically.
2. Enter a client name such as `phone`, or press **Enter** for `client`. If the name is taken, the command prints the first available numbered name, such as `phone2`, before creation.
3. Copy the link for the required protocol or scan its QR code. The client shares one set of credentials across the selected inbounds, with separate links for each. New clients have no expiry, traffic quota or IP count limit.

| Action | Command on the VPS |
| --- | --- |
| Create a client and select inbounds from a list | `vps-client add` |
| Create `phone` on a known port | `vps-client add 24443 phone` |
| Attach the same client to another inbound | `vps-client attach phone` |
| Display the client's links and QR codes again | `vps-client show phone` |

If you have forgotten the name, run `vps-client show` and select from the list. If attachment was interrupted, check `vps-client show phone`, then use `vps-client attach phone` for the remaining inbounds. Substitute the actual name printed at creation. Existing links remain valid.

During attachment, PostgreSQL protects the selected record against deletion or renaming. The command releases the protection after the panel responds. If the response was lost and the name needs changing, run `vps-client show` after the next panel container restart.

The command uses each inbound's protocol and port. For MASQUE and the XDRIVE transport, the panel supplies a profile through a JSON subscription. Shadowsocks 2022 AES-128 and AES-256 need separate clients because their password lengths differ.

### Configure an inbound manually

**For your first TCP inbound**, open **Inbounds** in 3x-ui and create an inbound. In the server ports section of your login details, find the first VPN connection and enter the number before `/tcp`. Choose the protocol and save. To issue another link on the same inbound, add a client to it. The port stays the same.

**To use a different port**, first open it on the VPS and then enter it in 3x-ui. Adding or removing a port recreates the container, briefly interrupting the panel and active VPN connections.

1. In your SSH window, run `su -` and enter the **new root password from your login details**. Commands in this shell now run on the VPS as `root`.
2. List the published VPN ports and add the one you need. This example uses `24443/tcp`. For UDP, use `24443/udp`. TCP and UDP on the same number are separate mappings.

   ```sh
   vps-port list
   vps-port add 24443/tcp
   ```

3. In the browser, create the inbound on that port and select the matching transport. If the provider has a firewall, allow the same port and protocol there.

### Remove an inbound and close a port

1. In the desktop app, select the row under **Inbounds**, click the trash icon and confirm the inbound name and port. In an SSH root shell, run `vps-delete inbound` to choose from the list, or `vps-delete inbound 7` if you know the panel ID. Confirm the selected inbound. Xray stops accepting connections through it.
2. For a local inbound, SetupVPS closes its managed port in the VPS firewall and removes the Docker mapping. This may briefly interrupt other VPN connections. TCP and UDP are checked separately. A port used by another local inbound (including a disabled one) stays published for that transport. Removing an inbound on a remote panel node leaves the main VPS ports in place. The **Ports** tab shows the result. If closure was interrupted, refresh the VPS or run `vps-port list` to finish. If the transport is unrecognized, SetupVPS keeps the mapping and tells you which port to check.
3. Client accounts remain under **Clients**. To revoke one across every inbound, select that client and click the trash icon, or run `vps-delete client` in the SSH root shell. You can also supply the name, for example `vps-delete client phone`. Confirm the name to finish. Recreating Trojan on the released port generates a new link and QR code.

If the panel connection drops during deletion, SetupVPS checks which records and assignments remain. When it confirms removal but the panel's reply was lost, it tells you if the name or tag is reserved until the next panel container restart.

Type `exit` to return from the root shell to the regular user. A second `exit` closes SSH and the tunnel.

<a name="machine-setup"></a>

## What the wizard configures

### Server access and OS updates

1. Before changing SSH, the wizard downloads the APT packages needed for the upgrade and installation. When 3x-ui is selected, it also verifies the pinned 3x-ui commit and checks the Xray download. For a new Speedtest installation it downloads the Ookla package and verifies its SHA-256. A minimal image without trusted CA certificates defers the download until the base packages are installed. On Debian 11, if `bullseye-security` packages are unavailable, it verifies the signed packages can be downloaded from the official Debian archive before switching the affected source. It installs system Python and enables Ubuntu's `universe` component when needed.
2. The wizard creates a separate Ed25519 key pair on the PC for each VPS. On the server it sets up `root` and the chosen unprivileged user with separate 36-character passwords. It installs the public key for the chosen user. Once access is verified, it disables shell access for the cloud image's default account.
3. It saves SSH settings and the managed nftables table. Where SetupVPS manages UFW, it saves that configuration and allows the new SSH port. It verifies login from the PC on the new port, disables password and root SSH login, then checks key-based login. It accounts for the unit that will bind the port at the next boot, including an enabled but currently inactive `ssh.socket`. It checks the port again after package upgrades and before rebooting.
4. On a fresh host SetupVPS enables UFW with default deny for incoming and routed traffic. On a shared host it preserves the operator’s policy. It loads its own nftables table before Docker. The PC must prove a new SSH login through the firewall before cancelling rollback. SetupVPS guards against a package-triggered reload of `nftables.service`.
5. It updates APT indexes and packages within the installed OS release. While a background update holds the APT lock, the terminal shows a separate waiting line with elapsed time. After the update it automatically reboots the new VPS, waits up to eight minutes for SSH and checks the new boot ID. If selected, Speedtest is installed and its version checked after the required packages.

### Panel, database and ports

Base setup opens only the managed SSH port. Selecting 3x-ui adds the following components and checks.

- The wizard checks the local Docker Engine, Buildx and Compose. A working engine can be reused even if its version is unknown. It tries `docker compose` first, then standalone `docker-compose`. It checks whether each command can read the project and query the running engine. Packages come from the distribution or Docker's signed repository for the same OS release. The chosen command is recorded in the log. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)
- The Ubuntu 20.04 `focal` archive includes Docker CE **28.1.1**. [Docker Focal archive](https://download.docker.com/linux/ubuntu/dists/focal/pool/stable/amd64/) · [Supported Ubuntu versions](https://docs.docker.com/engine/install/ubuntu/)
- If a Docker layer download stalls for three minutes or the build fails with a network error, the wizard waits one minute and retries. The second attempt allows ten minutes for a stalled layer. Queued layers may wait longer while others download. Compilation and export allow 15 minutes since the last BuildKit message.
- If the PostgreSQL image is missing, Compose first tries the configured source for up to ten minutes. After a network failure the wizard waits 60 seconds and allows one hour for a second download. For an official PostgreSQL tag it resolves the manifest digest from Docker Hub and checks that `dockerhub.timeweb.cloud` serves it. Docker pulls by that digest and assigns the Compose tag after verifying the download. If the manifest is unavailable or the image uses a custom repository, the retry uses the configured source. The wizard then starts the container once.
- It builds 3x-ui **3.12.0** with Xray **26.11.9** from a pinned commit. If setup stopped after cloning 3.11.0, resuming updates the clean checkout and the panel image tag in the installer-generated Compose file. Repeat builds use npm's package cache. For temporary swap it creates `/swapfile` or, if that path is occupied, `/swapfile.setup-vps`. On Btrfs it disables copy-on-write. Before building, it confirms the kernel activated the required swap size. After a successful build it removes its file and `/etc/fstab` entry. An interrupted build reuses the same file on retry. [Pinned 3x-ui source](https://github.com/MHSanaei/3x-ui/tree/0ed4e0355cf1fe94a396d60cb637745a2ded28ec)
- Source builds for 3.11.0 and 3.12.0 use [one complete release of the routing data](https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/tag/202612180054). The wizard checks both downloads before switching SSH access. The build verifies SHA-256 for `geoip_RU.dat` and `geosite_RU.dat`. Updating the pinned data requires a new release ID and both digests in `provision_3xui.py`.
- It saves `Dockerfile.setup` and `compose.yaml` in `/root/3x-ui` and starts the `postgres` profile on a Docker bridge with `docker compose --profile postgres up -d` or the equivalent `docker-compose` command. It waits for PostgreSQL **16** and verifies the panel administrator in the database. The database lives in `/root/3x-ui/pgdata` and is reachable within the bridge network. When resuming an older installation, the wizard migrates containers to `svps3xui0` and checks the network of the running panel.
- Four ports have distinct roles. SSH and the first VPN port are accessible externally. The VPS publishes the panel port on `127.0.0.1`. A fourth port on the PC reaches the panel through SSH. Inside the container the panel listens on `0.0.0.0`, accepts the host name `127.0.0.1` and serves the chosen path. The session lifetime is 360 minutes and the page size is 25 records. Internal TCP port `2096` is reserved for subscriptions.
- The wizard verifies the actual Docker mappings, confirms the public address cannot reach the panel, and checks the panel's CSRF token at its saved URL through the tunnel. `vps-port` compares port mappings with firewall rules. It allows a new port after checking the container and closes a removed port before recreating the container. After interruption, `vps-port list` recovers the prior configuration. An interrupted removal closes the port first. Access can be restored after verifying the original PostgreSQL database and panel. A database restart is allowed. If the database container was recreated, newer journals can verify the cluster and database IDs. Older journals require the original container.

### Default outbounds and routing

A new installation keeps the default 3x-ui routes. Selecting `ru-route` when creating a Trojan inbound checks the built-in `direct` and `blocked` outbounds and applies shared rules under **Routing → Basic connections**. The changes apply to all inbounds in the panel. Running `vps-trojan show` displays the link and QR code.

The preset blocks **Private IPs**, Russian IPs, **BitTorrent** and the domains listed below. Xray uses the first matching rule. The preset takes precedence where its entries conflict with an existing route. Equivalent blocks that already take effect are skipped, and other existing rules keep their relative order.

If the panel uses a custom `routing.script`, choose **None** to keep it. Xray sends routing decisions to that script. SetupVPS reports the conflict if you select `ru-route`. [Xray routing implementation](https://github.com/XTLS/Xray-core/blob/v26.11.9/app/router/router.go#L63-L66)

The domain list includes the panel presets **Russia**, **.ru**, **.su** and **.рф**, plus `geosite:category-ru` and the zones `.ру`, `.рус`, `.москва`, `.moscow`, `.tatar`, `.дети`, `.онлайн`, `.сайт`, `.орг` and `.yandex`. [3x-ui 3.12.0 presets](https://github.com/MHSanaei/3x-ui/blob/v3.12.0/frontend/src/pages/xray/basics/constants.ts)

The command preserves the panel's DNS settings and routing strategy. With the default `AsIs` strategy, Xray matches domain names against domain rules and literal IP addresses against GeoIP. A domain outside the lists can resolve to a Russian IP and still use `direct` because Xray does not resolve it for this check. [Xray routing](https://xtls.github.io/en/config/routing.html)

### Brute-force protection and logs

Fail2ban blocks an SSH source address for ten hours after three failures within ten minutes. With 3x-ui installed, the `setup-vps-auth` rule counts recognizable authentication failures on direct TCP connections where the client's source IP is visible. Five failures from one address in ten minutes block that address from all managed VPN ports for 30 minutes.

The rule recognizes unknown Trojan credentials without fallback, unknown VLESS UUIDs logged by Xray, and incorrect SOCKS5 usernames or passwords. It does not count REALITY failures before UUID validation, VMess or WireGuard. For traffic behind a proxy or CDN, configure protection where the source IP is visible. A ban on a shared public address affects everyone using that address.

Xray logs under `/root/3x-ui/logs` contain client IPs and may contain destination addresses. A timer checks every ten minutes. Rotation happens daily or when a file exceeds 8 MiB. Files can grow between checks. Each log keeps up to three compressed archives, with archives older than seven days removed during rotation. Docker retains up to three 10 MB files for the panel's console log.

### Files on the PC

On Linux the directories below start at `~/.ssh/`. Each `.state` is encrypted with a key held by Secret Service. Restoring a profile or rollback archive needs the saved keyring and SSH files from that account. Legacy Linux JSON profiles are encrypted on the next update.

| Location | Contents |
| --- | --- |
| `%USERPROFILE%\.ssh\config` | SSH aliases, key paths and any application port forwards. The wizard follows `Include` files. New desktop profiles use `StrictHostKeyChecking yes` and `ForwardAgent no`. Console-created aliases use `StrictHostKeyChecking no` and `ForwardAgent yes`. |
| `%USERPROFILE%\.ssh\vps-setup\instances\<installation ID>\` | The `ssh_<alias>` private key, its `.pub` public key and the `known_hosts` file. |
| `%USERPROFILE%\.ssh\vps-setup\<alias>.state` | Application selections, base and application verification state, and saved login details, encrypted with Windows DPAPI for the current account. |
| `%USERPROFILE%\.ssh\vps-setup\logs\` | One log per run with stages, timestamps and errors. The wizard masks generated passwords. |
| `%USERPROFILE%\.ssh\vps-setup\rollback\` | Local rollback archives containing the alias block managed by the wizard, the installation's keys, its host key file and saved state. |

<a name="key-rotation"></a>

### Replace a workstation SSH key

1. Save a profile backup. Keep your provider console available and unlock the desktop keyring. Start ssh-agent and close extra tunnels on this PC. Select the verified VPS and open **Login details → Rotate SSH key**. Root access via su is required. The server host key stays pinned.
2. Enter a new passphrase of at least 12 characters twice. Save it separately. **Remember on this PC** uses DPAPI or Secret Service. Click **Check access**, supply the old passphrase if requested and compare the SHA-256 fingerprints. Cancel here to leave the profile and server unchanged.
3. Confirm **Rotate SSH key**. The selected session closes. The old entry remains while the app adds the new public key, tests an independent OpenSSH login with the new file, saves the profile and tests the actual alias and panel tunnel. A failed check blocks revocation. A shared key or an ambiguous authorization stays in place. Review dependent workstations before removing it yourself.
4. After interruption keep both files and the encrypted .rotate checkpoint. Reopen this action with the same new passphrase. SetupVPS rechecks the active profile and authorization before continuing. For a changed host key or UUID, verify the server independently. Never remove the only working key. If the panel check fails, restore access to the saved endpoint before trying again.
5. Reconnect and **Create backup** again. The new private file has a unique name in the instance directory. Retired dedicated files are kept in vps-setup/retired. A previous .setupvps can still decrypt offline after revocation. **Verify connection** will report a rejected key. Use the new backup.

<a id="stack-upgrade"></a>
## Upgrade 3x-ui and Xray

1. Connect once to sync the SetupVPS management tools. You can check for updates with or without an active connection. The check uses a separate SSH channel and leaves the existing panel tunnel open. Before upgrading, save separate **.setupvps** and **.svbackup** backups. The server backup still requires a disconnected profile. Avoid changes in other panel sessions during maintenance.
2. Select **Login details → Upgrade 3x-ui and Xray → Check**. The supported transition is **3.11.0 / 26.10.21 → 3.12.0 / 26.11.9** on PostgreSQL 16. The check compares the live binaries, managed Compose template, installation, private bindings, database schema, settings, files and security services. The VPS needs 512 MiB available RAM, 1 GiB including free swap, at least 2 GiB free on the project, state and Docker volumes, and access to GitHub and GHCR. Server backup limits apply. Finish pending restores and resolve any conflicting changes first.
3. Choose **Confirm upgrade**. SetupVPS disconnects the selected profile if connected. It verifies the pinned upstream source and container digest and tests migration on a private copy while the panel is live. It then closes VPN publication, stops the panel and Xray and clones the final database. Allow several minutes offline. Only the clone is migrated. The previous database, project files and image stay available. Keep this PC online for a new SSH login, tunneled panel check and signed service challenge.
4. After verification, test your clients, create new backups and open **Check** again. Select **Restore previous release and data** to roll back, or **Delete rollback copy** to keep the upgrade. Confirm the consequence before submitting. Rollback briefly interrupts traffic. It preserves the administrator password and panel path verified in the profile and discards other panel changes since the upgrade. Start a new backup before a manual rollback. Deleting the rollback copy is permanent and leaves the current connection open.
5. If interrupted, check the operation again on the same VPS. Wait for any running operation to release its lock. An unconfirmed first start normally rolls back automatically. An active journal offers rollback on the next check. A committed upgrade offers the retained copy until accepted. If the new panel stops, repeat the check. When the previous copy passes verification, the only available action is rollback. If the database identity, previous image or files no longer match, stop and preserve both generations for inspection. Never manually remove the journal.

**Connection after maintenance.** SetupVPS closes an active connection before a confirmed upgrade or manual rollback. Once the operation ends, including an automatic rollback, it reconnects to the same installation, refreshes the lists and restores any open panel tunnel on its previous port. A disconnected profile stays disconnected. After upgrading, sign in to the panel again with the same account. If reconnecting fails, the dialog keeps the operation result visible. Check the profile and reconnect manually, or reopen the panel if only its tunnel failed.

This action leaves SSH keys, OS packages and SetupVPS versions alone. Ordinary connection still updates management tools automatically and uses the existing version fallback. A current installation needs no migration. Custom or unknown schemas require separate review. Keep both backups and the server rollback copy private.

[English dialog](maintenance/upgrade-en.png)
