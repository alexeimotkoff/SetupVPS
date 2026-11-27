# SetupVPS

English · [Русский](README.ru.md)

SetupVPS sets up a fresh virtual private server (VPS) and installs the 3x-ui panel. The wizard runs on your Windows PC and performs the installation on the server over SSH.

## Windows desktop app

Run **SetupVPS.exe**. The executable includes Python, Qt and the wizard. It uses the Windows OpenSSH client to connect. To run the desktop app from a source archive, double-click **desktop.cmd**. This requires Python 3.10 or later. On first launch the script creates a local `.venv` directory and downloads the app's dependencies. Use `setup.cmd` for the console wizard.

1. Click **Set up VPS**. Enter the IP address, an unused local SSH alias and the login details from your provider. An optional **Description** of up to 20 characters, such as “Backup server”, appears above the alias in the server list and on the VPS card. For the first login, use the provider's password or key file. The initial defaults are `root` and port `22`.
2. Choose a username for the operating system and the panel. Leave the VPN port and panel path empty to let the wizard choose. Leave the new SSH key passphrase empty to create a key without one. With an encrypted key, Windows may ask for permission to enable `ssh-agent`. You can also select **Install Ookla Speedtest on the VPS**. Hover over the checkbox for remembering passwords and passphrases to see which values the wizard can reuse when you resume.
3. The app records the server's host key on first connection and stops if that key changes. The installation log follows new output. Scroll up to read earlier messages and return to the bottom to follow new lines again. If the installation is interrupted, select the same profile to resume.
4. Select a configured VPS and click **Connect**. The app checks the server tools, updates them if needed and loads the inbounds, clients and ports. It refreshes the lists after changes and after a command fails. If the next read also fails, the last lists stay on screen and the **↻** button beside the server name is highlighted. Click it to retry. The adjacent disconnect button closes the app's SSH connection and panel tunnel. The separate **SSH console** window can be closed independently.
5. On the connected card you can create a Trojan inbound, add a client, attach it to multiple compatible inbounds, retrieve links and QR codes, and open or close TCP and UDP ports. A spinner appears during requests, including connection and refresh. The card blocks repeated commands until the request finishes. Use the header button to cancel connection or disconnect during a refresh. Changing a Docker port mapping briefly interrupts existing connections.

**Login details** is available offline. Click the eye to reveal or hide a password, or the copy icon next to a field to copy its value. The copy button at the top copies the full wizard output, including passwords and commands. For the example profile `my-vps`, you can also run `.\setup.cmd --credentials-by-alias my-vps`. Manual password changes on the server do not update the saved local values. The app stores the initial provider password and key passphrases with Windows DPAPI only if you choose to remember them.

If Windows notifications are enabled for SetupVPS, the app shows a notification with its icon and the VPS name on success or failure. Click the notification to return to the running app. **Installation log** opens the most recent installation or resume log for the selected VPS.

Use the theme button next to **SetupVPS** to choose the system, light or dark theme. By default the app follows changes to the Windows theme. Click the globe button to the right of the theme button to choose **English**, **Русский** or **Windows display language**. A Russian Windows display language selects Russian by default. All other display languages select English. The desktop language preference is stored in `HKEY_CURRENT_USER\Software\SetupVPS\Desktop` under `language` for the current Windows user.

Right-click a configured VPS for **Connect** and **Delete VPS…**. You can also use the trash icon on the card. After confirmation, SetupVPS releases the SSH alias and moves the local installation data into `%USERPROFILE%\.ssh\vps-setup\rollback\`. The VPS continues running. Delete it separately in your provider's control panel when you are ready.

Client and port commands travel through an SSH tunnel to a local socket on the VPS. The service verifies the signature on each request. The wizard uses the `root` password when installing or updating the server tools.

To build the executable from source, run these commands in PowerShell from the project directory.

~~~powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements-desktop.txt "PyInstaller>=6.16,<7"
.\.venv\Scripts\python -m PyInstaller --noconfirm SetupVPS.spec
~~~

The output is `dist\SetupVPS.exe`. The build uses the Windows .NET Framework 4.x compiler for the OpenSSH helper.

## Download and extract SetupVPS

1. Open the GitHub releases page and choose **Latest**. If the list is empty, the first release has yet to be published. [SetupVPS releases](https://github.com/alexeimotkoff/SetupVPS/releases)
2. Expand **Assets**. If the release includes **SetupVPS.exe**, download that file for the desktop app. For the console wizard or the source code, download **Source code (zip)**. It includes the files the wizard sends to the VPS.
3. In Windows File Explorer, open **Downloads**, right-click the ZIP and choose **Extract All**.
4. Open the extracted folder. If it contains another folder, open that one too. Keep all the files together. Double-click the `setup.cmd` beside `setup_vps.py` to start the console wizard.

## What you get

- **Key-based SSH access.** The PC gets a short server name such as `my-vps`. Run `ssh my-vps` to connect with the generated key. The server disables SSH password login and direct SSH login as `root`.
- **3x-ui with PostgreSQL.** The wizard provides the username, password and browser URL. The panel is accessible on your PC while the SSH tunnel is open.
- **A port for your first VPN inbound.** The first TCP port is already open. Create a Trojan inbound with a server command or set up an inbound in the panel.
- **Optional Ookla Speedtest.** Run `speedtest` on the VPS to measure its connection speed. New profiles skip installation by default. A download, installation or version-check failure produces a warning after **LOGIN DETAILS** in the console and on the desktop VPS card. The wizard continues and records the reason in the installation log.

## Requirements

| Where | What you need |
| --- | --- |
| Windows PC | For the console wizard from source, install Python 3.9 or later. Select **Add python.exe to PATH** if offered. For the desktop app from source use Python 3.10 or later. The standalone exe includes Python. [Python for Windows](https://www.python.org/downloads/windows/) |
| SSH client | Windows OpenSSH Client. If Windows cannot find `ssh`, open **Optional features** from Start and add **OpenSSH Client**. [OpenSSH on Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse) |
| VPS | A fresh Ubuntu 20.04 LTS or later, or Debian 11 or later, on `amd64` or `arm64`, with systemd, system Python 3.8+ and Docker Engine 28+ available for the release. The wizard installs the required packages. Debian 10 with its stock repositories is unsupported. |
| Memory and storage | With less than 4 GiB of available VPS memory, the wizard requires at least 2 GiB of active swap and can create and verify a swap file before changing SSH. Allow 1 GiB for sources and 6 GiB for Docker image storage. If these share a filesystem, allow 7 GiB, or 9 GiB if the swap file will also go there. The wizard checks `/boot` for kernel and initramfs space before SSH cutover and again before upgrading packages. |
| Outbound network | The VPS and the Docker build need to reach package repositories, GitHub, image registries and dependency registries. An IPv6-only VPS needs NAT64 or a configured proxy to reach IPv4-only services. |
| Provider access | Have the VPS IP, initial SSH port, username and initial password or private key ready. Check the provider's welcome email or control panel. The provider account needs `root` access or passwordless `sudo`. |

Full installation, reboot, panel access through the SSH tunnel and a Trojan connection have been tested on Ubuntu 20.04.6 and Debian 11.11 (`amd64`). Unit tests have also passed on Ubuntu 22.04, 24.04, 26.04, 26.10 and Debian 12 and 13.

## Set up a new VPS

### Start the wizard

If the provider supplied a password, double-click `setup.cmd`. For a key file, follow the instructions for [using a provider key](#provider-key).

The console first asks which language to use. Press **Enter** to accept the default for the Windows display language, or enter `ru` or `en`. Run `.\setup.cmd --lang en` to open the English wizard directly. The desktop app's saved preference and the console language are independent.

Enter one answer at a time and press **Enter**. A port is the number on which a service accepts connections.

| Prompt | What to enter |
| --- | --- |
| New VPS IP address | The address from the provider, for example `203.0.113.10`. |
| New SSH alias on this PC | Choose an unused short name such as `my-vps`. Use it to connect and display saved login details later. |
| VPS description | Up to 20 characters to display in the app. Press **Enter** to skip or keep the existing description. |
| Provider's current SSH port | Press **Enter** for `22`, or enter the number the provider supplied. The wizard chooses the new permanent SSH port. |
| Provider's SSH username | Press **Enter** for `root`, or enter the initial account name, such as `ubuntu`. |
| VPN TCP port | Press **Enter** for an available port, or enter a specific port for the first inbound. |
| 3x-ui panel path | Press **Enter** for a random path of 20 ASCII letters, or enter a custom path such as `team/desk`. It appears in the panel URL as `/team/desk/`. |
| New OS and 3x-ui username | Choose an unused name such as `vpsuser`. Start with a lowercase ASCII letter or `_`. Subsequent characters may include lowercase ASCII letters, digits, `_` and `-`, up to 32 characters in total. Choose a name distinct from `root` and the provider account. |
| Install Ookla Speedtest | Enter **yes** or **no**. **Enter** means **no** for a new VPS and keeps the previous choice when resuming. |

### Create the key and sign in for the first time

1. At `Enter passphrase`, decide whether to protect the new PC-side SSH key. Press **Enter** twice for an unencrypted key, or enter a passphrase twice. With a protected key the wizard may ask permission to start `ssh-agent` and prompt for the passphrase again. The agent keeps the unlocked key for subsequent connections.
2. On first connection, SSH may display the server's `SHA256:` fingerprint. Compare it with the one from the provider. If it matches, enter `yes`.
3. At the provider account's SSH password prompt, enter the VPS password. SSH hides passwords and passphrases while you type.
4. Leave the window open while the wizard updates the OS, reboots the VPS once, reconnects and builds the panel. If your provider has a separate firewall, allow the new SSH and VPN TCP ports shown by the wizard.

After setup, find **LOGIN DETAILS** in the console. The completion status, SSH command and panel URL appear there, followed by the shared OS and panel username and password, and a separate `root` password. Store the passwords in a password manager. The last command displays these details again by alias.

## If installation is interrupted

After a transient network failure, the wizard waits **60 seconds** and retries the download once. This covers APT indexes and packages, 3x-ui sources and dependencies, the PostgreSQL image and optional Speedtest. The log shows the wait. A second failure for a required download stops the wizard. A Speedtest failure produces a warning. Signature and checksum failures require immediate attention.

**To resume on the same VPS**, check the stage, error and log path at the end of the output. Resolve the cause, then run the wizard from the same PC and Windows account. Enter the previous IP, alias, initial SSH port and provider username. If you originally passed command-line options, repeat the command. The wizard reuses the saved key, ports and passwords.

If an older profile is missing the panel path, take it from the last working URL and append it to the command, for example `--panel-path /team/desk/`. The wizard checks the path against the 3x-ui configuration and verifies access.

If connectivity drops during SSH cutover or UFW activation, a four-minute timer on the VPS stops the unfinished change and restores previous access. A reboot triggers recovery at startup. After the PC confirms the new login through UFW, the wizard cancels the timer and proceeds.

Before cutover it saves the current UFW and nftables rules and the kernel settings UFW applies. Recovery commands have time limits. If UFW hangs or fails, the wizard still attempts to restore SSH and the firewall snapshot. The recovery service retries after failure.

Before using APT, the wizard checks whether the VPS uses `systemd-resolved` for DNS. It starts the service if stopped and enables it at boot if needed, including on resume. The log records this. Before package operations it waits for queued first-boot jobs such as `guestfs-firstboot` and `cloud-final`. If debconf is locked, it shows the filename and waits for the lock. The checks also cover installing Python itself.

Before changing SSH it checks Docker Engine, Compose and Buildx, including on images with a preinstalled Docker client. If APT would replace an existing `nftables`, `ufw`, `iptables` or `openssh-server` package to install missing dependencies, the wizard stops and names the package.

If local data has already been saved, open PowerShell in the SetupVPS folder and run `.\setup.cmd --credentials-by-alias my-vps` with your alias. An interrupted-installation status indicates that panel access has yet to be confirmed. Ports and the panel URL appear once saved.

If the console closes immediately, open the `setup.cmd` folder in File Explorer. Type `powershell` in the address bar and press **Enter**. Run `.\setup.cmd` there to keep the error on screen. Paste `%USERPROFILE%\.ssh\vps-setup\logs` into Explorer's address bar to open the logs.

**To start over with a fresh OS**, close the SSH connection first. In PowerShell in the wizard folder, run the following with your alias. This guide uses `my-vps` as an example.

```powershell
.\setup.cmd --rollback-local --alias my-vps
```

This releases the alias and archives the keys and saved installation data on the PC. Back up any required server data, reinstall the OS from the provider's control panel, then start `setup.cmd` again.

## Connect to the VPS and open the panel

1. On your PC, open the folder containing `setup.cmd` in File Explorer. Type `powershell` in the address bar and press **Enter**. Display the saved panel URL and password with your alias. These details are available even when the VPS is offline.

   ```powershell
   .\setup.cmd --credentials-by-alias my-vps
   ```

2. In the same window run the SSH command from the first step of the saved login details. To connect by IP, copy the complete command from the section for IP access with a panel tunnel. The line includes the key path, port and tunnel options.

   ```powershell
   ssh my-vps
   ```

3. **Leave the SSH window open.** On the same PC, paste the entire panel URL beginning with `http://127.0.0.1` into a browser. Include the port and path. Sign in with the shared SSH and 3x-ui username and the user and 3x-ui password.
4. When finished, type `exit` in the SSH window. Panel access requires an active tunnel. Reconnect with `ssh my-vps` and open the same URL next time. Configured VPN connections continue working when you close SSH.

For a tunnel without a shell, run `ssh -N my-vps` in PowerShell. The window stays blank while the tunnel is active. Press **Ctrl+C** to close it.

## Update the server tools

On the same PC, open PowerShell in the folder for the desired SetupVPS version. Supply the alias of a completed installation.

```powershell
.\setup.cmd --update-tools --alias my-vps
```

The wizard checks the SSH host key and installation ID, updates `vps-port`, `vps-trojan`, `vps-client`, `vps-desktop` and their shared modules, and enables the local desktop management socket. It verifies file checksums and shows the first 12 characters of each SHA-256 hash before and after the update. The panel and its inbounds keep running. Repeat the command if it was interrupted.

In an SSH shell, you can choose the language for an individual server command, for example `SETUPVPS_LANGUAGE=en vps-port list`.

For older installations, the wizard first checks the saved public IP, `qrencode` and the SetupVPS firewall files. If components are missing, it lists them before replacing any installed utilities.

## Add an inbound and manage its port

### Create a Trojan inbound with one command

Connect to the VPS over SSH, run `su -`, and enter the `root` password from your login details. To create `trojan-connection` with automatic port selection, run the command without a port number.

```sh
vps-trojan create
```

The command first tries the port shown for the first VPN connection in your login details. If a local 3x-ui inbound already uses it, including a disabled inbound, it chooses a random available TCP port from 10001–31999. The desktop **Create Trojan** button does the same when the port is set to automatic. The link and QR code contain the actual port. For a specific port, enter it in the desktop dialog or run `vps-trojan create 24443`.

If `trojan-connection` is taken, the command uses the first available name in the sequence `trojan-connection2`, `trojan-connection3`, and so on. The name appears in the link and QR code. Generated client names follow the same rule. Inbound and client names are checked separately and case-insensitively.

Enter the 3x-ui password from your login details. The new client has no expiry date, traffic quota or IP count limit. Its record includes a UUID, Trojan password, subscription ID and Hysteria Auth. Trojan uses its own password. Sniffing is enabled. The metadata-only and route-only switches are off.

When creating an inbound, the command checks the shared 3x-ui blocking rules and adds missing Russian domain and IP entries. The rules affect all inbounds in the panel. If all entries are present, it uses the existing rules.

If the port is unpublished, the command adds a Docker port mapping and allows the port through the VPS firewall. Allow the same TCP port in the provider's firewall if applicable. Route changes restart Xray. A new Docker port mapping briefly interrupts active connections.

Scan the QR code in your client app or import the `trojan://…` link. It contains the public IP entered in the wizard. For a VPS behind NAT, you can specify the external address using `--public-ip` when creating the inbound. Treat the link and QR code as credentials.

To show the link and QR code again, run the following as `root` on the VPS, replacing `24443` with the inbound's port.

```sh
vps-trojan show 24443
```

If creation was interrupted, retry with the explicit port, for example `vps-trojan create 24443`. This lets the tool finish the inbound it already created using the same client. While assigning the name, the panel may temporarily show a disabled record marked `[setup-vps]`.

An ordinary creation failure preserves existing clients' routes. The firewall opens the new port after confirming Xray is listening inside the recreated container. If an administrator edited the same route during rollback, the command reports the conflict.

This inbound uses **TCP** and **Security → None** in 3x-ui. Trojan adds no transport encryption on the way to the VPS. The generated link was tested with sing-box 1.14.4. Xray-core 26.10.21 rejects this public-IP profile when reading its configuration. [Xray-core configuration check](https://github.com/XTLS/Xray-core/blob/v26.10.21/infra/conf/xray.go#L241-L247)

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

1. Open **Inbounds** in 3x-ui, note the port and client name, and delete the inbound. Xray stops accepting its clients.
2. If the port is no longer needed, run `vps-port remove 24443/tcp` as `root` in the SSH window, using your port and protocol. This closes the port in the VPS firewall and briefly recreates the container to remove the Docker mapping. Check with `vps-port list`.
3. The account remains under **Clients**. Delete it if no other inbound uses it. Recreating Trojan on the released port generates a new link and QR code.

Type `exit` to return from the root shell to the regular user. A second `exit` closes SSH and the tunnel.

## What the wizard configures

<details>
<summary>Installation stages, security settings and file locations</summary>

### Server access and OS updates

1. Before changing SSH, the wizard downloads the APT packages needed for the upgrade and installation, verifies the pinned 3x-ui commit and checks the Xray download. If Speedtest was selected, it downloads the Ookla package and verifies its SHA-256. On Debian 11, if `bullseye-security` packages are unavailable, it verifies the signed packages can be downloaded from the official Debian archive before switching the affected source. It installs system Python and enables Ubuntu's `universe` component when needed.
2. The wizard creates a separate Ed25519 key pair on the PC for each VPS. On the server it sets up `root` and the chosen unprivileged user with separate 36-character passwords. It installs the public key for the chosen user. Once access is verified, it disables shell access for the cloud image's default account.
3. It saves SSH, UFW and the managed nftables table, and allows the new SSH port in UFW even if UFW is currently inactive. It verifies login from the PC on the new port, disables password and root SSH login, then checks key-based login. It accounts for the unit that will bind the port at the next boot, including an enabled but currently inactive `ssh.socket`. It checks the port again after package upgrades and before rebooting.
4. UFW and nftables allow external traffic to SSH and published VPN ports on IPv4 and IPv6. The rules run before Docker forwards traffic and are loaded before Docker starts. They preserve required ICMP traffic and DHCP replies. The PC makes a fresh SSH connection after applying the rules and cancels rollback only after it succeeds. Before cutover the wizard reads the effective `MANAGE_BUILTINS` setting from `/etc/default/ufw` and `/etc/ufw/ufw.conf` and stops if it is `yes`. It prevents `nftables.service` from restarting or reloading the rules while it waits for background APT and completes its package operations.
5. It updates APT indexes and packages within the installed OS release. While a background update holds the APT lock, the terminal shows a separate waiting line with elapsed time. After upgrading packages it reboots the VPS, waits up to eight minutes for SSH and verifies that the boot ID changed. If selected, Speedtest is installed and its version checked after the required packages and Docker.

### Panel, database and ports

- The wizard selects Docker Engine **28.0.0+**, Buildx and a compatible Compose. It prefers `docker compose` and also supports standalone `docker-compose` version 2 or later. Packages come from the distribution or Docker's signed repository for the same OS release. The chosen command is recorded in the log. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)
- The last Docker CE package in the Ubuntu 20.04 `focal` repository is **28.1.1**. [Docker Focal archive](https://download.docker.com/linux/ubuntu/dists/focal/pool/stable/amd64/) · [Supported Ubuntu versions](https://docs.docker.com/engine/install/ubuntu/)
- If a Docker layer download stalls for three minutes or the build fails with a network error, the wizard waits one minute and retries. The second attempt allows ten minutes for a stalled layer. Queued layers may wait longer while others download. Compilation and export allow 15 minutes since the last BuildKit message.
- If the PostgreSQL image is missing, the first download has ten minutes and the retry has one hour. After the download, the wizard starts its container once.
- It builds 3x-ui **3.11.0** with Xray **26.10.21** from a pinned commit. Repeat builds use npm's package cache. For temporary swap it creates `/swapfile` or, if that path is occupied, `/swapfile.setup-vps`. On Btrfs it disables copy-on-write. Before building, it confirms the kernel activated the required swap size. After a successful build it removes its file and `/etc/fstab` entry. An interrupted build reuses the same file on retry. [Pinned 3x-ui source](https://github.com/MHSanaei/3x-ui/tree/c621ba9014a6aa21fd7c9ecf45655e44e24ebf13)
- It saves `Dockerfile.setup` and `compose.yaml` in `/root/3x-ui` and starts the `postgres` profile on a Docker bridge with `docker compose --profile postgres up -d` or the equivalent `docker-compose` command. It waits for PostgreSQL **16** and verifies the panel administrator in the database. The database lives in `/root/3x-ui/pgdata` and is reachable within the bridge network. When resuming an older installation, the wizard migrates containers to `svps3xui0` and checks the network of the running panel.
- Four ports have distinct roles. SSH and the first VPN port are accessible externally. The VPS publishes the panel port on `127.0.0.1`. A fourth port on the PC reaches the panel through SSH. Inside the container the panel listens on `0.0.0.0`, accepts the host name `127.0.0.1` and serves the chosen path. The session lifetime is 360 minutes and the page size is 25 records. Internal TCP port `2096` is reserved for subscriptions.
- The wizard verifies the actual Docker mappings, confirms the public address cannot reach the panel, and checks the panel's CSRF token at its saved URL through the tunnel. `vps-port` compares port mappings with firewall rules. It allows a new port after checking the container and closes a removed port before recreating the container. After interruption, `vps-port list` recovers the prior configuration. An interrupted removal closes the port first. Access can be restored after verifying the original PostgreSQL database and panel. A database restart is allowed. If the database container was recreated, newer journals can verify the cluster and database IDs. Older journals require the original container.

### Default outbounds and routing

A new installation keeps the default 3x-ui routes. Running `vps-trojan create` checks the built-in `direct` and `blocked` outbounds and updates routing rules under **Routing → Basic connections**. Running `vps-trojan show` displays the link and QR code.

The shared blocked-IP rule must include **Private IPs** and **Russia**, and the shared protocol rule must include **BitTorrent**. The command adds missing entries. It also adds domains to the shared `domain → blocked` rule, appending the rule if absent on a fresh panel. Existing rules retain their order and user exceptions keep their precedence. If a required default outbound or base IP or protocol rule was removed or disabled, the command tells you what to restore in the panel.

The domain list includes the panel presets **Russia**, **.ru**, **.su** and **.рф**, plus `geosite:category-ru` and the zones `.ру`, `.рус`, `.москва`, `.moscow`, `.tatar`, `.дети`, `.онлайн`, `.сайт`, `.орг` and `.yandex`. [3x-ui 3.11.0 presets](https://github.com/MHSanaei/3x-ui/blob/v3.11.0/frontend/src/pages/xray/basics/constants.ts)

The command preserves the panel's DNS settings and routing strategy. With the default `AsIs` strategy, Xray matches domain names against domain rules and literal IP addresses against GeoIP. A domain outside the lists can resolve to a Russian IP and still use `direct` because Xray does not resolve it for this check. [Xray routing](https://xtls.github.io/en/config/routing.html)

### Brute-force protection and logs

Fail2ban blocks an SSH source address for ten hours after three failures within ten minutes. The `setup-vps-auth` rule counts recognizable authentication failures on direct TCP connections where the client's source IP is visible. Five failures from one address in ten minutes block that address from all managed VPN ports for 30 minutes.

The rule recognizes unknown Trojan credentials without fallback, unknown VLESS UUIDs logged by Xray, and incorrect SOCKS5 usernames or passwords. It does not count REALITY failures before UUID validation, VMess or WireGuard. For traffic behind a proxy or CDN, configure protection where the source IP is visible. A ban on a shared public address affects everyone using that address.

Xray logs under `/root/3x-ui/logs` contain client IPs and may contain destination addresses. A timer checks every ten minutes. Rotation happens daily or when a file exceeds 8 MiB. Files can grow between checks. Each log keeps up to three compressed archives, with archives older than seven days removed during rotation. Docker retains up to three 10 MB files for the panel's console log.

### Files on the PC

| Location | Contents |
| --- | --- |
| `%USERPROFILE%\.ssh\config` | SSH aliases, key paths and panel port forwarding. The wizard follows `Include` files. New desktop profiles use `StrictHostKeyChecking yes` and `ForwardAgent no`. Console-created aliases use `StrictHostKeyChecking no` and `ForwardAgent yes`. |
| `%USERPROFILE%\.ssh\vps-setup\instances\<installation ID>\` | The `ssh_<alias>` private key, its `.pub` public key and the `known_hosts` file. |
| `%USERPROFILE%\.ssh\vps-setup\<alias>.state` | Installation state and saved login details, encrypted with Windows DPAPI for the current account. |
| `%USERPROFILE%\.ssh\vps-setup\logs\` | One log per run with stages, timestamps and errors. The wizard masks generated passwords. |
| `%USERPROFILE%\.ssh\vps-setup\rollback\` | Local rollback archives containing the alias block managed by the wizard, the installation's keys, its host key file and saved state. |

</details>

## Command-line options

Double-click `setup.cmd` to answer the wizard's questions. To use options, open PowerShell in the extracted folder.

| Option | Purpose |
| --- | --- |
| `--lang ru` / `--lang en` | Choose the output language and skip the language prompt. A noninteractive command defaults to the system language. |
| `host` | IP of the new VPS. Enter the address immediately after `.\setup.cmd`. |
| `--alias my-vps` | Short server name on this PC. Required when starting setup with arguments. |
| `--description "Backup server"` | Optional local profile description, up to 20 characters. Omitting it keeps an existing description. |
| `--username vpsuser` | New OS and panel username. On a new installation the wizard asks for it if omitted. |
| `--initial-port 22` | Provider's SSH port for the initial login. Defaults to `22`. |
| `--bootstrap-user root` | Provider's username for the initial login. Defaults to `root`. |
| `--bootstrap-key "C:\Keys\vps.key"` | Provider-issued private key for the initial login. |
| `--vpn-port 24443` | First public VPN TCP port. The wizard chooses an available port if omitted. |
| `--speedtest` / `--no-speedtest` | Install or skip Ookla Speedtest. Without a flag, the wizard uses the profile's previous choice. New profiles default to skipping it. |
| `--panel-path /team/desk/` | Panel path. Use ASCII letters, digits, `-`, `_`, `.` or `~` and a single `/` between segments. Spaces and whole segments `.` or `..` are invalid. Use `/` for the root path. The default is 20 random ASCII letters. |
| `--list-aliases` | Show known SSH aliases on the PC. |
| `--credentials-by-alias my-vps` | Show saved passwords and the panel URL offline. |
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
