# Disposable integration checks

## 3x-ui and PostgreSQL

From the repository root on a disposable Linux amd64 machine with Python 3.10+, Docker Engine and Compose v2, run the following command.

```sh
python3 -B -m tests.integration.panel
```

This check uses only the local Docker socket. It runs the same tools against the current and previous 3x-ui images from the provisioner and 3x-ui 3.1.0, each with PostgreSQL 16 Alpine. It verifies source revisions and running versions. The older image exercises the earlier Xray settings route and the inbound list with enabled status. The test repeats inventory and template reads with the reported version hidden. It tests the panel API and database contract independently of the SetupVPS image build, Fail2ban and Xray traffic.

Each run uses a random Compose project, temporary credentials, an internal database network and a fresh database in memory. Only the panel is published on a random loopback port. The test signs in, reads panel settings, the Xray template and the empty inventory, creates two synthetic inbounds, adds one client and uses the existing SQL pins to attach the client to the second inbound. It checks the desktop inventory, credentials, running container identities and unique keys, then removes one test assignment to prove the mismatch is detected.

Missing Docker, a startup timeout or a contract failure returns a nonzero exit code. The runner removes its containers, volumes and networks on exit. Keep all raw logs and responses private. The hosted job runs only on same-repository pull requests or manual dispatch. The ordinary unittest suite stays independent of Docker.

## SSH and Speedtest provisioning

Use the **SSH provisioning** workflow on a trusted, disposable Ubuntu 24.04 x86-64 runner with KVM. It accepts owner events on same-repository pull requests and owner dispatches. Fork pull requests cannot run the VM job. For manual reproduction use a fresh runner, install the packages listed in `.github/workflows/vm-smoke.yml` and give the unprivileged runner user access to KVM. From the repository root run

```sh
/usr/bin/python3 -B -m tests.integration.vm debian
/usr/bin/python3 -B -m tests.integration.vm debian13 --scenario speedtest
/usr/bin/python3 -B -m tests.integration.vm ubuntu
```

Each run verifies a dated cloud image against its pinned checksum and boots a separate systemd VM. The guest uses QEMU user networking with outbound access for APT and two loopback-only ports for the provider and managed SSH listeners. The recovery terminal and QEMU monitor are Unix sockets in a private temporary directory. Never expose them or reuse these disks. The controller runs the regular installer with a private home, generated keys, SSH config and a fresh D-Bus keyring.

The default `ssh` scenario uses an empty application plan. The controller pins the guest key from the serial console and checks real logins. It closes the installer connection while UFW and nftables are active and rollback is still armed. It requires the journal to clear and the provider login to work before resuming the saved profile. Debian 12 exercises the console installer. Debian 13 and Ubuntu repeat the same desktop request used by **Retry installation**. All guests must pass a fresh login through the firewall and another through the generated alias after reboot. The controller compares the installation, credentials, boot and host identities and checks for unwanted applications or forwards.

Use `debian` (12), `debian13` or `ubuntu` (24.04) with `--scenario`. The `speedtest` scenario selects just the CLI. The `retry` scenario starts with SSH only, blocks the package source in the guest, checks the warning, restores access and repeats the addition. The `both` scenario installs both apps together. The `panel` scenario adds Speedtest to a running panel with a synthetic client. Use `add-both` or `add-panel` to add both to SSH or add the panel to Speedtest. Speedtest scenarios verify the Ookla version, dpkg state, listeners and profile, repeat the request and reboot. Panel checks compare the client, routing and container identities. No scenario accepts an Ookla license or runs a measurement.

Each scenario exports a guest backup and verifies that the source profile blocks a duplicate. A separate home with its own passwd entry, empty SSH config and private D-Bus keyring checks and restores it. A fresh process checks the restored alias and the desktop diagnostic. The controller compares SSH identity, the installation, firewall, tools, package and container state, panel users and synthetic client data before and after recovery. The SSH and panel scenarios also restore a pre-rotation backup after changing passwords. Only the stale panel login should be rejected. The original workstation must still work. Never upload VM backups or raw command output.

For `ssh` and `panel`, pass `--desktop-baseline /path/to/344601a` with a trusted checkout of that revision and use a Python environment with `requirements-desktop.txt`. After the clean-workstation drill, offscreen Qt drives the previous desktop to verify access, export and remove the guest. The current desktop restores it in the same home and keyring, checks access in a new process and exercises Connect, Server health, disconnect and reconnect. The panel case checks the refreshed tables and uses a headless API client at the URL supplied by Open 3x-ui to log in and read the test client through the real tunnel. The drill repeats with both current export actions.

TCP listeners must match exactly during additions and repeats of Speedtest. Across a reboot, the panel scenarios also check for the Ubuntu containerd streaming server. Its single loopback port can change within the kernel’s ephemeral range. Both the old and new endpoints must belong to containerd and bind only to `127.0.0.1`. Every other listener must match.

The `preinstalled` scenario starts a Docker engine and synthetic services before SSH cutover. The `docker` scenario installs Docker alone, exports a metadata-only backup, starts the services and exercises a configured-host update. Both use a persistent volume, a private bridge, fresh HTTP and TCP traffic, UDP echo, a persistent stream, a loopback-only service and separate allowed and denied clients. Only the disposable guest publishes the fixture ports. Run each with `--scenario` on all three supported guest images.

For these two scenarios create the private TAP interface `svps-test` on a disposable runner as shown in `vm-smoke.yml`. Remove the interface on exit. The separate guest NIC uses `198.18.52.2`. SSH, application traffic and probes bypass the QEMU host port proxy. The permitted source is `198.18.52.1`. Requests from `198.18.52.3` must return HTTP 403, as must requests from a separate container. The original interface provides outbound package access.

Probes run from the QEMU host every 750 ms for at least 30 seconds before setup and 60 seconds after it. The controller prints each failed observation and a summary by stage, including the longest interruption in seconds. A gap over one second or any unexpected failure invalidates the run. The OS update reboot and a second authorized reboot after panel installation have separate outage measurements. Each test checks the boot IDs recorded by the guest and rejects duplicate boots. Review the counts alongside the identity, restart, data and traffic checks. The drill also verifies a new publication after firewall sync, an injected failure during a port change, repeated installation, deferred and manual boots and real TCP and UDP traffic through the replacement VPN port.

The workflow bounds each job to 60 minutes and the controller to 50 minutes for panel scenarios or 20 minutes otherwise. Missing prerequisites or failed proofs fail the job. The supervisor stops its children and removes disks, logs, keys and profiles on exit. To exercise cancellation, run the Debian command with `--cancel` and a dedicated empty `TMPDIR`. Expect status 143 and an empty directory. Actions prints check results, SSH activation modes and allowlisted diagnostics. Never upload temporary files or raw guest output.

## Server data and setup wizard

Run `python -B -m tests.integration.vm debian --scenario wizard --desktop-baseline pre-fix` with the desktop dependencies and `qrencode` from the workflow. Use a checkout of `cc15acb0ea14522c8c4d2ae84b79b8024971ba08` in `pre-fix` for the export and `1e22beae85de2619c6be73fc80095e7a19997f3a` in `pre_docker` for the original installation. The v1 exporter requires the legacy firewall. The target uses the current installer and its own firewall. Repeat with `debian13` and `ubuntu`. The first guest exercises the Qt export, same-installation restore, undo, repeat, acceptance and reboot. The previous application then exports the encrypted archive. QEMU suspends this guest while a second workstation drives the Qt wizard against a clean disk using the provider key. The controller checks identities, panel data, assignments, routes, certificates, TCP/UDP echo through Xray, new client and second backup. Both guests use loopback SSH, so link generation uses a documentation IP. The independent `--scenario server` drill still installs the target first and interrupts the database switch to verify rollback.

The separate `installed-recovery` job uses `--scenario packaged`. Run only on an isolated Linux KVM runner with the test Debian package installed and the dependencies listed in the desktop workflow. The controller opens `/usr/bin/setupvps` in Xvfb on a fresh workstation and uses AT-SPI to drive the actual wizard. It forwards the chosen QEMU SSH port before approval and independently verifies the guest after the application finishes. No accessibility packages are needed by SetupVPS itself.

The ssh and panel guests finish with a separate ssh-agent running tests.integration.key_drill. It exports the original profile, rotates to a protected Ed25519 key and checks an old backup for an explicit rejection. A second clean home restores the new backup, unlocks the key, tests the alias and performs an independent file-only login. The controller reboots the guest and checks access again. Run this only through tests.integration.vm.

## Stack maintenance

The panel contract also rehearses migration of a live 3.11.0 dump, starts 3.12.0 on a clone, verifies credentials and listeners, restores the old database, repeats the transition and imports the result into the clean 3.12.0 layout. It uses the two published images and a private PostgreSQL bridge.

The maintenance guest checks both initial connection states. With a live management session and panel forward, it requires the same SSH session across checks and acceptance, a new one after upgrade or either rollback, a working panel on the original local port and fresh client data. Only the browser launch is stubbed for these tunnel checks. The disconnected path must remain disconnected through recovery and a successful upgrade.

With the wizard dependencies above, run `python3 -B -m tests.integration.vm debian --scenario maintenance` (also `debian13` and `ubuntu`). The isolated controller selects the previous provisioning recipe in a private copy, seeds the real panel, exports both backups and rotates the key. It kills the test helper after database switching, reboots, rolls back, declines a post-start acknowledgement, retries and verifies real TCP and UDP traffic. It checks a new client and export, reboots and exercises a new workstation and the normal fresh VPS wizard. Only the temporary encrypted archive and its disposable password cross to the second guest's workstation.

## Windows desktop regression

Use a disposable Windows account and the same SHA-256 checked EXE throughout a pass. Record the Windows edition and build, OpenSSH version, language, theme, display size and scaling. The Windows Server job runs the packaged self-test and then `tests/integration/windows_desktop.ps1`. The latter uses Windows PowerShell, the native Windows Qt plugin, a new empty home and a copy in a Unicode path. It invokes the restore dialogs and the first wizard step through UI Automation, checks validation and waits for both the window and launcher to exit. It makes no VPS connection. The native Windows 11 acceptance run is separate.

For the compact layout regression, run `python -B -m unittest tests.desktop.test_desktop_recovery`. On Windows 11 also test at 1366×768 with 150% and 200% scaling. Select a long profile description and check **Server health**. Try a mismatched password in **Change password on VPS** and an invalid public address with **ru-route** in **Create Trojan**. Verify that fields remain readable, the error scrolls into view and actions stay on screen. Check the QR and Close button with synthetic client data. Repeat in Russian and English, light and dark, at 100% and 125% and on 1920×1080 and 2560×1440 displays.

For the same-PC recovery regression use an isolated guest with a second, separately commented authorization for its original key. Rotate the key, check the retained-key result and export a new profile. Remove it locally, exit, reopen, restore, exit and reopen again. Check the previous pair and unrelated SSH settings byte-for-byte, verify the restored access, connect and export again. Repeat with a dedicated key. An unexpected file or mismatched archived public key must still block restoration. Keep all profiles, credentials and logs private.
