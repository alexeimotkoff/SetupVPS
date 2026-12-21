---
name: setup-vps
description: Guide a Windows operator through setting up a fresh Ubuntu or Debian VPS with SetupVPS, resuming an interrupted installation, and opening the installed 3x-ui panel. Use for requests to run this repository's wizard or to recover an existing SetupVPS profile.
---

# Set up a VPS with SetupVPS

Use the Windows wizard from this repository. Work in the operator's language. The [English](../../../README.md) and [Russian](../../../README.ru.md) quick starts show the desktop and console interfaces.

## Prepare the command

- Establish whether this is a fresh VPS or an interrupted SetupVPS profile. For a resume, use the same Windows account, PC, IP, alias and original bootstrap options. The wizard reuses its own key and saved state. After SSH cutover the original login may no longer work. Direct root login and SSH password authentication are disabled, and the new user signs in with the saved key.
- For a new VPS, collect its IP, initial SSH port, provider username, authentication method, an unused local alias and a new username for both Linux and 3x-ui. Initial defaults are `root` and `22`. Other provider accounts need passwordless `sudo`. The new username must differ from the provider account and from `root`. Ask for the **path** to a provider key if one was issued.
- Leave the VPN port and panel path automatic unless the operator specifies them. Speedtest is optional and off on a new VPS. A description can be up to 20 characters. Check flags against the local `.\setup.cmd --lang en --help` if needed.
- Use the operator's Windows PC so the profile, SSH alias and private key are created where they will use them. For the console, check Windows OpenSSH Client and Python 3.9+. For the standalone desktop executable only OpenSSH Client is required in addition to the app.

## Run the wizard

In PowerShell, start in the folder containing `setup.cmd`. Substitute the operator's values in this example and choose `--lang ru` or `--lang en` as appropriate.

```powershell
.\setup.cmd 203.0.113.10 --alias my-vps --bootstrap-user root --initial-port 22 --username vpsuser --lang en
```

For provider-key authentication, add `--bootstrap-key "C:\Keys\provider.key"`. With password authentication, OpenSSH prompts locally. For password-based setup, `.\setup.cmd` without arguments asks for the installation settings interactively. For a provider-issued key, supply its path with `--bootstrap-key` when starting the wizard.

Before starting an installation, identify the target IP and alias to the operator and make sure their request covers provisioning it. Setup creates accounts, changes SSH and firewall rules, upgrades packages and reboots the VPS. Use an operator-visible private terminal for secrets and the final credential block. If the available terminal captures output in chat, give the operator the exact command to run in their own PowerShell. Passwords, key contents, passphrases, client links and QR codes belong in the operator's local session.

The wizard saves the SSH host key on first contact and stops if the saved key changes. The new SSH key passphrase is optional. Initial setup and its retries handle package locks, download retries, reboot, reconnection and verification automatically. Let the wizard finish without asking the operator to monitor it or approve individual steps. If the provider filters inbound traffic, allow the ports labelled `SSH` and `Xray TCP` in the wizard's port summary at the provider.

## Verify or resume

- **Success.** Use the wizard's verified completion status. Have the operator run the printed `ssh <alias>` command locally, leave the connection open and open the full `http://127.0.0.1:…` panel URL on the same PC. Credentials can be viewed privately in **Login details** or with `.\setup.cmd --credentials-by-alias my-vps` using the actual alias. If requested, guide them through **Inbounds → Create Trojan** or other [connection management](../../../docs/reference.md#connections).
- **Interrupted installation.** Find the latest installation log for that alias in `%USERPROFILE%\.ssh\vps-setup\logs\`, using **Installation log** in the app or the path printed by the wizard. Current install logs end in `.install.log`. Read the failed stage and error before choosing a remedy. An optional Speedtest warning alone permits a successful installation. If the connection dropped before the new login through UFW was confirmed, allow the four-minute rollback timer to restore access. Keep the profile and resume with the original command or **Resume installation**. The SSH alias may only appear near the end of setup. If the same error recurs, diagnose the stage before another attempt. [Recovery reference](../../../docs/reference.md#recovery)
- **Identity mismatch or fresh OS.** If the host key or installation ID disagrees, stop and establish with the operator whether the machine was replaced. Local rollback archives the alias, keys and state. Use it only when the operator wants that profile retired or is deliberately starting over. The provider controls OS reinstalls and VPS deletion.
