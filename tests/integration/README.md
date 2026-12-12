# Disposable integration checks

## 3x-ui and PostgreSQL

From the repository root on a disposable Linux amd64 machine with Python 3.10+, Docker Engine and Compose v2, run the following command.

```sh
python3 -B -m tests.integration.panel
```

This check uses only the local Docker socket. It runs the same tools against the current and previous 3x-ui images from the provisioner and 3x-ui 3.1.0, each with PostgreSQL 16 Alpine. It verifies source revisions and running versions. The older image exercises the earlier Xray settings route and the inbound list with enabled status. The test repeats inventory and template reads with the reported version hidden. It tests the panel API and database contract independently of the SetupVPS image build, Fail2ban and Xray traffic.

Each run uses a random Compose project, temporary credentials, an internal database network and a fresh database in memory. Only the panel is published on a random loopback port. The test signs in, reads panel settings, the Xray template and the empty inventory, creates two synthetic inbounds, adds one client and uses the existing SQL pins to attach the client to the second inbound. It checks the desktop inventory, credentials, running container identities and unique keys, then removes one test assignment to prove the mismatch is detected.

Missing Docker, a startup timeout or a contract failure returns a nonzero exit code. The runner removes its containers, volumes and networks on exit. Keep all raw logs and responses private. The hosted job runs only on same-repository pull requests or manual dispatch. The ordinary unittest suite stays independent of Docker.

## SSH-only provisioning

Use the **SSH provisioning** workflow on a trusted, disposable Ubuntu 24.04 x86-64 runner with KVM. It accepts owner events on same-repository pull requests and owner dispatches. Fork pull requests cannot run the VM job. For manual reproduction use a fresh runner, install the packages listed in `.github/workflows/vm-smoke.yml` and give the unprivileged runner user access to KVM. From the repository root run

```sh
/usr/bin/python3 -B -m tests.integration.vm debian
/usr/bin/python3 -B -m tests.integration.vm ubuntu
```

Each run verifies a dated cloud image against its pinned checksum and boots a separate systemd VM. The guest uses QEMU user networking with outbound access for APT and two loopback-only ports for the provider and managed SSH listeners. The recovery terminal and QEMU monitor are Unix sockets in a private temporary directory. Never expose them or reuse these disks. The controller runs the regular installer with an empty application plan, a private home, generated keys, SSH config and a fresh D-Bus keyring.

The controller pins the guest key from the serial console and checks real logins. On Debian it closes the installer connection while UFW and nftables are active and rollback is still armed. It requires the journal to clear and the provider login to work before resuming the saved profile. Both guests must pass a fresh login through the firewall and another through the generated alias after reboot. The controller compares the installation, credentials, boot and host identities and checks for unwanted applications or forwards.

The workflow bounds each job to 40 minutes and the controller to 20 minutes. Missing prerequisites or failed proofs fail the job. The supervisor stops its children and removes disks, logs, keys and profiles on exit. To exercise cancellation, run the Debian command with `--cancel` and a dedicated empty `TMPDIR`. Expect status 143 and an empty directory. Actions prints only check results and SSH activation modes. Never upload temporary files or raw guest output.
