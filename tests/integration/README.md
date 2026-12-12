# Disposable integration checks

## 3x-ui and PostgreSQL

From the repository root on a disposable Linux amd64 machine with Python 3.10+, Docker Engine and Compose v2, run the following command.

```sh
python3 -B -m tests.integration.panel
```

This separate check uses only the local Docker socket. It pulls PostgreSQL 16 Alpine and the upstream 3x-ui image for the version in the provisioner, checks its source revision and verifies both running versions. It tests the panel API and database contract independently of the SetupVPS image build, Fail2ban and Xray traffic.

Each run uses a random Compose project, temporary credentials, an internal database network and a fresh database in memory. Only the panel is published on a random loopback port. The test signs in, creates two synthetic inbounds, adds one client and uses the existing SQL pins to attach the client to the second inbound. It compares identity, assignments and credentials, checks unique keys and removes one test assignment to prove the mismatch is detected.

Missing Docker, a startup timeout or a contract failure returns a nonzero exit code. The runner removes its containers, volumes and networks on exit. Keep all raw logs and responses private. The hosted job runs only on same-repository pull requests or manual dispatch. The ordinary unittest suite stays independent of Docker.
