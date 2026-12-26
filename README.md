# Nomad Config Security Auditor

Offline HashiCorp Nomad config auditor: ACLs, TLS verification, gossip encryption, bind/advertise addresses, HTTP/RPC/Serf exposure, privileged Docker/raw_exec drivers, Vault integration, telemetry and bootstrap.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "acl_enabled = false" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (39)

- [critical] Nomad ACLs are disabled (acl)
- [medium] ACL token TTL over 24 hours (acl)
- [medium] ACL replication between regions is off (acl)
- [critical] TLS for the HTTP API is off (tls)
- [critical] TLS for RPC is off (tls)
- [high] verify_server_hostname is false (tls)
- [high] verify_https_client is false (tls)
- [high] No TLS CA file configured (tls)
- [high] No TLS certificate file configured (tls)
- [high] No TLS private key file configured (tls)
- [high] Old TLS minimum version allowed (tls)
- [critical] Gossip encryption key is missing (gossip)
- [high] Nomad bind_addr is 0.0.0.0 (all interfaces) (network)
- [medium] Advertise address is 0.0.0.0 (network)
- [critical] Nomad HTTP API (4646) is publicly exposed (network)
- [critical] Nomad RPC port (4647) is publicly exposed (network)
- [high] Nomad Serf gossip port (4648) is publicly exposed (network)
- [critical] Docker driver allows privileged containers (drivers)
- [critical] raw_exec driver is enabled (no isolation) (drivers)
- [high] Docker driver allows arbitrary host volumes (drivers)
- [high] Docker driver allows all Linux capabilities (drivers)
- [high] Plugin directory is world-writable (777) (drivers)
- [high] Nomad client agent runs as root unnecessarily (drivers)
- [medium] Vault integration is off (secrets handled elsewhere) (secrets)
- [high] Vault TLS verification is skipped (secrets)
- [critical] A Vault token is stored in the Nomad config file (secrets)
- [high] Secrets are stored in plain config files (secrets)
- [high] bootstrap_expect under 3 (no quorum safety) (operations)
- [medium] Server and client run on the same node in production (operations)
- [high] Data directory is world-writable (777) (operations)
- [high] Config directory is world-writable (777) (operations)
- [low] Log level is debug/trace (operations)
- [low] JSON logging is off (operations)
- [medium] Prometheus telemetry is off (operations)
- [low] Node metrics publishing is off (operations)
- [medium] Nomad UI is enabled without restriction (operations)
- [high] Audit logging is off (operations)
- [medium] HTTP max connections per client over 100 (DoS risk) (network)
- [low] Nomad version is over 180 days old (operations)

## License

MIT — see [LICENSE](LICENSE).
