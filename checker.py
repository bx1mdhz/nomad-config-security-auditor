"""Nomad Config Security Auditor — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [
    {'id': 'acl-disabled', 'title': 'Nomad ACLs are disabled', 'severity': 'critical', 'category': 'acl', 'kind': 'eq', 'key': 'acl_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable ACLs and issue least-privilege tokens per team/job.'},
    {'id': 'acl-token-ttl-long', 'title': 'ACL token TTL over 24 hours', 'severity': 'medium', 'category': 'acl', 'kind': 'gt', 'key': 'acl_token_ttl_hours', 'values': ['24'], 'good': '12', 'fix': 'Keep token TTLs short and rotate agent/management tokens.'},
    {'id': 'acl-replication-off', 'title': 'ACL replication between regions is off', 'severity': 'medium', 'category': 'acl', 'kind': 'eq', 'key': 'acl_replication_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable ACL replication so tokens/policies are consistent across regions.'},
    {'id': 'tls-http-off', 'title': 'TLS for the HTTP API is off', 'severity': 'critical', 'category': 'tls', 'kind': 'eq', 'key': 'tls_http_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set tls.http = true with a valid certificate.'},
    {'id': 'tls-rpc-off', 'title': 'TLS for RPC is off', 'severity': 'critical', 'category': 'tls', 'kind': 'eq', 'key': 'tls_rpc_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Set tls.rpc = true so agent RPC is encrypted and authenticated.'},
    {'id': 'verify-hostname-off', 'title': 'verify_server_hostname is false', 'severity': 'high', 'category': 'tls', 'kind': 'eq', 'key': 'tls_verify_server_hostname', 'values': ['false'], 'good': 'true', 'fix': 'Verify server hostnames to stop agent impersonation.'},
    {'id': 'verify-https-client-off', 'title': 'verify_https_client is false', 'severity': 'high', 'category': 'tls', 'kind': 'eq', 'key': 'tls_verify_https_client', 'values': ['false'], 'good': 'true', 'fix': 'Require client certificates for HTTPS API access where possible.'},
    {'id': 'ca-file-missing', 'title': 'No TLS CA file configured', 'severity': 'high', 'category': 'tls', 'kind': 'missing', 'key': 'tls_ca_file', 'values': [], 'good': '/etc/nomad/ca.pem', 'fix': 'Set tls.ca_file to your internal CA bundle.'},
    {'id': 'cert-file-missing', 'title': 'No TLS certificate file configured', 'severity': 'high', 'category': 'tls', 'kind': 'missing', 'key': 'tls_cert_file', 'values': [], 'good': '/etc/nomad/server.pem', 'fix': 'Set tls.cert_file to the agent certificate.'},
    {'id': 'key-file-missing', 'title': 'No TLS private key file configured', 'severity': 'high', 'category': 'tls', 'kind': 'missing', 'key': 'tls_key_file', 'values': [], 'good': '/etc/nomad/server-key.pem', 'fix': 'Set tls.key_file and keep it readable only by the nomad user.'},
    {'id': 'tls-min-old', 'title': 'Old TLS minimum version allowed', 'severity': 'high', 'category': 'tls', 'kind': 'contains', 'key': 'tls_min_version', 'values': ['tls10', 'tls11', 'sslv3'], 'good': 'tls12', 'fix': 'Require TLS 1.2 or newer (tls.tls_min_version).'},
    {'id': 'gossip-encrypt-missing', 'title': 'Gossip encryption key is missing', 'severity': 'critical', 'category': 'gossip', 'kind': 'missing', 'key': 'gossip_encrypt_key', 'values': [], 'good': 'gossip-key-ref', 'fix': 'Set server.encrypt to a shared gossip key from your secret store.'},
    {'id': 'bind-all', 'title': 'Nomad bind_addr is 0.0.0.0 (all interfaces)', 'severity': 'high', 'category': 'network', 'kind': 'contains', 'key': 'bind_addr', 'values': ['0.0.0.0'], 'good': '10.0.0.10', 'fix': 'Bind to a private interface and firewall HTTP/RPC/Serf ports.'},
    {'id': 'advertise-all', 'title': 'Advertise address is 0.0.0.0', 'severity': 'medium', 'category': 'network', 'kind': 'contains', 'key': 'advertise_http_addr', 'values': ['0.0.0.0'], 'good': '10.0.0.10:4646', 'fix': 'Advertise the real private address peers and clients should use.'},
    {'id': 'http-api-public', 'title': 'Nomad HTTP API (4646) is publicly exposed', 'severity': 'critical', 'category': 'network', 'kind': 'eq', 'key': 'http_api_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Never expose 4646 publicly; use VPN/authenticated proxy + ACLs.'},
    {'id': 'rpc-public', 'title': 'Nomad RPC port (4647) is publicly exposed', 'severity': 'critical', 'category': 'network', 'kind': 'eq', 'key': 'rpc_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Firewall RPC to cluster members only.'},
    {'id': 'serf-public', 'title': 'Nomad Serf gossip port (4648) is publicly exposed', 'severity': 'high', 'category': 'network', 'kind': 'eq', 'key': 'serf_gossip_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Firewall Serf gossip to cluster members only.'},
    {'id': 'docker-privileged', 'title': 'Docker driver allows privileged containers', 'severity': 'critical', 'category': 'drivers', 'kind': 'eq', 'key': 'docker_privileged_allowed', 'values': ['true'], 'good': 'false', 'fix': 'Set docker allow_privileged = false; privileged jobs escape isolation.'},
    {'id': 'raw-exec-enabled', 'title': 'raw_exec driver is enabled (no isolation)', 'severity': 'critical', 'category': 'drivers', 'kind': 'eq', 'key': 'raw_exec_enabled', 'values': ['true'], 'good': 'false', 'fix': 'Disable raw_exec; use Docker/exec with isolation instead.'},
    {'id': 'docker-volumes', 'title': 'Docker driver allows arbitrary host volumes', 'severity': 'high', 'category': 'drivers', 'kind': 'eq', 'key': 'docker_host_volumes_enabled', 'values': ['true'], 'good': 'false', 'fix': 'Disable host volumes or allow-list specific safe paths only.'},
    {'id': 'docker-caps-all', 'title': 'Docker driver allows all Linux capabilities', 'severity': 'high', 'category': 'drivers', 'kind': 'contains', 'key': 'docker_allowed_capabilities', 'values': ['all'], 'good': 'net_bind_service', 'fix': 'Allow-list only the capabilities jobs truly need.'},
    {'id': 'plugin-dir-perms', 'title': 'Plugin directory is world-writable (777)', 'severity': 'high', 'category': 'drivers', 'kind': 'contains', 'key': 'plugin_dir_permissions', 'values': ['777'], 'good': '0750', 'fix': 'Set plugin_dir permissions to 0750; plugins run as the agent.'},
    {'id': 'client-run-as-root', 'title': 'Nomad client agent runs as root unnecessarily', 'severity': 'high', 'category': 'drivers', 'kind': 'eq', 'key': 'client_run_as_root', 'values': ['true'], 'good': 'false', 'fix': 'Run clients with the least privilege your drivers allow.'},
    {'id': 'vault-integration-off', 'title': 'Vault integration is off (secrets handled elsewhere)', 'severity': 'medium', 'category': 'secrets', 'kind': 'eq', 'key': 'vault_integration_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Integrate Vault so jobs get short-lived secrets, not static files.'},
    {'id': 'vault-tls-skip-verify', 'title': 'Vault TLS verification is skipped', 'severity': 'high', 'category': 'secrets', 'kind': 'eq', 'key': 'vault_tls_skip_verify', 'values': ['true'], 'good': 'false', 'fix': "Verify Vault's certificate; never skip TLS verification."},
    {'id': 'vault-token-in-config', 'title': 'A Vault token is stored in the Nomad config file', 'severity': 'critical', 'category': 'secrets', 'kind': 'eq', 'key': 'vault_token_stored_in_config', 'values': ['true'], 'good': 'false', 'fix': 'Inject tokens via environment/secret store, never commit them to config.'},
    {'id': 'secrets-in-config', 'title': 'Secrets are stored in plain config files', 'severity': 'high', 'category': 'secrets', 'kind': 'eq', 'key': 'secrets_in_config_file', 'values': ['true'], 'good': 'false', 'fix': 'Move secrets to Vault/environment injection with tight file permissions.'},
    {'id': 'bootstrap-expect-low', 'title': 'bootstrap_expect under 3 (no quorum safety)', 'severity': 'high', 'category': 'operations', 'kind': 'lt', 'key': 'bootstrap_expect', 'values': ['3'], 'good': '3', 'fix': 'Run at least 3 servers and set bootstrap_expect = 3.'},
    {'id': 'server-client-same-node', 'title': 'Server and client run on the same node in production', 'severity': 'medium', 'category': 'operations', 'kind': 'eq', 'key': 'server_and_client_same_node', 'values': ['true'], 'good': 'false', 'fix': 'Separate server (control plane) nodes from client (workload) nodes.'},
    {'id': 'data-dir-perms', 'title': 'Data directory is world-writable (777)', 'severity': 'high', 'category': 'operations', 'kind': 'contains', 'key': 'data_dir_permissions', 'values': ['777'], 'good': '0750', 'fix': 'Set data_dir permissions to 0750 owned by nomad.'},
    {'id': 'config-dir-perms', 'title': 'Config directory is world-writable (777)', 'severity': 'high', 'category': 'operations', 'kind': 'contains', 'key': 'config_dir_permissions', 'values': ['777'], 'good': '0750', 'fix': 'Set config dir permissions to 0750; it holds keys and tokens.'},
    {'id': 'log-level-debug', 'title': 'Log level is debug/trace', 'severity': 'low', 'category': 'operations', 'kind': 'contains', 'key': 'log_level', 'values': ['debug', 'trace'], 'good': 'info', 'fix': 'Use info in production; debug logs can leak topology and tokens.'},
    {'id': 'log-json-off', 'title': 'JSON logging is off', 'severity': 'low', 'category': 'operations', 'kind': 'eq', 'key': 'log_json', 'values': ['false'], 'good': 'true', 'fix': 'Enable log_json for central, searchable logs.'},
    {'id': 'telemetry-prometheus-off', 'title': 'Prometheus telemetry is off', 'severity': 'medium', 'category': 'operations', 'kind': 'eq', 'key': 'telemetry_prometheus_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable Prometheus metrics and scrape them on a private interface.'},
    {'id': 'telemetry-node-metrics-off', 'title': 'Node metrics publishing is off', 'severity': 'low', 'category': 'operations', 'kind': 'eq', 'key': 'telemetry_publish_node_metrics', 'values': ['false'], 'good': 'true', 'fix': 'Publish node metrics so capacity/abuse problems are visible.'},
    {'id': 'ui-enabled', 'title': 'Nomad UI is enabled without restriction', 'severity': 'medium', 'category': 'operations', 'kind': 'eq', 'key': 'ui_enabled', 'values': ['true'], 'good': 'false', 'fix': 'Restrict the UI behind ACLs/authenticated HTTPS or disable it.'},
    {'id': 'audit-logging-off', 'title': 'Audit logging is off', 'severity': 'high', 'category': 'operations', 'kind': 'eq', 'key': 'audit_logging_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable audit logging and ship it off the agent.'},
    {'id': 'http-max-conns-high', 'title': 'HTTP max connections per client over 100 (DoS risk)', 'severity': 'medium', 'category': 'network', 'kind': 'gt', 'key': 'http_max_conns_per_client', 'values': ['100'], 'good': '50', 'fix': 'Limit http_max_conns_per_client to blunt connection flooding.'},
    {'id': 'version-stale', 'title': 'Nomad version is over 180 days old', 'severity': 'low', 'category': 'operations', 'kind': 'gt', 'key': 'nomad_version_age_days', 'values': ['180'], 'good': '30', 'fix': 'Upgrade Nomad regularly for security fixes.'},
]


def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
