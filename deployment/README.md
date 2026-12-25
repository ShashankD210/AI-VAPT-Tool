# Production deployment runbook (systemd + Nginx)

This runbook is a starting point for a Debian/Ubuntu-style Linux host with systemd and Nginx. The application requires Python 3.11 or newer. Adapt package installation, certificate provisioning, paths, and firewall rules to your distribution and organization. Review the unit with your platform/security team before production use.

## 1. Prepare a dedicated service identity and application directory

Run from a trusted checkout of this repository:

```bash
sudo groupadd --system vapt
sudo useradd --system --gid vapt --home-dir /nonexistent --shell /usr/sbin/nologin vapt
sudo install -d -o root -g vapt -m 0750 /opt/vapt-tool
sudo cp -a . /opt/vapt-tool/
sudo chown -R root:vapt /opt/vapt-tool
sudo chmod -R u=rwX,g=rX,o= /opt/vapt-tool
sudo python3 -m venv /opt/vapt-tool/.venv
sudo /opt/vapt-tool/.venv/bin/python -m pip install --upgrade pip
sudo /opt/vapt-tool/.venv/bin/python -m pip install -e '/opt/vapt-tool[scan,report]'
```

The application tree should remain read-only to the service account. The systemd unit creates writable state and log directories under `/var/lib/vapt-tool` and `/var/log/vapt-tool`.

## 2. Configure secrets and scan authorization

```bash
sudo install -d -o root -g vapt -m 0750 /etc/vapt-tool
sudo install -o root -g vapt -m 0640 deployment/vapt.env.example /etc/vapt-tool/vapt.env
sudoedit /etc/vapt-tool/vapt.env
```

Replace the placeholder token with a unique high-entropy value (at least 32 characters) and replace the example allowlist with exact approved hostnames, IP addresses, or cloud bucket identifiers. Do not use wildcards. Keep this file out of source control and backup systems that are not approved for secrets.

For a multi-worker or multi-host deployment, install the optional `api-redis` extra and set `VAPT_RATE_LIMIT_REDIS_URL` in this environment file to a private Redis endpoint (prefer `rediss://` with an ACL-scoped user). For example, change the install command in step 1 to include `api-redis`: `'/opt/vapt-tool[scan,report,api-redis]'`. Restrict Redis network access to the application hosts and do not reuse the API bearer token as the Redis credential. When configured, the API shares its POST rate counter through Redis and fails closed with HTTP 503 if Redis becomes unavailable. Verify Redis connectivity before enabling the service.

## 3. Install and review the systemd unit

```bash
sudo install -o root -g root -m 0644 deployment/vapt-tool.service /etc/systemd/system/vapt-tool.service
sudo systemd-analyze verify /etc/systemd/system/vapt-tool.service
sudo systemd-analyze security vapt-tool.service
sudo systemctl daemon-reload
sudo systemctl enable --now vapt-tool.service
sudo systemctl status vapt-tool.service
```

The API listens only on `127.0.0.1:8000`. Confirm locally before configuring the proxy:

```bash
curl --fail http://127.0.0.1:8000/health
```

## 4. Configure Nginx and TLS

Obtain a valid certificate for your actual API hostname using your organization's approved certificate process. Replace the example hostname and certificate paths in `deployment/nginx-vapt.conf`.

The rate-limit zone must be declared inside Nginx's global `http` context. On common Debian/Ubuntu layouts, files in `/etc/nginx/conf.d/*.conf` are included there:

```bash
sudo install -m 0644 deployment/nginx-http-rate-limit.conf /etc/nginx/conf.d/vapt-rate-limit.conf
sudo install -m 0644 deployment/nginx-vapt.conf /etc/nginx/sites-available/vapt-tool
sudoedit /etc/nginx/sites-available/vapt-tool
sudo ln -s /etc/nginx/sites-available/vapt-tool /etc/nginx/sites-enabled/vapt-tool
sudo nginx -t
sudo systemctl reload nginx
```

If your Nginx distribution does not include `conf.d` from `http`, add the rate-zone directive to the correct global context. Do not expose port 8000 publicly; only Nginx should reach the loopback listener. Apply firewall policy for ports 80/443 according to your environment.

## 5. Verify and operate

- Check `systemctl status vapt-tool` and `journalctl -u vapt-tool`.
- Check `nginx -t` after every proxy configuration change.
- Verify the health endpoint through the public TLS hostname.
- Exercise an authenticated API request with a test target in the allowlist.
- Rotate `VAPT_API_TOKEN` using the approved secret-change process and restart the service.
- Review Nginx access/error logs, API logs, and scan outputs for sensitive data retention.
- Revisit the Nginx rate, burst, request size, and timeouts against expected workload and abuse risk.

## 6. Run the production host verification checks

After installing the unit, Nginx site, environment file, and Redis configuration, run the read-only verifier from the repository root:

```bash
export VAPT_PUBLIC_HEALTH_URL=https://your-real-host.example/health
sudo --preserve-env=VAPT_PUBLIC_HEALTH_URL bash deployment/verify-host.sh
```

The verifier reads `VAPT_RATE_LIMIT_REDIS_URL` from the protected root-owned environment file. It checks the environment-file owner/mode, application directory permissions, systemd unit syntax and hardening properties, service activity, Nginx configuration syntax, local API health, optional public HTTPS health, Redis PING, and the shared rate-limit counter. When Redis is configured, it runs `deployment/verify-redis-sharing.py`, which creates two independent middleware instances and confirms that the first POST is allowed and the second is rejected by the same Redis counter. This tests the shared backend integration, not traffic distribution through a production load balancer.

The verifier prints available UFW/nftables/iptables rules for operator review; it does not decide whether the organization's firewall policy is correct. Confirm inbound 80/443 and denied public access to 8000/Redis against the approved network policy. Review `systemd-analyze security`; its score is advisory and must be assessed against host requirements.

If Redis is not configured, shared multi-worker rate limiting is not verified. If `VAPT_PUBLIC_HEALTH_URL` is omitted, public TLS, certificate-chain, and proxy routing are not verified. Do not mark production acceptance complete until those checks have been run with actual host values.

## Important limitations

Without `VAPT_RATE_LIMIT_REDIS_URL`, the built-in API limiter is in-memory and per worker. Nginx's shared zone provides a gateway-level limit for this single-host deployment. For multi-worker or multi-host deployments, install the `api-redis` extra and configure the shared Redis URL, or enforce limits through a shared gateway/WAF. Redis failure intentionally denies POST requests with HTTP 503 rather than silently falling back to per-process counters. The OSV.dev endpoint requires outbound HTTPS access. OSV matches are package-version advisory candidates, not proof that a deployed artifact is exploitable. Keep scanner targets within a written authorized scope.

This runbook and the accompanying service/proxy files are templates. They do not install services, issue certificates, change firewall rules, or deploy themselves.

## Docker deployment

Build the non-root runtime image from the repository root:

```sh
docker build -t ai-vapt-tool:latest .
```

Run it with a strong API token and an explicit comma-separated scan allowlist. Do not publish the API port to an untrusted network without TLS termination and network-level access controls:

```sh
docker run --rm --name ai-vapt-tool \
  -p 127.0.0.1:8000:8000 \
  -e VAPT_API_TOKEN="$(openssl rand -hex 32)" \
  -e VAPT_SCAN_ALLOWED_TARGETS="approved.example,192.0.2.10" \
  ai-vapt-tool:latest
```

For shared rate limits across replicas, configure `VAPT_RATE_LIMIT_REDIS_URL` to a reachable Redis instance. The container runs as the unprivileged `vapt` user and exposes a `/health` health check. The image does not embed credentials or scan targets; provide them at runtime.

## Docker Compose deployment

The repository includes a hardened Compose stack with an internal Redis service, persistent Redis data, a non-root VAPT container, read-only root filesystem, dropped Linux capabilities, resource limits, fixed bridge addresses, and localhost-only API publishing.

Set runtime values in your shell (use a URL-safe hexadecimal Redis password):

```sh
export REDIS_PASSWORD="$(openssl rand -hex 32)"
export VAPT_API_TOKEN="$(openssl rand -hex 32)"
export VAPT_SCAN_ALLOWED_TARGETS="approved.example,192.0.2.10"
docker compose up --build -d
docker compose ps
curl --fail http://127.0.0.1:8000/health
```

Inspect structured service logs with `docker compose logs -f vapt` and stop the stack with `docker compose down`. Redis data is retained in the named `redis-data` volume; remove it only when intentionally resetting rate-limit state. The published API is bound to loopback; put an authenticated TLS reverse proxy in front of it before allowing remote access. Replace example scan targets with systems for which you have explicit written authorization.

### Compose egress filtering (required for the Docker profile)

The VAPT service uses the dedicated `172.30.0.10` address and Redis uses `172.30.0.20`. The host-side nftables policy in `deployment/nftables-vapt-egress.nft` drops forwarded VAPT traffic to loopback, RFC1918, link-local, CGNAT, metadata, multicast, and reserved IPv4 ranges. It permits the Redis peer and allows private scan networks only when an operator adds their CIDRs to the `approved_private_targets_v4` set. Apply it on the Docker host after checking that `172.30.0.0/24` does not overlap any existing route:

```sh
sudo nft -c -f deployment/nftables-vapt-egress.nft
sudo nft -f deployment/nftables-vapt-egress.nft
sudo nft list table inet vapt_egress_guard
```

Persist the reviewed rules using the host distribution's nftables include mechanism. Do not blindly replace the host's complete firewall ruleset. If your host uses a different Docker subnet, update both `compose.yaml` and the nftables source match. The Compose network disables IPv6; if IPv6 is enabled later, add a fixed source address and equivalent IPv6 deny rules before deployment.

This boundary blocks the private/loopback/link-local DNS-rebinding destinations even when a hostname is allowlisted. It does not limit all public egress to a list of approved IPs, so keep the exact application allowlist and redirect suppression enabled. A production systemd deployment needs an equivalent host/network egress policy at its actual network boundary; the Docker nftables file does not protect systemd-hosted processes.
