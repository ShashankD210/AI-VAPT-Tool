# Production deployment runbook (systemd + Nginx)

This runbook is a starting point for a Debian/Ubuntu-style Linux host with systemd and Nginx. Adapt package installation, certificate provisioning, paths, and firewall rules to your distribution and organization. Review the unit with your platform/security team before production use.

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

## Important limitations

The built-in API limiter is in-memory and per worker. Nginx's shared zone provides a gateway-level limit for this single-host deployment; multi-host deployments should use a shared gateway/WAF or shared rate-limit store. The OSV.dev endpoint requires outbound HTTPS access. OSV matches are package-version advisory candidates, not proof that a deployed artifact is exploitable. Keep scanner targets within a written authorized scope.

This runbook and the accompanying service/proxy files are templates. They do not install services, issue certificates, change firewall rules, or deploy themselves.
