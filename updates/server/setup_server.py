#!/usr/bin/env python3
"""Prepares the update server. Run as root on Ubuntu 24.04 or newer, safe to repeat.

    sudo python3 setup_server.py --domain updates.serverguard.site --publish-key publish.key.pub
    sudo python3 setup_server.py ... --certificate fullchain.pem --certificate-key privkey.pem

Without --certificate it asks Let's Encrypt through certbot. The server only
hands out files. The Update Controller brings them over SSH with a key that can
run sg_receive.py and nothing else. No signing key ever belongs here.
"""

import argparse
import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROGRAM = Path("/opt/sg-updates/sg_receive.py")
ROOT = Path("/srv/serverguard-updates")
WEBROOT = Path("/var/www/certbot")
USER = "sg-publish"
SITE = Path("/etc/nginx/sites-available/serverguard-updates")
OLD_SITE = Path("/etc/systemd/system/serverguard-updates.service")  # the upload page used before

HTTP = """server {{
    listen 80;{ipv6_80}
    server_name {domain};
    location /.well-known/acme-challenge/ {{ root {webroot}; }}
    location / {{ return 301 https://$host$request_uri; }}
}}
"""

HTTPS = """limit_req_zone $binary_remote_addr zone=sg_updates:10m rate=20r/s;
limit_conn_zone $binary_remote_addr zone=sg_updates_conn:10m;

server {{
    listen 443 ssl;{ipv6_443}
    server_name {domain};
    ssl_certificate {certificate};
    ssl_certificate_key {key};
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;
    add_header X-Content-Type-Options nosniff always;
    add_header Strict-Transport-Security "max-age=31536000" always;

    root {root};
    autoindex off;
    disable_symlinks on;
    limit_req zone=sg_updates burst=200 nodelay;
    limit_req_status 429;
    limit_conn sg_updates_conn 20;
    if ($request_method !~ ^(GET|HEAD|POST)$) {{ return 405; }}

    location ~ /\\. {{ return 404; }}
    # The only metadata that changes under the same name.
    location = /tuf/metadata/timestamp.json {{ expires -1; default_type application/json; }}
    location /tuf/ {{ expires 30d; types {{ application/json json; application/zip zip; }} }}
    location ~ ^/(desktop|central|agent)/(stable|beta)\\.json$ {{ expires -1; default_type application/json; }}
    location ~ ^/api/v1/(status|products/[a-z]+/[a-z]+)$ {{ try_files $uri.json =404; expires -1; default_type application/json; }}
    location = /ServerGuardSetup.exe {{ expires -1; add_header Content-Disposition attachment; add_header X-Content-Type-Options nosniff; }}
{old}
    location / {{ return 404; }}
}}
"""

OLD = """    # The former upload page. Remove it when nobody needs it any more.
    location ~ ^/(upload|download/|delete/|$) {{ client_max_body_size 2048m; proxy_pass http://127.0.0.1:8002; proxy_set_header Host $host; }}
"""


def run(*command: object) -> None:
    print("$", *command, flush=True)
    subprocess.run([str(part) for part in command], check=True)


def write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(text, encoding="utf-8")
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--publish-key", required=True, type=Path, help="public SSH key of the Update Controller")
    parser.add_argument("--certificate", type=Path)
    parser.add_argument("--certificate-key", type=Path)
    options = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("Run this program as root.")
    if not re.fullmatch(r"[a-z0-9.-]+", options.domain):
        sys.exit("The domain is not valid.")
    key = options.publish_key.read_text(encoding="ascii").strip()
    if not re.fullmatch(r"(ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/=]+( [\w@.-]+)?", key):
        sys.exit("--publish-key is not one public SSH key.")
    if bool(options.certificate) != bool(options.certificate_key):
        sys.exit("Give --certificate and --certificate-key together.")

    needed = [name for name, program in (("nginx", "nginx"), ("openssh-server", "sshd")) if not shutil.which(program, path="/usr/sbin:/usr/bin")]
    if not options.certificate and not shutil.which("certbot"):
        needed.append("certbot")
    if needed:
        run("apt-get", "update")
        run("apt-get", "install", "-y", *needed)

    try:
        user = pwd.getpwnam(USER)
    except KeyError:
        run("useradd", "--system", "--create-home", "--home-dir", f"/var/lib/{USER}", "--shell", "/bin/sh", USER)
        user = pwd.getpwnam(USER)
    ROOT.mkdir(parents=True, exist_ok=True)
    os.chown(ROOT, user.pw_uid, user.pw_gid)
    os.chmod(ROOT, 0o755)
    write(PROGRAM, (HERE / "sg_receive.py").read_text(encoding="utf-8"), 0o755)

    # The key belongs to root, so the user cannot widen its own rights.
    folder = Path(user.pw_dir) / ".ssh"
    folder.mkdir(exist_ok=True)
    os.chown(folder, 0, user.pw_gid)
    os.chmod(folder, 0o750)
    write(folder / "authorized_keys", f'command="{PROGRAM} {ROOT}",restrict {key}\n', 0o640)
    os.chown(folder / "authorized_keys", 0, user.pw_gid)

    ipv6 = Path("/proc/net/if_inet6")
    has_ipv6 = ipv6.exists() and ipv6.read_text().strip()
    values = {"domain": options.domain, "root": ROOT, "webroot": WEBROOT, "old": OLD.format() if OLD_SITE.exists() else "",
              "ipv6_80": "\n    listen [::]:80;" if has_ipv6 else "", "ipv6_443": "\n    listen [::]:443 ssl;" if has_ipv6 else ""}
    link = Path("/etc/nginx/sites-enabled") / SITE.name
    WEBROOT.mkdir(parents=True, exist_ok=True)

    certificate, certificate_key = options.certificate, options.certificate_key
    if not certificate:
        certificate = Path(f"/etc/letsencrypt/live/{options.domain}/fullchain.pem")
        certificate_key = certificate.with_name("privkey.pem")
        if not certificate.exists():
            write(SITE, HTTP.format(**values))
            link.unlink(missing_ok=True)
            link.symlink_to(SITE)
            run("nginx", "-t")
            run("systemctl", "reload-or-restart", "nginx")
            run("certbot", "certonly", "--webroot", "-w", WEBROOT, "-d", options.domain, "--deploy-hook", "systemctl reload nginx")
    previous = SITE.read_text(encoding="utf-8") if SITE.exists() else None
    write(SITE, HTTP.format(**values) + "\n" + HTTPS.format(**values, certificate=certificate.resolve() if options.certificate else certificate,
                                                            key=certificate_key.resolve() if options.certificate else certificate_key))
    link.unlink(missing_ok=True)
    link.symlink_to(SITE)
    try:
        run("nginx", "-t")
    except subprocess.CalledProcessError:
        if previous is not None:
            write(SITE, previous)
        else:
            link.unlink()
        sys.exit("nginx refused the configuration. The former state was restored.")
    run("systemctl", "enable", "nginx", "ssh")
    run("systemctl", "reload-or-restart", "nginx")

    print("\nReady. Put this into known_hosts of the Update Controller after comparing the key:")
    for path in sorted(Path("/etc/ssh").glob("ssh_host_ed25519_key.pub")):
        print(options.domain, " ".join(path.read_text().split()[:2]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
