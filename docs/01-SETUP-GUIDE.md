# Setup guide: from empty laptop to a running SSO lab

Time needed: about 30 minutes. Works on Windows 10/11, macOS and Linux.

## Step 1. Install the tools

| Tool | Why | Windows | macOS | Linux |
|---|---|---|---|---|
| **Docker** (with Compose v2) | runs IdP, SP, gateway | Docker Desktop, WSL2 backend (enable virtualization in BIOS if asked) | Docker Desktop | Docker Engine + `docker-compose-plugin` |
| **Git** | clone / push to GitHub | git-scm.com | `xcode-select --install` | `apt install git` |
| **Firefox** | easiest browser for SAML-tracer | mozilla.org | same | same |
| **SAML-tracer** | shows SAML messages | Firefox Add-ons -> "SAML-tracer" | same | same |
| **Wireshark** | TLS proof (bonus) | wireshark.org (tick **Npcap**, loopback support) | wireshark.org | `apt install wireshark` |
| **Python 3.10+** (optional) | `tests/e2e_test.py` | python.org | built in / brew | built in |
| **VS Code** (optional) | read configs | code.visualstudio.com | same | same |

Check: `docker --version`, `docker compose version`, `git --version`.
Ports **80** and **443** must be free (stop IIS / Apache / another nginx if running; Windows check: `netstat -ano | findstr :443`).

## Step 2. Get the project

```bash
git clone <your-repo-url> saml-sso-project
cd saml-sso-project
```
(or unzip the provided zip and open a terminal in that folder).

## Step 3. Generate certificates, keys and metadata

```bash
# Linux only (so the files belong to you, not root):
export HOST_UID=$(id -u) HOST_GID=$(id -g)

docker compose run --rm setup all
```
This creates `certs/` (CA, TLS certs, SAML key pairs) and `metadata/idp-metadata.xml` + `metadata/sp-metadata.xml`.
Re-running is safe: existing files are kept.

## Step 4. Make `idp.example.com` / `sp.example.com` resolve and trust the CA (one time)

**Windows**: open PowerShell **as Administrator** in the project folder:
```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\windows-setup.ps1
```
**macOS / Linux**: `sudo ./scripts/unix-setup.sh`

Manual alternative: add these two lines to the hosts file (`C:\Windows\System32\drivers\etc\hosts` or `/etc/hosts`)
```
127.0.0.1  idp.example.com
127.0.0.1  sp.example.com
```
and import `certs/ca/ca.crt` as a trusted root authority.

**Firefox keeps its own certificate store.** Settings -> Privacy & Security -> Certificates -> *View Certificates* -> *Authorities* ->
*Import...* -> choose `certs/ca/ca.crt` -> tick **Trust this CA to identify websites**.
**Chrome on Linux** uses NSS: `sudo apt install libnss3-tools && certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n cse722-lab-ca -i certs/ca/ca.crt`.

## Step 5. Start everything

```bash
docker compose up -d --build
docker compose ps          # idp, sp: healthy   gateway: running
```
First build takes a few minutes (downloads Python / nginx images).

## Step 6. Verify

```bash
curl -I http://sp.example.com/service1                              # 301 -> https
curl -I --cacert certs/ca/ca.crt https://sp.example.com/service1    # 302 -> idp.example.com
pip install requests && python tests/e2e_test.py                    # expect: 20/20 checks passed
```
Then in Firefox open **https://sp.example.com/service1**: no certificate warning, redirect to the IdP login, log in as `alice` / `alice123`.
(Windows PowerShell: use `curl.exe` instead of `curl`.)

## Step 7. Daily use

| Action | Command |
|---|---|
| start / stop | `docker compose up -d` / `docker compose down` |
| watch what IdP and SP do | `docker compose logs -f idp sp` |
| rebuild after editing code | `docker compose up -d --build` |
| new SAML keys + metadata (CA stays trusted) | `docker compose run --rm setup all --force` then `docker compose restart idp sp` |
| start totally fresh (new CA too) | delete `certs/` and `metadata/*.xml`, run Step 3 again, re-trust the CA |

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `bind: address already in use` on 80/443 | another web server runs; stop it, or free the port |
| Browser: "certificate not trusted" | CA not imported (Firefox needs its own import, Step 4); restart the browser |
| `idp.example.com` not found | hosts entries missing; run the script again, or flush DNS (`ipconfig /flushdns`) |
| Compose says a bind-mount path is a directory / missing file | you skipped Step 3 |
| `permission denied` writing `certs/` (Linux) | run the `export HOST_UID...` line first; remove root-owned files with `sudo rm -rf certs/* metadata/*.xml` |
| SP page "Access denied ... Signature validation failed" | keys and metadata are out of sync (e.g. after the trust-break demo): `setup all --force`, `restart idp sp` |
| Docker on Windows is slow / won't start | enable virtualization / WSL2 (`wsl --update`) |
