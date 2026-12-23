# 01 · Install the appliance from scratch

## Prepare the OS

Target a 128 GB NVIDIA DGX Spark Founders Edition with GB10, ARM64 DGX OS and Python 3.12. Reserve at least 160 GB free for model staging, containers, cache and initial telemetry. Size actual retention from a pilot. Use a protected administration network, encrypted storage approved by the organisation and a dedicated host without general-purpose logins. Do not copy one customer's state to another.

**Recovery erases the entire internal SSD and the USB writer erases the target stick.** For a new, working factory installation, complete initial setup and skip recovery. For a failed system save any authorised data first. Use the vendor image for the actual SKU. OEM GB10 machines require the OEM procedure.

1. Obtain the [current NVIDIA recovery archive](https://www.nvidia.com/en-gb/drivers/dgx-spark-recovery-software/) from a trusted administration workstation. Follow [NVIDIA's current recovery procedure](https://docs.nvidia.com/dgx/dgx-spark/system-recovery.html). Compare the published digest if provided. The Founders Edition uses a tar.gz archive.
2. Connect an empty USB drive of at least 16 GB. On Linux inspect the extracted writer and run the included CreateUSBKey.sh with administrator privileges. Confirm the USB model and capacity before proceeding. Windows and macOS writers are included by NVIDIA.
3. Remove other external storage. Connect display and wired keyboard. Start the Spark with Esc or Del, choose Save & Exit, restore defaults and reset. Re-enter firmware setup. Under Boot Override select the USB drive.
4. Follow NVIDIA's prompts. Select START RECOVERY only when the SSD is safe to erase. Allow firmware and OS recovery to finish on stable power. Restart and verify Secure Boot. Configure a unique local administrator, hostname, UTC time synchronisation, DNS, approved disk protection and LAN access.
5. Install OS, driver and firmware updates in the [DGX Dashboard](https://docs.nvidia.com/dgx/dgx-spark/os-and-component-update.html). Reboot. Verify GPU visibility and Docker using the vendor installation. Avoid replacing the vendor driver stack with generic workstation drivers.

## Host prerequisites and installation

Stage on an isolated network with an upstream management ACL. Use an unused private management subnet, a stable IPv4 address, reliable DNS and NTP. Restrict alternate interfaces including Wi-Fi. Avoid concurrent firewall managers. Keep vendor access off untrusted networks. Implement encryption for the host, including the root filesystem, OS SSH keys, /var/lib/watchtower, /var/lib/docker and logs, before using live credentials. Verify the actual block device mapping with lsblk and findmnt. Recovery images can differ. This installer does not repartition disks or enable disk encryption.

Keep /run on tmpfs. Disable persistent swap, hibernation, kernel dumps, session recording on enrolment terminals and memory snapshots. A RAM-only zram swap device is allowed. Check again after reboot. Keep tokens out of shell arguments, ordinary text fields, browser autofill, proxies, trace tools and deployment images.

Run from the root of a clean extracted release. Review all scripts and authenticate the source independently. SHA256SUMS checks file integrity. Install dependencies on the isolated management network since OS packages can briefly start stock services.

```bash
sha256sum --quiet -c SHA256SUMS
chmod +x bin/{install,wt,model,bench,compare,dashboard,check,unlock,lock,backup,perimeter,install-pwsh,enrol-ms,migrate-020,test-local,check-ms}
nvidia-smi
free -h
df -h /srv /var/lib
lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS
findmnt -T /run
swapon --show
timedatectl
sudo docker info
sudo apt-get update
sudo apt-get install -y python3.12-venv openssh-server openssh-client curl openssl nginx nftables age
sudo systemctl disable --now nginx
# If a reviewed PowerShell 7.5+ is already on the system PATH, skip this pair.
curl -fL https://github.com/PowerShell/PowerShell/releases/download/v7.6.10/powershell-7.6.10-linux-arm64.tar.gz -o powershell-7.6.10-linux-arm64.tar.gz
sudo bin/install-pwsh powershell-7.6.10-linux-arm64.tar.gz
sudo bash bin/install soc.example.internal
cd /opt/watchtower
# For a migrated 0.2.0 data directory skip init and existing user enrolments.
sudo bin/unlock init
sudo wt vault user primary admin
sudo wt vault user recovery admin
sudo wt vault user analyst viewer
```

Replace the example DNS name and use individual accounts. Enter a high-entropy vault passphrase of at least 18 characters. Escrow it offline separately from encrypted backups. Enrol each user privately with their own password of 15 or more characters, separate TOTP authenticator, and a fresh code. Wait for the next code before logging in. User names start with a lowercase letter and have 3–32 characters. Repeating the user command replaces that account's password and TOTP and revokes sessions. To remove an account use `sudo wt vault revoke analyst`. Sign-in attempts are rate limited. Test the recovery account independently.

## Transport certificates

Use an internal PKI. The gateway requires a signed server certificate with DNS SAN and an encrypted PKCS#8 private key. Create the key at its final location from a private terminal. Keep its passphrase separate. Example CSR creation follows.

```bash
sudo sh -c 'umask 077 && openssl req -new -newkey rsa:3072 -keyout /etc/watchtower/site.key.enc -out /etc/watchtower/site.csr -subj "/CN=soc.example.internal" -addext "subjectAltName=DNS:soc.example.internal"'
sudo openssl req -in /etc/watchtower/site.csr -noout -verify
```

Submit only the CSR to the CA. Install the signed server chain, leaf first, and a dedicated trusted client CA bundle as root. The following two input files come from the organisation's PKI.

```bash
sudo install -o root -g root -m 0644 server-chain.pem /etc/watchtower/site.crt
sudo install -o root -g root -m 0644 client-issuer.pem /etc/watchtower/operator-ca.crt
sudo chmod 0600 /etc/watchtower/site.key.enc
```

Issue individual short-lived clientAuth certificates to managed workstations. Store private keys in platform hardware where available. Trust the server issuer on those clients. Every client certificate chaining to that CA reaches the login form. Sessions are bound to the presenting certificate. For revocation deploy the CA's current CRL bundle and configure ssl_crl in the server block of /etc/watchtower/edge.conf, validate and restart watchtower-edge. Automated CRL retrieval is outside this package. Revoke the local account and invalidate compromised certificates promptly.

## SSH and perimeter

Use two independently enrolled, PIN-capable FIDO2 keys for the named OS administrator. On an operator workstation with OpenSSH create a key, install only its public part in the operator's authorized_keys and test a second SSH session before applying the profile. Never use a private SSH key from the Spark as the administrator key.

```bash
ssh-keygen -t ed25519-sk -O verify-required -f ~/.ssh/wt_operator
ssh-copy-id -i ~/.ssh/wt_operator.pub operator@soc.example.internal
ssh -i ~/.ssh/wt_operator -o IdentitiesOnly=yes operator@soc.example.internal
```

At the **local console**, replace the example subnet and existing sudo-capable OS user. Save the original firewall and sshd settings in protected storage. Check that the host allows only intended services before lifting staging isolation. The first command is a dry run. The second explicitly changes host access and can lock you out.

```bash
cd /opt/watchtower
sudo bin/perimeter 10.44.8.0/24 operator
sudo bin/perimeter 10.44.8.0/24 operator apply-from-console
sudo nft list table inet watchtower
sudo sshd -T | grep -E 'allowusers|pubkeyacceptedalgorithms|pubkeyauthoptions|passwordauthentication|disableforwarding'
sudo ss -lntup
```

The profile permits one SSH username, FIDO2 public keys with verification and touch, no root login and no forwarding. Validate the effective Match configuration for the real user. Allow SSH and HTTPS only from a private IPv4 /16 or smaller network. Default input and forwarding are denied with exceptions for loopback, established sessions, essential network control and container egress. This policy restricts reachability, it does not uninstall vendor listeners. Disable unnecessary services and container publishing. Keep a second independent network ACL, especially during boot or a firewall service failure. Test from inside and outside the management network and after a reboot. Review [OpenSSH options](https://man.openbsd.org/sshd_config) before changing any policy.

If a console rollback is necessary, isolate upstream first. Move only the generated /etc/ssh/sshd_config.d/00-watchtower.conf out of the include directory. Validate sshd -t and reload ssh. Restore the original reviewed firewall. To remove only this policy after isolation, disable watchtower-firewall.service and delete the inet watchtower table with nft. Preserve /etc/watchtower/filter.nft as a protected rollback copy. Never flush the entire ruleset.

## Before first unlock

Enrol a profile from chapter 02 with sudo bin/enrol-ms before first service start. Use systemd with LoadCredentialEncrypted and systemd-creds support. Run PowerShell from /usr/local/bin or /usr/bin. Confirm that the selected build starts as an unprivileged user on the target OS and has its native dependencies. The PowerShell archive is not bundled. The installer checks the downloaded ARM64 release SHA-256. Verify the release independently.

## Unlock the appliance

```bash
cd /opt/watchtower
sudo bin/unlock
sudo bin/dashboard
sudo systemctl status watchtower-ms watchtower-edge watchtower-ui watchtower watchtower-firewall
```

Enter vault and server-key passphrases at the console. Open the configured HTTPS host using a workstation certificate and log in. The dashboard launcher runs once. It resolves two image digests on first use. Production operators should pre-stage reviewed ARM64 digests in /etc/watchtower/images.lock, one line each for grafana/grafana@sha256 and prom/prometheus@sha256 followed by a colon and the respective 64 hex digits. Record them with the model manifest. On subsequent boots containers restart per Docker policy. Run **sudo /opt/watchtower/bin/unlock** again after every reboot. Until then collection and HTTPS are offline. Configure an independent availability monitor to alert if an operator has yet to unlock the unit.

The portal uses a Unix socket, NGINX TLS 1.3 and per-device sessions. /grafana/ routes through the same login. The [Grafana authentication proxy](https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/auth-proxy/) receives the authenticated name and assigns Viewer, even to portal admins. Grafana state is temporary and dashboards are provisioned from code. No Grafana password file is created. Production HTTP services on 3000, 8000, 9090 and 9184 must stay on loopback. Reserve the www-data identity for the gateway. Do not install other web applications here. Restrict outgoing connections separately to approved DNS, clock, FortiGate, Microsoft, Atlassian and storage services as applicable.

## NVFP4 engine

One vLLM instance serves a Qwen4-35B-A3B community NVFP4 checkpoint. This is a starting profile derived from the [published single-Spark model recipe](https://huggingface.co/atakans/Qwen4-35B-A3B-NVFP4) and [vLLM Qwen4 guidance](https://recipes.vllm.ai/Qwen/Qwen4-35B-A3B). The image digest is fixed in bin/model. It uses NVFP4 weights with FP8 KV cache. The older Qwen4 image uses FP8 KV on GB10. Weight precision and KV precision are independent. Native MTP uses the same checkpoint. No external draft model is required.

Review the model repository, licence, code and weights. Copy the full **40-character commit** of the approved revision from its history. The fetch step uses a pinned container to fetch a snapshot. Running the model permits repository-supplied code inside the inference container. This is why the revision is an explicit input. No tenant directory, Docker socket or application credential is mounted into it. If the image manifest is unavailable for ARM64, stop and validate a replacement digest in staging before changing the script.

```bash
cd /opt/watchtower
read -r -p "Reviewed model commit: " REV
sudo bin/model fetch "$REV"
sudo bin/model start 1
sudo docker logs --tail 60 wt-qwen
sudo bin/model check
```

Allow up to 30 minutes on a cold machine. Check for successful engine startup and positive KV capacity. The check runs a synthetic LangChain review through both the tokenizer and generation API. Confirm an appropriate response and citation to test1. No log or identity data is needed. The isolated Docker bridge restricts model egress. Confirm port 8000 is accessible only from the host. A cold environment that lacks required kernel artefacts needs the approved image rebuilt or preloaded in staging. Keep the weights read-only.

The default uses 0.62 unified-memory utilisation, disk-backed n-grams, a 32,768-token server ceiling, 12 sequences and 8,192 scheduled tokens. The application defaults to 16,384 tokens per request, configurable from 4,096 to 32,768. Verify the values on your exact OS, driver and model combination. If the image fails to recognise a flag check its own help and the version-specific upstream recipe. No performance number is guaranteed.

## Replication

Record the OS/firmware and driver versions, release manifest, approved model commit, /srv/watchtower-model/provenance, weights.sha256, images.lock and benchmark result. Use the same reviewed inputs for each unit. A factory can pre-stage the verified weights, provenance and manifest under /srv/watchtower-model and load approved ARM64 images with docker load. Confirm the pinned references resolve. Recreate host keys, SSH keys, passwords, site config, tenant plan, databases, logs and volumes independently. Never clone a commissioned appliance or include tenant data in the golden image.
