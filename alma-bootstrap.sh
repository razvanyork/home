#!/usr/bin/env bash
# ============================================================================
# AlmaLinux 10.1 — NetCup VPS Bootstrap Script
# ============================================================================
# Run as root after base image install.
# Idempotent — safe to re-run.
#
# What this does:
#   1. System updates & essential packages
#   2. SSH hardening
#   3. Firewall configuration
#   4. SELinux verification
#   5. Sysctl tuning (rootless containers, network hardening)
#   6. Podman rootless setup
#   7. Service user creation (for running containers)
#   8. Automatic security updates
#   9. Tailscale repo + install
#  10. Disk space housekeeping (journald, tmpfiles)
#
# BEFORE RUNNING:
#   - Verify you can SSH in with a key (not just password)
#   - Set YOUR_SSH_PUBKEY below or pass it as $1
#   - Review the CONFIGURATION section and adjust as needed
#
# Usage:
#   chmod +x bootstrap.sh
#   ./bootstrap.sh
#   # or
#   ./bootstrap.sh "ssh-ed25519 AAAA... your-key"
# ============================================================================

set -euo pipefail

# ── CONFIGURATION ─────────────────────────────────────────────────────────────
# Adjust these to your preferences.

HOSTNAME="netcup"                         # Server hostname
TIMEZONE="America/Chicago"                # Your timezone (Houston/Central)
SVC_USER="svc"                            # Unprivileged user for containers
SVC_UID_START=100000                      # Subuid range start
SVC_UID_COUNT=65536                       # Subuid range size
SSH_PORT=22                               # Change if you want non-standard SSH
UNPRIVILEGED_PORT_START=53                # Lowest port rootless containers can bind

# SSH public key — set here or pass as first argument
YOUR_SSH_PUBKEY="${1:-}"
# Example: YOUR_SSH_PUBKEY="ssh-ed25519 AAAA... r@workstation"

# ── COLORS ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; }

# ── PREFLIGHT ─────────────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    error "Run as root."
    exit 1
fi

info "Starting AlmaLinux 10.1 bootstrap on $(hostname)"
info "Date: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
echo ""

# ── 1. SYSTEM UPDATE & ESSENTIALS ─────────────────────────────────────────────
info "Enabling PowerTools repository for additional packages..."
dnf -y install epel-release

info "Updating system packages..."
dnf -y update

info "Installing essential packages..."
dnf -y install \
    vim-enhanced \
    git \
    curl \
    wget \
    htop \
    tmux \
    bind-utils \
    tcpdump \
    jq \
    tree \
    bash-completion \
    tar \
    unzip \
    lsof \
    rsync \
    policycoreutils-python-utils \
    setroubleshoot-server

# ── 2. HOSTNAME & TIMEZONE ────────────────────────────────────────────────────
info "Setting hostname to '${HOSTNAME}'..."
hostnamectl set-hostname "${HOSTNAME}"

info "Setting timezone to '${TIMEZONE}'..."
timedatectl set-timezone "${TIMEZONE}"

# ── 3. SSH HARDENING ──────────────────────────────────────────────────────────
info "Hardening SSH..."

SSHD_CONFIG="/etc/ssh/sshd_config.d/99-hardened.conf"
cat > "${SSHD_CONFIG}" <<'EOF'
# SSH hardening — managed by bootstrap.sh
Port 22
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
X11Forwarding no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
AllowAgentForwarding no
AllowTcpForwarding no
# Re-enable TCP forwarding if you need SSH tunnels for Tailscale/etc:
# AllowTcpForwarding yes
EOF

# Inject SSH key for root if provided
if [[ -n "${YOUR_SSH_PUBKEY}" ]]; then
    info "Adding SSH public key for root..."
    mkdir -p /root/.ssh
    chmod 700 /root/.ssh
    if ! grep -qF "${YOUR_SSH_PUBKEY}" /root/.ssh/authorized_keys 2>/dev/null; then
        echo "${YOUR_SSH_PUBKEY}" >> /root/.ssh/authorized_keys
    fi
    chmod 600 /root/.ssh/authorized_keys
else
    warn "No SSH key provided. Make sure /root/.ssh/authorized_keys is set."
    warn "Pass your public key as the first argument to this script."
fi

systemctl restart sshd
info "SSH hardened. Password auth disabled."

# ── 4. FIREWALL ───────────────────────────────────────────────────────────────
info "Configuring firewall..."
systemctl enable --now firewalld

# Start locked down — only SSH
firewall-cmd --permanent --remove-service=cockpit 2>/dev/null || true
firewall-cmd --permanent --add-service=ssh

# HTTP/HTTPS for Caddy (uncomment when ready)
# firewall-cmd --permanent --add-service=http
# firewall-cmd --permanent --add-service=https

# Tailscale UDP port (uncomment when Tailscale is installed)
# firewall-cmd --permanent --add-port=41641/udp

# Trust the Tailscale interface (uncomment after Tailscale is up)
# firewall-cmd --permanent --zone=trusted --add-interface=tailscale0

firewall-cmd --reload
info "Firewall active. Only SSH open."

# ── 5. SELINUX VERIFICATION ──────────────────────────────────────────────────
info "Verifying SELinux..."
if getenforce | grep -qi enforcing; then
    info "SELinux is ENFORCING — good."
else
    warn "SELinux is NOT enforcing. Fixing..."
    sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
    warn "SELinux set to enforcing. Will take effect on next boot."
fi

# ── 6. SYSCTL TUNING ─────────────────────────────────────────────────────────
info "Applying sysctl hardening..."

cat > /etc/sysctl.d/90-netcup-hardened.conf <<EOF
# ── Rootless container support ──
# Allow unprivileged users to bind ports >= ${UNPRIVILEGED_PORT_START}
# Needed for rootless Podman containers running DNS (53), HTTP (80), HTTPS (443)
net.ipv4.ip_unprivileged_port_start = ${UNPRIVILEGED_PORT_START}

# ── Network hardening ──
# Ignore ICMP redirects (prevent MITM)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# Don't send ICMP redirects (not a router)
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Ignore source-routed packets
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# Log martian packets (spoofed/malformed source addresses)
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# Reverse path filtering (anti-spoofing)
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1

# SYN flood protection
net.ipv4.tcp_syncookies = 1

# ── Memory / performance ──
# Increase max user watches for container file monitoring
fs.inotify.max_user_watches = 524288
fs.inotify.max_user_instances = 512
EOF

sysctl --system > /dev/null 2>&1
info "Sysctl applied."

# ── 7. PODMAN (ROOTLESS) ─────────────────────────────────────────────────────
info "Installing Podman and container tooling..."
dnf -y install \
    podman \
    podman-compose \
    buildah \
    skopeo \
    crun \
    slirp4netns \
    fuse-overlayfs \
    container-selinux

info "Podman version: $(podman --version)"

# ── 8. SERVICE USER ───────────────────────────────────────────────────────────
info "Creating service user '${SVC_USER}' for rootless containers..."

if id "${SVC_USER}" &>/dev/null; then
    info "User '${SVC_USER}' already exists, skipping."
else
    useradd -m -s /bin/bash -c "Container service account" "${SVC_USER}"

    # Subuid/subgid for rootless Podman
    usermod --add-subuids "${SVC_UID_START}-$((SVC_UID_START + SVC_UID_COUNT - 1))" "${SVC_USER}"
    usermod --add-subgids "${SVC_UID_START}-$((SVC_UID_START + SVC_UID_COUNT - 1))" "${SVC_USER}"

    info "User '${SVC_USER}' created with subuid/subgid range ${SVC_UID_START}-$((SVC_UID_START + SVC_UID_COUNT - 1))"
fi

# Enable lingering so rootless containers survive SSH logout
loginctl enable-linger "${SVC_USER}"
info "Lingering enabled for '${SVC_USER}'."

# Copy SSH key to svc user if provided
if [[ -n "${YOUR_SSH_PUBKEY}" ]]; then
    SVC_HOME=$(eval echo "~${SVC_USER}")
    mkdir -p "${SVC_HOME}/.ssh"
    if ! grep -qF "${YOUR_SSH_PUBKEY}" "${SVC_HOME}/.ssh/authorized_keys" 2>/dev/null; then
        echo "${YOUR_SSH_PUBKEY}" >> "${SVC_HOME}/.ssh/authorized_keys"
    fi
    chmod 700 "${SVC_HOME}/.ssh"
    chmod 600 "${SVC_HOME}/.ssh/authorized_keys"
    chown -R "${SVC_USER}:${SVC_USER}" "${SVC_HOME}/.ssh"
    info "SSH key added for '${SVC_USER}'."
fi

# ── 9. AUTOMATIC SECURITY UPDATES ────────────────────────────────────────────
info "Configuring automatic security updates..."
dnf -y install dnf-automatic

# Configure for security-only auto-apply
cat > /etc/dnf/automatic.conf <<'EOF'
[commands]
upgrade_type = security
apply_updates = yes
random_sleep = 3600

[emitters]
emit_via = stdio

[command]
# Uncomment to auto-reboot after kernel updates (risky for VPS):
# reboot = when-needed
# reboot_command = "shutdown -r +5 'dnf-automatic: rebooting for updates'"
EOF

systemctl enable --now dnf-automatic-install.timer
info "Automatic security updates enabled (security-only, auto-applied)."

# ── 10. TAILSCALE REPO ───────────────────────────────────────────────────────
info "Adding Tailscale repository..."

dnf config-manager addrepo --from-repofile=https://pkgs.tailscale.com/stable/rhel/10/tailscale.repo 2>/dev/null \
    || dnf config-manager --add-repo https://pkgs.tailscale.com/stable/rhel/10/tailscale.repo 2>/dev/null \
    || warn "Could not add Tailscale repo automatically. Add manually later."

# Install but don't start — you'll configure and `tailscale up` manually
dnf -y install tailscale || warn "Tailscale install failed. Add repo manually after boot."

systemctl enable tailscaled
info "Tailscale installed. Run 'tailscale up' after reboot to authenticate."

# ── 11. DISK SPACE MANAGEMENT ────────────────────────────────────────────────
info "Configuring disk space housekeeping..."

# Limit journald to 500MB (default can grow unbounded)
mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/size-limit.conf <<'EOF'
[Journal]
SystemMaxUse=500M
MaxRetentionSec=4week
EOF

systemctl restart systemd-journald

# Podman auto-prune — clean dangling images weekly
cat > /etc/systemd/system/podman-prune.service <<'EOF'
[Unit]
Description=Prune unused Podman images and containers

[Service]
Type=oneshot
ExecStart=/usr/bin/podman system prune -af --filter "until=168h"
EOF

cat > /etc/systemd/system/podman-prune.timer <<'EOF'
[Unit]
Description=Weekly Podman cleanup

[Timer]
OnCalendar=Sun 03:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl enable podman-prune.timer

# Also create a per-user prune for the svc account
SVC_HOME=$(eval echo "~${SVC_USER}")
mkdir -p "${SVC_HOME}/.config/systemd/user"

cat > "${SVC_HOME}/.config/systemd/user/podman-prune.service" <<'EOF'
[Unit]
Description=Prune unused Podman images and containers (user)

[Service]
Type=oneshot
ExecStart=%h/.local/bin/podman-prune.sh
EOF

cat > "${SVC_HOME}/.config/systemd/user/podman-prune.timer" <<'EOF'
[Unit]
Description=Weekly Podman cleanup (user)

[Timer]
OnCalendar=Sun 04:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

mkdir -p "${SVC_HOME}/.local/bin"
cat > "${SVC_HOME}/.local/bin/podman-prune.sh" <<'EOF'
#!/bin/bash
podman system prune -af --filter "until=168h"
podman volume prune -f --filter "label!=keep"
EOF
chmod +x "${SVC_HOME}/.local/bin/podman-prune.sh"

chown -R "${SVC_USER}:${SVC_USER}" "${SVC_HOME}/.config" "${SVC_HOME}/.local"

# The user timer gets enabled when svc logs in:
# systemctl --user enable --now podman-prune.timer

info "Disk space management configured."

# ── 12. CONTAINER VOLUME DIRECTORIES ─────────────────────────────────────────
info "Creating container data directories..."

SVC_HOME=$(eval echo "~${SVC_USER}")
mkdir -p "${SVC_HOME}/containers"/{technitium,caddy,forgejo,php-sites}
mkdir -p "${SVC_HOME}/containers/technitium"/{config,logs}
mkdir -p "${SVC_HOME}/containers/caddy"/{config,data,sites}
mkdir -p "${SVC_HOME}/containers/forgejo"/{data,config}
chown -R "${SVC_USER}:${SVC_USER}" "${SVC_HOME}/containers"

info "Volume directories created at ${SVC_HOME}/containers/"

# ── SUMMARY ───────────────────────────────────────────────────────────────────
echo ""
echo "============================================================"
info "Bootstrap complete!"
echo "============================================================"
echo ""
info "  Hostname:       ${HOSTNAME}"
info "  Timezone:       ${TIMEZONE}"
info "  SELinux:        $(getenforce)"
info "  Firewall:       $(firewall-cmd --state 2>/dev/null || echo 'unknown')"
info "  Podman:         $(podman --version 2>/dev/null || echo 'not found')"
info "  Service user:   ${SVC_USER} (lingering enabled)"
info "  Auto-updates:   dnf-automatic (security-only)"
info "  Journal limit:  500MB / 4 weeks"
info "  Tailscale:      $(rpm -q tailscale 2>/dev/null || echo 'not installed')"
echo ""
info "NEXT STEPS:"
info "  1. Reboot:                   reboot"
info "  2. SSH back in and verify:   ssh ${SVC_USER}@<ip>"
info "  3. Start Tailscale:          sudo tailscale up"
info "  4. Enable user timers:       systemctl --user enable --now podman-prune.timer"
info "  5. Open firewall as needed:  firewall-cmd --permanent --add-service=http && firewall-cmd --reload"
info "  6. Deploy containers as '${SVC_USER}' — everything rootless"
echo ""
warn "REMINDER: Verify SSH key access BEFORE disconnecting this session."
warn "          Password auth is now DISABLED."
echo ""