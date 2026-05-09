#!/usr/bin/env bash
# =============================================================================
# Technitium DNS Node Bootstrap — Raspberry Pi / Ubuntu/Debian ARM64
# =============================================================================
# Usage:
#   sudo bash technitium-setup.sh
#
# Or with env overrides (pass vars on the sudo command line, NOT with -E):
#   sudo ADMIN_PASS="MySecret" PRIMARY_HOST="192.168.1.10" bash technitium-setup.sh
#
# What this does:
#   1. Installs .NET runtime + Technitium DNS Server
#   2. Configures recursive resolution with optional upstream fallback
#   3. Applies ad/malware/adult-content blocklists via API
#   4. Configures DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) listeners
#   5. Registers this node with a primary for zone sync (optional)
#   6. Hardens the service (systemd, firewall)
#   7. Deploys auto-update timer (checks daily, upgrades 2 days after release)
# =============================================================================

set -euo pipefail

# ── Colour helpers ────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info()    { echo -e "${CYAN}[INFO]${NC}  $*"; }
success() { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
die()     { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

# ── Runtime guards ────────────────────────────────────────────────────────────
[[ $EUID -ne 0 ]] && die "Run as root: sudo bash $0"
command -v curl >/dev/null 2>&1 || apt-get install -y curl >/dev/null

# Non-interactive mode: set to "true" to auto-skip the already-installed prompt
SKIP_PROMPT="${SKIP_PROMPT:-${NONINTERACTIVE:-false}}"

# ── Service name detection ────────────────────────────────────────────────────
# Technitium registers as "dns.service" (not "technitium-dns.service")
# This function resolves the correct unit name after install.
resolve_service_name() {
  for candidate in dns technitium-dns technitium; do
    if systemctl list-unit-files --type=service 2>/dev/null | grep -q "^${candidate}\.service"; then
      DNS_SERVICE="$candidate"
      return
    fi
  done
  warn "Could not detect Technitium service name — defaulting to 'dns'"
  DNS_SERVICE="dns"
}
DNS_SERVICE="dns"  # default; overridden by resolve_service_name after install

# =============================================================================
# ── CONFIGURATION (override via env vars before running) ─────────────────────
# =============================================================================

# Admin credentials for the Technitium web UI
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-ChangeMe123!}"         # ← CHANGE THIS

# Node role: "primary" or "secondary"
NODE_ROLE="${NODE_ROLE:-primary}"

# If secondary, point at the primary's IP/hostname
PRIMARY_HOST="${PRIMARY_HOST:-}"                  # e.g. 192.168.1.10
PRIMARY_PASS="${PRIMARY_PASS:-$ADMIN_PASS}"       # primary's admin password

# DNS forwarders — used as fallback when recursive resolution fails
# Defaults to Cloudflare DoH. Set to "" to go fully recursive (no forwarder).
FORWARDER_TYPE="${FORWARDER_TYPE:-Https}"         # Https | Tls | Udp | Tcp
FORWARDER_1="${FORWARDER_1:-https://cloudflare-dns.com/dns-query}"
FORWARDER_2="${FORWARDER_2:-https://dns.quad9.net/dns-query}"

# Blocklist profile: "light" | "standard" | "strict"
#   light    → ads + trackers only (OISD small)
#   standard → ads + trackers + malware (OISD full + StevenBlack)
#   strict   → standard + adult content + gambling + social media
BLOCKLIST_PROFILE="${BLOCKLIST_PROFILE:-standard}"

# Web UI listen port
UI_PORT="${UI_PORT:-5380}"

# Local network CIDR — used for firewall allow rules
LOCAL_CIDR="${LOCAL_CIDR:-192.168.0.0/20}"

# Optional: your domain for local split-horizon zone (leave blank to skip)
LOCAL_DOMAIN="${LOCAL_DOMAIN:-}"                  # e.g. home.arpa or lan.example.com

# Auto-update: install systemd timer + updater script?
# The timer runs daily; the script enforces a 2-day safety window after each
# GitHub release before actually upgrading.  Set to "false" to skip.
AUTO_UPDATE="${AUTO_UPDATE:-true}"

# =============================================================================
# ── BLOCKLIST URLS ────────────────────────────────────────────────────────────
# =============================================================================

declare -A BLOCKLISTS_LIGHT=(
  ["OISD Small"]="https://small.oisd.nl/domainswild"
)

declare -A BLOCKLISTS_STANDARD=(
  ["OISD Full"]="https://big.oisd.nl/domainswild"
  ["StevenBlack Unified"]="https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
  ["URLhaus Malware"]="https://urlhaus.abuse.ch/downloads/hostfile/"
  ["Hagezi Multi Normal"]="https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi.txt"
)

declare -A BLOCKLISTS_STRICT=(
  ["OISD Full"]="https://big.oisd.nl/domainswild"
  ["StevenBlack Unified+Adult"]="https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn-social/hosts"
  ["URLhaus Malware"]="https://urlhaus.abuse.ch/downloads/hostfile/"
  ["Hagezi Multi Pro"]="https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi.pro.txt"
  ["Hagezi Adult"]="https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nosafesearch.txt"
  ["Phishing Army"]="https://phishing.army/download/phishing_army_blocklist_extended.txt"
)

# ── API helpers ───────────────────────────────────────────────────────────────
API_BASE="http://127.0.0.1:${UI_PORT}/api"
TOKEN=""   # filled after login

# Safe URL-encoding via env var — avoids all bash quoting/history-expansion issues
# Usage: url_encode "my!pass&word"
url_encode() {
  _ENCODE_VAL="$1" python3 -c \
    "import urllib.parse, os; print(urllib.parse.quote(os.environ['_ENCODE_VAL'], safe=''))"
}

# api_login USER PASS  — logs in and sets global TOKEN
# Returns 0 on success, prints error message on failure (does NOT die)
api_login() {
  local user="${1:-$ADMIN_USER}"
  local pass="${2:-$ADMIN_PASS}"
  local encoded_pass
  encoded_pass=$(url_encode "$pass")

  local resp
  resp=$(curl -sf --max-time 10 "${API_BASE}/user/login?user=${user}&pass=${encoded_pass}&includeInfo=false") \
    || { echo "curl failed reaching the API — is Technitium running on port ${UI_PORT}?"; return 1; }

  local status
  status=$(echo "$resp" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status',''))")

  if [[ "$status" != "ok" ]]; then
    local msg
    msg=$(echo "$resp" | python3 -c "import sys,json; print(json.load(sys.stdin).get('errorMessage','unknown error'))")
    echo "Login failed for user '${user}': ${msg}"
    return 1
  fi

  TOKEN=$(echo "$resp" | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
  [[ -n "$TOKEN" ]] || { echo "Login returned ok but no token"; return 1; }
  return 0
}

api() {
  local endpoint="$1"; shift
  curl -sf "${API_BASE}/${endpoint}?token=${TOKEN}$*"
}

# api_post ENDPOINT key=value key=value ...
# Values that may contain special characters must be passed as separate key=value
# args — curl --data-urlencode handles encoding per-value automatically.
# Prints a warning if the server returns status != "ok" so failures are visible.
api_post() {
  local endpoint="$1"; shift
  local curl_args=()
  for kv in "$@"; do
    curl_args+=(--data-urlencode "$kv")
  done
  local resp
  resp=$(curl -sf -X POST "${API_BASE}/${endpoint}" \
    --data-urlencode "token=${TOKEN}" \
    "${curl_args[@]}") || { warn "api_post ${endpoint}: curl request failed"; return 1; }

  local status errmsg
  status=$(echo "$resp" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status',''))" 2>/dev/null) || true
  if [[ "$status" != "ok" ]]; then
    errmsg=$(echo "$resp" | python3 -c "import sys,json; print(json.load(sys.stdin).get('errorMessage','unknown'))" 2>/dev/null) || true
    warn "api_post ${endpoint}: server returned '${status}' — ${errmsg}"
    return 1
  fi
  echo "$resp"
}

wait_for_api() {
  info "Waiting for Technitium API to become available..."
  # Use curl --connect-timeout to avoid wasting login attempts on rate-limit probes
  local retries=30
  while (( retries-- > 0 )); do
    local http_code
    http_code=$(curl -s -o /dev/null -w "%{http_code}" --connect-timeout 3 --max-time 5 \
      "http://127.0.0.1:${UI_PORT}/" 2>/dev/null) || true
    if [[ "$http_code" == "200" ]] || [[ "$http_code" == "302" ]]; then
      success "API is up (HTTP ${http_code})"
      return
    fi
    sleep 2
  done
  die "API never became available. Check: systemctl status ${DNS_SERVICE} && journalctl -u ${DNS_SERVICE} -n 50"
}

# =============================================================================
# ── STEP 1: System prep ───────────────────────────────────────────────────────
# =============================================================================
step1_system_prep() {
  info "Step 1: System prep"

  # Detect OS
  . /etc/os-release
  [[ "$ID" =~ ^(ubuntu|debian|raspbian)$ ]] || \
    warn "Untested OS: $ID. Continuing anyway."

  apt-get update -qq
  apt-get install -y -qq curl wget unzip ufw net-tools

  # Stop systemd-resolved if it's eating port 53
  if systemctl is-active --quiet systemd-resolved; then
    warn "Disabling systemd-resolved (conflicts with port 53)"
    systemctl stop systemd-resolved
    systemctl disable systemd-resolved
    # Point /etc/resolv.conf at a known-good resolver temporarily
    echo "nameserver 1.1.1.1" > /etc/resolv.conf
  fi

  success "System prep complete"
}

# =============================================================================
# ── STEP 2: Install .NET + Technitium ─────────────────────────────────────────
# =============================================================================
step2_install() {
  info "Step 2: Installing Technitium DNS Server"

  resolve_service_name

  # ── Detect existing installation ────────────────────────────────────────────
  local already_installed=false
  local install_path=""
  local current_version=""

  # Check 1: service is registered and running
  if systemctl is-active --quiet "${DNS_SERVICE}" 2>/dev/null; then
    already_installed=true
  fi

  # Check 2: binary/install dir exists even if service is stopped
  for candidate_path in /etc/dns /opt/technitium/dns; do
    if [[ -d "$candidate_path" ]]; then
      already_installed=true
      install_path="$candidate_path"
      break
    fi
  done

  # Try to read the installed version from the app's config
  if [[ -f "/etc/dns/DnsServerApp.deps.json" ]]; then
    current_version=$(grep -oP '"version"\s*:\s*"\K[^"]+' /etc/dns/DnsServerApp.deps.json 2>/dev/null | head -1 || true)
  fi

  if $already_installed; then
    echo ""
    echo -e "${YELLOW}┌─────────────────────────────────────────────────────┐${NC}"
    echo -e "${YELLOW}│  Technitium DNS is already installed                │${NC}"
    [[ -n "$current_version" ]] && \
    echo -e "${YELLOW}│  Version : ${current_version}$(printf '%*s' $((49 - ${#current_version})) '')│${NC}"
    [[ -n "$install_path"    ]] && \
    echo -e "${YELLOW}│  Path    : ${install_path}$(printf '%*s' $((49 - ${#install_path})) '')│${NC}"
    echo -e "${YELLOW}│  Service : ${DNS_SERVICE}$(printf '%*s' $((49 - ${#DNS_SERVICE})) '')│${NC}"
    echo -e "${YELLOW}└─────────────────────────────────────────────────────┘${NC}"
    echo ""
    echo -e "  ${CYAN}[r]${NC} Re-download & reinstall  (upgrade or repair)"
    echo -e "  ${CYAN}[s]${NC} Skip download, continue with config steps only"
    echo -e "  ${CYAN}[q]${NC} Quit"
    echo ""

    # If non-interactive (piped/automated or SKIP_PROMPT=true), default to skip
    if [[ ! -t 0 ]] || [[ "${SKIP_PROMPT,,}" == "true" ]]; then
      warn "Non-interactive mode — defaulting to [s] skip"
      return
    fi

    local choice
    while true; do
      read -rp "  Choice [r/s/q]: " choice
      case "${choice,,}" in
        r)
          info "Re-downloading Technitium..."
          # Stop service cleanly before reinstall
          systemctl stop "${DNS_SERVICE}" 2>/dev/null || true
          break
          ;;
        s|"")
          success "Skipping download — using existing installation"
          # Ensure service is running before we proceed to config steps
          if ! systemctl is-active --quiet "${DNS_SERVICE}" 2>/dev/null; then
            info "Service was stopped — starting ${DNS_SERVICE}..."
            systemctl start "${DNS_SERVICE}" \
              || die "Could not start ${DNS_SERVICE} — check: journalctl -u ${DNS_SERVICE} -n 50"
          fi
          return
          ;;
        q)
          info "Exiting at user request."
          exit 0
          ;;
        *)
          echo -e "  ${RED}Please enter r, s, or q.${NC}"
          ;;
      esac
    done
  fi

  # ── Fresh install or re-download ─────────────────────────────────────────────
  bash <(curl -fsSL https://download.technitium.com/dns/install.sh)

  sleep 5
  resolve_service_name

  systemctl enable "${DNS_SERVICE}" 2>/dev/null || true
  systemctl is-active --quiet "${DNS_SERVICE}" || \
    systemctl start "${DNS_SERVICE}"
  systemctl is-active --quiet "${DNS_SERVICE}" || \
    die "Service failed to start — check: journalctl -u ${DNS_SERVICE} -n 50"
  success "Technitium installed and running (unit: ${DNS_SERVICE})"
}

# =============================================================================
# ── STEP 3: Set admin password + base settings ───────────────────────────────
# =============================================================================
step3_base_config() {
  info "Step 3: Base configuration"

  wait_for_api

  # Try configured ADMIN_PASS first (handles re-run / existing password)
  if api_login "${ADMIN_USER}" "${ADMIN_PASS}"; then
    success "Logged in with configured ADMIN_PASS — password unchanged"
  else
    # Try default credentials (fresh install = admin/admin)
    local default_pass="admin"
    local try_token
    try_token=$(url_encode "$default_pass")
    local default_resp
    default_resp=$(curl -sf --max-time 10 "${API_BASE}/user/login?user=admin&pass=${try_token}&includeInfo=false" 2>/dev/null) || true
    local default_status
    default_status=$(echo "$default_resp" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status',''))" 2>/dev/null) || true

    if [[ "$default_status" == "ok" ]]; then
      TOKEN=$(echo "$default_resp" | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")
      success "Logged in with default credentials"
      # Change password to ADMIN_PASS
      api_post "user/changePassword" "pass=${ADMIN_PASS}" >/dev/null
      success "Admin password set to configured value"
      # Re-login with new password
      api_login "${ADMIN_USER}" "${ADMIN_PASS}" || \
        die "Re-login failed after password change"
    else
      die "Login failed: neither default (admin/admin) nor configured ADMIN_PASS work.
      Set ADMIN_PASS to the existing password, e.g.:
        sudo ADMIN_PASS='your-password' bash $0"
    fi
  fi

  # Set server name = hostname
  local hostname
  hostname=$(hostname -s)
  api_post "settings/set" \
    "dnsServerDomain=${hostname}.${LOCAL_DOMAIN:-local}" \
    "dnsServerLocalEndPoints=0.0.0.0:53,[::]:53" \
    "recursion=AllowOnlyForPrivateNetworks" \
    "qpmLimitRequests=0" \
    "enableBlocking=true" \
    "blockingType=NxDomain" \
    "logQueries=true" \
    "useResolverCache=true" || warn "Some base settings may not have applied — check the UI"

  # Web service binding — separate call so a failure here is clearly identified.
  # Use 0.0.0.0 only (all IPv4 interfaces). Do NOT include [::1] (loopback-only IPv6)
  # as mixing it with 0.0.0.0 can cause Technitium to misparse the address list.
  api_post "settings/set" \
    "webServiceLocalAddresses=0.0.0.0" \
    "webServicePort=${UI_PORT}" \
    "enableDnsOverHttps=true" \
    "enableDnsOverTls=true" \
    "dnsOverHttpsPort=443" \
    "dnsOverTlsPort=853" || warn "Web service binding settings may not have applied — verify in UI at http://127.0.0.1:${UI_PORT}"

  success "Base settings applied (hostname: ${hostname})"
}

# =============================================================================
# ── STEP 4: Forwarders ────────────────────────────────────────────────────────
# =============================================================================
step4_forwarders() {
  info "Step 4: Configuring forwarders (${FORWARDER_TYPE})"

  if [[ -z "$FORWARDER_1" ]]; then
    info "No forwarders configured — fully recursive mode"
    api_post "settings/set" "forwarders=" >/dev/null
    return
  fi

  # Build forwarder string (comma-separated)
  local fwd_list="${FORWARDER_1}"
  [[ -n "$FORWARDER_2" ]] && fwd_list="${fwd_list},${FORWARDER_2}"

  api_post "settings/set" \
    "forwarders=${fwd_list}" \
    "forwarderProtocol=${FORWARDER_TYPE}" \
    "forwarderRetries=2" \
    "forwarderTimeout=4000" \
    "forwarderConcurrency=2" >/dev/null

  success "Forwarders set: ${fwd_list}"
}

# =============================================================================
# ── STEP 5: Blocklists ────────────────────────────────────────────────────────
# =============================================================================
step5_blocklists() {
  info "Step 5: Applying blocklist profile: ${BLOCKLIST_PROFILE}"

  # Pick the right profile
  local -n profile_ref
  case "$BLOCKLIST_PROFILE" in
    light)    declare -n profile_ref=BLOCKLISTS_LIGHT    ;;
    standard) declare -n profile_ref=BLOCKLISTS_STANDARD ;;
    strict)   declare -n profile_ref=BLOCKLISTS_STRICT   ;;
    *) die "Unknown BLOCKLIST_PROFILE: $BLOCKLIST_PROFILE (light|standard|strict)" ;;
  esac

  local url_list=""
  for name in "${!profile_ref[@]}"; do
    info "  Adding blocklist: ${name}"
    url_list="${url_list}${profile_ref[$name]}%0A"
  done

  # Remove trailing %0A
  url_list="${url_list::-3}"

  # Add/update the allowed list URL (split from blocklist — whitelists safe domains)
  api_post "settings/set" \
    "blockListUrls=${url_list}" \
    "blockListUpdateIntervalHours=24" \
    "enableBlocking=true" >/dev/null

  # Trigger immediate blocklist update
  info "Triggering blocklist update (may take a minute)..."
  api "blocklist/forceUpdate" >/dev/null 2>&1 || true

  success "Blocklists configured"
}

# =============================================================================
# ── STEP 6: Allowlist — safe domains never blocked ───────────────────────────
# =============================================================================
step6_allowlist() {
  info "Step 6: Applying allowlist"

  # Add common false-positive domains
  local safe_domains=(
    "msftconnecttest.com"   # Windows connectivity check
    "msftncsi.com"          # Windows NCSI
    "connectivitycheck.gstatic.com"  # Android connectivity
    "captive.apple.com"     # iOS captive portal detection
  )

  for domain in "${safe_domains[@]}"; do
    api_post "zones/allowedZone/addRecord" \
      "domain=${domain}" \
      "overwrite=false" >/dev/null 2>&1 || true
  done

  success "Allowlist applied (${#safe_domains[@]} entries)"
}

# =============================================================================
# ── STEP 7: Local split-horizon zone (optional) ───────────────────────────────
# =============================================================================
step7_local_zone() {
  [[ -z "$LOCAL_DOMAIN" ]] && { info "Step 7: Skipping local zone (LOCAL_DOMAIN not set)"; return; }

  info "Step 7: Creating local zone: ${LOCAL_DOMAIN}"

  api_post "zones/create" \
    "zone=${LOCAL_DOMAIN}" \
    "type=Primary" >/dev/null

  # Add an A record for this host
  local ip
  ip=$(hostname -I | awk '{print $1}')
  api_post "zones/records/add" \
    "domain=$(hostname -s).${LOCAL_DOMAIN}" \
    "type=A" \
    "ipAddress=${ip}" \
    "ttl=300" >/dev/null

  success "Local zone created: $(hostname -s).${LOCAL_DOMAIN} → ${ip}"
}

# =============================================================================
# ── STEP 8: Cluster join + zone sync (secondary nodes only) ──────────────────
# =============================================================================
step8_zone_sync() {
  if [[ "$NODE_ROLE" != "secondary" ]]; then
    info "Step 8: Primary node — skipping cluster join"
    return
  fi

  [[ -z "$PRIMARY_HOST" ]] && die "NODE_ROLE=secondary requires PRIMARY_HOST to be set"

  info "Step 8: Joining Technitium cluster via primary: ${PRIMARY_HOST}"

  local secondary_ip
  secondary_ip=$(hostname -I | awk '{print $1}')

  # ── Get primary cluster info to find TLS port ────────────────────────────
  local encoded_primary_pass
  encoded_primary_pass=$(url_encode "$PRIMARY_PASS")
  local primary_resp primary_status primary_token
  primary_resp=$(curl -sf --max-time 10 \
    "http://${PRIMARY_HOST}:${UI_PORT}/api/user/login?user=${ADMIN_USER}&pass=${encoded_primary_pass}&includeInfo=false") \
    || die "Could not reach primary at ${PRIMARY_HOST}:${UI_PORT}"

  primary_status=$(echo "$primary_resp" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status',''))")
  [[ "$primary_status" == "ok" ]] || {
    local pmsg
    pmsg=$(echo "$primary_resp" | python3 -c "import sys,json; print(json.load(sys.stdin).get('errorMessage','unknown'))")
    die "Primary login failed: ${pmsg}"
  }
  primary_token=$(echo "$primary_resp" | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

  # Get primary settings to find the TLS port and cluster URL
  local primary_settings primary_tls_enabled primary_tls_port
  primary_settings=$(curl -sf --max-time 10 "http://${PRIMARY_HOST}:${UI_PORT}/api/settings/get?token=${primary_token}")
  primary_tls_enabled=$(echo "$primary_settings" | python3 -c "
import sys,json
r=json.load(sys.stdin).get('response',{})
print(str(r.get('webServiceEnableTls','False')).lower())
")
  primary_tls_port=$(echo "$primary_settings" | python3 -c "
import sys,json
r=json.load(sys.stdin).get('response',{})
print(r.get('webServiceTlsPort','53443'))
")

  # Build the primary node URL
  local primary_node_url
  if [[ "$primary_tls_enabled" == "true" ]]; then
    # Use TLS with the primary's server domain
    local primary_server_domain
    primary_server_domain=$(echo "$primary_settings" | python3 -c "
import sys,json
r=json.load(sys.stdin).get('response',{})
print(r.get('dnsServerDomain',''))
")
    if [[ -n "$primary_server_domain" ]]; then
      primary_node_url="https://${primary_server_domain}:${primary_tls_port}/"
    else
      primary_node_url="https://${PRIMARY_HOST}:${primary_tls_port}/"
    fi
  else
    primary_node_url="http://${PRIMARY_HOST}:${UI_PORT}/"
  fi

  info "  Primary cluster URL: ${primary_node_url}"

  # ── Step 8a: Check if already in cluster ─────────────────────────────────
  local cluster_state cluster_initialized
  cluster_state=$(curl -sf --max-time 10 "http://127.0.0.1:${UI_PORT}/api/admin/cluster/state?token=${TOKEN}" 2>/dev/null) || true
  if [[ -n "$cluster_state" ]]; then
    cluster_initialized=$(echo "$cluster_state" | python3 -c "
import sys,json
r=json.load(sys.stdin).get('response',{})
print(str(r.get('clusterInitialized','False')).lower())
" 2>/dev/null) || true
    if [[ "$cluster_initialized" == "true" ]]; then
      success "  Already in cluster — skipping join"
      return
    fi
  fi

  # ── Step 8b: Join cluster from this node ─────────────────────────────────
  info "  Joining cluster from this node (may take a minute, includes TLS restart)..."
  local join_resp join_status join_err

  # Note: initJoin restarts the TLS web service when it completes, which
  # closes the HTTP response. So we treat an empty response as potential success.
  join_resp=$(curl -sk --max-time 180 -X POST "http://127.0.0.1:${UI_PORT}/api/admin/cluster/initJoin" \
    --data-urlencode "token=${TOKEN}" \
    --data-urlencode "secondaryNodeIpAddresses=${secondary_ip}" \
    --data-urlencode "primaryNodeUrl=${primary_node_url}" \
    --data-urlencode "primaryNodeIpAddress=${PRIMARY_HOST}" \
    --data-urlencode "primaryNodeUsername=${ADMIN_USER}" \
    --data-urlencode "primaryNodePassword=${PRIMARY_PASS}" \
    --data-urlencode "ignoreCertificateErrors=true" 2>/dev/null) || true

  join_status=$(echo "$join_resp" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status',''))" 2>/dev/null) || true
  join_err=$(echo "$join_resp" | python3 -c "import sys,json; print(json.load(sys.stdin).get('errorMessage',''))" 2>/dev/null) || true

  if [[ "$join_status" == "ok" ]]; then
    success "  Cluster join successful — this secondary is now in the cluster"
    return
  fi

  # Check for "already initialized" or "already exists" which are OK for re-runs
  if [[ "$join_err" == *"already"* ]] || [[ "$join_status" == "" && "$join_err" == "" ]]; then
    # Wait for TLS restart to complete and check actual state
    info "  Waiting for TLS restart to complete..."
    sleep 10
    wait_for_api
    # Re-login (TLS restart invalidates tokens)
    api_login "${ADMIN_USER}" "${ADMIN_PASS}"
    
    local check_state check_initialized check_nodes
    check_state=$(curl -sf --max-time 10 "http://127.0.0.1:${UI_PORT}/api/admin/cluster/state?token=${TOKEN}" 2>/dev/null) || true
    check_initialized=$(echo "$check_state" | python3 -c "
import sys,json
r=json.load(sys.stdin).get('response',{})
print(str(r.get('clusterInitialized','False')).lower())
" 2>/dev/null) || true
    check_nodes=$(echo "$check_state" | python3 -c "
import sys,json
nodes=json.load(sys.stdin).get('response',{}).get('clusterNodes',[])
print(len(nodes))
" 2>/dev/null) || true

    if [[ "$check_initialized" == "true" ]] && [[ "${check_nodes:-0}" -gt 1 ]]; then
      success "  Cluster join confirmed (${check_nodes} nodes in cluster)"
      return
    elif [[ "$check_initialized" == "true" ]]; then
      # Initialized but only self node — leave and retry
      warn "  Cluster partially initialized — leaving and retrying..."
      # Use HTTPS to leave since TLS is now enabled
      curl -sk --max-time 10 -X POST "https://127.0.0.1:53443/api/admin/cluster/secondary/leave?token=${TOKEN}" >/dev/null 2>&1 || true
      sleep 5
      # Re-login and retry
      api_login "${ADMIN_USER}" "${ADMIN_PASS}"
      join_resp=$(curl -sk --max-time 180 -X POST "http://127.0.0.1:${UI_PORT}/api/admin/cluster/initJoin" \
        --data-urlencode "token=${TOKEN}" \
        --data-urlencode "secondaryNodeIpAddresses=${secondary_ip}" \
        --data-urlencode "primaryNodeUrl=${primary_node_url}" \
        --data-urlencode "primaryNodeIpAddress=${PRIMARY_HOST}" \
        --data-urlencode "primaryNodeUsername=${ADMIN_USER}" \
        --data-urlencode "primaryNodePassword=${PRIMARY_PASS}" \
        --data-urlencode "ignoreCertificateErrors=true" 2>/dev/null) || true
      sleep 10
      wait_for_api
      api_login "${ADMIN_USER}" "${ADMIN_PASS}" 
      check_state=$(curl -sf --max-time 10 "http://127.0.0.1:${UI_PORT}/api/admin/cluster/state?token=${TOKEN}" 2>/dev/null) || true
      check_initialized=$(echo "$check_state" | python3 -c "
import sys,json
r=json.load(sys.stdin).get('response',{})
print(str(r.get('clusterInitialized','')).lower())
" 2>/dev/null) || true
      check_nodes=$(echo "$check_state" | python3 -c "
import sys,json
print(len(json.load(sys.stdin).get('response',{}).get('clusterNodes',[])))
" 2>/dev/null) || true
      if [[ "$check_initialized" == "true" ]] && [[ "${check_nodes:-0}" -gt 1 ]]; then
        success "  Cluster join confirmed on retry (${check_nodes} nodes)"
        return
      fi
    fi
  fi

  warn "  Cluster join: status='${join_status}' — ${join_err}"
  warn "  Complete manually at: http://${secondary_ip}:${UI_PORT} → Settings → Cluster → Initialize/Join"
  return

  # ── Step 8c: Mirror primary zones via AXFR for local resilience ───────────
  info "  Mirroring primary zones for local resolution resilience..."
  local zones_json
  zones_json=$(curl -sf --max-time 10 "http://${PRIMARY_HOST}:${UI_PORT}/api/zones/list?token=${primary_token}") || true

  if [[ -n "$zones_json" ]]; then
    python3 << PYEOF
import json, urllib.request, urllib.parse, sys

try:
    zones_data = json.loads("""${zones_json}""")
except Exception as e:
    print(f"  [WARN] Could not parse zones: {e}", file=sys.stderr)
    sys.exit(0)

zones    = zones_data.get("zones", [])
ui_port  = "${UI_PORT}"
token    = "${TOKEN}"
primary  = "${PRIMARY_HOST}"
mirrored = 0

for z in zones:
    zname = z.get("name", "")
    ztype = z.get("type", "")
    if ztype.lower() != "primary" or not zname:
        continue
    params = urllib.parse.urlencode({
        "token": token,
        "zone":  zname,
        "type":  "Secondary",
        "primaryNameServerAddresses": primary
    })
    req = urllib.request.Request(
        f"http://127.0.0.1:{ui_port}/api/zones/create",
        data=params.encode(), method="POST"
    )
    try:
        urllib.request.urlopen(req)
        print(f"  [OK] Mirrored zone: {zname}")
        mirrored += 1
    except Exception as e:
        print(f"  [WARN] Zone {zname}: {e}", file=sys.stderr)

print(f"  Mirrored {mirrored} zone(s)")
PYEOF
  else
    warn "  Could not fetch zone list from primary — zone mirroring skipped"
  fi

  # ── Step 8d: Allow AXFR from this secondary on the primary ────────────────
  info "  Configuring zone transfer from primary..."
  curl -sf --max-time 10 -X POST "http://${PRIMARY_HOST}:${UI_PORT}/api/settings/set" \
    --data-urlencode "token=${primary_token}" \
    --data-urlencode "zoneTransferAllowedNetworks=${secondary_ip}" >/dev/null 2>&1 || true

  success "Cluster join + zone sync complete (secondary ← ${PRIMARY_HOST})"
}


# =============================================================================
# ── STEP 9: Firewall ─────────────────────────────────────────────────────────
# =============================================================================
step9_firewall() {
  info "Step 9: Configuring UFW firewall"

  if ! command -v ufw >/dev/null 2>&1; then
    warn "ufw not found — skipping firewall config"
    return
  fi

  ufw --force reset >/dev/null
  ufw default deny incoming  >/dev/null
  ufw default allow outgoing >/dev/null

  # SSH — allow from local net only
  ufw allow from "${LOCAL_CIDR}" to any port 22 proto tcp >/dev/null

  # DNS — allow from local net
  ufw allow from "${LOCAL_CIDR}" to any port 53 proto tcp >/dev/null
  ufw allow from "${LOCAL_CIDR}" to any port 53 proto udp >/dev/null

  # DoT — allow from local net
  ufw allow from "${LOCAL_CIDR}" to any port 853 >/dev/null

  # Web UI — local only
  ufw allow from "${LOCAL_CIDR}" to any port "${UI_PORT}" proto tcp >/dev/null

  # DoH on 443 — allow from local net
  ufw allow from "${LOCAL_CIDR}" to any port 443 proto tcp >/dev/null

  ufw --force enable >/dev/null
  success "Firewall configured (local: ${LOCAL_CIDR})"
}

# =============================================================================
# ── STEP 10: Validate ────────────────────────────────────────────────────────
# =============================================================================
step10_validate() {
  info "Step 10: Validation"

  local ip
  ip=$(hostname -I | awk '{print $1}')

  # ── Find a working DNS query tool ───────────────────────────────────────────
  # Use full paths to avoid sudo PATH truncation hiding installed binaries,
  # then fall back to nslookup (always present), then python3 as last resort.
  local dig_cmd=""
  for candidate in /usr/bin/dig /usr/local/bin/dig dig; do
    if "$candidate" -v >/dev/null 2>&1; then
      dig_cmd="$candidate"
      break
    fi
  done

  # ── Resolution test helper ───────────────────────────────────────────────────
  # resolve_test DOMAIN → prints first answer or empty string
  resolve_test() {
    local domain="$1"
    if [[ -n "$dig_cmd" ]]; then
      "$dig_cmd" @127.0.0.1 "$domain" +short +time=3 2>/dev/null | head -1
    elif command -v nslookup >/dev/null 2>&1; then
      nslookup "$domain" 127.0.0.1 2>/dev/null \
        | awk '/^Address: / && !/127\.0\.0\.1/ { print $2; exit }'
    else
      # python3 is always present on Pi OS — use it as last resort
      python3 -c "
import socket, sys
try:
    print(socket.getaddrinfo('$domain', None)[0][4][0])
except: pass
" 2>/dev/null
    fi
  }

  # Report which tool we're using
  if [[ -n "$dig_cmd" ]]; then
    info "Using query tool: ${dig_cmd}"
  elif command -v nslookup >/dev/null 2>&1; then
    info "dig not found in PATH — falling back to nslookup"
    apt-get install -y -qq dnsutils >/dev/null 2>&1 || true   # best-effort install
  else
    info "dig/nslookup not found — falling back to python3 socket (limited)"
  fi

  # ── Test 1: forward resolution ───────────────────────────────────────────────
  local result
  result=$(resolve_test "google.com")
  if [[ -n "$result" ]]; then
    success "DNS resolution OK: google.com → ${result}"
  else
    warn "DNS resolution returned empty — blocklists may still be loading, or check: journalctl -u ${DNS_SERVICE} -n 50"
  fi

  # ── Test 2: ad domain is blocked ─────────────────────────────────────────────
  # Note: blocklists download async after setup, so this may not be instant.
  # NxDomain blocking returns empty; 0.0.0.0 blocking returns that address.
  result=$(resolve_test "doubleclick.net")
  if [[ -z "$result" ]] || [[ "$result" == "0.0.0.0" ]] || [[ "$result" == "::" ]]; then
    success "Blocking OK: doubleclick.net is blocked"
  else
    warn "doubleclick.net resolved to '${result}' — blocklists may still be downloading (check UI in ~1 min)"
  fi

  # ── Test 3: service status ────────────────────────────────────────────────────
  if systemctl is-active --quiet "${DNS_SERVICE}"; then
    success "Service ${DNS_SERVICE} is active"
  else
    warn "Service ${DNS_SERVICE} is not active — check: journalctl -u ${DNS_SERVICE} -n 50"
  fi
}

# =============================================================================
# =============================================================================
# ── STEP 11: Auto-update timer ───────────────────────────────────────────────
# =============================================================================
step11_auto_update() {
  [[ "${AUTO_UPDATE,,}" != "true" ]] && { info "Step 11: Auto-update disabled (AUTO_UPDATE=false)"; return; }

  info "Step 11: Deploying auto-update system (2-day release delay)"

  local SCRIPT_PATH="/usr/local/bin/technitium-auto-update.sh"
  local SERVICE_FILE="/etc/systemd/system/technitium-auto-update.service"
  local TIMER_FILE="/etc/systemd/system/technitium-auto-update.timer"

  # ── 11a. Deploy the updater script ──────────────────────────────────────────
  cat > "${SCRIPT_PATH}" << 'UPDATER_EOF'
#!/usr/bin/env bash
# Technitium DNS Server — Safe Auto-Updater
# Fetches latest release from GitHub, upgrades if ≥2 days old.
set -euo pipefail
LOG_TAG="technitium-auto-update"
log()    { echo "$*" | systemd-cat -t "$LOG_TAG" -p info;    echo "[INFO] $*"; }
warn()   { echo "$*" | systemd-cat -t "$LOG_TAG" -p warning; echo "[WARN] $*"; }
err()    { echo "$*" | systemd-cat -t "$LOG_TAG" -p err;     echo "[ERROR] $*" >&2; }
# 1. Read current version
CURRENT_VERSION=""
[[ -f /etc/dns/DnsServerApp.deps.json ]] && CURRENT_VERSION=$(grep -oP '"version"\s*:\s*"\K[^"]+' /etc/dns/DnsServerApp.deps.json 2>/dev/null | head -1 || true)
[[ -z "$CURRENT_VERSION" ]] && { err "Cannot determine installed version"; exit 1; }
log "Currently installed: v${CURRENT_VERSION}"
# 2. Fetch latest release from GitHub
LATEST_JSON=$(curl -sf --max-time 30 -H "Accept: application/vnd.github.v3+json" \
  "https://api.github.com/repos/TechnitiumSoftware/DnsServer/releases/latest" 2>/dev/null) \
  || { err "Failed to fetch latest release info"; exit 1; }
LATEST_VERSION=$(echo "$LATEST_JSON" | python3 -c "import sys,json; t=json.load(sys.stdin).get('tag_name',''); print(t.lstrip('v'))" 2>/dev/null || true)
PUBLISHED_AT=$(echo "$LATEST_JSON" | python3 -c "import sys,json; print(json.load(sys.stdin).get('published_at',''))" 2>/dev/null || true)
[[ -z "$LATEST_VERSION" ]] && { err "Could not parse latest version"; exit 1; }
log "Latest available:  v${LATEST_VERSION} (published: ${PUBLISHED_AT})"
# 3. Compare versions
LOWER=$(printf "%s\n%s\n" "$CURRENT_VERSION" "$LATEST_VERSION" | sort -V | head -1)
if [[ "$LOWER" == "$LATEST_VERSION" ]] || [[ "$CURRENT_VERSION" == "$LATEST_VERSION" ]]; then
  log "Already running latest version (v${CURRENT_VERSION}) — nothing to do"; exit 0
fi
log "Upgrade available: v${CURRENT_VERSION} → v${LATEST_VERSION}"
# 4. Enforce 2-day safety delay
if [[ -n "$PUBLISHED_AT" ]]; then
  PUB_EPOCH=$(date -d "$PUBLISHED_AT" +%s 2>/dev/null || true)
  NOW_EPOCH=$(date +%s)
  if [[ -n "$PUB_EPOCH" ]]; then
    AGE_HOURS=$(( (NOW_EPOCH - PUB_EPOCH) / 3600 ))
    if (( AGE_HOURS < 48 )); then
      REMAINING=$(( 48 - AGE_HOURS ))
      log "Release v${LATEST_VERSION} is only ${AGE_HOURS}h old — waiting ${REMAINING}h more"; exit 0
    fi
    log "Release v${LATEST_VERSION} is ${AGE_HOURS}h old — safety delay passed"
  fi
fi
# 5. Perform upgrade
log "Starting upgrade to v${LATEST_VERSION}..."
systemctl stop dns 2>/dev/null || true; sleep 2
UPGRADE_OUTPUT=$(bash <(curl -fsSL https://download.technitium.com/dns/install.sh) 2>&1) || {
  err "Upgrade failed: ${UPGRADE_OUTPUT}"; systemctl start dns 2>/dev/null || true; exit 1; }
systemctl start dns 2>/dev/null || true
# 6. Verify
NEW_VERSION=""
[[ -f /etc/dns/DnsServerApp.deps.json ]] && NEW_VERSION=$(grep -oP '"version"\s*:\s*"\K[^"]+' /etc/dns/DnsServerApp.deps.json 2>/dev/null | head -1 || true)
[[ -n "$NEW_VERSION" ]] && log "Upgrade complete: v${CURRENT_VERSION} → v${NEW_VERSION}" || warn "Could not verify new version"
sleep 3
systemctl is-active --quiet dns && log "Service is active after upgrade" || warn "Service not active after upgrade"
exit 0
UPDATER_EOF

  chmod 755 "${SCRIPT_PATH}"
  success "  Deployed updater script: ${SCRIPT_PATH}"

  # ── 11b. Deploy systemd service unit ──────────────────────────────────────
  cat > "${SERVICE_FILE}" << 'SERVICE_EOF'
[Unit]
Description=Technitium DNS Server Auto-Updater
Wants=network-online.target
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/bin/technitium-auto-update.sh
StandardOutput=journal
StandardError=journal
TimeoutStartSec=300
Restart=no
SERVICE_EOF

  success "  Deployed service unit: ${SERVICE_FILE}"

  # ── 11c. Deploy systemd timer unit ────────────────────────────────────────
  cat > "${TIMER_FILE}" << 'TIMER_EOF'
[Unit]
Description=Daily check for Technitium updates (2-day release delay enforced in script)
[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=3600
Persistent=true
[Install]
WantedBy=timers.target
TIMER_EOF

  success "  Deployed timer unit: ${TIMER_FILE}"

  # ── 11d. Enable and start the timer ───────────────────────────────────────
  systemctl daemon-reload
  systemctl enable technitium-auto-update.timer 2>/dev/null
  systemctl start technitium-auto-update.timer 2>/dev/null

  if systemctl is-active --quiet technitium-auto-update.timer; then
    success "  Timer is active — runs daily at 04:00"
  else
    warn "  Timer could not be started — check: systemctl status technitium-auto-update.timer"
  fi

  local next_run
  next_run=$(systemctl show technitium-auto-update.timer -p NextElapseUSecRealtime --value 2>/dev/null || echo "unknown")
  info "  Next scheduled check: ${next_run}"
}

# =============================================================================
# ── SUMMARY ──────────────────────────────────────────────────────────────────
# =============================================================================
print_summary() {
  # Build an array of "iface:ip" pairs for all non-loopback IPv4 interfaces
  # Uses ip -4 -o addr show (one line per address, easy to parse)
  local -a iface_ips=()
  while IFS= read -r line; do
    local iface ip
    iface=$(awk '{print $2}' <<< "$line")
    ip=$(awk '{print $4}' <<< "$line" | cut -d'/' -f1)
    [[ "$iface" == "lo" ]] && continue
    [[ -z "$ip" ]]         && continue
    iface_ips+=("${iface}:${ip}")
  done < <(ip -4 -o addr show)

  # Deduplicate by IP (an interface can have multiple IPs)
  local -a unique_ips=()
  local seen_ip=""
  for entry in "${iface_ips[@]}"; do
    local entry_ip="${entry#*:}"
    if [[ "$seen_ip" != *"${entry_ip}"* ]]; then
      unique_ips+=("$entry")
      seen_ip="${seen_ip} ${entry_ip}"
    fi
  done

  # Primary IP = first non-loopback address (used for next-steps hints)
  local primary_ip
  primary_ip="${unique_ips[0]#*:}"

  echo ""
  echo -e "${GREEN}══════════════════════════════════════════════════════${NC}"
  echo -e "${GREEN}   Technitium DNS Node — Setup Complete${NC}"
  echo -e "${GREEN}══════════════════════════════════════════════════════${NC}"
  echo ""
  echo -e "  Role:          ${CYAN}${NODE_ROLE}${NC}"
  echo -e "  Blocklist:     ${CYAN}${BLOCKLIST_PROFILE}${NC}"
  echo -e "  Forwarder:     ${CYAN}${FORWARDER_1:-none (recursive)}${NC}"
  [[ "$NODE_ROLE" == "secondary" ]] && \
  echo -e "  Primary:       ${CYAN}${PRIMARY_HOST}${NC}"
  echo ""

  # Per-interface access URLs
  echo -e "  ${YELLOW}Interfaces:${NC}"
  for entry in "${unique_ips[@]}"; do
    local iface ip
    iface="${entry%%:*}"
    ip="${entry#*:}"
    printf "  ${CYAN}%-8s${NC}  Web UI  → ${GREEN}http://%s:%s${NC}\n"  "$iface" "$ip" "$UI_PORT"
    printf "           DNS     → ${GREEN}%s:53${NC}\n"                   "$ip"
    printf "           DoH     → ${GREEN}https://%s/dns-connect${NC}\n"    "$ip"
    printf "           DoT     → ${GREEN}tls://%s:853${NC}\n"            "$ip"
    echo ""
  done

  echo -e "  ${YELLOW}Next steps:${NC}"
  echo -e "  1. Point your router DHCP to use ${primary_ip} (and optionally"
  echo -e "     additional IPs above) as DNS servers"
  echo -e "  2. Log into the UI and review query logs"
  echo -e "  3. Add custom allowlist/blocklist entries as needed"
  echo -e "  4. For additional nodes:"
  echo -e "       NODE_ROLE=secondary PRIMARY_HOST=${primary_ip} \\"
  echo -e "       ADMIN_PASS='${ADMIN_PASS}' bash technitium-setup.sh"
  echo ""
  echo -e "${GREEN}══════════════════════════════════════════════════════${NC}"
}

# =============================================================================
# ── MAIN ─────────────────────────────────────────────────────────────────────
# =============================================================================
main() {
  echo ""
  echo -e "${CYAN}Technitium DNS Bootstrap — Role: ${NODE_ROLE}${NC}"
  echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
  echo ""

  step1_system_prep
  step2_install
  step3_base_config
  step4_forwarders
  step5_blocklists
  step6_allowlist
  step7_local_zone
  step8_zone_sync
  step9_firewall
  step10_validate
  step11_auto_update
  print_summary
}

main "$@"
