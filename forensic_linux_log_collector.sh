#!/usr/bin/env bash
# =============================================================================
# forensic_linux_log_collector.sh
# Forensic Log Collection & Parsing Script — Linux
# Author : Prem Basnet (Astra) | Vairav Technology Security Pvt. Ltd.
# Version: 2.0
# Purpose: Collect and parse ALL system logs from installation date to present
#          Output: Structured CSV + human-readable TXT report for forensic use
# =============================================================================

# No "set -e": a search with no matches or a missing source must never stop
# the collection partway through.
set -uo pipefail
umask 077          # evidence is readable by the collecting user only

MEMORY_DUMPER=""   # optional path to AVML for a full RAM image
USE_ICONS=1
BROWSER_ARTIFACTS=0   # opt-in: personal data
IOC_FILE=""           # optional domains / extension IDs, one per line
SKIP_PACKAGE_VERIFY=0
[[ "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" =~ [Uu][Tt][Ff]-?8 ]] || USE_ICONS=0

# ─── CONFIGURATION ──────────────────────────────────────────────────────────
SCRIPT_VERSION="3.0"
REPORT_LIMIT=500   # newest lines shown per log section in the TXT report
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
HOSTNAME_VAL=$(hostname)
OUTPUT_DIR="./forensic_logs_${HOSTNAME_VAL}_${TIMESTAMP}"
REPORT_FILE="${OUTPUT_DIR}/FORENSIC_REPORT_${HOSTNAME_VAL}_${TIMESTAMP}.txt"
CSV_DIR="${OUTPUT_DIR}/csv"
RAW_DIR="${OUTPUT_DIR}/raw"
SUMMARY_FILE="${OUTPUT_DIR}/SUMMARY.txt"

# Colors
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

# ─── HELPERS ────────────────────────────────────────────────────────────────
icon() { if (( USE_ICONS )); then printf '%s ' "$1"; fi; }
log_info()    { echo -e "${GREEN}$(icon ✅)[INFO]${NC}  $*"; }
log_warn()    { echo -e "${YELLOW}$(icon ⚠️)[WARN]${NC}  $*"; }
# Quote one CSV field per argument and print the row
csv_row() {
    local out="" v
    for v in "$@"; do v=${v//\"/\"\"}; v=${v//$'\n'/ }; out+="\"${v}\","; done
    printf '%s\n' "${out%,}"
}
AWK_CSV='function csv(v){ gsub(/"/, "\"\"", v); return "\"" v "\"" }'
log_section() { echo -e "\n${CYAN}${BOLD}══════════════════════════════════════════════════════${NC}"; \
                echo -e "${CYAN}${BOLD}  $(icon "$(section_icon "$*")")$*${NC}"; \
                echo -e "${CYAN}${BOLD}══════════════════════════════════════════════════════${NC}"; }

section_icon() {
    case "$1" in
        *Volatile*|*Memory*) echo "🧠" ;;  *Install*)  echo "📅" ;;
        *Authentication*)    echo "🔑" ;;  *Kernel*)   echo "⚙️" ;;
        *Security*)          echo "🛡️" ;;  *Application*) echo "📦" ;;
        *Network*)           echo "🌐" ;;  *Audit*)    echo "📋" ;;
        *Integrity*)         echo "🔍" ;;  *Process*)  echo "🧩" ;;
        *Persistence*)       echo "🚪" ;;
        *Browser*)           echo "🧭" ;;  *Login*)    echo "👤" ;;  *Summary*)  echo "📊" ;;
        *)                   echo "📁" ;;
    esac
}

banner() {
cat << 'EOF'
 ╔═══════════════════════════════════════════════════════════╗
 ║   FORENSIC LINUX LOG COLLECTOR v3.0                       ║
 ║   Vairav Technology Security Pvt. Ltd.                    ║
 ║   Full-spectrum log acquisition — install date to now     ║
 ╚═══════════════════════════════════════════════════════════╝
EOF
}

write_report_header() {
    cat >> "$REPORT_FILE" << EOF
================================================================================
  FORENSIC LOG COLLECTION REPORT
  Host         : ${HOSTNAME_VAL}
  Collected By : forensic_linux_log_collector.sh v${SCRIPT_VERSION}
  Collection   : $(date -u "+%Y-%m-%d %H:%M:%S UTC")
  Analyst      : ${USER:-unknown}
  OS           : $(uname -a)
================================================================================

EOF
}

section_header() {
    local title="$1"
    echo "" >> "$REPORT_FILE"
    echo "################################################################################" >> "$REPORT_FILE"
    echo "## ${title}" >> "$REPORT_FILE"
    echo "## Generated: $(date -u '+%Y-%m-%d %H:%M:%S UTC')" >> "$REPORT_FILE"
    echo "################################################################################" >> "$REPORT_FILE"
}

csv_header() {
    local file="$1"; shift
    echo "$@" > "${CSV_DIR}/${file}"
}

safe_run() {
    # Run a command; suppress errors silently
    eval "$1" 2>/dev/null || true
}

# List a log and its rotations (name.1, name-YYYYMMDD, compressed), oldest first
log_files() {
    local dir base
    dir=$(dirname "$1"); base=$(basename "$1")
    find "$dir" -maxdepth 1 -type f \( -name "$base" -o -name "${base}.[0-9]*" -o -name "${base}-[0-9]*" \) \
        -printf '%T@ %p\n' 2>/dev/null | sort -n | cut -d' ' -f2-
}

has_log() { [[ -n "$(log_files "$1")" ]]; }

# Print the full content of each named log, including rotations
log_stream() {
    local base f
    for base in "$@"; do
        while IFS= read -r f; do
            case "$f" in
                *.gz)  gzip  -dc  "$f" ;;
                *.bz2) bzip2 -dc  "$f" ;;
                *.xz)  xz    -dc  "$f" ;;
                *.zst) zstd  -dcq "$f" ;;
                *)     cat "$f" ;;
            esac 2>/dev/null
        done < <(log_files "$base")
    done
}

# Authentication messages: auth.log / secure, else the journal (hosts without
# rsyslog), else /var/log/messages
auth_stream() {
    if has_log /var/log/auth.log || has_log /var/log/secure; then
        log_stream /var/log/auth.log /var/log/secure
    elif command -v journalctl &>/dev/null; then
        journalctl SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 --no-pager -o short 2>/dev/null
    else
        log_stream /var/log/messages
    fi
}

# Run last/lastb over the current and rotated login databases, newest first
last_all() {
    local cmd="$1" db="$2" f; shift 2
    log_files "$db" | tac | while IFS= read -r f; do
        "$cmd" "$@" -f "$f" 2>/dev/null | grep -Ev '^$|^[bw]tmp.* begins'
    done
}

# ─── SETUP ──────────────────────────────────────────────────────────────────
setup() {
    mkdir -p "${OUTPUT_DIR}" "${CSV_DIR}" "${RAW_DIR}"
    touch "$REPORT_FILE" "$SUMMARY_FILE"
    banner
    write_report_header
    log_info "Output directory: ${OUTPUT_DIR}"
}

# ─── 0. VOLATILE (IN-MEMORY) DATA — collected first, lost at reboot ─────────
acquire_memory_image() {
    [[ -n "$MEMORY_DUMPER" ]] || return 0
    log_section "0a. Full Memory Image"
    local image="${RAW_DIR}/memory.lime"
    if "$MEMORY_DUMPER" "$image"; then
        log_info "Memory image: ${image}"
        echo "Full memory image: ${image} (tool: ${MEMORY_DUMPER})" >> "$REPORT_FILE"
    else
        log_warn "Memory acquisition failed (needs root; kernel lockdown can block it)"
        echo "Full memory image: FAILED (tool: ${MEMORY_DUMPER})" >> "$REPORT_FILE"
    fi
}

collect_volatile() {
    log_section "0. Volatile (In-Memory) Data"
    section_header "0. VOLATILE (IN-MEMORY) DATA"
    local vdir="${RAW_DIR}/volatile"
    mkdir -p "$vdir"

    # In-memory logs: kernel ring buffer and the journal of the running boot
    dmesg -T > "${vdir}/dmesg.txt" 2>/dev/null
    if command -v journalctl &>/dev/null; then
        journalctl -b --no-pager -o short-iso-precise 2>/dev/null | gzip > "${vdir}/journal_current_boot.log.gz"
        [[ -d /run/log/journal ]] && cp -a /run/log/journal "${vdir}/run_log_journal" 2>/dev/null
    fi

    # Raw network and kernel state
    ss -tunap > "${vdir}/sockets.txt" 2>/dev/null
    cat /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 > "${vdir}/proc_net.txt" 2>/dev/null
    ip neigh show > "${vdir}/arp.txt" 2>/dev/null
    ip route show table all > "${vdir}/routes.txt" 2>/dev/null
    cat /proc/modules > "${vdir}/kernel_modules.txt" 2>/dev/null
    cat /proc/mounts > "${vdir}/mounts.txt" 2>/dev/null
    cat /proc/meminfo > "${vdir}/meminfo.txt" 2>/dev/null
    ls -la /dev/shm > "${vdir}/dev_shm.txt" 2>/dev/null
    command -v lsof &>/dev/null && lsof -nP > "${vdir}/open_files.txt" 2>/dev/null
    command -v w &>/dev/null && w > "${vdir}/logged_in.txt" 2>/dev/null

    # Per-process view straight from /proc
    csv_header "volatile_processes.csv" "pid,ppid,uid,exe,exe_deleted,exe_sha256,rwx_anon_regions,ld_preload,command_line,review_reasons"
    csv_header "volatile_deleted_open_files.csv" "pid,fd,target"
    local p pid ppid uid exe deleted hash rwx preload cmd fd target flagged=0
    local path name why anc anc_name depth std
    # inodes of TCP/UDP sockets, to spot shells wired to the network
    local inet_inodes
    inet_inodes=" $(awk 'FNR>1 && $10>0 {printf "%s ", $10}' /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 2>/dev/null)"
    local shells='^(sh|bash|dash|zsh|ksh|ash|busybox)$'
    local interpreters='^(sh|bash|dash|zsh|ksh|ash|busybox|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|nc(\..*)?|ncat|socat)$'
    local services='^(nginx|apache2|httpd|php-fpm.*|mysqld|mariadbd|postgres|java)$'
    # First pass: pipes and FIFOs held by network relay tools (mkfifo + nc style)
    local relays='^(nc(\..*)?|ncat|netcat|socat|openssl|telnet)$' net_pipes=" " q qexe qfd qid qt online
    for q in /proc/[0-9]*; do
        qexe=$(readlink "$q/exe" 2>/dev/null); qexe=${qexe% (deleted)}
        [[ "${qexe##*/}" =~ $relays ]] || continue
        online=0
        for qfd in "$q"/fd/*; do
            qt=$(readlink "$qfd" 2>/dev/null)
            [[ "$qt" == "socket:["* ]] || continue
            qt=${qt#socket:[}
            [[ "$inet_inodes" == *" ${qt%]} "* ]] && { online=1; break; }
        done
        (( online )) || continue
        for std in 0 1 2; do
            [[ -p "$q/fd/$std" ]] || continue
            qid=$(stat -Lc '%d:%i' "$q/fd/$std" 2>/dev/null) && net_pipes+="${qid}=${q#/proc/} "
        done
    done
    {
        echo "[Processes needing review]"
        for p in /proc/[0-9]*; do
            pid=${p#/proc/}
            [[ "$pid" == "$$" || "$pid" == "$BASHPID" ]] && continue
            [[ -r "$p/status" ]] || continue
            ppid=$(awk '/^PPid:/{print $2}' "$p/status" 2>/dev/null)
            uid=$(awk '/^Uid:/{print $2}' "$p/status" 2>/dev/null)
            exe=$(readlink "$p/exe" 2>/dev/null)
            deleted=no; [[ "$exe" == *" (deleted)" ]] && deleted=yes
            hash=""; [[ -n "$exe" ]] && hash=$(sha256sum "$p/exe" 2>/dev/null | cut -d' ' -f1)
            rwx=$(awk '$2 ~ /^rwx/ && ($6 == "" || $6 ~ /^\[heap|^\[stack|memfd:|\/dev\/shm/)' "$p/maps" 2>/dev/null | wc -l)
            preload=$(tr '\0' '\n' < "$p/environ" 2>/dev/null | sed -n 's/^LD_PRELOAD=//p')
            cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)
            why=""
            path=${exe% (deleted)}; name=${path##*/}
            [[ $deleted == yes ]] && why+="deleted executable; "
            [[ $rwx -gt 0 ]] && why+="writable+executable memory; "
            [[ -n $preload ]] && why+="LD_PRELOAD set; "
            [[ "$path" =~ ^(/tmp|/var/tmp|/dev/shm)/|/\.[^/]+|^/memfd: ]] && why+="runs from a temporary, hidden or memory-only location; "
            if [[ "$name" =~ $interpreters ]]; then
                for std in 0 1; do
                    target=$(readlink "$p/fd/$std" 2>/dev/null)
                    if [[ "$target" == "socket:["* ]]; then
                        target=${target#socket:[}; target=${target%]}
                        if [[ "$inet_inodes" == *" $target "* ]]; then
                            why+="shell or interpreter with input/output on a network socket (possible reverse shell); "
                            break
                        fi
                    fi
                done
            fi
            if [[ "$name" =~ $shells || "$name" =~ ^(python|perl|ruby|php)[0-9.]*$ ]]; then
                for std in 0 1; do
                    [[ -p "$p/fd/$std" ]] || continue
                    qid=$(stat -Lc '%d:%i' "$p/fd/$std" 2>/dev/null) || continue
                    if [[ "$net_pipes" == *" ${qid}="* ]]; then
                        qt=${net_pipes#* ${qid}=}
                        why+="shell or interpreter piped to a network tool (PID ${qt%% *}, possible reverse shell); "
                        break
                    fi
                done
            fi
            if [[ "$name" =~ $shells || "$name" =~ ^(nc(\..*)?|ncat|socat)$ ]]; then
                anc=$ppid
                for depth in 1 2 3 4 5; do
                    [[ -n "$anc" && "$anc" -gt 1 ]] || break
                    anc_name=$(cat "/proc/$anc/comm" 2>/dev/null)
                    if [[ "$anc_name" =~ $services ]]; then
                        why+="shell started under ${anc_name} (PID ${anc}); "
                        break
                    fi
                    anc=$(awk '/^PPid:/{print $2}' "/proc/$anc/status" 2>/dev/null)
                done
            fi
            why=${why%; }
            csv_row "$pid" "$ppid" "$uid" "$exe" "$deleted" "$hash" "$rwx" "$preload" "$cmd" "$why" >> "${CSV_DIR}/volatile_processes.csv"
            if [[ -n $why ]]; then
                flagged=$((flagged+1))
                echo "  PID=$pid PPID=$ppid UID=$uid EXE=$exe"
                echo "      WHY: $why"
                echo "      CMD: $cmd"
            fi
            for fd in "$p"/fd/*; do
                target=$(readlink "$fd" 2>/dev/null)
                [[ "$target" == *" (deleted)" ]] && csv_row "$pid" "${fd##*/}" "$target" >> "${CSV_DIR}/volatile_deleted_open_files.csv"
            done
        done
        echo "  Flagged processes: $flagged (review each one: legitimate software can match these checks)"
        echo ""
        find_hidden
        echo ""
        echo "[Kernel taint flag (0 = clean)]"
        echo "  $(cat /proc/sys/kernel/tainted 2>/dev/null)"
        echo ""
        echo "[/etc/ld.so.preload]"
        sed 's/^/  /' /etc/ld.so.preload 2>/dev/null || echo "  not present"
        echo ""
        echo "Raw in-memory data: ${vdir}"
    } >> "$REPORT_FILE"
}

# Cross-view check: a rootkit that filters directory listings still tends to
# answer a direct lookup by PID or module name
find_hidden() {
    local max i tgid listed m found=0
    csv_header "hidden_objects.csv" "type,id,name,detail"
    echo "[Hidden processes and kernel modules]"
    max=$(cat /proc/sys/kernel/pid_max 2>/dev/null || echo 32768)
    listed=" $(ls /proc 2>/dev/null | grep -E '^[0-9]+$' | tr '\n' ' ')"
    for (( i=2; i<=max; i++ )); do
        [[ -e /proc/$i/status ]] || continue
        [[ "$listed" == *" $i "* ]] && continue
        tgid=$(awk '/^Tgid:/{print $2}' "/proc/$i/status" 2>/dev/null)
        [[ "$tgid" == "$i" ]] || continue          # threads are never listed
        # ignore processes that started after the listing was taken
        ls /proc 2>/dev/null | grep -qx "$i" && continue
        [[ -e /proc/$i/status ]] || continue
        m=$(cat "/proc/$i/comm" 2>/dev/null)
        echo "  HIDDEN PROCESS PID=$i NAME=$m EXE=$(readlink "/proc/$i/exe" 2>/dev/null)"
        csv_row "process" "$i" "$m" "answers by PID but is missing from the /proc listing" >> "${CSV_DIR}/hidden_objects.csv"
        found=$((found+1))
    done
    # loadable modules have an initstate file in sysfs and a line in /proc/modules
    for m in /sys/module/*/initstate; do
        [[ -e "$m" ]] || continue
        m=${m%/initstate}; m=${m##*/}
        grep -q "^${m} " /proc/modules 2>/dev/null && continue
        echo "  HIDDEN KERNEL MODULE: $m"
        csv_row "kernel_module" "" "$m" "present in /sys/module but missing from /proc/modules" >> "${CSV_DIR}/hidden_objects.csv"
        found=$((found+1))
    done
    echo "  Hidden objects found: $found"
    echo "  Zero does not rule out a rootkit; analyse a RAM image (--memory-dumper) if one is suspected."
}

# ─── SYSTEM INSTALLATION DATE ───────────────────────────────────────────────
get_install_date() {
    log_section "Detecting System Installation Date"
    local install_date=""

    # Method 1: filesystem root inode creation
    if stat / &>/dev/null; then
        install_date=$(stat / 2>/dev/null | grep -iE "(birth|create): *[0-9]" | awk '{print $2, $3}' | head -1)
    fi

    # Method 2: dpkg log (Debian/Ubuntu)
    if [[ -z "$install_date" ]] && [[ -f /var/log/dpkg.log ]]; then
        install_date=$(head -1 /var/log/dpkg.log | awk '{print $1, $2}')
    fi

    # Method 3: oldest installed rpm package (RHEL/CentOS)
    if [[ -z "$install_date" ]] && command -v rpm &>/dev/null; then
        local epoch
        epoch=$(rpm -qa --queryformat '%{INSTALLTIME}\n' 2>/dev/null | grep -E '^[0-9]+$' | sort -n | head -1)
        [[ -n "$epoch" ]] && install_date=$(date -d "@${epoch}" '+%Y-%m-%d %H:%M:%S %z')
    fi

    # Method 4: /lost+found ctime
    if [[ -z "$install_date" ]]; then
        install_date=$(stat /lost+found 2>/dev/null | grep Change | awk '{print $2, $3}' | head -1)
    fi

    # Method 5: oldest entry in /var/log
    if [[ -z "$install_date" ]]; then
        install_date=$(ls -lt /var/log/ 2>/dev/null | tail -1 | awk '{print $6, $7, $8}')
    fi

    INSTALL_DATE="${install_date:-Unknown}"
    log_info "Estimated install date: ${INSTALL_DATE}"

    section_header "SYSTEM INSTALLATION DATE"
    {
        echo "Hostname           : ${HOSTNAME_VAL}"
        echo "Estimated Install  : ${INSTALL_DATE}"
        echo "Current Date/Time  : $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
        echo "Uptime             : $(uptime -p 2>/dev/null || uptime)"
        echo "Kernel             : $(uname -r)"
        echo "OS Release         : $(cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d= -f2 | tr -d '"')"
        echo "Architecture       : $(uname -m)"
    } >> "$REPORT_FILE"
}

# ─── 1. SYSTEM INFORMATION ──────────────────────────────────────────────────
collect_system_info() {
    log_section "1. System Information"
    section_header "1. SYSTEM INFORMATION"

    {
        echo "[Hardware]"
        echo "CPU      : $(grep 'model name' /proc/cpuinfo 2>/dev/null | head -1 | cut -d: -f2 | xargs)"
        echo "CPU Cores: $(nproc 2>/dev/null)"
        echo "RAM      : $(free -h 2>/dev/null | awk '/^Mem/{print $2}')"
        echo "Swap     : $(free -h 2>/dev/null | awk '/^Swap/{print $2}')"
        echo ""
        echo "[Disk Layout]"
        lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT 2>/dev/null || df -h 2>/dev/null
        echo ""
        echo "[Network Interfaces]"
        ip addr show 2>/dev/null | grep -E "^[0-9]+:|inet " | awk '{print $1,$2}' || ifconfig 2>/dev/null
        echo ""
        echo "[Routing Table]"
        ip route show 2>/dev/null || netstat -rn 2>/dev/null
    } >> "$REPORT_FILE"

    # CSV
    csv_header "system_users.csv" "username,uid,gid,home,shell,last_login"
    while IFS=: read -r user pass uid gid gecos home shell; do
        last_login=$(last "$user" 2>/dev/null | head -1 | awk '{print $4,$5,$6,$7}' || echo "never")
        echo "\"${user}\",\"${uid}\",\"${gid}\",\"${home}\",\"${shell}\",\"${last_login}\"" >> "${CSV_DIR}/system_users.csv"
    done < /etc/passwd
}

# ─── 2. AUTHENTICATION & LOGIN LOGS ────────────────────────────────────────
collect_auth_logs() {
    log_section "2. Authentication & Login Logs"
    section_header "2. AUTHENTICATION & LOGIN LOGS"

    # Successful logins
    csv_header "auth_successful_logins.csv" "timestamp,username,source_ip,terminal,pid,status"
    {
        echo "[Successful Logins — newest 200]"
        last_all last /var/log/wtmp -F -i | \
        awk "$AWK_CSV"'
        $1!="reboot" && $1!="shutdown" && $1!="runlevel" {
            ip = ($3 ~ /^[0-9a-fA-F.:]+$/ && $3 ~ /[.:]/) ? $3 : ""
            start = ip=="" ? 3 : 4
            ts=$start" "$(start+1)" "$(start+2)" "$(start+3)" "$(start+4)
            printf "  %-25s %-15s %-20s %s\n", ts, $1, ip, $2
            print csv(ts)","csv($1)","csv(ip)","csv($2)","csv("")","csv("success") >> "/dev/fd/3"
        }' 3>> "${CSV_DIR}/auth_successful_logins.csv" | awk 'NR<=200'
    } >> "$REPORT_FILE"

    # Failed logins
    csv_header "auth_failed_logins.csv" "timestamp,username,source_ip,method,pid"
    {
        echo ""
        echo "[Failed Login Attempts]"
        auth_stream | grep -i "failed\|invalid\|authentication failure\|FAILED" 2>/dev/null | \
        awk '
        function csv(v) { gsub(/"/, "\"\"", v); return "\"" v "\"" }
        {
            # ISO 8601 or traditional "Mon DD HH:MM:SS" syslog timestamp
            ts = ($1 ~ /^[0-9][0-9][0-9][0-9]-/) ? $1 : $1" "$2" "$3
            user="unknown"; ip="unknown"; method="unknown"; pid=""
            for(i=1;i<=NF;i++){
                if($i ~ /^user=./)  user=substr($i,6)
                if($i ~ /^rhost=./) ip=substr($i,7)
                if($i == "from" && i<NF) ip=$(i+1)
            }
            # sshd: "Failed <method> for [invalid user] <name> from", "Invalid user <name> from"
            if(match($0, /Failed [^ ]+ for (invalid user )?[^ ]+ from/)) {
                n=split(substr($0,RSTART,RLENGTH), w, " "); method=w[2]; user=w[n-1]
            } else if(match($0, /[Ii]nvalid user [^ ]+ from/)) {
                split(substr($0,RSTART,RLENGTH), w, " "); user=w[3]
            } else if($0 ~ /authentication failure/) method="pam"
            if(match($0, /\[[0-9]+\]:/)) pid=substr($0,RSTART+1,RLENGTH-3)
            printf "[%s] User=%-20s IP=%-18s MSG=%s\n", ts, user, ip, $0
            print csv(ts)","csv(user)","csv(ip)","csv(method)","csv(pid) >> "/dev/fd/3"
        }' 3>> "${CSV_DIR}/auth_failed_logins.csv" | tail -n "$REPORT_LIMIT"
    } >> "$REPORT_FILE"

    # SSH logins
    csv_header "ssh_logins.csv" "timestamp,event,username,source_ip,port,key_fingerprint"
    {
        echo ""
        echo "[SSH Login Activity]"
        auth_stream | grep -E "sshd" | grep -Ei "accepted|failed|disconnect|invalid" | \
        awk "$AWK_CSV"'
        {
            ts = ($1 ~ /^[0-9][0-9][0-9][0-9]-/) ? $1 : $1" "$2" "$3
            event="OTHER"; user=""; ip=""; port=""; key=""
            if($0 ~ /Accepted /) event="ACCEPTED"
            else if($0 ~ /Failed /) event="FAILED"
            else if($0 ~ /[Ii]nvalid user/) event="INVALID"
            else if($0 ~ /[Dd]isconnect/) event="DISCONNECT"
            if(match($0, /(for|[Ii]nvalid user|authenticating user|Disconnected from user) (invalid user )?[^ ]+ (from |[0-9a-fA-F.:]+ port)/)) {
                n=split(substr($0,RSTART,RLENGTH), w, " ")
                user = (w[n]=="from") ? w[n-1] : w[n-2]
            }
            for(i=1;i<NF;i++){
                if($i=="from" && $(i+1) ~ /^[0-9a-fA-F.:]+$/) ip=$(i+1)
                if($i=="user" && $(i+3)=="port") ip=$(i+2)
                if($i=="port") { port=$(i+1); gsub(/[^0-9]/,"",port) }
            }
            if(match($0, /SHA256:[A-Za-z0-9+\/=]+/)) key=substr($0,RSTART,RLENGTH)
            printf "[%s] %-12s User=%-20s IP=%s\n", ts, event, user, ip
            print csv(ts)","csv(event)","csv(user)","csv(ip)","csv(port)","csv(key) >> "/dev/fd/3"
        }' 3>> "${CSV_DIR}/ssh_logins.csv" | tail -n "$REPORT_LIMIT"
    } >> "$REPORT_FILE"

    # Sudo usage
    csv_header "sudo_usage.csv" "timestamp,user,run_as,command,tty,status"
    {
        echo ""
        echo "[Sudo Command Usage]"
        auth_stream | grep -E "sudo(\[[0-9]+\])?: .*COMMAND=" | \
        awk "$AWK_CSV"'
        function field(name,   v) { if(match($0, name "=[^;]*")) { v=substr($0,RSTART+length(name)+1,RLENGTH-length(name)-1); sub(/ +$/,"",v) } return v }
        {
            ts = ($1 ~ /^[0-9][0-9][0-9][0-9]-/) ? $1 : $1" "$2" "$3
            user=""; if(match($0, /sudo(\[[0-9]+\])?: +[^ ]+ :/)) { n=split(substr($0,RSTART,RLENGTH), w, " "); user=w[2] }
            cmd=substr($0, index($0,"COMMAND=")+8)
            status="allowed"; if($0 ~ /NOT in sudoers|incorrect password|command not allowed|authentication failure/) status="denied"
            printf "[%s] %s\n", ts, $0
            print csv(ts)","csv(user)","csv(field("USER"))","csv(cmd)","csv(field("TTY"))","csv(status) >> "/dev/fd/3"
        }' 3>> "${CSV_DIR}/sudo_usage.csv" | tail -n "$REPORT_LIMIT"
    } >> "$REPORT_FILE"
}

# ─── 3. SYSTEM/KERNEL LOGS ──────────────────────────────────────────────────
collect_system_logs() {
    log_section "3. System / Kernel Logs"
    section_header "3. SYSTEM / KERNEL LOGS"

    csv_header "kernel_events.csv" "timestamp,log_level,subsystem,message"

    {
        echo "[Kernel Ring Buffer — Notable Events]"
        dmesg --time-format iso 2>/dev/null | grep -E -i "error|warn|fail|oops|panic|killed|oom|hardware|usb|eth|nvme|sda|segfault|call trace" | \
        awk "$AWK_CSV"'
        {
            ts=$1; msg=substr($0, length($1)+2); low=tolower(msg); level="INFO"; sub_sys=""
            if(low ~ /warn/)  level="WARN"
            if(low ~ /fail/)  level="FAIL"
            if(low ~ /error/) level="ERROR"
            if(low ~ /panic|oops/) level="CRITICAL"
            if(match(msg, /^[A-Za-z0-9_ .-]+:/)) sub_sys=substr(msg,1,RLENGTH-1)
            printf "[%s] [%-8s] %s\n", ts, level, msg
            print csv(ts)","csv(level)","csv(sub_sys)","csv(msg) >> "/dev/fd/3"
        }' 3>> "${CSV_DIR}/kernel_events.csv" | tail -n "$REPORT_LIMIT"

        echo ""
        echo "[SystemD Journal — Critical/Error (newest entries)]"
        if command -v journalctl &>/dev/null; then
            journalctl -p err..emerg --no-pager --output=short-iso 2>/dev/null | tail -n "$REPORT_LIMIT" | \
            awk '{
                ts=$1; host=$2; unit=$3
                msg=substr($0, index($0,$4))
                printf "[%s] HOST=%-15s UNIT=%-25s MSG=%s\n", ts, host, unit, msg
            }'
        fi
    } >> "$REPORT_FILE"

    # OOM events
    {
        echo ""
        echo "[OOM Killer Events]"
        dmesg 2>/dev/null | grep -i "out of memory\|oom_kill\|Killed process" | \
        awk '{print "[OOM]", $0}' | head -100
    } >> "$REPORT_FILE"

    # Service start/stop (journald)
    csv_header "service_events.csv" "timestamp,unit,event,pid,exit_code"
    {
        echo ""
        echo "[Service Start/Stop Events (journald)]"
        if command -v journalctl &>/dev/null; then
            journalctl --no-pager -o short-iso _PID=1 2>/dev/null | \
            awk "$AWK_CSV"'
            match($0, /: (Started|Stopped|Starting|Stopping|Failed to start) |: [^ ]+: (Failed with result|Main process exited)/) {
                ts=$1; msg=substr($0, index($0,$4)); unit=""; event="OTHER"; code=""
                if(msg ~ /^Started /) event="STARTED"
                else if(msg ~ /^Stopped /) event="STOPPED"
                else if(msg ~ /^Starting /) event="STARTING"
                else if(msg ~ /^Stopping /) event="STOPPING"
                else if(msg ~ /Fail/) event="FAILED"
                else event="EXITED"
                if(match(msg, /[^ ]+\.(service|socket|timer|mount|target)/)) unit=substr(msg,RSTART,RLENGTH)
                else { unit=msg; sub(/^(Started|Stopped|Starting|Stopping|Failed to start) /,"",unit); sub(/\.+$/,"",unit) }
                if(match(msg, /status=[0-9]+/)) code=substr(msg,RSTART+7,RLENGTH-7)
                print "["ts"]", event, msg
                print csv(ts)","csv(unit)","csv(event)","csv("1")","csv(code) >> "/dev/fd/3"
            }' 3>> "${CSV_DIR}/service_events.csv" | tail -n "$REPORT_LIMIT"
        fi
    } >> "$REPORT_FILE"
}

# ─── 4. SECURITY LOGS ───────────────────────────────────────────────────────
collect_security_logs() {
    log_section "4. Security Logs"
    section_header "4. SECURITY LOGS"

    # SUID/SGID files
    csv_header "suid_sgid_files.csv" "permissions,owner,group,path,last_modified"
    {
        echo "[SUID/SGID Binaries]"
        find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | \
        while read -r f; do
            stat_out=$(stat -c "%A %U %G %y" "$f" 2>/dev/null)
            perms=$(echo "$stat_out" | awk '{print $1}')
            owner=$(echo "$stat_out" | awk '{print $2}')
            group=$(echo "$stat_out" | awk '{print $3}')
            mtime=$(echo "$stat_out" | awk '{print $4,$5}')
            printf "%-15s %-10s %-10s %-60s %s\n" "$perms" "$owner" "$group" "$f" "$mtime"
            echo "\"${perms}\",\"${owner}\",\"${group}\",\"${f}\",\"${mtime}\"" >> "${CSV_DIR}/suid_sgid_files.csv"
        done
    } >> "$REPORT_FILE"

    # World-writable files
    csv_header "world_writable.csv" "permissions,owner,path"
    {
        echo ""
        echo "[World-Writable Files (excl. /proc /sys /dev /run)]"
        find / -xdev -not \( -path /proc -prune -o -path /sys -prune -o -path /dev -prune -o -path /run -prune \) \
            -perm -o+w -type f 2>/dev/null | \
        while read -r f; do
            perms=$(stat -c "%A" "$f" 2>/dev/null)
            owner=$(stat -c "%U" "$f" 2>/dev/null)
            printf "%-15s %-15s %s\n" "$perms" "$owner" "$f"
            echo "\"${perms}\",\"${owner}\",\"${f}\"" >> "${CSV_DIR}/world_writable.csv"
        done
    } >> "$REPORT_FILE"

    # Crontab activity
    csv_header "cron_jobs.csv" "user,schedule,command,source_file"
    {
        echo ""
        echo "[Cron Jobs — All Users]"
        # System crontabs
        for cfile in /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/*; do
            if [[ -f "$cfile" ]]; then
                echo "  [FILE: $cfile]"
                grep -v "^#\|^$" "$cfile" 2>/dev/null | while IFS= read -r line; do
                    echo "  $line"
                    echo "\"$(basename "$cfile")\",\"\",\"${line}\",\"${cfile}\"" >> "${CSV_DIR}/cron_jobs.csv"
                done
            fi
        done
        # Cron log
        for logfile in /var/log/cron /var/log/cron.log /var/log/syslog; do
            if has_log "$logfile"; then
                echo "  [Cron Execution Log — last 200]"
                log_stream "$logfile" | grep -i "cron\|CMD" | tail -200 | \
                awk '{print "  ["$1,$2,$3"]", substr($0,index($0,$5))}'
                break
            fi
        done
    } >> "$REPORT_FILE"

    # Firewall logs (iptables/ufw/firewalld)
    csv_header "firewall_blocks.csv" "timestamp,action,protocol,src_ip,src_port,dst_ip,dst_port,iface"
    {
        echo ""
        echo "[Firewall Block Events]"
        log_stream /var/log/ufw.log /var/log/firewalld /var/log/messages /var/log/syslog | \
        grep -E "UFW BLOCK|REJECT|DROP|DENY" | awk '!seen[$0]++' | \
                awk '{
                    ts=$1" "$2" "$3; action="BLOCK"; proto="?"; src="?"; dst="?"; sport="?"; dport="?"; iface="?"
                    for(i=1;i<=NF;i++){
                        if($i ~ /^PROTO=/) {split($i,a,"="); proto=a[2]}
                        if($i ~ /^SRC=/)   {split($i,a,"="); src=a[2]}
                        if($i ~ /^DST=/)   {split($i,a,"="); dst=a[2]}
                        if($i ~ /^SPT=/)   {split($i,a,"="); sport=a[2]}
                        if($i ~ /^DPT=/)   {split($i,a,"="); dport=a[2]}
                        if($i ~ /^IN=/)    {split($i,a,"="); iface=a[2]}
                    }
                    printf "[%s] %-6s PROTO=%-5s SRC=%-18s:%-6s DST=%-18s:%-6s IFACE=%s\n", ts, action, proto, src, sport, dst, dport, iface
                    printf "\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"\n", ts, action, proto, src, sport, dst, dport, iface >> "/dev/fd/3"
                }' 3>> "${CSV_DIR}/firewall_blocks.csv" | tail -n "$REPORT_LIMIT"
    } >> "$REPORT_FILE"

    # AppArmor / SELinux denials
    {
        echo ""
        echo "[AppArmor / SELinux Denial Events]"
        for logfile in /var/log/audit/audit.log /var/log/kern.log /var/log/syslog; do
            if has_log "$logfile"; then
                log_stream "$logfile" | grep -E "apparmor=\"DENIED\"|avc:.*denied|selinux.*denied" | \
                awk '{print "["$1,$2,$3"]", $0}' | tail -n "$REPORT_LIMIT"
                break
            fi
        done
    } >> "$REPORT_FILE"
}

# ─── 5. APPLICATION LOGS ────────────────────────────────────────────────────
collect_application_logs() {
    log_section "5. Application Logs"
    section_header "5. APPLICATION LOGS"

    # Apache/Nginx access & error
    csv_header "web_access.csv" "timestamp,client_ip,method,uri,status_code,bytes,user_agent"
    {
        echo "[Web Server Access Logs]"
        local found=false
        for logfile in /var/log/apache2/access.log /var/log/httpd/access_log /var/log/nginx/access.log; do
            if has_log "$logfile"; then
                found=true
                echo "  [Source: $logfile]"
                log_stream "$logfile" | awk '{
                    ip=$1; ts=substr($4,2); method=$6; uri=$7; status=$9; bytes=$10
                    ua="unknown"
                    # Combined log format user-agent
                    if(NF>=12){ua=substr($0,index($0,$12))}
                    # Flag suspicious
                    flag=""
                    if(status ~ /^4/) flag=" [CLIENT_ERR]"
                    if(status ~ /^5/) flag=" [SERVER_ERR]"
                    if(uri ~ /\.\.\/|union.*select|script.*>|<.*>|\x00/) flag=" [!SUSPICIOUS!]"
                    printf "  [%s] %-18s %-8s %-50s %s%s\n", ts, ip, method, uri, status, flag
                }' | \
                tee >(awk '{print "\""$2"\",\""$3"\",\""$4"\",\""$5"\",\""$6"\",\"\",\""substr($0,index($0,$7))"\""}' >> "${CSV_DIR}/web_access.csv") | tail -n "$REPORT_LIMIT"
            fi
        done
        $found || echo "  No web server logs found."

        echo ""
        echo "[Web Server Error Logs]"
        for logfile in /var/log/apache2/error.log /var/log/httpd/error_log /var/log/nginx/error.log; do
            if has_log "$logfile"; then
                echo "  [Source: $logfile]"
                log_stream "$logfile" | awk '{
                    level="INFO"
                    if($0 ~ /\[error\]/)  level="ERROR"
                    if($0 ~ /\[crit\]/)   level="CRITICAL"
                    if($0 ~ /\[alert\]/)  level="ALERT"
                    if($0 ~ /\[emerg\]/)  level="EMERGENCY"
                    printf "  [%-10s] %s\n", level, $0
                }' | tail -n "$REPORT_LIMIT"
            fi
        done
    } >> "$REPORT_FILE"

    # MySQL/PostgreSQL logs
    {
        echo ""
        echo "[Database Logs]"
        for logfile in /var/log/mysql/error.log /var/log/mysql.log /var/lib/pgsql/data/pg_log/*.log \
                       /var/log/postgresql/postgresql-*.log; do
            if [[ -f "$logfile" ]]; then
                echo "  [Source: $logfile]"
                grep -E "ERROR|WARN|FATAL|connect|disconnect|denied|fail" "$logfile" 2>/dev/null | \
                awk '{print "  "$0}' | tail -n "$REPORT_LIMIT"
            fi
        done
    } >> "$REPORT_FILE"

    # Application package install history
    csv_header "package_installs.csv" "timestamp,action,package,version"
    {
        echo ""
        echo "[Package Installation History]"
        if has_log /var/log/dpkg.log; then
            echo "  [dpkg — Debian/Ubuntu]"
            log_stream /var/log/dpkg.log | grep " install \| upgrade \| remove " | \
            awk '{printf "  [%s %s] %-10s %-40s %s\n", $1, $2, $3, $4, $5}' | \
            tee >(awk '{print "\""$1" "$2"\",\""$3"\",\""$4"\",\""$5"\""}' >> "${CSV_DIR}/package_installs.csv")
        fi
        if command -v rpm &>/dev/null; then
            echo "  [RPM — RHEL/CentOS]"
            rpm -qa --queryformat "%{INSTALLTIME}\t%{INSTALLTIME:date} | %-40{NAME} | %{VERSION}-%{RELEASE}\n" 2>/dev/null | \
            sort -n | cut -f2- | \
            tee >(awk -F'|' '{print "\""$1"\",\"install\",\""$2"\",\""$3"\""}' >> "${CSV_DIR}/package_installs.csv")
        fi
        # dnf/yum transaction logs also record upgrades and removals
        local pkglog
        for pkglog in /var/log/yum.log /var/log/dnf.rpm.log /var/log/dnf.log /var/log/dnf5.log; do
            if has_log "$pkglog"; then
                echo "  [Source: $pkglog]"
                log_stream "$pkglog" | \
                grep -E "(Installed|Updated|Upgrade|Upgraded|Downgrade|Downgraded|Reinstall|Reinstalled|Erase|Erased|Removed): " | \
                tee >(awk '{
                    match($0, /(Installed|Updated|Upgrade|Upgraded|Downgrade|Downgraded|Reinstall|Reinstalled|Erase|Erased|Removed): /)
                    ts=substr($0,1,RSTART-1); sub(/ *(SUBDEBUG|DEBUG|INFO) *$/,"",ts); sub(/ +$/,"",ts)
                    action=substr($0,RSTART,RLENGTH-2); pkg=substr($0,RSTART+RLENGTH)
                    printf "\"%s\",\"%s\",\"%s\",\"\"\n", ts, action, pkg
                }' >> "${CSV_DIR}/package_installs.csv") | tail -n "$REPORT_LIMIT"
            fi
        done
    } >> "$REPORT_FILE"
}

# ─── 6. NETWORK & ACCESS LOGS ───────────────────────────────────────────────
collect_network_logs() {
    log_section "6. Network & Access Logs"
    section_header "6. NETWORK & ACCESS LOGS"

    csv_header "active_connections.csv" "protocol,local_addr,local_port,remote_addr,remote_port,state,pid,process"
    {
        echo "[Active Network Connections]"
        if command -v ss &>/dev/null; then
            ss -tunapH 2>/dev/null | \
            awk "$AWK_CSV"'
            function port(a){ sub(/.*:/,"",a); return a }
            function addr(a){ sub(/:[^:]*$/,"",a); return a }
            {
                pid=""; name=""
                if(match($0, /pid=[0-9]+/)) pid=substr($0,RSTART+4,RLENGTH-4)
                if(match($0, /\(\("[^"]+"/)) name=substr($0,RSTART+3,RLENGTH-4)
                printf "  %-5s %-12s %-40s %-40s %s\n", $1, $2, $5, $6, name (pid=="" ? "" : "/" pid)
                print csv($1)","csv(addr($5))","csv(port($5))","csv(addr($6))","csv(port($6))","csv($2)","csv(pid)","csv(name) >> "/dev/fd/3"
            }' 3>> "${CSV_DIR}/active_connections.csv"
        else
            netstat -tunap 2>/dev/null | awk 'NR>2{print "  "$0}'
        fi

        echo ""
        echo "[Listening Ports]"
        ss -lntp 2>/dev/null | awk 'NR>1{printf "  %-8s %-30s %s\n", $1, $5, $7}'

        echo ""
        echo "[ARP Cache]"
        if command -v arp &>/dev/null; then
            arp -n 2>/dev/null | awk 'NR>1{printf "  IP=%-18s MAC=%-20s IFACE=%s\n", $1, $3, $5}'
        else
            ip neigh show 2>/dev/null | awk '{print "  "$0}'
        fi

        echo ""
        echo "[DNS Resolver Config]"
        cat /etc/resolv.conf 2>/dev/null | grep -v "^#\|^$" | awk '{print "  "$0}'

        echo ""
        echo "[Hosts File]"
        cat /etc/hosts 2>/dev/null | grep -v "^#\|^$" | awk '{print "  "$0}'
    } >> "$REPORT_FILE"

    # Network traffic from logs (netstat historical)
    {
        echo ""
        echo "[Network-Related Syslog Events]"
        for logfile in /var/log/syslog /var/log/messages; do
            if has_log "$logfile"; then
                log_stream "$logfile" | grep -E "dhcp|dns|connect|refused|timeout|reset|NetworkManager|network" | \
                awk '{ts=$1" "$2" "$3; print "  ["ts"]", substr($0,index($0,$5))}' | tail -n "$REPORT_LIMIT"
                break
            fi
        done
    } >> "$REPORT_FILE"
}

# ─── 7. AUDIT LOGS (auditd) ─────────────────────────────────────────────────
collect_audit_logs() {
    log_section "7. Audit Logs (auditd)"
    section_header "7. AUDIT LOGS (auditd)"

    csv_header "audit_events.csv" "timestamp,type,syscall,uid,pid,exe,key,result"

    if has_log /var/log/audit/audit.log; then
        {
            echo "[Auditd — File Access Events]"
            log_stream /var/log/audit/audit.log | grep "type=SYSCALL\|type=PATH\|type=EXECVE" | \
            awk '{
                ts="?"; type="?"; uid="?"; pid="?"; exe="?"; key="?"; result="?"
                for(i=1;i<=NF;i++){
                    if($i ~ /^msg=audit\(/) {
                        split($i,a,"[(:]"); ts=a[2]
                    }
                    if($i ~ /^type=/)    {split($i,a,"="); type=a[2]}
                    if($i ~ /^uid=/)     {split($i,a,"="); uid=a[2]}
                    if($i ~ /^pid=/)     {split($i,a,"="); pid=a[2]}
                    if($i ~ /^exe=/)     {split($i,a,"="); exe=a[2]}
                    if($i ~ /^key=/)     {split($i,a,"="); key=a[2]}
                    if($i ~ /^success=/) {split($i,a,"="); result=a[2]}
                }
                printf "[%s] TYPE=%-15s UID=%-5s PID=%-7s EXE=%-30s KEY=%s RESULT=%s\n", ts, type, uid, pid, exe, key, result
                printf "\"%s\",\"%s\",\"\",\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"\n", ts, type, uid, pid, exe, key, result >> "/dev/fd/3"
            }' 3>> "${CSV_DIR}/audit_events.csv" | tail -n "$REPORT_LIMIT"

            echo ""
            echo "[Auditd — Login/Logout Events]"
            log_stream /var/log/audit/audit.log | grep "type=USER_LOGIN\|type=USER_LOGOUT\|type=USER_AUTH" | \
            awk '{
                ts="?"; result="?"; user="?"
                for(i=1;i<=NF;i++){
                    if($i ~ /^msg=/) {split($i,a,"[(:]"); ts=a[2]}
                    if($i ~ /^acct=/) {split($i,a,"="); user=a[2]}
                    if($i ~ /^res=/)  {split($i,a,"="); result=a[2]}
                }
                printf "[%s] %-20s USER=%s RESULT=%s\n", ts, $3, user, result
            }' | tail -n "$REPORT_LIMIT"

            collect_audit_commands
        } >> "$REPORT_FILE"
    else
        echo "  auditd not installed or /var/log/audit/audit.log not found." >> "$REPORT_FILE"
        if command -v ausearch &>/dev/null; then
            {
                echo "  [ausearch fallback — login events]"
                ausearch -m USER_LOGIN --interpret 2>/dev/null | head -200 | awk '{print "  "$0}'
            } >> "$REPORT_FILE"
        fi
    fi
}

# Command lines of executed programs, rebuilt from auditd EXECVE records
collect_audit_commands() {
    csv_header "audit_commands.csv" "timestamp_utc,event_id,auid,uid,ppid,pid,exe,command_line"
    echo ""
    echo "[Auditd — Executed Commands (newest entries)]"
    log_stream /var/log/audit/audit.log | grep -E "^(node=[^ ]+ )?type=(SYSCALL|EXECVE) " | \
    TZ=UTC awk "$AWK_CSV"'
    function hexval(c) { return index("0123456789abcdef", tolower(c)) - 1 }
    # auditd hex-encodes any argument containing spaces or quotes
    function decode(v,   i,n,out) {
        if(v ~ /^".*"$/) return substr(v, 2, length(v)-2)
        if(length(v) % 2 || v !~ /^[0-9A-Fa-f]+$/) return v
        for(i=1;i<length(v);i+=2) {
            n = hexval(substr(v,i,1))*16 + hexval(substr(v,i+1,1))
            out = out ((n<32) ? " " : sprintf("%c", n))
        }
        return out
    }
    function flush(   when) {
        if(cmd != "") {
            when = strftime("%Y-%m-%d %H:%M:%SZ", int(stamp))
            printf "  [%s] AUID=%s UID=%s PID=%s CMD=%s\n", when, f["auid"], f["uid"], f["pid"], cmd
            print csv(when)","csv(id)","csv(f["auid"])","csv(f["uid"])","csv(f["ppid"])","csv(f["pid"])","csv(f["exe"])","csv(cmd) >> "/dev/fd/3"
        }
        cmd=""; split("", f)
    }
    {
        sub(/\035.*/, "")                 # drop the enriched-format suffix
        if(!match($0, /audit\([0-9.]+:[0-9]+\)/)) next
        split(substr($0, RSTART+6, RLENGTH-7), m, ":")
        if(m[2] != id || m[1] != stamp) { flush(); stamp=m[1]; id=m[2] }
        exec_record = ($0 ~ /type=EXECVE /)
        for(i=1;i<=NF;i++) {
            eq = index($i, "="); if(!eq) continue
            k = substr($i,1,eq-1); v = substr($i,eq+1)
            if(exec_record) {
                if(k ~ /^a[0-9]+(\[[0-9]+\])?$/) cmd = cmd ((cmd=="" || k ~ /\[[1-9]/) ? "" : " ") decode(v)
            } else if(k ~ /^(auid|uid|ppid|pid|exe)$/) {
                f[k] = (k=="exe") ? decode(v) : v
            }
        }
    }
    END { flush() }' 3>> "${CSV_DIR}/audit_commands.csv" | tail -n "$REPORT_LIMIT"
    if [[ $(wc -l < "${CSV_DIR}/audit_commands.csv") -le 1 ]]; then
        echo "  No EXECVE records. auditd only records commands when an execve rule is set."
    fi
}

# ─── 8. FILE INTEGRITY & SUSPICIOUS ACTIVITY ────────────────────────────────
collect_integrity_logs() {
    log_section "8. File Integrity & Suspicious Activity"
    section_header "8. FILE INTEGRITY & SUSPICIOUS ACTIVITY"

    csv_header "recently_modified.csv" "modified_time,permissions,owner,path"
    {
        echo "[Files Modified in Last 7 Days (key dirs)]"
        find /etc /bin /sbin /usr/bin /usr/sbin /tmp /var/tmp /dev/shm \
             -xdev -type f -mtime -7 2>/dev/null | \
        while read -r f; do
            IFS='|' read -r mtime perms owner < <(stat -c "%y|%A|%U" "$f" 2>/dev/null)
            printf "  %-25s %-12s %-12s %s\n" "$mtime" "$perms" "$owner" "$f"
            echo "\"${mtime}\",\"${perms}\",\"${owner}\",\"${f}\"" >> "${CSV_DIR}/recently_modified.csv"
        done

        echo ""
        echo "[Hidden Files/Directories in Sensitive Paths]"
        find /tmp /var/tmp /dev/shm /root /home -name ".*" -type f 2>/dev/null | \
        while read -r f; do
            printf "  [HIDDEN] %s\n" "$f"
        done | head -100

        echo ""
        echo "[Executable Files in /tmp /var/tmp /dev/shm]"
        find /tmp /var/tmp /dev/shm -type f -executable 2>/dev/null | \
        while read -r f; do
            printf "  [EXEC IN TEMP] %s  [%s]\n" "$f" "$(file "$f" 2>/dev/null | cut -d: -f2 | xargs)"
        done | head -100

        echo ""
        echo "[/etc/passwd and /etc/shadow Modifications]"
        stat -c "  /etc/passwd  — Last change: %y | Mode: %A | Owner: %U" /etc/passwd 2>/dev/null
        stat -c "  /etc/shadow  — Last change: %y | Mode: %A | Owner: %U" /etc/shadow 2>/dev/null

        echo ""
        echo "[Accounts with UID 0 (root-equivalent)]"
        awk -F: '$3==0{print "  [UID=0] User:", $1, "Shell:", $7}' /etc/passwd

        echo ""
        echo "[Accounts with Empty Passwords]"
        awk -F: '($2=="" || $2=="*" || $2=="!" ) && $3>=1000{print "  [NOPW]", $1}' /etc/shadow 2>/dev/null || \
        awk -F: '$2==""{print "  [NOPW]", $1}' /etc/passwd

        echo ""
        echo "[Bash History — All Users]"
        for home_dir in /root /home/*; do
            hist_file="${home_dir}/.bash_history"
            if [[ -f "$hist_file" ]]; then
                echo "  [User: $(basename "$home_dir")]"
                tail -50 "$hist_file" 2>/dev/null | awk '{print "    "$0}'
            fi
        done
    } >> "$REPORT_FILE"
}

# ─── 9. PROCESS & SCHEDULED TASK SNAPSHOT ───────────────────────────────────
collect_process_logs() {
    log_section "9. Running Processes & Scheduled Tasks"
    section_header "9. RUNNING PROCESSES & SCHEDULED TASKS"

    csv_header "processes.csv" "pid,ppid,user,cpu,mem,start_time,command"
    {
        echo "[All Running Processes]"
        ps auxfww 2>/dev/null | sed 's/^/  /'
        ps -eo pid=,ppid=,user:32=,pcpu=,pmem=,lstart=,args= 2>/dev/null | \
        awk "$AWK_CSV"'
        {
            start=$6" "$7" "$8" "$9" "$10
            cmd=$0; for(i=1;i<=10;i++) sub(/^ *[^ ]+/,"",cmd); sub(/^ +/,"",cmd)
            print csv($1)","csv($2)","csv($3)","csv($4)","csv($5)","csv(start)","csv(cmd)
        }' >> "${CSV_DIR}/processes.csv"

        echo ""
        echo "[Systemd Timers]"

        systemctl list-timers --all --no-pager 2>/dev/null | awk '{print "  "$0}' | head -50

        echo ""
        echo "[AT Jobs]"
        atq 2>/dev/null | awk '{print "  "$0}' || echo "  No at jobs / atq not available."
    } >> "$REPORT_FILE"
}

# ─── 10. WTMP / BTMP / UTMP ANALYSIS ────────────────────────────────────────
collect_wtmp_logs() {
    log_section "10. Login Records (wtmp/btmp/utmp)"
    section_header "10. LOGIN RECORDS (wtmp / btmp / utmp)"

    csv_header "login_history_wtmp.csv" "user,terminal,source,login_time,logout_time,duration"
    {
        echo "[Full Login History — wtmp (all time)]"
        last_all last /var/log/wtmp -F -w | \
        awk '{
            user=$1; term=$2; src=$3
            if(NF>=10) login=$4" "$5" "$6" "$7
            printf "  %-15s %-12s %-20s %-30s\n", user, term, src, login
        }' | tee >(awk '{print "\""$1"\",\""$2"\",\""$3"\",\""$4" "$5"\",\"\",\"\""}' >> "${CSV_DIR}/login_history_wtmp.csv") | awk 'NR<=1000'

        echo ""
        echo "[Failed Login Attempts — btmp (all time)]"
        last_all lastb /var/log/btmp -F | awk 'NR<=500' | \
        awk '{printf "  %-15s %-12s %-20s %-30s\n", $1, $2, $3, $4" "$5" "$6" "$7}' || \
        echo "  No btmp data (run as root for access)."

        echo ""
        echo "[Currently Logged-In Users — utmp]"
        w 2>/dev/null | awk '{print "  "$0}'

        echo ""
        echo "[Last Reboot / Shutdown History]"
        last reboot 2>/dev/null | awk '{print "  [REBOOT] "$0}' | head -20
        last shutdown 2>/dev/null | awk '{print "  [SHUTDOWN] "$0}' | head -20
    } >> "$REPORT_FILE"
}

# ─── 11. BROWSER ARTIFACTS (opt-in: --browser-artifacts) ────────────────────
# Extensions, history, downloads and saved-login METADATA. Passwords are never
# read or decrypted. Nothing is looked up online.
collect_browser_artifacts() {
    (( BROWSER_ARTIFACTS )) || return 0
    log_section "11. Browser Artifacts"
    section_header "11. BROWSER ARTIFACTS"
    if ! command -v python3 &>/dev/null; then
        log_warn "python3 not found — browser artifacts not collected"
        echo "  NOT COLLECTED: python3 not found" >> "$REPORT_FILE"
        return 0
    fi
    python3 -I - "$CSV_DIR" "${RAW_DIR}/browser" "$IOC_FILE" >> "$REPORT_FILE" <<'PYEOF' || log_warn "Browser collection ended with errors"
import csv, glob, ipaddress, json, os, pwd, re, shutil, sqlite3, sys, tempfile
from datetime import datetime, timezone
from urllib.parse import urlsplit

csv_dir, raw_dir, ioc_file = sys.argv[1:4]
iocs = set()
if ioc_file:
    with open(ioc_file, encoding="utf-8-sig", errors="replace") as fh:
        iocs = {l.strip().lower() for l in fh if l.strip() and not l.startswith("#")}

BASE = ["user", "browser", "profile"]
TABLES = {
    "extensions": ["id", "name", "version", "enabled", "source", "installed_utc", "permissions"],
    "history": ["visit_utc", "url", "title", "visit_count"],
    "downloads": ["start_utc", "source_url", "referrer", "saved_path", "bytes", "danger_type"],
    "saved_logins": ["site", "username", "created_utc", "last_used_utc", "times_used"],
    "flagged": ["type", "item", "reason", "time_utc"],
}
counts = dict.fromkeys(TABLES, 0)
writers, handles = {}, []
for name, cols in TABLES.items():
    fh = open(os.path.join(csv_dir, "browser_%s.csv" % name), "w", newline="", encoding="utf-8", errors="replace")
    handles.append(fh)
    writers[name] = csv.writer(fh, quoting=csv.QUOTE_ALL)
    writers[name].writerow(BASE + cols)

def safe(v):
    v = "" if v is None else str(v)
    # page titles and URLs are attacker-controlled: stop spreadsheet formulas
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v

def add(table, who, *vals):
    writers[table].writerow([safe(v) for v in list(who) + list(vals)])
    counts[table] += 1

def flag(who, kind, item, reasons, when=""):
    if reasons:
        add("flagged", who, kind, item, "; ".join(reasons), when)

def url_reasons(url):
    out = []
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return out
    if not host:
        return out
    parts = host.split(".")
    if any(".".join(parts[i:]) in iocs for i in range(len(parts))):
        out.append("matches indicator list")
    if "xn--" in host:
        out.append("punycode (look-alike) domain")
    try:
        if ipaddress.ip_address(host).is_global:
            out.append("public IP address instead of a domain")
    except ValueError:
        pass
    return out

RISKY_FILE = re.compile(r"\.(exe|msi|scr|bat|cmd|ps1|vbs|js|jse|hta|lnk|iso|img|dll|jar|sh|run|deb|rpm|apk|docm|xlsm)$", re.I)
ALL_SITES = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}

def utc(seconds):
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ") if seconds > 0 else ""
    except (ValueError, OverflowError, OSError):
        return ""

def webkit(v):
    try:
        return utc(int(v) / 1e6 - 11644473600) if int(v) else ""
    except (TypeError, ValueError):
        return ""

def regular(path):
    # never follow a link planted in a user's profile while running as root
    return os.path.isfile(path) and not os.path.islink(path)

def load_json(path):
    if not regular(path):
        return {}
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}

def query(path, sql, keep_as=None):
    """Run SQL on a private copy; the browser's own file is never opened."""
    if not regular(path):
        return
    with tempfile.TemporaryDirectory() as tmp:
        copy = os.path.join(tmp, "db")
        try:
            for suffix in ("", "-wal", "-journal"):
                if regular(path + suffix):
                    shutil.copyfile(path + suffix, copy + suffix)
                    if keep_as:
                        os.makedirs(raw_dir, exist_ok=True)
                        shutil.copy2(path + suffix, os.path.join(raw_dir, keep_as + suffix))
            con = sqlite3.connect(copy)
            con.text_factory = lambda b: b.decode("utf-8", "replace")
            try:
                yield from con.execute(sql)
            finally:
                con.close()
        except (OSError, sqlite3.Error) as err:
            print("  [!] could not read %s: %s" % (path, err))

def extension(who, ext_id, name, version, enabled, source, installed, perms, sideloaded):
    perms = sorted({str(p) for p in perms if isinstance(p, str)})
    add("extensions", who, ext_id, name, version, enabled, source, installed, " ".join(perms))
    reasons = []
    if ext_id.lower() in iocs:
        reasons.append("matches indicator list")
    if sideloaded:
        reasons.append("not installed from the browser's store")
    if ALL_SITES & set(perms) and {"cookies", "webRequest", "debugger", "proxy", "nativeMessaging"} & set(perms):
        reasons.append("can access all sites plus sensitive APIs")
    flag(who, "extension", "%s (%s)" % (name, ext_id), reasons, installed)

def download(who, when, url, referrer, target, size, danger):
    add("downloads", who, when, url, referrer, target, size, danger)
    reasons = url_reasons(url) + ["referrer " + r for r in url_reasons(referrer or "")]
    if RISKY_FILE.search(target or ""):
        reasons.append("executable or script file")
    if danger not in ("", 0, 4):
        reasons.append("browser danger warning (type %s)" % danger)
    flag(who, "download", "%s <- %s" % (target, url), reasons, when)

def visit(who, when, url, title, count):
    add("history", who, when, url, title, count)
    flag(who, "visit", url, url_reasons(url), when)

def login(who, site, user, created, used, times):
    add("saved_logins", who, site, user, created, used, times)
    flag(who, "saved_login", site, url_reasons(site or ""), used)

def chromium(who, prof, tag):
    settings = {}
    for fname in ("Preferences", "Secure Preferences"):
        data = load_json(os.path.join(prof, fname)).get("extensions", {}).get("settings", {})
        for ext_id, info in data.items():
            settings.setdefault(ext_id, {}).update(info)
    for ext_id, info in settings.items():
        if info.get("location") == 5 or not re.fullmatch("[a-p]{32}", ext_id):
            continue  # built-in component
        man = info.get("manifest") or {}
        folder = info.get("path", "")
        folder = folder if os.path.isabs(folder) else os.path.join(prof, "Extensions", folder)
        if not man and folder:
            man = load_json(os.path.join(folder, "manifest.json"))
        if not man:
            continue
        name = man.get("name", "")
        if name.startswith("__MSG_"):
            msgs = load_json(os.path.join(folder, "_locales", os.path.basename(man.get("default_locale", "en")), "messages.json"))
            key = name[6:-2].lower()
            name = next((v.get("message", name) for k, v in msgs.items() if k.lower() == key), name)
        loc = info.get("location")
        source = {1: "installed", 4: "unpacked", 8: "command line", 10: "policy"}.get(loc, "external (%s)" % loc)
        if info.get("from_webstore"):
            source += ", web store"
        sideloaded = loc in (4, 8) or (loc != 10 and info.get("from_webstore") is False)
        perms = list(man.get("permissions", [])) + list(man.get("host_permissions", []))
        for script in man.get("content_scripts", []):
            perms += script.get("matches", [])
        enabled = "no" if info.get("state") == 0 or info.get("disable_reasons") else "yes"
        extension(who, ext_id, name, man.get("version", ""), enabled, source,
                  webkit(info.get("first_install_time") or info.get("install_time")), perms, sideloaded)

    history = os.path.join(prof, "History")
    for t, url, title, n in query(history, "SELECT v.visit_time, u.url, u.title, u.visit_count FROM visits v "
                                  "JOIN urls u ON u.id = v.url ORDER BY v.visit_time", tag + "_History"):
        visit(who, webkit(t), url, title, n)
    for t, url, ref, target, size, danger in query(history,
            "SELECT d.start_time, (SELECT c.url FROM downloads_url_chains c WHERE c.id = d.id "
            "ORDER BY c.chain_index DESC LIMIT 1), d.referrer, d.target_path, d.total_bytes, d.danger_type "
            "FROM downloads d ORDER BY d.start_time"):
        download(who, webkit(t), url or "", ref, target, size, danger)
    # password_value is deliberately not selected
    for db in ("Login Data", "Login Data For Account"):
        for site, user, created, used, times in query(os.path.join(prof, db),
                "SELECT origin_url, username_value, date_created, date_last_used, times_used "
                "FROM logins WHERE blacklisted_by_user = 0"):
            login(who, site, user, webkit(created), webkit(used), times)

def firefox(who, prof, tag):
    for a in load_json(os.path.join(prof, "extensions.json")).get("addons", []):
        loc = a.get("location", "")
        if a.get("type") != "extension" or loc.startswith("app-builtin") or loc.startswith("app-system"):
            continue
        perms = a.get("userPermissions") or {}
        signed = a.get("signedState")
        extension(who, a.get("id", ""), (a.get("defaultLocale") or {}).get("name", ""), a.get("version", ""),
                  "yes" if a.get("active") else "no", "%s %s" % (loc, a.get("sourceURI") or ""),
                  utc((a.get("installDate") or 0) / 1000), perms.get("permissions", []) + perms.get("origins", []),
                  signed is not None and signed <= 0)

    places = os.path.join(prof, "places.sqlite")
    for t, url, title, n in query(places, "SELECT v.visit_date, p.url, p.title, p.visit_count FROM moz_historyvisits v "
                                  "JOIN moz_places p ON p.id = v.place_id ORDER BY v.visit_date", tag + "_places.sqlite"):
        visit(who, utc((t or 0) / 1e6), url, title, n)
    for t, url, target in query(places, "SELECT a.dateAdded, p.url, a.content FROM moz_annos a "
            "JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id JOIN moz_places p ON p.id = a.place_id "
            "WHERE n.name = 'downloads/destinationFileURI'"):
        download(who, utc((t or 0) / 1e6), url, "", target, "", "")
    for e in load_json(os.path.join(prof, "logins.json")).get("logins", []):
        login(who, e.get("hostname", ""), "(encrypted by Firefox)", utc((e.get("timeCreated") or 0) / 1000),
              utc((e.get("timeLastUsed") or 0) / 1000), e.get("timesUsed", ""))

CHROMIUM = {
    "Chrome": [".config/google-chrome", ".var/app/com.google.Chrome/config/google-chrome"],
    "Chromium": [".config/chromium", "snap/chromium/common/chromium", ".var/app/org.chromium.Chromium/config/chromium"],
    "Edge": [".config/microsoft-edge"],
    "Brave": [".config/BraveSoftware/Brave-Browser", ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"],
}
FIREFOX = [".mozilla/firefox", "snap/firefox/common/.mozilla/firefox", ".var/app/org.mozilla.firefox/.mozilla/firefox"]

homes = {}
for p in pwd.getpwall():
    if p.pw_dir != "/" and os.path.isdir(p.pw_dir):
        homes.setdefault(p.pw_dir, p.pw_name)
for d in glob.glob("/home/*"):
    homes.setdefault(d, os.path.basename(d))

profiles = 0
for home, user in sorted(homes.items()):
    found = [(b, root, chromium, ("Preferences", "History")) for b, roots in CHROMIUM.items() for root in roots]
    found += [("Firefox", root, firefox, ("places.sqlite", "extensions.json")) for root in FIREFOX]
    for browser, root, handler, markers in found:
        for prof in sorted(glob.glob(os.path.join(glob.escape(home), root, "*"))):
            if os.path.islink(prof) or not any(regular(os.path.join(prof, m)) for m in markers):
                continue
            profiles += 1
            who = (user, browser, os.path.basename(prof))
            tag = re.sub(r"[^\w.-]", "_", "_".join(who) + "_%d" % profiles)
            try:
                handler(who, prof, tag)
            except Exception as err:  # one damaged profile must not stop the rest
                print("  [!] %s %s %s: %s" % (who + (err,)))

for fh in handles:
    fh.close()
print("  Browser profiles found : %d" % profiles)
print("  Indicators loaded      : %d" % len(iocs))
for name in TABLES:
    print("  %-22s : %d rows -> browser_%s.csv" % (name, counts[name], name))
print("\n  Flagged items need analyst review; a flag alone does not prove malice.")
with open(os.path.join(csv_dir, "browser_flagged.csv"), encoding="utf-8") as fh:
    rows = list(csv.reader(fh))[1:]
for r in rows[-200:]:
    print("  [FLAG] %s/%s/%s %s: %s -- %s %s" % tuple(r))
PYEOF
    log_info "Browser artifacts: ${CSV_DIR}/browser_*.csv"
}

# ─── 12. PERSISTENCE & BACKDOOR CHECKS ──────────────────────────────────────
# Commands worth a second look when they appear in something that runs by itself
SUSPECT_CMD='/dev/(tcp|udp)/|(^|[^[:alnum:]_.-])(nc|ncat|netcat)([[:space:]]+[^|;&]*)?[[:space:]]-[[:alpha:]]*[ec]([[:space:]]|$)|socat[[:space:]].*(exec|system):|mkfifo[[:space:]]|(curl|wget)[[:space:]][^;&]*\|[[:space:]]*(ba|da|z)?sh([[:space:]]|$)|base64[[:space:]]+(-d|--decode)|(^|[;&|*=]|(^|[[:space:]/])(root|sh|bash|source|exec|nohup|@reboot|python[0-9.]*|perl|\.))[[:space:]]*["'\'']?(/tmp|/var/tmp|/dev/shm)/[[:alnum:]_.]|(ba|da|z)?sh[[:space:]]+-i([[:space:]]|$)|python[0-9.]*[[:space:]]+-c.*socket'
PKG_LIST=""   # every file the package manager installed, one per line

build_package_list() {
    PKG_LIST=$(mktemp) || { PKG_LIST=""; return; }
    if command -v dpkg &>/dev/null; then
        cat /var/lib/dpkg/info/*.list > "$PKG_LIST" 2>/dev/null
    elif command -v rpm &>/dev/null; then
        rpm -qal > "$PKG_LIST" 2>/dev/null
    fi
}

# True only when we have a package list and the file is not in it. Merged-/usr
# hosts may record /lib/x for /usr/lib/x and the reverse.
unpackaged() {
    [[ -n "$PKG_LIST" && -s "$PKG_LIST" ]] || return 1
    ! grep -Fxq -e "$1" -e "/usr$1" -e "${1#/usr}" "$PKG_LIST"
}

# add_persistence category path account detail reasons
add_persistence() {
    local category="$1" path="$2" account="$3" detail="$4" why="${5%; }"
    local owner="" mode="" mtime="" hash="" epoch
    if [[ -f "$path" ]]; then
        IFS='|' read -r owner mode epoch < <(stat -Lc '%U|%a|%Y' "$path" 2>/dev/null)
        [[ -n "${epoch:-}" ]] && mtime=$(date -u -d "@${epoch}" '+%Y-%m-%d %H:%M:%SZ')
        hash=$(sha256sum "$path" 2>/dev/null | cut -d' ' -f1)
        if [[ "$mode" == *[2367] ]]; then why="${why:+$why; }writable by any user"; fi
    fi
    csv_row "$category" "$path" "$account" "$owner" "$mode" "$mtime" "$hash" "$detail" "$why" >> "${CSV_DIR}/persistence.csv"
    if [[ -n "$why" ]]; then
        printf '  [REVIEW] %s: %s%s\n      WHY: %s\n' "$category" "$path" "${account:+ (account $account)}" "$why"
        [[ -n "$detail" ]] && printf '      %s\n' "${detail:0:300}"
    fi
}

# Lines of a script or config file that are not comments
active_lines() { grep -Ev '^[[:space:]]*(#|;|$)' "$1" 2>/dev/null; }

# A file that runs automatically. check_package=yes flags files no package owns
check_autorun_file() {
    local category="$1" path="$2" account="${3:-}" check_package="${4:-no}"
    local detail="" why="" hits
    [[ -f "$path" ]] || return 0
    hits=$(active_lines "$path" | grep -aE "$SUSPECT_CMD" | head -5)
    if [[ -n "$hits" ]]; then why+="suspicious command; "; detail="$hits"; fi
    if [[ "$check_package" == yes ]] && unpackaged "$path"; then why+="not installed by any package; "; fi
    add_persistence "$category" "$path" "$account" "$detail" "$why"
}

# One row per SSH key that grants access to an account
check_authorized_keys() {
    local account="$1" uid="$2" file="$3" line print why
    [[ -f "$file" ]] || return 0
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
        why=""
        if [[ "$uid" == 0 ]]; then why+="key grants root access; "
        elif (( uid < 1000 )); then why+="key on a system account; "; fi
        [[ "$line" =~ (^|,)[[:space:]]*(command|environment)= ]] && why+="key runs a forced command or sets environment; "
        print=""
        command -v ssh-keygen &>/dev/null && print=$(ssh-keygen -lf - <<< "$line" 2>/dev/null)
        # fingerprint and comment identify the key; fall back to the raw line
        add_persistence "ssh_authorized_key" "$file" "$account" "${print:-$line}" "$why"
    done < "$file"
}

check_ssh_server_config() {
    local f line key value why
    for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
        [[ -f "$f" ]] || continue
        while IFS= read -r line; do
            read -r key value <<< "${line/=/ }"
            why=""
            case "${key,,}" in
                authorizedkeyscommand)  [[ "${value,,}" != none ]] && why="external program supplies login keys" ;;
                authorizedkeysfile)     [[ "$value" != ".ssh/authorized_keys" && "$value" != ".ssh/authorized_keys .ssh/authorized_keys2" ]] && why="non-default key file location" ;;
                permitrootlogin)        [[ "${value,,}" == yes ]] && why="root may log in with a password" ;;
                permitemptypasswords)   [[ "${value,,}" == yes ]] && why="empty passwords accepted" ;;
                forcecommand|trustedusercakeys|authorizedprincipalscommand) why="changes who can log in or what runs at login" ;;
                *) continue ;;
            esac
            add_persistence "sshd_setting" "$f" "" "$line" "$why"
        done < <(active_lines "$f")
    done
}

check_systemd_units() {
    local account="$1" check_package="$2" dir f real cmd why; shift 2
    for dir in "$@"; do
        [[ -d "$dir" ]] || continue
        while IFS= read -r f; do
            real=$(readlink -f "$f" 2>/dev/null)
            [[ -f "$real" && -z "${SEEN_UNITS[$real]:-}" ]] || continue
            SEEN_UNITS[$real]=1
            cmd=$(grep -E '^[[:space:]]*Exec[A-Za-z]*=' "$real" 2>/dev/null)
            why=""
            grep -qaE "$SUSPECT_CMD" <<< "$(sed 's/^[^=]*=[-@:+!]*//' <<< "$cmd")" && why+="suspicious command; "
            [[ "$check_package" == yes ]] && unpackaged "$real" && why+="not installed by any package; "
            add_persistence "systemd_unit" "$real" "$account" "$cmd" "$why"
        done < <(find "$dir" \( -type f -o -type l \) \( -name '*.service' -o -name '*.timer' -o -name '*.socket' -o -name '*.path' -o -name '*.conf' \) 2>/dev/null)
    done
}

check_pam_and_sudo() {
    local f line why
    for f in /etc/pam.d/*; do
        [[ -f "$f" ]] || continue
        while IFS= read -r line; do
            why=""
            [[ "$line" == *pam_exec.so* ]] && why+="PAM runs an external program; "
            [[ "$line" =~ [[:space:]](/[^[:space:]]+\.so) ]] && why+="PAM module loaded by full path; "
            [[ "$line" =~ ^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_permit\.so ]] && why+="authentication always succeeds; "
            [[ -n "$why" ]] && add_persistence "pam_config" "$f" "" "$line" "$why"
        done < <(active_lines "$f")
    done
    for f in /lib/security/*.so /lib64/security/*.so /usr/lib/security/*.so /usr/lib64/security/*.so /lib/*/security/*.so /usr/lib/*/security/*.so; do
        [[ -f "$f" ]] || continue
        unpackaged "$(readlink -f "$f")" && add_persistence "pam_module" "$(readlink -f "$f")" "" "" "not installed by any package"
    done
    for f in /etc/sudoers /etc/sudoers.d/*; do
        [[ -f "$f" ]] || continue
        while IFS= read -r line; do
            [[ "$line" =~ NOPASSWD|!authenticate ]] && add_persistence "sudoers" "$f" "" "$line" "sudo without a password"
        done < <(active_lines "$f")
    done
}

# Files that differ from what their package shipped (replaced system binaries)
verify_packages() {
    csv_header "modified_package_files.csv" "flags,is_config,path"
    if (( SKIP_PACKAGE_VERIFY )); then echo "  Package verification skipped (--skip-package-verify)"; return; fi
    local tool="" line flags path config changed=0
    if command -v dpkg &>/dev/null; then tool="dpkg --verify"
    elif command -v rpm &>/dev/null; then tool="rpm -Va --nomtime"
    else echo "  Package verification not available (no dpkg or rpm)"; return; fi
    log_info "Verifying installed packages (${tool}); this can take several minutes" >&2
    while IFS= read -r line; do
        flags=${line%% *}; path="/${line#*/}"
        config=no; [[ "$line" =~ [[:space:]]c[[:space:]]+/ ]] && config=yes
        csv_row "$flags" "$config" "$path" >> "${CSV_DIR}/modified_package_files.csv"
        # "5" means the content digest no longer matches
        if [[ $config == no && "$flags" == *5* ]]; then
            echo "  [REVIEW] CONTENT CHANGED: $path"; changed=$((changed+1))
        fi
    done < <($tool 2>/dev/null | grep '/')
    echo "  Package files with changed content (not config): $changed"
    echo "  An intruder with root can also alter the package database."
}

# Server-side scripts that pass request data to code execution
find_web_shells() {
    local root f hits
    local pattern='(eval|assert|system|exec|shell_exec|passthru|popen|proc_open)[[:space:]]*\([^;]*(\$_(GET|POST|REQUEST|COOKIE|SERVER)|base64_decode|gzinflate|str_rot13)|Runtime\.getRuntime\(\)\.exec\([^;]*getParameter'
    for root in /var/www /srv/www /srv/http /usr/share/nginx/html /var/lib/tomcat*/webapps /opt/tomcat*/webapps /home/*/public_html; do
        [[ -d "$root" ]] || continue
        while IFS= read -r -d '' f; do
            hits=$(grep -aE -m3 "$pattern" "$f" 2>/dev/null | cut -c1-200)
            [[ -n "$hits" ]] && add_persistence "web_shell_pattern" "$f" "" "$hits" "request data or decoded text reaches code execution"
        done < <(find "$root" -xdev -type f -size -2M \( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.jsp*' -o -iname '*.cgi' \) -print0 2>/dev/null)
    done
}

collect_persistence() {
    log_section "12. Persistence & Backdoor Checks"
    section_header "12. PERSISTENCE & BACKDOOR CHECKS"
    csv_header "persistence.csv" "category,path,account,owner,mode,modified_utc,sha256,detail,review_reasons"
    build_package_list
    local -A SEEN_UNITS=() seen_home=()
    local f account uid home
    {
        echo "[Entries needing review] (everything examined is in persistence.csv)"
        check_ssh_server_config

        while IFS=: read -r account _ uid _ _ home _; do
            [[ -d "$home" && "$home" != / && -z "${seen_home[$home]:-}" ]] || continue
            seen_home[$home]=1
            check_authorized_keys "$account" "$uid" "$home/.ssh/authorized_keys"
            check_authorized_keys "$account" "$uid" "$home/.ssh/authorized_keys2"
            for f in .bashrc .bash_profile .bash_login .bash_logout .profile .zshrc .zshenv .zprofile .xprofile .xsessionrc; do
                check_autorun_file "shell_startup" "$home/$f" "$account"
            done
            for f in "$home"/.config/autostart/*.desktop; do
                check_autorun_file "desktop_autostart" "$f" "$account"
            done
            check_systemd_units "$account" no "$home/.config/systemd/user"
        done < <(getent passwd 2>/dev/null || cat /etc/passwd)

        check_systemd_units "" yes /etc/systemd/system /etc/systemd/user /run/systemd/system \
            /usr/lib/systemd/system /usr/lib/systemd/user /lib/systemd/system

        for f in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/zshrc /etc/zsh/zshrc /etc/zshenv /etc/environment; do
            check_autorun_file "shell_startup" "$f"
        done
        for f in /etc/profile.d/*;    do check_autorun_file "shell_startup" "$f" "" yes; done
        for f in /etc/init.d/*;       do check_autorun_file "init_script" "$f" "" yes; done
        for f in /etc/rc.local /etc/rc.d/rc.local; do check_autorun_file "rc_local" "$f" "" yes; done
        for f in /etc/update-motd.d/*; do check_autorun_file "motd_script" "$f" "" yes; done
        for f in /etc/xdg/autostart/*.desktop; do check_autorun_file "desktop_autostart" "$f" "" yes; done
        for f in /etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* \
                 /var/spool/cron/* /var/spool/cron/crontabs/*; do
            check_autorun_file "cron" "$f"
        done
        for f in /etc/udev/rules.d/*.rules; do
            [[ -f "$f" ]] || continue
            if active_lines "$f" | grep -qE 'RUN(\{program\})?\+?='; then
                add_persistence "udev_rule" "$f" "" "$(active_lines "$f" | grep -E 'RUN' | head -5)" \
                    "$(unpackaged "$f" && echo 'runs a program and is not installed by any package')"
            fi
        done
        [[ -s /etc/ld.so.preload ]] && add_persistence "ld_preload" /etc/ld.so.preload "" "$(cat /etc/ld.so.preload)" "libraries forced into every program"

        check_pam_and_sudo
        find_web_shells

        echo ""
        echo "[System files that differ from their package]"
        verify_packages
    } >> "$REPORT_FILE"
    [[ -n "$PKG_LIST" ]] && rm -f "$PKG_LIST"
    log_info "Persistence checks: ${CSV_DIR}/persistence.csv"
}

# ─── SUMMARY GENERATION ─────────────────────────────────────────────────────
generate_summary() {
    log_section "Generating Summary"
    {
        cat << EOF
================================================================================
  FORENSIC COLLECTION SUMMARY
  Host     : ${HOSTNAME_VAL}
  Date     : $(date -u '+%Y-%m-%d %H:%M:%S UTC')
  Install  : ${INSTALL_DATE}
================================================================================

FILES GENERATED:
$(ls -lh "${OUTPUT_DIR}" 2>/dev/null)

CSV REPORTS:
$(ls -lh "${CSV_DIR}" 2>/dev/null)

KEY STATISTICS:
  - Total Users       : $(wc -l < /etc/passwd)
  - Root-equiv UIDs   : $(awk -F: '$3==0' /etc/passwd | wc -l)
  - SUID Binaries     : $(find / -xdev -perm -4000 -type f 2>/dev/null | wc -l)
  - World-Writable    : $(find / -xdev -not \( -path /proc -prune -o -path /sys -prune \) -perm -o+w -type f 2>/dev/null | wc -l)
  - Cron Jobs         : $(find /etc/cron* /var/spool/cron 2>/dev/null -type f | wc -l)
  - Listening Ports   : $(ss -lntp 2>/dev/null | grep -c LISTEN || echo 0)
  - Running Procs     : $(ps aux 2>/dev/null | wc -l)

EOF
    } > "$SUMMARY_FILE"
    cat "$SUMMARY_FILE"
}

# ─── MAIN ───────────────────────────────────────────────────────────────────
usage() {
    echo "Usage: sudo $0 [--memory-dumper /path/to/avml] [--browser-artifacts] [--ioc-file FILE] [--skip-package-verify] [--no-icons]"
}

hash_evidence() {
    ( cd "$OUTPUT_DIR" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
    log_info "Hashes  : ${OUTPUT_DIR}/SHA256SUMS"
}

main() {
    while (( $# )); do
        case "$1" in
            --memory-dumper)
                MEMORY_DUMPER="${2:-}"
                [[ -x "$MEMORY_DUMPER" ]] || { echo "Memory dumper is not executable: ${MEMORY_DUMPER}" >&2; exit 2; }
                shift 2 ;;
            --browser-artifacts) BROWSER_ARTIFACTS=1; shift ;;
            --ioc-file)
                IOC_FILE="${2:-}"
                [[ -r "$IOC_FILE" ]] || { echo "Indicator file not readable: ${IOC_FILE}" >&2; exit 2; }
                IOC_FILE=$(readlink -f "$IOC_FILE"); BROWSER_ARTIFACTS=1; shift 2 ;;
            --skip-package-verify) SKIP_PACKAGE_VERIFY=1; shift ;;
            --no-icons) USE_ICONS=0; shift ;;
            -h|--help)  usage; exit 0 ;;
            *)          usage >&2; exit 2 ;;
        esac
    done

    # Check root
    if [[ $EUID -ne 0 ]]; then
        log_warn "Not running as root — some logs may be inaccessible. Re-run with sudo for full coverage."
    fi

    setup
    acquire_memory_image
    collect_volatile
    get_install_date
    collect_system_info
    collect_auth_logs
    collect_system_logs
    collect_security_logs
    collect_application_logs
    collect_network_logs
    collect_audit_logs
    collect_integrity_logs
    collect_process_logs
    collect_wtmp_logs
    collect_browser_artifacts
    collect_persistence
    generate_summary

    echo ""
    log_info "Collection complete."
    log_info "Report  : ${REPORT_FILE}"
    log_info "CSVs    : ${CSV_DIR}/"
    log_info "Summary : ${SUMMARY_FILE}"
    hash_evidence
    echo ""
    echo -e "${YELLOW}[!] Compress and hash the output for chain of custody:${NC}"
    echo "    tar -czf forensic_${HOSTNAME_VAL}_${TIMESTAMP}.tar.gz ${OUTPUT_DIR}/"
    echo "    sha256sum forensic_${HOSTNAME_VAL}_${TIMESTAMP}.tar.gz > forensic_${HOSTNAME_VAL}_${TIMESTAMP}.sha256"
}

main "$@"
