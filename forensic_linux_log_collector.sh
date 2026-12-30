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
        *Login*)             echo "👤" ;;  *Summary*)  echo "📊" ;;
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
    csv_header "volatile_processes.csv" "pid,ppid,uid,exe,exe_deleted,exe_sha256,rwx_anon_regions,ld_preload,command_line"
    csv_header "volatile_deleted_open_files.csv" "pid,fd,target"
    local p pid ppid uid exe deleted hash rwx preload cmd fd target flagged=0
    {
        echo "[Processes needing review: deleted executable, writable+executable anonymous memory, or LD_PRELOAD]"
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
            csv_row "$pid" "$ppid" "$uid" "$exe" "$deleted" "$hash" "$rwx" "$preload" "$cmd" >> "${CSV_DIR}/volatile_processes.csv"
            if [[ $deleted == yes || $rwx -gt 0 || -n $preload ]]; then
                flagged=$((flagged+1))
                echo "  PID=$pid UID=$uid DELETED=$deleted RWX=$rwx PRELOAD=${preload:-none} EXE=$exe CMD=$cmd"
            fi
            for fd in "$p"/fd/*; do
                target=$(readlink "$fd" 2>/dev/null)
                [[ "$target" == *" (deleted)" ]] && csv_row "$pid" "${fd##*/}" "$target" >> "${CSV_DIR}/volatile_deleted_open_files.csv"
            done
        done
        echo "  Flagged processes: $flagged (JIT runtimes such as Java or Node can be legitimate)"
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
    echo "Usage: sudo $0 [--memory-dumper /path/to/avml] [--no-icons]"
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
