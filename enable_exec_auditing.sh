#!/usr/bin/env bash
# =============================================================================
# enable_exec_auditing.sh
# Readiness script: make auditd record every program execution, so that the
# collector can rebuild command lines after a future incident.
# This CHANGES the system. Do not run it on a host under investigation.
# Author : Prem Basnet (Astra) | Vairav Technology Security Pvt. Ltd.
# =============================================================================
set -uo pipefail

RULE_FILE="${RULE_FILE:-/etc/audit/rules.d/50-forensic-exec.rules}"
die() { echo "[ERROR] $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run as root (sudo)."
command -v auditctl &>/dev/null || die "auditd is not installed (dnf install audit, or apt install auditd)."
[[ -d "$(dirname "$RULE_FILE")" ]] || die "$(dirname "$RULE_FILE") does not exist."

reload() {
    if command -v augenrules &>/dev/null; then augenrules --load >/dev/null
    else auditctl -R "$RULE_FILE" >/dev/null; fi
}

case "${1:-}" in
    --remove)
        rm -f "$RULE_FILE"
        auditctl -d always,exit -F arch=b64 -S execve -S execveat -k forensic_exec &>/dev/null
        auditctl -d always,exit -F arch=b32 -S execve -S execveat -k forensic_exec &>/dev/null
        reload || die "Rule file removed, but reloading failed. Reboot to clear loaded rules."
        echo "[OK] Execution auditing rule removed." ;;
    "")
        {
            echo "# Added by forensic-log-toolkit: record every program execution"
            echo "-a always,exit -F arch=b64 -S execve -S execveat -k forensic_exec"
            case "$(uname -m)" in
                x86_64) echo "-a always,exit -F arch=b32 -S execve -S execveat -k forensic_exec" ;;
            esac
        } > "$RULE_FILE" || die "Could not write $RULE_FILE"
        chmod 640 "$RULE_FILE"
        reload || die "Rule file saved to $RULE_FILE but not loaded. If the audit config is locked (-e 2), reboot to apply."
        if auditctl -l 2>/dev/null | grep -q forensic_exec; then
            echo "[OK] Execution auditing is active. Rule file: $RULE_FILE"
        else
            die "Rule saved but not active. Check 'auditctl -s'; a reboot may be needed."
        fi ;;
    *) echo "Usage: sudo $0 [--remove]" >&2; exit 2 ;;
esac
