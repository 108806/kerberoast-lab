#!/bin/bash
# Provisions a throwaway Samba AD domain and starts the DC in the foreground.
# Idempotent: safe to restart the container; the domain lives in named volumes.
set -euo pipefail

DC_IP="${DC_IP:-172.28.0.10}"
DOMAIN="${DOMAIN:-LAB}"
REALM="${REALM:-LAB.LOCAL}"
ADMIN_PASS="${ADMIN_PASS:-AdminPass123!}"
SERVICE_PASS="${SERVICE_PASS:-Summer2024!}"
USER_PASS="${USER_PASS:-Welcome123!}"

log() { printf '\n[dc] %s\n' "$*"; }

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
    log "Provisioning AD domain ${REALM} (${DOMAIN}) at ${DC_IP}"
    rm -f /etc/samba/smb.conf

    samba-tool domain provision \
        --use-rfc2307 \
        --realm="${REALM}" \
        --domain="${DOMAIN}" \
        --server-role=dc \
        --dns-backend=SAMBA_INTERNAL \
        --host-ip="${DC_IP}" \
        --adminpass="${ADMIN_PASS}" \
        --option="ldap server require strong auth = no" \
        --option="dns forwarder = 8.8.8.8" \
        --option="log level = 2"

    cp /var/lib/samba/private/krb5.conf /etc/krb5.conf 2>/dev/null || true

    log "Relaxing the password policy so the planted weak password is accepted"
    samba-tool domain passwordsettings set \
        --complexity=off \
        --history-length=0 \
        --min-pwd-length=6 \
        --min-pwd-age=0 \
        --max-pwd-age=0 || true
else
    log "Existing domain database found; skipping provision"
fi

if ! samba-tool user list 2>/dev/null | grep -qx svc_sql; then
    log "Creating vulnerable service account svc_sql"
    samba-tool user create svc_sql "${SERVICE_PASS}" \
        --given-name=Service --surname=SQL
    samba-tool user setexpiry svc_sql --noexpiry
fi

if ! samba-tool spn list svc_sql 2>/dev/null | grep -q 'MSSQLSvc/sql01'; then
    log "Adding SPN MSSQLSvc/sql01.lab.local:1433 to svc_sql"
    samba-tool spn add 'MSSQLSvc/sql01.lab.local:1433' svc_sql
fi

if ! samba-tool user list 2>/dev/null | grep -qx alice; then
    log "Creating ordinary domain user alice"
    samba-tool user create alice "${USER_PASS}" \
        --given-name=Alice --surname=Analyst
    samba-tool user setexpiry alice --noexpiry
fi

log "Capture started: /capture/dc.pcap (ports 88/389/445)"
nohup tcpdump -i any -nn -s 0 -w /capture/dc.pcap \
    'port 88 or port 389 or port 445' \
    >/capture/tcpdump.log 2>&1 &

log "Starting Samba AD DC in the foreground (logs: docker compose logs dc)"
exec samba -i -s /etc/samba/smb.conf --debuglevel=2
