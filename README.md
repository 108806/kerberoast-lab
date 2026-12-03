# Kerberoasting PoC lab (Docker)

A disposable, fully local Active Directory lab for practising a Kerberoasting
attack end to end: LDAP enumeration -> TGS request -> offline crack -> detection
analysis. Everything runs on a private Docker bridge; no ports are published to
the host, no real credentials are used, and the whole thing is destroyed with
`make clean`.

**Scope:** training / screening practice only. Do not point these tools at any
domain you do not own or have explicit written permission to test.

---

## Why it works

Any authenticated domain user can ask the KDC for a service ticket (TGS) for
any account that has a **servicePrincipalName (SPN)**. Part of that ticket is
encrypted with the *service account's* long-term key (its password hash). The
KDC does not check whether the requester is actually allowed to use the service
— that check happens at the service itself.

So an attacker with just a ordinary user account can:

1. Query LDAP for all accounts with SPNs (`GetUserSPNs`).
2. Request TGS tickets for each one (`-request`).
3. Take the encrypted part offline and guess the service account's password
   (`hashcat`), with no failed logons and no connection to the target service.

Weak, rarely rotated service-account passwords make this practical.

---

## Layout

```
kerberoast-lab/
├── docker-compose.yml          # dc .10, attacker .20 on an isolated bridge
├── dc/
│   ├── Dockerfile              # Debian + Samba AD DC
│   └── provision.sh            # lab.local, svc_sql (weak pw + SPN), alice
├── attacker/
│   ├── Dockerfile              # Impacket + MIT Kerberos + hashcat (CPU via pocl)
│   ├── roast.sh                # enumerate -> request -> crack
│   ├── krb5.conf               # points MIT Kerberos at the lab KDC (172.28.0.10)
│   └── ccache_to_hashcat.py    # ccache tickets -> hashcat TGS-REP hashes
├── detection/
│   ├── 4769-kerberoast.spl     # Splunk correlation for a Windows DC
│   └── sigma-rc4-tgs.yml       # Sigma rule for RC4 TGS requests
├── wordlist.txt                # contains the planted password (Summer2024!)
├── out/                        # created at runtime: spns.txt, kerberoast.txt, cracked.txt
└── Makefile

**Lab identities** (all fake, all in `.env` of compose):

| Principal | Password | Role |
|---|---|---|
| `LAB\alice` | `Welcome123!` | ordinary domain user used as the "compromised" account |
| `LAB\svc_sql` | `Summer2024!` | service account with `MSSQLSvc/sql01.lab.local:1433` — the roasting target |
| `LAB\Administrator` | `AdminPass123!` | domain admin, only used to provision |

---

## Quick start

Start Docker Desktop first (`open -a Docker`), then:

```bash
cd "~/Documents/Default Project/kerberoast-lab"
make all          # builds, starts the DC, runs the whole chain
```

For a run you can debug afterwards, use `make runlog` instead: it writes a
timestamped transcript to `logs/runlog-<timestamp>.log` (symlinked as
`logs/runlog.latest.log`) and automatically dumps container state, DC logs and
artifact heads if anything fails.

Or step by step:

```bash
make build
make up           # wait ~20-40s for provisioning on first run
make wait         # optional: block until LDAP/Kerberos are listening
make enumerate    # LDAP only — no tickets requested yet
make request      # request TGS tickets -> out/kerberoast.txt
make crack        # offline crack -> out/cracked.txt
```

### Expected output

`make enumerate` shows something like:

```
ServicePrincipalName                  Name      MemberOf  PasswordLastSet  LastLogon
----------------------------           --------  --------  ---------------  ---------
MSSQLSvc/sql01.lab.local:1433          svc_sql             2026-11-28 ...   <never>
```

`out/kerberoast.txt` contains a line beginning:

```
$krb5tgs$23$*svc_sql$LAB.LOCAL$MSSQLSvc/sql01.lab.local:1433*$a1b2...<long hex>...
```

`23` is the Kerberos encryption type: **RC4**. It cracks fast, which is why it
is both attractive to an attacker and a detection signal. If the KDC returns
`$krb5tgs$18$` (AES256), `roast.sh` automatically switches hashcat to mode 19700.

> **Note on Impacket:** `GetUserSPNs -request` fails against Samba's Heimdal KDC
> with `KRB_AP_ERR_INAPP_CKSUM` — Impacket's TGS-REQ authenticator carries a
> checksum that Windows tolerates but Heimdal rejects. This is a known interop
> issue, not a misconfiguration in the lab. The attack chain therefore uses
> Impacket for the **LDAP enumeration** and MIT `kinit`/`kvno` for the **TGS
> request**, then `ccache_to_hashcat.py` renders the ticket into the same hash
> format. The Kerberoasting principle (any user can request a service ticket,
> then crack it offline) is unchanged.

`make crack` should recover:

```
$krb5tgs$23$*svc_sql$LAB.LOCAL$...:Summer2024!
```

---

## Detection angle

The lab is Samba AD, not Windows, so it does not emit Windows Security event
4769. But the wire-level behaviour is the same, and two artifacts are available:

**1. Packet capture on the DC** — `provision.sh` starts `tcpdump` filtering
ports 88/389/445 into the `capture` volume:

```bash
make capture
# or: docker compose run --rm --no-deps attacker tcpdump -nn -r /capture/dc.pcap 'port 88 or port 389'
```

Look for one client IP making an LDAP bind + search for `servicePrincipalName`,
followed by a burst of AS-REQ/TGS-REQ pairs to port 88.

**2. Samba logs** — `make logs` shows the DC's Kerberos/LDAP activity at
`log level = 2`.

**3. What you would alert on in a real Windows AD:** with *Audit Kerberos
Service Ticket Operations* enabled, every TGS request produces 4769. A single
4769 is noise (thousands per day). The suspicious shape is:

- `Ticket_Encryption_Type = 0x17` (RC4) for a user account, and
- one `Account_Name` / `Client_Address` requesting many distinct
  `Service_Name` values in a short window.

The ready-to-use queries are in `detection/`:

- `4769-kerberoast.spl` — Splunk correlation: `dc(Service_Name) > 3` grouped by
  requester and source IP.
- `sigma-rc4-tgs.yml` — Sigma rule for RC4 TGS requests to non-machine accounts.

**Mitigations** worth being able to discuss in a screening: move service
accounts to gMSA (long, auto-rotated passwords), require 25+ character passwords
where gMSA isn't possible, disable RC4 so `0x17` tickets stop appearing, and
alert on the cardinality pattern above.

---

## Troubleshooting

- **`Cannot connect to the Docker daemon`** — start Docker Desktop (`open -a Docker`).
- **Something failed mid-run** — read `logs/runlog.latest.log`; it contains the
  full transcript plus the state/log dump captured at the point of failure.
- **`set_nt_acl_conn ... NT_STATUS_ACCESS_DENIED` during provision** — Samba AD
  needs xattr/ACL privileges on its database volume. The compose file sets
  `privileged: true` and uses named volumes for `/var/lib/samba` and
  `/etc/samba`; keep those.
- **`hashcat: No OpenCL devices found`** — the attacker image installs `pocl`
  (CPU OpenCL) and uses `--force`; if you removed it, reinstall
  `pocl-opencl-icd ocl-icd-libopencl1`.
- **No crack** — check that `Summer2024!` is in `wordlist.txt`, and that the
  hash mode matches the etype in `out/kerberoast.txt` (`23` -> 13100, `18` ->
  19700, `17` → 19600). You can override manually:
  `docker compose run --rm attacker bash -c 'hashcat -m 13100 --force --potfile-disable /work/out/kerberoast.txt /work/wordlist.txt'`.
- **`KRB_AP_ERR_INAPP_CKSUM` from `GetUserSPNs -request`** — expected with
  Impacket against this Samba build; the lab already routes around it via MIT
  Kerberos (see the note above). Do not "fix" it by pointing Impacket at the
  KDC again.
- **LDAP simple-bind errors** — the DC is provisioned with
  `ldap server require strong auth = no`; if you changed smb.conf, restore it.

---

## Teardown

```bash
make down     # stop containers, keep state
make clean    # stop, delete volumes and out/ — back to a clean slate
```
