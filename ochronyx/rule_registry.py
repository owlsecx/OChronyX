from __future__ import annotations

from typing import Dict

class Rule:
    __slots__ = ("rid", "product", "severity", "title", "cwe", "mitre", "desc", "fix")

    def __init__(self, rid: str, product: str, severity: str, title: str,
                 cwe: str, mitre: str, desc: str, fix: str) -> None:
        self.rid = rid
        self.product = product
        self.severity = severity
        self.title = title
        self.cwe = cwe
        self.mitre = mitre
        self.desc = desc
        self.fix = fix

    def to_dict(self) -> Dict[str, str]:
        return {k: getattr(self, k) for k in self.__slots__}


RULES: Dict[str, Rule] = {}


def _r(rid: str, product: str, severity: str, title: str, cwe: str, mitre: str,
       desc: str, fix: str) -> None:
    if rid in RULES:
        raise ValueError(f"duplicate rule id {rid}")
    RULES[rid] = Rule(rid, product, severity, title, cwe, mitre, desc, fix)


_r("CHR-001", "chrony", "critical", "NTP server open to the whole Internet (allow all / 0/0)",
   "CWE-406", "T1498.002",
   "An 'allow' directive without a subnet, 'allow all', 'allow 0/0' or 'allow ::/0' turns chronyd "
   "into a public NTP server. Open time servers are routinely abused as reflectors and leak "
   "client-log statistics to anyone.",
   "Restrict 'allow' to the exact client subnets (e.g. 'allow 10.20.0.0/16') or remove it "
   "entirely on hosts that are pure clients.")


_r("CHR-002", "chrony", "medium", "NTP server allows a very broad network",
   "CWE-406", "T1498",
   "The 'allow' directive covers a prefix shorter than /16 (IPv4) or /32 (IPv6); far more hosts "
   "than needed can query and use this server.",
   "Narrow the allowed prefix to the real client networks.")


_r("CHR-003", "chrony", "high", "Remote chronyc command access permitted (cmdallow)",
   "CWE-284", "T1562.001",
   "'cmdallow' exposes the chronyd control protocol on UDP 323 to remote hosts. Monitoring "
   "commands leak tracking data; with 'cmdallow all' anyone can query the daemon.",
   "Remove 'cmdallow' and administer chronyd locally through the Unix socket.")


_r("CHR-004", "chrony", "high", "chronyc command port bound to all interfaces",
   "CWE-1327", "T1046",
   "'bindcmdaddress 0.0.0.0' or '::' makes the command port listen on every interface.",
   "Use 'bindcmdaddress 127.0.0.1' and 'bindcmdaddress ::1', or 'cmdport 0' to disable it.")


_r("CHR-005", "chrony", "medium", "Command port enabled and not bound to loopback",
   "CWE-1327", "T1046",
   "cmdallow is configured while no loopback 'bindcmdaddress' is present and 'cmdport' is not 0, "
   "so the command port is reachable on routable addresses.",
   "Set 'cmdport 0' (Unix socket only) or bind the command port to 127.0.0.1 / ::1.")


_r("CHR-006", "chrony", "medium", "No authenticated time sources (no NTS and no symmetric key)",
   "CWE-345", "T1557",
   "None of the server/pool/peer sources uses 'nts' or 'key N'. An on-path attacker can spoof "
   "NTP replies and skew the clock, breaking Kerberos (5-minute window), TLS validity and log "
   "correlation.",
   "Use NTS-capable servers ('server time.cloudflare.com iburst nts') or symmetric keys "
   "('server ntp1 iburst key 10' with a protected keyfile).")


_r("CHR-007", "chrony", "low", "Source marked 'offline' without an online mechanism",
   "CWE-1188", "-",
   "Sources flagged 'offline' are never polled until 'chronyc online' runs. Without "
   "NetworkManager/dispatcher hooks the host may never synchronise.",
   "Drop 'offline' or make sure a dispatcher script runs 'chronyc online'.")


_r("CHR-008", "chrony", "high", "'local stratum' makes this host a fake master clock",
   "CWE-1188", "T1070.006",
   "'local' lets chronyd serve its own free-running clock as authoritative time. If upstream "
   "sources are lost, clients follow an unsynchronised clock.",
   "Remove 'local' or use 'local stratum 10 orphan' only on dedicated, monitored internal servers.")


_r("CHR-009", "chrony", "high", "makestep allows unlimited or very large clock steps",
   "CWE-1188", "T1557",
   "'makestep' with a limit of -1 (forever) or a large threshold lets a spoofed source step the "
   "clock arbitrarily at any time, not just at boot.",
   "Use 'makestep 1.0 3' (step only during the first three updates).")


_r("CHR-010", "chrony", "low", "RTC not kept in sync (rtcsync / rtcfile absent)",
   "CWE-1188", "-",
   "Without 'rtcsync' or 'rtcfile' the hardware clock drifts; after reboot the system starts "
   "from a wrong time until NTP converges.",
   "Add 'rtcsync'.")


_r("CHR-011", "chrony", "info", "NTP client port disabled (port 0)",
   "-", "-",
   "'port 0' disables the NTP server port. Good for pure clients.",
   "No action required.")


_r("CHR-012", "chrony", "medium", "smoothtime enabled without 'leaponly'",
   "CWE-1188", "-",
   "Server-side time smoothing serves intentionally wrong time to clients and must not be mixed "
   "with non-smoothing servers. Without 'leaponly' any correction is smeared.",
   "Use 'smoothtime 400 0.001 leaponly' only on servers whose clients exclusively use them.")


_r("CHR-013", "chrony", "medium", "dumpdir / ntsdumpdir has unsafe permissions",
   "CWE-732", "T1562",
   "The measurement / NTS cookie dump directory is group/world writable or readable. Local "
   "users can tamper with or read saved state (NTS cookies are secrets).",
   "chown chrony:chrony and chmod 0750 the directory.")


_r("CHR-014", "chrony", "high", "chrony key file readable by other users",
   "CWE-732", "T1552.001",
   "The 'keyfile' is group/world readable. Symmetric NTP keys let an attacker forge "
   "authenticated time for every client sharing the key.",
   "chown root:chrony and chmod 0640 (or 0600) the key file.")


_r("CHR-015", "chrony", "medium", "Weak or short symmetric NTP key",
   "CWE-328", "T1557",
   "The key file contains MD5 / SHA1 keys or keys shorter than 20 bytes. These are brute-forceable.",
   "Generate keys with 'chronyc keygen 1 SHA256 256' or use AES128 (CMAC).")


_r("CHR-016", "chrony", "low", "Client access logging disabled (noclientlog)",
   "CWE-778", "T1562",
   "'noclientlog' removes the per-client statistics used to investigate amplification abuse.",
   "Remove 'noclientlog' and bound memory with 'clientloglimit'.")


_r("CHR-017", "chrony", "low", "Large clock changes not logged (logchange absent)",
   "CWE-778", "T1070.006",
   "Without 'logchange' a sudden clock jump (attack or misconfiguration) leaves no syslog trace.",
   "Add 'logchange 0.5'.")


_r("CHR-018", "chrony", "low", "Forensic statistics logging not enabled",
   "CWE-778", "T1562",
   "No 'log measurements statistics tracking' directive (or no 'logdir'). Historical offset data "
   "is needed to prove when time was wrong.",
   "Add 'logdir /var/log/chrony' and 'log measurements statistics tracking'.")


_r("CHR-019", "chrony", "low", "No leap second source (leapsectz / leapseclist absent)",
   "CWE-1188", "-",
   "Without 'leapsectz right/UTC' or 'leapseclist' chronyd relies solely on sources for leap "
   "second announcements.",
   "Add 'leapsectz right/UTC'.")


_r("CHR-020", "chrony", "high", "No time sources configured",
   "CWE-1188", "T1070.006",
   "No server, pool, peer, refclock or sourcedir is configured; the clock is never disciplined.",
   "Add at least four independent sources, preferably NTS-capable.")


_r("CHR-021", "chrony", "medium", "Only one time source (no falseticker protection)",
   "CWE-654", "T1557",
   "With a single server chronyd cannot detect a falseticker or a spoofed source.",
   "Configure at least three (ideally four+) independent sources or a pool.")


_r("CHR-022", "chrony", "medium", "maxdistance set very high",
   "CWE-1188", "T1557",
   "A large 'maxdistance' accepts sources with huge root distance (poor or forged accuracy).",
   "Leave the default (3 s) or lower.")


_r("CHR-023", "chrony", "low", "maxupdateskew set very high",
   "CWE-1188", "-",
   "A large 'maxupdateskew' accepts noisy frequency estimates.",
   "Use the default (1000 ppm) or lower, e.g. 100.")


_r("CHR-024", "chrony", "low", "NTS used without ntsdumpdir",
   "CWE-1188", "-",
   "Without 'ntsdumpdir' NTS cookies and keys are lost on restart, forcing NTS-KE every boot.",
   "Add 'ntsdumpdir /var/lib/chrony'.")


_r("CHR-025", "chrony", "medium", "Certificate time check disabled for NTS (nocerttimecheck)",
   "CWE-295", "T1557",
   "'nocerttimecheck' skips certificate validity-time checks; expired or not-yet-valid "
   "certificates are accepted while the clock is unsynchronised.",
   "Remove 'nocerttimecheck' unless the host has no RTC, and then keep it at 1.")


_r("CHR-026", "chrony", "medium", "NTP server mode without rate limiting",
   "CWE-770", "T1498",
   "'allow' is configured but no 'ratelimit' directive exists; the server answers floods at full speed.",
   "Add 'ratelimit interval 1 burst 16 leak 2'.")


_r("CHR-027", "chrony", "low", "Remote command access without cmdratelimit",
   "CWE-770", "T1499",
   "cmdallow is enabled but 'cmdratelimit' is not set.",
   "Add 'cmdratelimit interval -4 burst 16' or remove cmdallow.")


_r("CHR-028", "chrony", "low", "No driftfile configured",
   "CWE-1188", "-",
   "Without 'driftfile' frequency is re-learned after every restart, prolonging inaccurate time.",
   "Add 'driftfile /var/lib/chrony/chrony.drift'.")


_r("CHR-029", "chrony", "medium", "'trust' / 'require' on an unauthenticated source",
   "CWE-345", "T1557",
   "Marking an unauthenticated source 'trust' lets it override the majority; a spoofed "
   "reply wins.",
   "Only use 'trust' together with 'nts' or 'key'.")


_r("CHR-030", "chrony", "medium", "Manual time setting enabled ('manual')",
   "CWE-284", "T1070.006",
   "'manual' enables 'chronyc settime', letting anyone with command access set the clock.",
   "Remove 'manual'.")


_r("CHR-031", "chrony", "high", "NTS server private key readable by other users",
   "CWE-732", "T1552.001",
   "The 'ntsserverkey' file is group/world readable; the TLS key lets attackers impersonate the server.",
   "chown root:chrony and chmod 0640 the key.")


_r("CHR-032", "chrony", "info", "Included path not found",
   "-", "-",
   "An include / confdir / sourcedir path did not resolve to any file.",
   "Verify the path; an unexpected missing file may hide intended settings.")


_r("CHR-033", "chrony", "high", "Command access to everyone (cmdallow all / 0/0)",
   "CWE-284", "T1562.001",
   "'cmdallow all' gives every host on the network access to the chronyd control protocol.",
   "Remove the directive.")


_r("CHR-034", "chrony", "medium", "Low 'minsources' with multiple sources",
   "CWE-654", "T1557",
   "maxchange is unset and minsources is 1 with several sources; a single bad source can "
   "move the clock. (Reported only when maxchange is also absent.)",
   "Set 'minsources 2' and 'maxchange 1000 1 2'.")


_r("NTP-001", "ntpd", "critical", "No 'restrict default' policy",
   "CWE-284", "T1498.002",
   "Without 'restrict default' ntpd accepts queries, configuration and peering from anyone, "
   "including mode 6/7 control traffic used for amplification.",
   "Add 'restrict default kod limited nomodify nopeer noquery notrap' plus loopback exceptions.")


_r("NTP-002", "ntpd", "high", "'restrict default' is too permissive",
   "CWE-284", "T1498.002",
   "The default restriction lacks 'ignore' or the 'nomodify'+'noquery' pair; remote hosts can "
   "query the MRU list or modify the server.",
   "Use 'restrict default kod limited nomodify nopeer noquery notrap'.")


_r("NTP-003", "ntpd", "medium", "Default restriction missing 'kod' / 'limited'",
   "CWE-770", "T1498",
   "Without 'limited' (and 'kod') ntpd does not rate-limit clients.",
   "Add 'kod limited' to restrict default / -4 default / -6 default.")


_r("NTP-004", "ntpd", "high", "Undisciplined local clock driver (127.127.1.0)",
   "CWE-1188", "T1070.006",
   "'server 127.127.1.0' / 'fudge 127.127.1.0' serves the local free-running clock. Clients "
   "will follow it when real sources fail.",
   "Remove the LOCAL driver; use 'tos orphan 10' for internal fallbacks.")


_r("NTP-005", "ntpd", "medium", "Broadcast server mode enabled",
   "CWE-345", "T1557",
   "'broadcast' sends time to the LAN; unauthenticated broadcast is trivially spoofable.",
   "Remove broadcast or authenticate it with a symmetric 'key'.")


_r("NTP-006", "ntpd", "high", "Broadcast / multicast client enabled",
   "CWE-345", "T1557",
   "'broadcastclient' / 'multicastclient' accepts time from any host on the segment.",
   "Remove these directives and configure unicast servers.")


_r("NTP-007", "ntpd", "medium", "Deprecated Autokey crypto in use",
   "CWE-327", "T1557",
   "'crypto' / 'autokey' are broken and removed from ntpsec.",
   "Use symmetric keys (SHA256 / AES-CMAC) or migrate to chrony/ntpsec with NTS.")


_r("NTP-008", "ntpd", "critical", "Mode 7 (ntpdc) enabled",
   "CWE-406", "T1498.002",
   "'enable mode7' re-enables the legacy private mode used in monlist amplification attacks (CVE-2013-5211).",
   "Remove 'enable mode7'.")


_r("NTP-009", "ntpd", "high", "Monitoring (MRU / monlist) exposed",
   "CWE-406", "T1498.002",
   "'enable monitor' is set (or monitor is not disabled) while the default restriction lacks "
   "'noquery'; the MRU list can be used for amplification and reconnaissance.",
   "Add 'disable monitor' or ensure 'noquery' on restrict default.")


_r("NTP-010", "ntpd", "high", "ntpd key file readable by other users",
   "CWE-732", "T1552.001",
   "The 'keys' file is group/world readable; symmetric keys allow forging authenticated time.",
   "chown root:ntp and chmod 0640 (or 0600).")


_r("NTP-011", "ntpd", "medium", "Keys defined but no 'trustedkey'",
   "CWE-345", "T1557",
   "A keys file is configured but no key is trusted, so authentication is not actually enforced.",
   "Add 'trustedkey <ids>' matching the keys used on server lines.")


_r("NTP-012", "ntpd", "medium", "No authenticated time sources",
   "CWE-345", "T1557",
   "No server/pool/peer line uses 'key N' or 'nts'.",
   "Use 'server ntp1 iburst nts' (ntpsec) or 'key N' with trustedkey.")


_r("NTP-013", "ntpd", "medium", "ntpd listens on all interfaces",
   "CWE-1327", "T1046",
   "'interface listen all' / wildcard exposes UDP 123 on every interface.",
   "Use 'interface ignore wildcard' and 'interface listen <ip>' for required addresses.")


_r("NTP-014", "ntpd", "high", "Authentication disabled ('disable auth')",
   "CWE-306", "T1557",
   "'disable auth' lets unauthenticated peers mobilise associations and bypasses key checks.",
   "Remove 'disable auth'.")


_r("NTP-015", "ntpd", "low", "No loopback restriction exception",
   "CWE-1188", "-",
   "No 'restrict 127.0.0.1' / 'restrict ::1'; local ntpq may be blocked or loopback is unrestricted inconsistently.",
   "Add 'restrict 127.0.0.1' and 'restrict ::1'.")


_r("NTP-016", "ntpd", "low", "No driftfile configured",
   "CWE-1188", "-",
   "Without 'driftfile' frequency is re-learned after every restart.",
   "Add 'driftfile /var/lib/ntp/ntp.drift'.")


_r("NTP-017", "ntpd", "low", "Statistics logging not enabled",
   "CWE-778", "T1562",
   "No 'statsdir' / 'statistics loopstats peerstats' — no forensic offset history.",
   "Add 'statsdir /var/log/ntpstats/' and 'statistics loopstats peerstats clockstats'.")


_r("NTP-018", "ntpd", "high", "No time sources configured",
   "CWE-1188", "T1070.006",
   "No server/pool/peer/refclock lines.",
   "Add at least four independent sources.")


_r("NTP-019", "ntpd", "medium", "Only one time source",
   "CWE-654", "T1557",
   "A single upstream server cannot be cross-checked.",
   "Add more servers or a pool.")


_r("NTP-020", "ntpd", "medium", "Panic threshold disabled (tinker panic 0)",
   "CWE-1188", "T1557",
   "'tinker panic 0' lets ntpd accept any offset; a spoofed source can move the clock by years.",
   "Remove 'tinker panic 0' (use 'ntpd -g' for the first sync only).")


_r("NTP-021", "ntpd", "medium", "Remote control key configured (controlkey / requestkey)",
   "CWE-284", "T1562.001",
   "'controlkey' / 'requestkey' allow authenticated remote reconfiguration via ntpq/ntpdc.",
   "Remove unless remote management is required, and protect the key.")


_r("NTP-022", "ntpd", "low", "No leap second file (leapfile)",
   "CWE-1188", "-",
   "Without 'leapfile' ntpd depends on sources for leap announcements.",
   "Add 'leapfile /usr/share/zoneinfo/leap-seconds.list'.")


_r("NTP-023", "ntpd", "medium", "Weak digest in ntpd key file (MD5 / short)",
   "CWE-328", "T1557",
   "MD5 or short keys are brute-forceable.",
   "Use SHA256 / AES128CMAC keys of 20+ bytes (ntpkeygen -M).")


_r("NTP-024", "ntpd", "medium", "Unauthenticated symmetric peer",
   "CWE-345", "T1557",
   "'peer' without 'key' allows anyone spoofing the peer address to mobilise an association.",
   "Add 'key N' to peer lines or use server lines.")


_r("NTP-025", "ntpd", "medium", "Manycast mode enabled",
   "CWE-345", "T1557",
   "'manycastserver' / 'manycastclient' discover servers dynamically and are spoofable.",
   "Use unicast server lines.")


_r("NTP-026", "ntpd", "medium", "IPv4/IPv6 default restrictions inconsistent",
   "CWE-284", "T1498",
   "Only one of 'restrict -4 default' / 'restrict -6 default' is present; the other family "
   "falls back to a different policy.",
   "Define matching -4 and -6 default restrictions or use a single 'restrict default'.")


_r("TSD-001", "timesyncd", "medium", "NTP= empty — servers taken from DHCP / fallback",
   "CWE-345", "T1557",
   "With no 'NTP=' servers, timesyncd uses servers supplied by DHCP (untrusted, spoofable on the "
   "LAN) or FallbackNTP.",
   "Set 'NTP=' to explicit trusted servers.")


_r("TSD-002", "timesyncd", "medium", "RootDistanceMaxSec set very high",
   "CWE-1188", "T1557",
   "A large RootDistanceMaxSec accepts servers with huge root distance.",
   "Use the default (5) or less.")


_r("TSD-003", "timesyncd", "low", "PollIntervalMaxSec very large",
   "CWE-1188", "-",
   "Polling less than every ~2 hours lets drift accumulate.",
   "Use PollIntervalMaxSec=2048.")


_r("TSD-004", "timesyncd", "high", "No NTP servers and FallbackNTP disabled",
   "CWE-1188", "T1070.006",
   "Both NTP= and FallbackNTP= are empty — only DHCP-provided servers (if any) are used.",
   "Configure NTP= with trusted servers.")


_r("TSD-005", "timesyncd", "info", "timesyncd provides no source authentication",
   "CWE-345", "T1557",
   "systemd-timesyncd is SNTP only; it supports neither NTS nor symmetric keys.",
   "Use chrony with NTS on hosts where time integrity matters (Kerberos KDCs, log servers).")


_r("TSD-006", "timesyncd", "low", "PollIntervalMinSec very small",
   "CWE-770", "-",
   "Polling more often than every 16 s abuses upstream servers and may get you rate-limited.",
   "Use PollIntervalMinSec=32.")


_r("TSD-007", "timesyncd", "low", "Unusual retry / save interval",
   "CWE-1188", "-",
   "ConnectionRetrySec or SaveIntervalSec is very large; recovery after outages is slow.",
   "Use defaults (30 s / 60 s).")


_r("TSD-008", "timesyncd", "low", "Settings outside the [Time] section",
   "CWE-1188", "-",
   "Keys appear before / outside '[Time]' and are ignored by timesyncd.",
   "Move keys under the [Time] section header.")


_r("TSD-009", "timesyncd", "info", "Only FallbackNTP servers configured",
   "CWE-1188", "-",
   "NTP= is empty but FallbackNTP= lists servers. Fallback is used only when no other source is known.",
   "Promote trusted servers to NTP=.")


_r("ONT-001", "openntpd", "high", "OpenNTPD listens on all addresses (listen on *)",
   "CWE-1327", "T1498",
   "'listen on *' turns OpenNTPD into a server on every interface.",
   "Remove it or listen only on internal addresses.")


_r("ONT-002", "openntpd", "medium", "No HTTPS constraints configured",
   "CWE-345", "T1557",
   "Without 'constraint from' / 'constraints from', OpenNTPD cannot sanity-check NTP replies "
   "against TLS Date headers, so spoofed time is accepted.",
   "Add 'constraints from \"www.google.com\"' (or other HTTPS hosts).")


_r("ONT-003", "openntpd", "low", "Constraint uses an IP literal",
   "CWE-295", "-",
   "TLS constraints to IP literals usually lack a matching certificate name.",
   "Use host names for constraints.")


_r("ONT-004", "openntpd", "high", "No time sources configured",
   "CWE-1188", "T1070.006",
   "No server/servers/sensor lines.",
   "Add 'servers pool.ntp.org'.")


_r("ONT-005", "openntpd", "medium", "Only one time source",
   "CWE-654", "T1557",
   "A single 'server' line cannot detect a falseticker.",
   "Use 'servers' (pool) or several 'server' lines.")


_r("ONT-006", "openntpd", "low", "Sensor marked trusted",
   "CWE-345", "-",
   "'sensor ... trusted' bypasses constraint checks for that sensor.",
   "Remove 'trusted' unless the sensor is physically secured.")


_r("ONT-007", "openntpd", "medium", "OpenNTPD listens on a non-loopback address",
   "CWE-1327", "T1498",
   "OpenNTPD has no access control or rate limit; any reachable host may query it.",
   "Firewall UDP 123 or restrict 'listen on' to required internal addresses.")


_r("SYS-001", "systemd", "medium", "ntpd started without privilege drop (-u)",
   "CWE-250", "T1068",
   "The ntpd ExecStart lacks '-u user:group'; the daemon keeps root after start.",
   "Add '-u ntp:ntp' to ExecStart.")


_r("SYS-002", "systemd", "high", "chronyd forced to run as root (-u root)",
   "CWE-250", "T1068",
   "'chronyd -u root' disables chrony's privilege drop.",
   "Use '-u chrony' (default) or drop the -u override.")


_r("SYS-003", "systemd", "low", "Time daemon unit lacks NoNewPrivileges",
   "CWE-250", "T1068",
   "The unit does not set NoNewPrivileges=yes.",
   "Add a drop-in with 'NoNewPrivileges=yes'.")


_r("SYS-004", "systemd", "low", "Time daemon unit lacks filesystem protection",
   "CWE-250", "T1068",
   "Neither ProtectSystem= nor ProtectHome= are set.",
   "Add 'ProtectSystem=strict' (with ReadWritePaths) and 'ProtectHome=yes'.")


_r("SYS-005", "systemd", "low", "Time daemon unit lacks a capability bounding set",
   "CWE-250", "T1068",
   "No CapabilityBoundingSet= restricts the daemon to CAP_SYS_TIME / CAP_NET_BIND_SERVICE.",
   "Add 'CapabilityBoundingSet=CAP_SYS_TIME CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_CHOWN CAP_DAC_OVERRIDE'.")


_r("SYS-006", "systemd", "high", "Time daemon unit explicitly runs as root (User=root)",
   "CWE-250", "T1068",
   "A drop-in sets User=root for the time daemon.",
   "Remove User=root; let the daemon drop privileges itself.")


_r("SYS-007", "systemd", "medium", "Drop-in clears ExecStart without privilege drop",
   "CWE-250", "T1068",
   "A drop-in resets ExecStart= and the replacement command has no -u option.",
   "Restore '-u chrony' / '-u ntp:ntp' in the overridden ExecStart.")


_r("GEN-001", "general", "high", "Time configuration file is world-writable",
   "CWE-732", "T1562.001",
   "Any local user can rewrite time sources or open the server.",
   "chmod 0644 (or 0640) and chown root.")


_r("GEN-002", "general", "medium", "Multiple time daemons configured",
   "CWE-1188", "-",
   "More than one time-sync implementation is configured; concurrent daemons fight over the clock.",
   "Keep one implementation and disable / mask the others.")


_r("GEN-003", "general", "info", "Unknown or unparsed directive",
   "-", "-",
   "A directive was not recognised by OChronyX; it may be a typo that the daemon also rejects.",
   "Check the daemon's documentation and logs.")


_r("GEN-004", "general", "info", "File could not be read",
   "-", "-",
   "A configuration file was unreadable (permissions or encoding).",
   "Run OChronyX with sufficient read permissions.")


_r("GEN-005", "general", "info", "No time-sync configuration discovered",
   "-", "-",
   "No chrony, ntpd, timesyncd or OpenNTPD configuration was found under the scanned root.",
   "Point OChronyX at the configuration with --chrony / --ntp / --timesyncd / --openntp.")
