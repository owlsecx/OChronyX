from __future__ import annotations

from typing import Dict, Optional, Tuple

TEMPLATES: Dict[str, Tuple[str, str]] = {
    "chrony": ("chrony.conf", """\
# /etc/chrony/chrony.conf — OChronyX hardened client template
# Authenticated sources (NTS) from independent operators
server time.cloudflare.com iburst nts
server nts.netnod.se iburst nts
server ptbtime1.ptb.de iburst nts
server ntppool1.time.nl iburst nts

# Majority / sanity protection against a single bad source
minsources 2
maxchange 1000 1 2
maxdistance 3

# NTS state, drift and leap handling
ntsdumpdir /var/lib/chrony
driftfile /var/lib/chrony/chrony.drift
leapsectz right/UTC

# Step only during the first three updates, then slew
makestep 1.0 3
rtcsync

# Forensics
logchange 0.5
logdir /var/log/chrony
log measurements statistics tracking

# Pure client: no NTP server port, control socket only
port 0
cmdport 0
bindcmdaddress 127.0.0.1
bindcmdaddress ::1
"""),
    "chrony-server": ("chrony-server.conf", """\
# /etc/chrony/chrony.conf — OChronyX hardened internal server template
server time.cloudflare.com iburst nts
server nts.netnod.se iburst nts
server ptbtime1.ptb.de iburst nts
server ntppool1.time.nl iburst nts
minsources 2
maxchange 1000 1 2
ntsdumpdir /var/lib/chrony
driftfile /var/lib/chrony/chrony.drift
leapsectz right/UTC
makestep 1.0 3
rtcsync
logchange 0.5
logdir /var/log/chrony
log measurements statistics tracking

# Serve only internal subnets, rate limited
allow 10.20.0.0/16
ratelimit interval 1 burst 16 leak 2
clientloglimit 1048576

# Local control only
cmdport 0
bindcmdaddress 127.0.0.1
bindcmdaddress ::1
"""),
    "ntp": ("ntp.conf", """\
# /etc/ntpsec/ntp.conf — OChronyX hardened ntpsec template
server time.cloudflare.com iburst nts
server nts.netnod.se iburst nts
server ptbtime1.ptb.de iburst nts

# Deny everything by default, allow loopback
restrict default kod limited nomodify nopeer noquery notrap
restrict 127.0.0.1
restrict ::1
disable monitor

driftfile /var/lib/ntpsec/ntp.drift
leapfile /usr/share/zoneinfo/leap-seconds.list
statsdir /var/log/ntpsec/
statistics loopstats peerstats clockstats
filegen loopstats file loopstats type day enable
filegen peerstats file peerstats type day enable

interface ignore wildcard
interface listen 127.0.0.1
interface listen ::1
"""),
    "timesyncd": ("timesyncd.conf", """\
# /etc/systemd/timesyncd.conf — OChronyX hardened template
# NOTE: timesyncd cannot authenticate time; prefer chrony+NTS on sensitive hosts.
[Time]
NTP=ntp1.example.org ntp2.example.org ntp3.example.org
FallbackNTP=
RootDistanceMaxSec=5
PollIntervalMinSec=32
PollIntervalMaxSec=2048
"""),
    "openntpd": ("ntpd.conf", """\
# /etc/openntpd/ntpd.conf — OChronyX hardened template
servers pool.ntp.org
server time.cloudflare.com
constraints from "https://www.google.com/"
constraint from "https://www.cloudflare.com/"
# no 'listen on' → client only
"""),
    "systemd": ("chronyd-hardening.conf", """\
# /etc/systemd/system/chronyd.service.d/hardening.conf
# (use chrony.service.d on Debian / Ubuntu)
[Service]
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
ReadWritePaths=/var/lib/chrony /var/log/chrony /run/chrony
CapabilityBoundingSet=CAP_SYS_TIME CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_CHOWN CAP_DAC_OVERRIDE
SystemCallArchitectures=native
"""),
}


def get_template(name: str) -> Optional[str]:
    t = TEMPLATES.get(name)
    return t[1] if t else None
