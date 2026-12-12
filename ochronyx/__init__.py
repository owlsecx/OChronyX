# OChronyX — offline chrony / NTP time-sync configuration auditor.
#
# Audits chronyd and ntpd configuration for exposure and tampering risks:
# open NTP server / monlist amplification, missing NTS / authentication,
# permissive cmdallow/allow ACLs, weak sources and drift handling. Read-only
# and offline.
#
# Author  : khaled.s.haddad
# Website : owlsec.org
# License : GPL-3.0

__version__ = "1.0.1"
__author__ = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
