<h1 align="center">🦉 OChronyX</h1>

<p align="center"><b>Offline chrony / NTP Time-Sync Configuration Auditor</b><br/>
chronyd · ntpd/ntpsec · systemd-timesyncd · openntpd — NTS, ACLs, amplification, drift</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OChronyX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — OChronyX parses time-sync configuration offline and read-only; it never connects to an NTP server. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OChronyX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OChronyX audits a host's time-synchronisation setup — **chronyd**, **ntpd /
ntpsec**, **systemd-timesyncd** and **OpenNTPD** — for the things that turn a
time daemon into an amplification reflector or a tampering target: an open NTP
server, monlist/mode-6 exposure, missing NTS or symmetric authentication,
over-permissive `allow` / `cmdallow` ACLs, and weak sources. It grades the
result and prints hardened config + a remediation plan.

---

## 💭 Why I built this

Time sync is security-critical (certificates, Kerberos, logs all depend on it)
and it's a classic DDoS amplifier, yet its config is an afterthought spread
across four different daemons with four different syntaxes. I wanted one offline
auditor that reads whichever one the host runs, checks the same questions —
is it serving time to the world, is monlist on, is NTS enabled, are the ACLs
sane — and hands me the fixed config, without touching an NTP server. That is
OChronyX.

---

## ✨ Features

- Parsers/auditors for **chrony**, **ntpd/ntpsec**, **systemd-timesyncd**, **OpenNTPD**
- Open-server / **monlist / mode-6 amplification** exposure checks
- **NTS** / authentication and `allow` / `cmdallow` ACL review
- systemd units / drop-in inspection; source and drift handling
- Discovery orchestration, weighted grade, **remediation plan** + **baseline diff**
- Hardened config templates; `--demo` self-test
- Exports HTML / TXT / JSON / CSV / SARIF; interactive menu + CLI
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any time-sync setting is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OChronyX` from the
[v2.0.0 release](https://github.com/owlsecx/OChronyX/releases/tag/v2.0.0):

```bash
chmod +x OChronyX
./OChronyX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OChronyX.git
cd OChronyX
python3 -m ochronyx --help        # run in place
pip install .                  # or install the `OChronyX` command
```

---

## 🚀 Usage

```bash
OChronyX                                  # interactive menu
OChronyX --demo
OChronyX --scan                           # audit this host
OChronyX --root /mnt/image --format sarif -o ntp.sarif --fail-on high
OChronyX --list-rules
OChronyX --version            # print version and exit
OChronyX --root ./image -o report.html            # the file name decides the format
OChronyX --root ./image --accept accepted.json    # known exceptions, see below
OChronyX --root ./image --baseline old.json       # new and resolved findings
OChronyX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a time-sync configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "CHR-006", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ochronyx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OChronyX.desktop
ochronyx/
ochronyx/__init__.py
ochronyx/__main__.py
ochronyx/ansi_colour_system.py
ochronyx/audit_context_findings.py
ochronyx/chrony_parser_analyzer.py
ochronyx/cli_mode.py
ochronyx/configuration.py
ochronyx/discovery_orchestration.py
ochronyx/export_save_oheaders_style.py
ochronyx/exporters.py
ochronyx/finding_model.py
ochronyx/hardened_templates.py
ochronyx/interactive_modules.py
ochronyx/ntpd_ntpsec_parser_analyzer.py
ochronyx/openntpd.py
ochronyx/remediation_plan.py
ochronyx/rendering.py
ochronyx/rule_registry.py
ochronyx/secret_masking_file_helpers.py
ochronyx/self_test_demo.py
ochronyx/systemd_timesyncd.py
ochronyx/systemd_units_drop_ins.py
ochronyx/accepted.py
ochronyx/compare.py
ochronyx/html_report.py
ochronyx/htmlkit.py
ochronyx/identity.py
ochronyx/interrupt.py
ochronyx/recognise.py
ochronyx/view.py
ochronyx/ui_primitives.py
```

---

## 🔍 Transparency

OChronyX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OChronyX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
