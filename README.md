# AUR Malware Scanner

**Scan your Arch Linux system for AUR packages compromised in the js-digest malware campaign (June 2026).**

More than 1,500 AUR packages were compromised when attacker(s) pushed malicious commits modifying PKGBUILD files to install the `js-digest` npm trojan (credential stealer / infostealer).

## Features

- Scans locally installed AUR packages against the official compromised package list (1,739 entries)
- Detects indicators of compromise (js-digest npm, suspicious shell rc entries)
- Generates professional PDF vulnerability reports with remediation steps
- Updates the threat database from the Arch Linux official source
- No telemetry, no data exfiltration, fully offline

## Requirements

- Arch Linux (uses `pacman -Qqm` for package listing)
- Python 3.8+
- `fpdf2` for PDF generation: `pip3 install fpdf2`

## Quick Start

```bash
git clone https://github.com/YOUR_USER/aur-malware-scanner.git
cd aur-malware-scanner
pip3 install fpdf2
python3 aur_scanner.py
```

## Usage

```bash
python3 aur_scanner.py                         # Scan + generate PDF report
python3 aur_scanner.py --scan-only             # Print results to terminal only
python3 aur_scanner.py --report report.pdf     # Specify output PDF path
python3 aur_scanner.py --list-threats          # List all known compromised packages
python3 aur_scanner.py --update-db             # Update package list from Arch Linux source
```

## Report Contents

The generated PDF includes:

1. **Executive Summary** — Scan result at a glance
2. **Campaign Overview** — Attack vector, impact, references
3. **Compromised Packages Detected** — List of affected installed packages
4. **Indicators of Compromise** — js-digest, shell rc anomalies
5. **Complete Reference List** — All 1,739+ known compromised packages
6. **Remediation Actions** — 9-step guide with commands (removal, credential rotation, system audit)
7. **Official Response** — Arch Linux Security Announcement
8. **System Information** — Kernel, architecture, scan date

## References

- [Arch Linux News: Active AUR malicious packages incident](https://archlinux.org/news/active-aur-malicious-packages-incident/)
- [Phoronix: Arch Linux Now Believes Malware Incident Under Control](https://www.phoronix.com/news/Arch-Linux-AUR-More-Than-1500)
- [Arch Linux Mailing List Thread](https://lists.archlinux.org/archives/list/aur-general@lists.archlinux.org/thread/FGXPCB3ZVCJIV7FX323SBAX2JHYB7ZS4/)
- [Official compromised package list](https://md.archlinux.org/s/SxbqukK6IA)

## License

MIT
