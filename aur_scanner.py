#!/usr/bin/env python3
"""
AUR Malware Scanner - js-digest Campaign (June 2026)
Scans locally installed AUR packages against the database of compromised packages.
Generates a PDF vulnerability report with remediation actions.

Usage:
  python3 aur_scanner.py                         # Scan + interactive report
  python3 aur_scanner.py --scan-only             # Just print results to stdout
  python3 aur_scanner.py --report output.pdf     # Generate PDF report
  python3 aur_scanner.py --update-db             # Update the threat database from Arch Linux source
  python3 aur_scanner.py --list-threats          # List all known compromised packages
"""

import json
import os
import subprocess
import sys
import urllib.request
import re
from datetime import datetime
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DB_PATH = SCRIPT_DIR / "aur_malware_db.json"
SOURCE_URL = "https://md.archlinux.org/s/SxbqukK6IA"
ARCH_NEWS_URL = "https://archlinux.org/news/active-aur-malicious-packages-incident/"
PHORONIX_URL = "https://www.phoronix.com/news/Arch-Linux-AUR-More-Than-1500"


def load_database():
    with open(DB_PATH) as f:
        return json.load(f)


def get_installed_aur_packages():
    """Get list of installed AUR packages (not from official repos)."""
    try:
        result = subprocess.run(
            ["pacman", "-Qqm"],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            return [p.strip() for p in result.stdout.splitlines() if p.strip()]
        else:
            print("[!] Warning: Could not query pacman. Try running with sudo or check if pacman is available.")
            return []
    except FileNotFoundError:
        print("[!] pacman not found. This system may not be Arch Linux.")
        return []
    except subprocess.TimeoutExpired:
        print("[!] pacman query timed out.")
        return []


def scan_installed(installed, db):
    """Cross-reference installed packages against compromised database."""
    compromised_set = set(pkg.lower() for pkg in db["packages"])
    found = []
    for pkg in installed:
        if pkg.lower() in compromised_set:
            found.append(pkg)
    return found


def check_js_digest():
    """Check for js-digest npm package on the system."""
    iocs = []
    # Check global npm
    try:
        r = subprocess.run(["npm", "ls", "-g", "js-digest"], capture_output=True, text=True, timeout=15)
        if "js-digest" in r.stdout:
            iocs.append(("npm_global", "js-digest npm package found globally"))
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass

    # Check common locations
    for loc in ["/usr/lib/node_modules/js-digest", "/usr/local/lib/node_modules/js-digest",
                 os.path.expanduser("~/.npm/_npx/js-digest")]:
        if os.path.isdir(loc):
            iocs.append(("filesystem", f"js-digest directory found: {loc}"))

    # Check for suspicious shell config entries
    for rc_file in ["~/.bashrc", "~/.zshrc", "~/.profile", "~/.bash_profile"]:
        rc_path = os.path.expanduser(rc_file)
        if os.path.isfile(rc_path):
            with open(rc_path) as f:
                content = f.read()
                if re.search(r'(curl|wget|npm|node|js.digest)', content, re.IGNORECASE):
                    suspicious_lines = []
                    for i, line in enumerate(content.splitlines(), 1):
                        if re.search(r'(curl|wget|npm.*install|js.digest)', line, re.IGNORECASE):
                            suspicious_lines.append(f"  Line {i}: {line.strip()[:120]}")
                    if suspicious_lines:
                        iocs.append(("shell_rc", f"Suspicious entries in {rc_file}:\n" + "\n".join(suspicious_lines[:5])))

    return iocs


def generate_pdf_report(found_packages, iocs, db, output_path):
    """Generate a professional PDF vulnerability report."""
    try:
        from fpdf import FPDF
    except ImportError:
        print("[!] fpdf2 not installed. Install it: pip3 install fpdf2")
        sys.exit(1)

    class ReportPDF(FPDF):
        def header(self):
            self.set_font("Helvetica", "B", 10)
            self.set_text_color(200, 0, 0)
            self.cell(0, 8, "AUR Malware Scan Report - CONFIDENTIAL", align="C", new_x="LMARGIN", new_y="NEXT")
            self.line(10, self.get_y(), 200, self.get_y())
            self.ln(4)

        def footer(self):
            self.set_y(-15)
            self.set_font("Helvetica", "I", 8)
            self.set_text_color(128, 128, 128)
            self.cell(0, 10, f"Page {self.page_no()}/{{nb}} | Generated {datetime.now().strftime('%Y-%m-%d %H:%M')} | AUR Malware Scanner", align="C")

        def section_title(self, title, color=(200, 0, 0)):
            self.set_font("Helvetica", "B", 14)
            self.set_text_color(*color)
            self.cell(0, 10, title, new_x="LMARGIN", new_y="NEXT")
            self.set_draw_color(*color)
            self.line(10, self.get_y(), 200, self.get_y())
            self.ln(4)

        def sub_title(self, title):
            self.set_font("Helvetica", "B", 11)
            self.set_text_color(50, 50, 50)
            self.cell(0, 8, title, new_x="LMARGIN", new_y="NEXT")
            self.ln(2)

        def body_text(self, text):
            self.set_font("Helvetica", "", 9)
            self.set_text_color(30, 30, 30)
            self.multi_cell(0, 5, text)
            self.ln(2)

        def critical_box(self, text):
            self.set_fill_color(255, 230, 230)
            self.set_draw_color(200, 0, 0)
            self.set_font("Helvetica", "B", 10)
            self.set_text_color(200, 0, 0)
            y_before = self.get_y()
            self.set_x(15)
            self.multi_cell(180, 6, text, border=1, fill=True)
            self.ln(3)

        def warning_box(self, text):
            self.set_fill_color(255, 245, 220)
            self.set_draw_color(200, 150, 0)
            self.set_font("Helvetica", "", 9)
            self.set_text_color(100, 70, 0)
            self.set_x(15)
            self.multi_cell(180, 5, text, border=1, fill=True)
            self.ln(3)

        def info_box(self, text):
            self.set_fill_color(230, 240, 255)
            self.set_draw_color(0, 80, 180)
            self.set_font("Helvetica", "", 9)
            self.set_text_color(0, 40, 100)
            self.set_x(15)
            self.multi_cell(180, 5, text, border=1, fill=True)
            self.ln(3)

    pdf = ReportPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=20)

    # --- Cover Page ---
    pdf.add_page()
    pdf.ln(40)
    pdf.set_font("Helvetica", "B", 28)
    pdf.set_text_color(200, 0, 0)
    pdf.cell(0, 15, "AUR MALWARE SCAN", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)
    pdf.set_font("Helvetica", "", 16)
    pdf.set_text_color(100, 100, 100)
    pdf.cell(0, 10, "js-digest Campaign - June 2026", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(10)
    pdf.set_draw_color(200, 0, 0)
    pdf.line(60, pdf.get_y(), 150, pdf.get_y())
    pdf.ln(15)

    report_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    severity = "CRITICAL" if len(found_packages) > 0 or len(iocs) > 0 else "LOW"
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(50, 50, 50)
    pdf.cell(0, 8, f"Report Generated: {report_date}", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 8, f"Scan Result: {severity}", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 8, f"Compromised Packages Found: {len(found_packages)}", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 8, f"Indicators of Compromise Found: {len(iocs)}", align="C", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(20)
    pdf.set_font("Helvetica", "I", 9)
    pdf.set_text_color(128, 128, 128)
    pdf.cell(0, 8, "Sources: Arch Linux Security Announcement, Phoronix, Arch Linux Mailing List", align="C", new_x="LMARGIN", new_y="NEXT")

    # --- Executive Summary ---
    pdf.add_page()
    pdf.section_title("1. Executive Summary")
    pdf.body_text(
        f"This report documents the findings of a security scan conducted on {report_date} "
        f"to identify installations of AUR (Arch User Repository) packages compromised during "
        f"the 'js-digest' malware campaign (June 11-12, 2026)."
    )
    if len(found_packages) > 0 or len(iocs) > 0:
        pdf.critical_box(f"ALERT: {len(found_packages)} compromised package(s) and {len(iocs)} indicator(s) of compromise detected on this system. Immediate action required.")
    else:
        pdf.info_box("No known compromised AUR packages or indicators of compromise were detected on this system.")
    pdf.ln(2)

    # --- Campaign Overview ---
    pdf.section_title("2. Campaign Overview")
    camp = db["campaign"]
    pdf.body_text(f"Campaign: {camp['name']}")
    pdf.body_text(f"Discovered: {camp['date_discovered']}")
    pdf.body_text(f"Contained: {camp['date_contained']}")
    pdf.body_text(f"Total Affected Packages: ~{camp['total_packages_affected']}")
    pdf.body_text(f"Threat Type: {camp['threat_type']}")
    pdf.body_text(f"Malware: {camp['malware_payload']}")
    pdf.ln(2)
    pdf.sub_title("Attack Vector")
    pdf.body_text(camp["attack_vector"])
    pdf.sub_title("Impact")
    pdf.body_text(camp["impact"])
    pdf.ln(2)
    pdf.sub_title("References")
    pdf.body_text(f"- Arch Linux News: {ARCH_NEWS_URL}")
    pdf.body_text(f"- Phoronix: {PHORONIX_URL}")
    pdf.body_text(f"- Full Package List: {SOURCE_URL}")
    pdf.body_text(f"- Arch Linux Mailing List: {camp['mailing_list_thread']}")

    # --- Vulnerable Packages Found ---
    pdf.add_page()
    pdf.section_title("3. Compromised Packages Detected")
    if found_packages:
        pdf.critical_box(f"WARNING: {len(found_packages)} compromised AUR package(s) are installed.")
        pdf.ln(2)
        pdf.sub_title("Affected Packages (remove immediately):")
        for i, pkg in enumerate(sorted(found_packages), 1):
            pdf.set_font("Courier", "", 9)
            pdf.set_text_color(200, 0, 0)
            crit = " [CRITICAL]" if pkg in ["exodus-wallet", "exodus-wallet-bin", "atomicwallet", "atomicwallet-bin", "electrum-bin"] else ""
            pdf.cell(0, 5, f"  {i:4d}. {pkg}{crit}", new_x="LMARGIN", new_y="NEXT")
            pdf.set_text_color(30, 30, 30)
        pdf.ln(5)

        pdf.sub_title("Recommended Removal Command:")
        pdf.set_font("Courier", "", 9)
        pdf.set_fill_color(240, 240, 240)
        pkg_list = " ".join(found_packages)
        pdf.multi_cell(0, 5, f"  sudo pacman -Rns {pkg_list}", fill=True)
        pdf.ln(5)
    else:
        pdf.info_box("No known compromised AUR packages were found installed on this system.")
    pdf.ln(2)

    # --- IOCs Found ---
    pdf.add_page()
    pdf.section_title("4. Indicators of Compromise (IOCs)")
    if iocs:
        pdf.critical_box(f"WARNING: {len(iocs)} indicator(s) of compromise detected.")
        pdf.ln(2)
        for i, (ioc_type, ioc_desc) in enumerate(iocs, 1):
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(200, 0, 0)
            pdf.cell(0, 5, f"  IOC #{i}: [{ioc_type.upper()}]", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Courier", "", 8)
            pdf.set_text_color(30, 30, 30)
            pdf.multi_cell(0, 4, f"    {ioc_desc}")
            pdf.ln(2)
    else:
        pdf.info_box("No indicators of compromise detected (beyond installed packages).")
    pdf.ln(2)

    # --- All Compromised Packages Reference ---
    pdf.add_page("L")
    pdf.section_title("5. Complete Reference: All Known Compromised Packages")
    pdf.body_text(f"Total known compromised packages: ~{camp['total_packages_affected']}. "
                  f"The database currently contains {len(db['packages'])} entries. "
                  "This list was compiled from Arch Linux official sources and the mailing list thread.")
    pdf.ln(2)
    col_width = 62
    cols = 3
    y_start = pdf.get_y()
    max_rows_per_page = 65
    page_count = 0
    for i, pkg in enumerate(db["packages"]):
        col = i % cols
        row = (i // cols) % max_rows_per_page
        if row == 0 and col == 0 and i > 0:
            pdf.add_page("L")
            page_count += 1
            y_start = pdf.get_y()
        x = 10 + col * col_width
        y = y_start + row * 4
        pdf.set_font("Courier", "", 5.5)
        pdf.set_text_color(30, 30, 30)
        pdf.set_xy(x, y)
        pdf.cell(col_width, 4, pkg)

    # --- Remediation Actions ---
    pdf.add_page()
    pdf.section_title("6. Remediation Actions")
    pdf.critical_box("FOLLOW THESE STEPS IN ORDER. Assume all credentials are compromised if any package was found.")
    pdf.ln(2)
    for step in camp["remediation_steps"]:
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(0, 0, 0)
        pdf.cell(0, 7, f"Step {step['step']}: {step['action']}", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Courier", "", 7)
        pdf.set_text_color(80, 80, 80)
        pdf.multi_cell(0, 4, f"$ {step['command']}")
        pdf.set_font("Helvetica", "", 8)
        pdf.set_text_color(50, 50, 50)
        pdf.set_x(12)
        pdf.multi_cell(178, 4, step['description'])
        pdf.ln(3)

    # --- Official Response ---
    pdf.section_title("7. Official Response")
    pdf.body_text(camp["official_response"])

    # --- System Info ---
    pdf.add_page()
    pdf.section_title("8. System Information")
    try:
        kernel = os.uname().release
        arch = os.uname().machine
        pdf.body_text(f"Kernel: {kernel}")
        pdf.body_text(f"Architecture: {arch}")
        pdf.body_text(f"Scan Date: {report_date}")
    except Exception:
        pass

    # Save
    pdf.output(str(output_path))
    return output_path


def print_scan_results(found_packages, iocs, db):
    """Print scan results to stdout in a formatted way."""
    print("=" * 70)
    print("  AUR MALWARE SCANNER - js-digest Campaign (June 2026)")
    print("=" * 70)
    print(f"\n  Scan timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Database: {len(db['packages'])} known compromised packages")

    if found_packages:
        print(f"\n  {'!' * 60}")
        print(f"  !! ALERT: {len(found_packages)} COMPROMISED PACKAGE(S) FOUND !!")
        print(f"  {'!' * 60}")
        for pkg in sorted(found_packages):
            print(f"     - {pkg}")
        print(f"\n  Remove with: sudo pacman -Rns {' '.join(found_packages)}")
    else:
        print(f"\n  [OK] No known compromised AUR packages detected.")

    if iocs:
        print(f"\n  {'=' * 60}")
        print(f"  WARNING: {len(iocs)} Indicator(s) of Compromise found:")
        print(f"  {'=' * 60}")
        for ioc_type, ioc_desc in iocs:
            print(f"     [{ioc_type}] {ioc_desc}")
    else:
        print(f"\n  [OK] No additional indicators of compromise detected.")

    print(f"\n  {'=' * 70}")
    print(f"  System is {'COMPROMISED' if found_packages or iocs else 'CLEAN'}")
    print(f"  {'=' * 70}")
    print()
    print("  For complete remediation guide, run with --report <file.pdf>")
    print()


def update_database():
    """Fetch the latest package list from Arch Linux source."""
    print(f"[*] Fetching package list from {SOURCE_URL}...")
    try:
        req = urllib.request.Request(SOURCE_URL, headers={"User-Agent": "AUR-Malware-Scanner/1.0"})
        with urllib.request.urlopen(req, timeout=30) as response:
            content = response.read().decode("utf-8")
    except Exception as e:
        print(f"[!] Failed to fetch: {e}")
        return False

    # Try to find packages in the response
    pkgs = []
    for line in content.splitlines():
        line = line.strip()
        if line and not line.startswith("<") and not line.startswith("{") and not line.startswith("```"):
            if re.match(r'^[a-zA-Z0-9][a-zA-Z0-9@._+\-]*$', line):
                pkgs.append(line)

    if len(pkgs) < 100:
        print(f"[!] Could not reliably parse package list (got {len(pkgs)} entries). Keeping existing.")
        return False

    db = load_database()
    old_count = len(db["packages"])
    db["packages"] = pkgs
    db["campaign"]["total_packages_affected"] = len(pkgs)

    with open(DB_PATH, "w") as f:
        json.dump(db, f, indent=2)

    print(f"[+] Database updated: {old_count} -> {len(pkgs)} packages")
    return True


def list_threats(db):
    """Print all known compromised packages."""
    print(f"Known compromised AUR packages ({len(db['packages'])}):")
    print("-" * 50)
    for i, pkg in enumerate(db["packages"], 1):
        print(f"{i:5d}. {pkg}")


def main():
    db = load_database()

    if "--update-db" in sys.argv:
        update_database()
        return

    if "--list-threats" in sys.argv:
        list_threats(db)
        return

    # Default: run scan
    print("[*] Scanning installed AUR packages...")
    installed = get_installed_aur_packages()
    if not installed:
        print("[!] No AUR packages found or could not query pacman.")
        print("[!] Are you running on Arch Linux with pacman?")
    else:
        print(f"[*] Found {len(installed)} installed AUR packages")

    found_packages = scan_installed(installed, db)
    iocs = check_js_digest()

    if "--scan-only" in sys.argv:
        print_scan_results(found_packages, iocs, db)
        return

    # Default: generate PDF
    print_scan_results(found_packages, iocs, db)

    report_arg = None
    if "--report" in sys.argv:
        idx = sys.argv.index("--report")
        if idx + 1 < len(sys.argv):
            report_arg = sys.argv[idx + 1]

    if report_arg:
        output_path = Path(report_arg)
    else:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = Path.cwd() / f"aur_malware_report_{timestamp}.pdf"

    print(f"[*] Generating PDF report: {output_path}...")
    try:
        result = generate_pdf_report(found_packages, iocs, db, output_path)
        print(f"[+] Report saved: {result}")
    except Exception as e:
        print(f"[!] Failed to generate PDF: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
