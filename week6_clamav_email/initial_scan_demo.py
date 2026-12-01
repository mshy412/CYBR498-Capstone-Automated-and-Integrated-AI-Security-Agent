import glob
import html
import os
import re
import smtplib
import ssl
import subprocess
import sys
import time
from datetime import datetime
from email.message import EmailMessage

import anthropic
import pymysql
from dotenv import load_dotenv

# project folder is one level up from this script, so it works wherever it's installed
project = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(project, ".env"))

model = "claude-haiku-4-5-20251001"
max_chars = 60000
report_dir = os.path.join(project, "reports")
marker = "===MANAGER SUMMARY==="
report_types = ("initial", "nightly", "weekly")

clamav = "clamscan -r -i --max-filesize=50M --max-scansize=100M /home /root /tmp /var/tmp"

system_prompt = f"""You are a security analyst writing a security report about one Linux server for a small business.
The report type is initial, nightly, or weekly. You will get raw command output: system info, pending updates,
failed logins, failed services, listening ports, firewall status, and a ClamAV malware scan.

Write TWO reports, separated by a line containing exactly {marker}

PART 1 is the technical report for the security analysts, in markdown with exactly these sections:
## Summary
3 to 5 sentences.
## Risk Level
One word (Low, Medium, High, or Critical) and one sentence explaining why.
If ClamAV found one infected file, the Risk Level must be High. If it found more than one, it must be Critical.
## Findings
Each finding with what it is, why it matters, and the evidence from the data.
## Malware Scan (ClamAV)
Files scanned, infected files found, and each infected file with its detection name. Say clearly if nothing was found.
If the scan was skipped because this is a nightly report, say that in one line.
## Recommended Actions
Numbered, most important first, with the exact commands when there are any.
## Notes for Reviewer
Anything you are unsure about that a human should double check.

PART 2 is the summary for managers and employees with no technical background, under 200 words:
- One sentence with the overall risk level in plain English.
- 3 to 5 bullet points of the most important issues, in plain words.
- One sentence on what the security team is doing next.
- One plain-English sentence on the virus scan result, like "A virus scan found no harmful files" or "A virus scan found 2 suspicious files that the security team is reviewing." Do not name ClamAV, file paths, or detection names. Those details go to the security analysts only. If the scan was skipped on a nightly report, leave this sentence out.
No commands, file paths, IP addresses, port numbers, package versions, or jargon in PART 2.

Rules for both parts:
- Only report what is in the data. If a section is empty or shows nothing wrong, say so. Never guess or invent findings.
- This server is a virtual machine. Firmware or BIOS dates from QEMU, SeaBIOS, or another hypervisor are placeholders
  set by the virtualization software, not real firmware age. Do not report them as outdated firmware.
- When recommending firewall commands, always allow SSH before enabling the firewall so the admin is not locked out,
  in this order: ufw allow OpenSSH, ufw default deny incoming, ufw default allow outgoing, ufw enable.
- Never recommend commands that delete data, disable security tools, or open new ports.
- If ClamAV found infected files, recommend quarantining them for review, not deleting them.
- If ClamAV is not installed or the scan failed, say so in Notes for Reviewer.
- Values like [user] and [mac] were redacted on purpose. Do not try to guess them, and never put them in PART 2.
  In PART 2, call the machine "this server".
- Do not write the labels PART 1 or PART 2, and do not add --- divider lines."""


def get_checks(report_type):
    # weekly looks back 7 days, the rest look back 24 hours
    since = "7 days ago" if report_type == "weekly" else "24 hours ago"
    return {
        "system": "hostnamectl",
        "upgradable packages": "apt list --upgradable 2>/dev/null",
        f"failed logins (since {since})": f"journalctl -u ssh --since '{since}' --no-pager | grep -iE 'failed|invalid' | tail -n 50",
        "failed services": "systemctl --failed --no-pager",
        "listening ports": "ss -tulnp",
        "firewall": "ufw status verbose",
        # clamav is slow so nightly skips it
        "malware scan (clamav)": "echo 'skipped on nightly reports, runs on initial and weekly'" if report_type == "nightly" else clamav,
    }


def run_checks(report_type):
    output = f"=== report type: {report_type} ===\n"
    for name, command in get_checks(report_type).items():
        print(f"checking {name}...")
        result = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=1800)
        output += f"=== {name} ===\n{result.stdout}{result.stderr}\n"
    return output


def get_users():
    # real login users from passwd
    users = []
    with open("/etc/passwd") as f:
        for line in f:
            parts = line.split(":")
            if len(parts) > 2 and parts[2].isdigit() and 1000 <= int(parts[2]) < 65534:
                users.append(parts[0])
    return users


def redact(text):
    text = re.sub(r"\b([0-9a-f]{2}:){5}[0-9a-f]{2}\b", "[mac]", text, flags=re.I)
    text = re.sub(r"/home/[^/\s:]+", "/home/[user]", text)
    text = re.sub(r"(for (?:invalid user )?)(\S+)(?= from)", lambda m: m.group(0) if m.group(2) == "root" else m.group(1) + "[user]", text)
    for user in get_users():
        text = re.sub(rf"\b{re.escape(user)}\b", "[user]", text)
    return text


levels = ("low", "medium", "high", "critical")


def strip_labels(text):
    # the ai sometimes repeats the PART 1 / PART 2 labels or adds --- dividers
    keep = [line for line in text.splitlines()
            if not re.match(r"^\s*(-{3,}|\**\s*PART\s*[12]\b.*)\s*$", line, re.I)]
    return "\n".join(keep).strip()


def scrub_summary(summary):
    # plain english scan result is fine, technical clamav details stay with analysts
    keep = []
    for line in strip_labels(summary).splitlines():
        if re.search(r"clamav|clamscan", line, re.I):
            continue
        # redacted names mean nothing to a manager
        if re.search(r"\[(user|mac)\]", line, re.I):
            continue
        if re.search(r"(^|\s)/\S+", line) or re.search(r"\b[A-Z][a-z]+\.[A-Z][A-Za-z]+\.\S+", line):
            continue
        keep.append(line)
    return "\n".join(keep).strip()


def split_report(text):
    # part 1 for analysts, part 2 for everyone
    if marker not in text:
        return text.strip(), None
    technical, summary = text.split(marker, 1)
    return strip_labels(technical), scrub_summary(summary)


def required_risk(scan):
    # 1 infected file = High, more than 1 = Critical
    found = re.search(r"Infected files:\s*(\d+)", scan)
    infected = int(found.group(1)) if found else 0
    if infected > 1:
        return infected, "Critical"
    if infected == 1:
        return infected, "High"
    return 0, None


def enforce_risk(technical, level):
    # the ai doesnt always follow the rule, so raise the level in code if it came back too low
    if not level:
        return technical
    ranks = ["low", "medium", "high", "critical"]

    def fix(match):
        if ranks.index(match.group(2).lower()) < ranks.index(level.lower()):
            return match.group(1) + level + match.group(3)
        return match.group(0)

    return re.sub(r"(## Risk Level\s*\n[\s*]*)(Low|Medium|High|Critical)(\**)", fix, technical, count=1, flags=re.I)


def get_emails(query):
    try:
        db = pymysql.connect(
            unix_socket="/var/run/mysqld/mysqld.sock",
            user=os.getenv("DB_USER"),
            password=os.getenv("DB_PASSWORD"),
            database=os.getenv("DB_NAME"),
        )
        with db.cursor() as cur:
            cur.execute(query)
            emails = [row[0] for row in cur.fetchall()]
        db.close()
        return emails
    except pymysql.MySQLError as e:
        print(f"database error: {e}")
        return []


def save_file(name, text):
    os.makedirs(report_dir, mode=0o700, exist_ok=True)
    os.chmod(report_dir, 0o700)
    path = os.path.join(report_dir, f"{name}_{datetime.now():%Y%m%d_%H%M}.md")
    # only the owner can read it
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    return path


risk_colors = {"low": "#1e7b34", "medium": "#b26a00", "high": "#c2410c", "critical": "#b91c1c"}


def find_risk(text):
    # only trust the Risk Level section, or a word right next to "risk" like "low risk"
    # a loose match once read "Critical services" as a Critical risk level
    found = (re.search(r"## Risk Level\s*\n[\s*]*(Low|Medium|High|Critical)\b", text, re.I)
             or re.search(r"\b(Low|Medium|High|Critical)[\s-]+risk\b", text, re.I)
             or re.search(r"\brisk(?:\s+level)?\s*(?:is|of|:)?\s*\**\s*(Low|Medium|High|Critical)\b", text, re.I))
    return found.group(1).capitalize() if found else None


def inline(text):
    # escape first so nothing the ai writes can turn into real html
    text = html.escape(text)
    text = re.sub(r"`([^`]+)`", r'<code style="background:#eef1f8;padding:1px 5px;border-radius:4px;font-family:Consolas,Menlo,monospace;font-size:13px;">\1</code>', text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    return text


def to_html(markdown):
    # just the markdown the reports use: headings, lists, bold, code, code blocks
    out, list_tag, code = [], None, None
    for line in markdown.splitlines():
        if line.strip().startswith("```"):
            if code is None:
                code = []
            else:
                out.append('<pre style="background:#0f172a;color:#e2e8f0;padding:12px 14px;border-radius:6px;'
                           'font-family:Consolas,Menlo,monospace;font-size:13px;white-space:pre-wrap;margin:8px 0 14px;">'
                           + html.escape("\n".join(code)) + "</pre>")
                code = None
            continue
        if code is not None:
            code.append(line)
            continue
        item = re.match(r"\s*(?:[-*]|(\d+)[.)])\s+(.*)", line)
        tag = ("ol" if item.group(1) else "ul") if item else None
        if list_tag and tag != list_tag:
            out.append(f"</{list_tag}>")
            list_tag = None
        if item:
            if not list_tag:
                out.append(f'<{tag} style="margin:6px 0 14px;padding-left:22px;">')
                list_tag = tag
            out.append(f'<li style="margin:0 0 6px;">{inline(item.group(2))}</li>')
        elif line.startswith("#"):
            out.append('<h2 style="font-size:17px;color:#002060;margin:22px 0 8px;padding-bottom:4px;border-bottom:2px solid #e3e7f3;">'
                       + inline(line.lstrip("#").strip()) + "</h2>")
        elif line.strip() and not re.match(r"^\s*-{3,}\s*$", line):
            out.append(f'<p style="margin:0 0 12px;">{inline(line.strip())}</p>')
    if list_tag:
        out.append(f"</{list_tag}>")
    if code is not None:
        out.append("<pre>" + html.escape("\n".join(code)) + "</pre>")
    return "\n".join(out)


def build_html(title, body, audience, note, level=None):
    level = level or find_risk(body)
    badge = ""
    if level:
        badge = (f'<span style="display:inline-block;background:{risk_colors[level.lower()]};color:#ffffff;'
                 f'font-weight:bold;font-size:13px;padding:5px 12px;border-radius:14px;">Risk Level: {level}</span>')
    return f"""<!DOCTYPE html>
<html><body style="margin:0;padding:0;background:#f2f4f8;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f2f4f8;padding:24px 12px;">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:680px;background:#ffffff;border-radius:10px;overflow:hidden;font-family:Arial,Helvetica,sans-serif;color:#1f2937;font-size:15px;line-height:1.55;">
<tr><td style="background:#011893;padding:18px 26px;">
<div style="color:#c7d2fe;font-size:12px;letter-spacing:1px;text-transform:uppercase;">AI Security Agent &middot; {html.escape(audience)}</div>
<div style="color:#ffffff;font-size:21px;font-weight:bold;margin-top:4px;">{html.escape(title)}</div>
</td></tr>
<tr><td style="padding:20px 26px 6px;">{badge}</td></tr>
<tr><td style="padding:6px 26px 18px;">
{to_html(body)}
</td></tr>
<tr><td style="background:#f8fafc;border-top:1px solid #e5e7eb;padding:14px 26px;color:#6b7280;font-size:12px;">
{html.escape(note)}
</td></tr>
</table>
</td></tr>
</table>
</body></html>"""


def send_email(subject, body, recipients, html_body=None):
    user = os.getenv("GMAIL_USER")
    password = os.getenv("GMAIL_APP_PASSWORD")
    if not user or not password:
        print("no gmail settings in .env, skipping email")
        return False
    if not recipients:
        print(f"no recipients for '{subject}', skipping")
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = user
    msg["To"] = user
    # bcc so recipients cant see each other
    msg["Bcc"] = ", ".join(recipients)
    # plain text stays as the fallback, html is what most mail apps show
    msg.set_content(body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")

    # encrypted from the start, certificate checked
    context = ssl.create_default_context()
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context, timeout=30) as smtp:
            smtp.login(user, password)
            smtp.send_message(msg)
        print(f"sent '{subject}' to {len(recipients)} recipient(s)")
        return True
    except (smtplib.SMTPException, OSError) as e:
        print(f"email failed, report is still saved: {e}")
        return False


def get_everyone():
    analysts = get_emails("SELECT staff_email FROM security_analysts")
    managers = get_emails("SELECT manager_email FROM managers_higher_ups")
    return sorted(set(analysts + managers))


def send_summary(path):
    # report type and risk level are in the file name
    parts = os.path.basename(path).split("_")
    report_type = parts[2]
    level = parts[3].capitalize() if parts[3] in levels else None
    with open(path) as f:
        # cleaned again so summaries saved before this fix are cleaned too
        summary = scrub_summary(f.read())
    title = f"{report_type.capitalize()} Security Summary"
    page = build_html(f"{title} - {datetime.now():%B %d, %Y}", summary, "Everyone",
                      "Reviewed and approved by a security analyst before it was sent. Written by Claude Haiku 4.5 from this server's scan.",
                      level)
    sent = send_email(f"{title} - {datetime.now():%B %d, %Y}", summary, get_everyone(), page)
    if sent:
        os.rename(path, path.replace("pending_summary_", "sent_summary_"))
    return sent


def review_pending():
    # analyst approves summaries the cron jobs made
    pending = sorted(glob.glob(os.path.join(report_dir, "pending_summary_*.md")))
    if not pending:
        print("no summaries waiting for review")
        return
    for path in pending:
        with open(path) as f:
            print(f"\n===== {os.path.basename(path)} =====\n\n{f.read()}")
        answer = input("\nsend to everyone? (y = send, n = reject, s = skip): ").strip().lower()
        if answer == "y":
            send_summary(path)
        elif answer == "n":
            os.rename(path, path.replace("pending_summary_", "rejected_summary_"))
            print("rejected")


def main():
    if os.geteuid() != 0:
        print("run with sudo so it can read the logs")
        return

    mode = sys.argv[1] if len(sys.argv) > 1 else "initial"
    interactive = sys.stdin.isatty()

    if mode == "send-summary":
        if not interactive:
            print("send-summary needs a person at the keyboard")
            return
        review_pending()
        return
    if mode not in report_types:
        print("usage: initial_scan_demo.py [initial|nightly|weekly|send-summary]")
        return
    if not os.getenv("ANTHROPIC_API_KEY"):
        print("no ANTHROPIC_API_KEY in .env")
        return

    print(f"starting {mode} scan at {datetime.now():%Y-%m-%d %H:%M}\n")
    scan = redact(run_checks(mode))[:max_chars]
    infected, level = required_risk(scan)
    if level:
        scan += f"\n=== required risk level ===\nClamAV found {infected} infected file(s), so the Risk Level must be {level}.\n"

    print("\nsending to claude...")
    start = time.time()
    client = anthropic.Anthropic(api_key=os.getenv("ANTHROPIC_API_KEY"))
    try:
        response = client.messages.create(
            model=model,
            max_tokens=3500,
            system=system_prompt,
            messages=[{"role": "user", "content": scan}],
        )
    except anthropic.APIError as e:
        print(f"api error: {e}")
        return
    print(f"got report in {time.time() - start:.1f} seconds\n")

    technical, summary = split_report(response.content[0].text)
    technical = enforce_risk(technical, level)
    date = f"{datetime.now():%B %d, %Y}"

    print("===== TECHNICAL REPORT (analysts) =====\n")
    print(technical)
    print(f"\nsaved to {save_file(f'technical_report_{mode}', technical)}")

    pending = None
    if summary:
        print("\n===== SUMMARY (everyone) =====\n")
        print(summary)
        # the summary gets the same risk level as the technical report
        risk = find_risk(technical)
        pending = save_file(f"pending_summary_{mode}" + (f"_{risk.lower()}" if risk else ""), summary)
        print(f"\nsaved to {pending}")
    else:
        print("\nno summary came back, only the analysts will get an email")

    analysts = get_emails("SELECT staff_email FROM security_analysts")
    subject = f"[Security Analysts] {mode.capitalize()} Technical Security Report - {date}"
    page = build_html(f"{mode.capitalize()} Technical Security Report - {date}", technical, "Security Analysts",
                      "Written by Claude Haiku 4.5 from this server's scan. Double check the Notes for Reviewer before acting on anything.")

    if not interactive:
        # cron run, analysts review the technical report themselves
        send_email(subject, technical, analysts, page)
        if pending:
            print("summary is waiting for an analyst to approve it with send-summary")
        return

    # human in the loop, nothing goes out without a yes
    if input(f"\nemail the technical report to {len(analysts)} analyst(s)? (y/n): ").strip().lower() == "y":
        send_email(subject, technical, analysts, page)
    if pending and input("email the summary to all analysts and managers? (y/n): ").strip().lower() == "y":
        send_summary(pending)


if __name__ == "__main__":
    main()
