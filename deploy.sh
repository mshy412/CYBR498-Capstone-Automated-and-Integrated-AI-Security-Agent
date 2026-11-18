#!/bin/bash
# deploys the ai security agent on a fresh ubuntu server
# usage: git clone the repo, cd into it, then: sudo ./deploy.sh
# safe to run again, it keeps an existing .env and database

set -euo pipefail

install_dir=/opt/ai-security-agent
db_name=ai_security_agent
db_user=agent_app
log=/var/log/ai-agent.log
timezone=America/New_York
src=$(cd "$(dirname "$0")" && pwd)
admin=${SUDO_USER:-}

say() { echo -e "\n==> $*"; }

if [ "$(id -u)" -ne 0 ]; then
    echo "run with sudo: sudo ./deploy.sh"
    exit 1
fi
if [ -z "$admin" ] || [ "$admin" = root ]; then
    echo "run this from your normal user with sudo, not as root, so ssh access stays set up for you"
    exit 1
fi

# 1. packages
say "installing packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get full-upgrade -y -qq
apt-get install -y -qq python3 python3-venv mysql-server clamav clamav-freshclam \
    rsync ufw fail2ban unattended-upgrades openssl
timedatectl set-timezone "$timezone"

# 2. copy the project, never overwrite .env, the venv, or old reports
say "copying project to $install_dir"
mkdir -p "$install_dir"
rsync -a --delete --exclude .git --exclude .env --exclude .venv --exclude reports \
    --exclude '*.log' "$src/" "$install_dir/"

# 3. python environment
say "setting up python"
python3 -m venv "$install_dir/.venv"
"$install_dir/.venv/bin/pip" install -q --upgrade pip
"$install_dir/.venv/bin/pip" install -q -r "$install_dir/requirements.txt"

# 4. secrets in .env, only asked for the first time
env_file=$install_dir/.env
old_env=/home/$admin/ai-security-agent/.env
if [ ! -f "$env_file" ] && [ -f "$old_env" ]; then
    say "found your old .env, copying it over"
    cp "$old_env" "$env_file"
fi

if [ ! -f "$env_file" ]; then
    say "first time setup, enter your settings (secrets are hidden as you type)"
    read -rsp "Anthropic API key: " api_key; echo
    read -rp  "Gmail address for the agent: " gmail_user
    read -rsp "Gmail app password (16 letters): " gmail_pass; echo
    read -rp  "Your name (first security analyst): " analyst_name
    read -rp  "Your email (gets the reports): " analyst_email
    db_pass=$(openssl rand -hex 24)
    umask 077
    cat > "$env_file" << EOF
ANTHROPIC_API_KEY=$api_key
DB_USER=$db_user
DB_PASSWORD=$db_pass
DB_NAME=$db_name
REVIEWER_EMAIL=$analyst_email
GMAIL_USER=$gmail_user
GMAIL_APP_PASSWORD=${gmail_pass// /}
EOF
    umask 022
else
    say "keeping the existing .env"
    db_pass=$(grep '^DB_PASSWORD=' "$env_file" | cut -d= -f2-)
    analyst_name=""
    analyst_email=""
fi

# 5. database, the app user can only read and write data, not change tables
say "setting up mysql"
systemctl enable --now mysql
sql_pass=${db_pass//\'/\'\'}
mysql << EOF
CREATE DATABASE IF NOT EXISTS $db_name;
CREATE USER IF NOT EXISTS '$db_user'@'localhost' IDENTIFIED BY '$sql_pass';
ALTER USER '$db_user'@'localhost' IDENTIFIED BY '$sql_pass';
EOF
# take away any old full access, then give back only what the agent needs
mysql -e "REVOKE ALL PRIVILEGES ON $db_name.* FROM '$db_user'@'localhost'" 2> /dev/null || true
mysql -e "GRANT SELECT, INSERT, UPDATE, DELETE ON $db_name.* TO '$db_user'@'localhost'; FLUSH PRIVILEGES;"

tables=$(mysql -N -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='$db_name' AND table_name='security_analysts'")
if [ "$tables" = 0 ]; then
    say "creating tables"
    mysql < "$install_dir/week2_database/populate.sql"
    mysql "$db_name" -e "DELETE FROM security_analysts WHERE staff_email LIKE '%@example.com'"
fi

if [ -n "$analyst_email" ]; then
    name=${analyst_name//\'/}
    email=${analyst_email//\'/}
    mysql "$db_name" -e "INSERT IGNORE INTO security_analysts (staff_name, staff_role, staff_email) VALUES ('$name', 'Security Analyst', '$email')"
fi

# this server is the first endpoint
host=$(hostname)
ip=$(hostname -I | awk '{print $1}')
os=$(. /etc/os-release && echo "$PRETTY_NAME")
if [ "$(mysql -N "$db_name" -e "SELECT COUNT(*) FROM endpoints WHERE hostname='$host'")" = 0 ]; then
    mysql "$db_name" -e "INSERT INTO endpoints (ip_address, hostname, os_version) VALUES ('$ip', '$host', '$os')"
fi

# 6. clamav signatures
say "updating clamav signatures (can take a few minutes)"
if ! ls /var/lib/clamav/main.* > /dev/null 2>&1; then
    systemctl stop clamav-freshclam || true
    freshclam --quiet || true
fi
systemctl enable --now clamav-freshclam

# 7. lock down files, root owns everything so a normal user cant change what root runs
say "locking down permissions"
chown -R root:root "$install_dir"
find "$install_dir" -path "$install_dir/.venv" -prune -o -type d -exec chmod 750 {} +
find "$install_dir" -path "$install_dir/.venv" -prune -o -type f -exec chmod 640 {} +
chmod -R go-w "$install_dir/.venv"
chmod 750 "$install_dir/.venv" "$install_dir/deploy.sh" "$install_dir"/week6_clamav_email/*.sh
chmod 600 "$env_file"
mkdir -p "$install_dir/reports"
chmod 700 "$install_dir/reports"
touch "$log"
chmod 600 "$log"

cat > /etc/logrotate.d/ai-security-agent << EOF
$log {
    weekly
    rotate 8
    compress
    missingok
    notifempty
    create 600 root root
}
EOF

# 8. schedule, replaces any old root crontab entries
say "scheduling nightly and weekly scans"
crontab -l 2>/dev/null | grep -v scheduled_scan.sh | crontab - || true
cat > /etc/cron.d/ai-security-agent << EOF
SHELL=/bin/bash
PATH=/usr/sbin:/usr/bin:/sbin:/bin
0 2 * * * root $install_dir/week6_clamav_email/scheduled_scan.sh nightly
0 3 * * 0 root $install_dir/week6_clamav_email/scheduled_scan.sh weekly
EOF
chmod 644 /etc/cron.d/ai-security-agent

# 9. harden the server
say "hardening the server"
cat > /etc/apt/apt.conf.d/20auto-upgrades << EOF
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF

# allow ssh before turning the firewall on so you dont get locked out
ufw limit OpenSSH
ufw default deny incoming
ufw default allow outgoing
ufw --force enable

cat > /etc/ssh/sshd_config.d/99-hardening.conf << EOF
PermitRootLogin no
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowUsers $admin
EOF
if sshd -t; then
    systemctl reload ssh
else
    echo "ssh config check failed, removing it so you dont get locked out"
    rm /etc/ssh/sshd_config.d/99-hardening.conf
fi

cat > /etc/fail2ban/jail.local << EOF
[sshd]
enabled = true
maxretry = 5
bantime = 1h
EOF
systemctl enable --now fail2ban
systemctl restart fail2ban

say "done"
echo "installed to:   $install_dir"
echo "schedule:       nightly 2:00 AM, weekly Sunday 3:00 AM"
echo "first report:   sudo $install_dir/.venv/bin/python $install_dir/week6_clamav_email/initial_scan_demo.py initial"
echo "approve summary: sudo $install_dir/.venv/bin/python $install_dir/week6_clamav_email/initial_scan_demo.py send-summary"
