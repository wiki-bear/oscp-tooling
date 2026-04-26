#!/usr/bin/env bash

set +e

print_title() {
  local title="$1"
  printf "\n============================================================\n"
  printf " %s\n" "$title"
  printf "============================================================\n"
}

print_cmd() {
  local cmd="$1"
  printf "\n--- %s ---\n" "$cmd"
}

run_cmd() {
  local cmd="$1"
  print_cmd "$cmd"
  bash -c "$cmd"
}

print_title "Linux Privilege Escalation Enumeration"
printf "Started: %s\n" "$(date)"

print_title "Machine"
run_cmd "hostname"
run_cmd "uname -a"
run_cmd "cat /etc/passwd"

print_title "User"
run_cmd "id"
run_cmd "set"

print_title "Processes"
run_cmd "ps auxfww"
run_cmd "ps aux | grep ^root"

print_title "Network"
run_cmd "netstat -natup"
run_cmd "ifconfig"
run_cmd "route"
run_cmd "cat /etc/exports"

print_title "Cron"
run_cmd "cat /etc/crontab"
run_cmd "ls -la /etc/cron*"
run_cmd "crontab -l"

print_title "Misconfigs"
run_cmd "find / -type f -a \\( -perm -u+s -o -perm -g+s \\) -exec ls -l {} \\; 2>/dev/null"
run_cmd "/usr/sbin/getcap -r / 2>/dev/null"
run_cmd "ls -la /etc/passwd"
run_cmd "ls -la /etc/shadow"

print_title "Filesystem"
run_cmd "find / -type d -writable 2>/dev/null"
run_cmd "find / -path /proc -prune -o -user root -perm -o+w -type f -print 2>/dev/null"
run_cmd "find \$(pwd) -type f \\( -iname \"*log*\" -o -iname \"*bak*\" -o -iname \"*orig*\" -o -iname \"*old*\" -o -iname \"*conf*\" -o -iname \"*cfg*\" -o -iname \"*txt*\" -o -iname \"*config*\" \\) -readable -exec grep -HnE \"pass|password|pwd|secret\" {} + 2>/dev/null"

print_title "Drives"
run_cmd "mount"
run_cmd "lsblk"
run_cmd "cat /etc/fstab"

print_title "Kernel"
run_cmd "lsmod"

print_title "Completed"
printf "Finished: %s\n" "$(date)"
