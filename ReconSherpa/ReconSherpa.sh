#!/usr/bin/env bash

set -euo pipefail

usage() {
  echo "Usage: $0 <target_ip> <output_dir> [config_file]"
  echo "Example: $0 10.10.10.10 ./results"
  echo "Example: $0 10.10.10.10 ./results ./rec.conf"
}

if [[ $# -lt 2 || $# -gt 3 ]]; then
  usage
  exit 1
fi

TARGET_IP="$1"
OUTPUT_DIR="$2"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${3:-${SCRIPT_DIR}/service_recommendations.conf}"

NMAP_QUICK_FILE="${OUTPUT_DIR%/}/nmap_quick_${TARGET_IP}"
NMAP_DETAILED_FILE="${OUTPUT_DIR%/}/nmap_detailed_${TARGET_IP}"
NMAP_UDP_FILE="${OUTPUT_DIR%/}/nmap_udp_${TARGET_IP}"

declare -A REC_COMMANDS=()
declare -A QUICK_CMD_KEYS=()
declare -A ALL_CMD_KEYS=()
declare -A NEW_AFTER_DETAILED_KEYS=()
declare -A ENDPOINT_COMMANDS=()
declare -A UNHANDLED_ENDPOINTS=()
declare -A ENDPOINT_SEEN=()
declare -A QUICK_ENDPOINT_SEEN=()
declare -a ENDPOINT_ORDER=()
declare -a QUICK_ENDPOINT_ORDER=()
declare -a OPEN_TCP_PORTS=()

RED="\033[38;5;160m"
BRIGHT_CYAN="\033[38;5;45m"
BRIGHT_BLUE="\033[38;5;33m"
BRIGHT_GREEN="\033[38;5;35m"
BRIGHT_YELLOW="\033[38;5;178m"
HEADER_BLUE="\033[38;5;68m"
RESET="\033[0m"
BANNER_LINE="============================================================================================================"

log_info() {
  printf "%b[*]%b %s\n" "$BRIGHT_BLUE" "$RESET" "$1"
}

log_success() {
  printf "%b[+]%b %s\n" "$BRIGHT_GREEN" "$RESET" "$1"
}

log_warn() {
  printf "%b[!]%b %s\n" "$BRIGHT_YELLOW" "$RESET" "$1"
}

print_banner() {
  local label="$1"
  echo
  printf "%b%s%b\n" "$HEADER_BLUE" "$BANNER_LINE" "$RESET"
  printf "%b%s%b\n" "$HEADER_BLUE" "$label" "$RESET"
  printf "%b%s%b\n" "$HEADER_BLUE" "$BANNER_LINE" "$RESET"
  echo
}


require_tools() {
  local missing=0
  local required_tools=(nmap awk sed tee)

  for tool in "${required_tools[@]}"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      log_warn "Missing required tool: $tool"
      missing=1
    fi
  done

  if [[ "$missing" -ne 0 ]]; then
    log_warn "Missing required tools. Aborting."
    exit 1
  fi
}

trim_line() {
  local input="$1"
  input="${input#"${input%%[![:space:]]*}"}"
  input="${input%"${input##*[![:space:]]}"}"
  printf '%s' "$input"
}

load_recommendations() {
  local current_service=""
  local line trimmed existing

  if [[ ! -f "$CONFIG_FILE" ]]; then
    log_warn "Config file not found: $CONFIG_FILE"
    exit 1
  fi

  while IFS= read -r line || [[ -n "$line" ]]; do
    trimmed="$(trim_line "$line")"
    [[ -z "$trimmed" ]] && continue
    [[ "$trimmed" == \#* ]] && continue

    if [[ "$trimmed" =~ ^\[(.+)\]$ ]]; then
      current_service="${BASH_REMATCH[1]}"
      current_service="${current_service,,}"
      continue
    fi

    if [[ -z "$current_service" ]]; then
      continue
    fi

    if [[ -n "${REC_COMMANDS[$current_service]+x}" ]]; then
      existing="${REC_COMMANDS[$current_service]}"
      REC_COMMANDS["$current_service"]="${existing}"$'\n'"${trimmed}"
    else
      REC_COMMANDS["$current_service"]="${trimmed}"
    fi
  done < "$CONFIG_FILE"
}

map_service_name() {
  local raw="${1,,}"

  case "$raw" in
    ftp*) echo "ftp" ;;
    ssh*) echo "ssh" ;;
    smtp*) echo "smtp" ;;
    domain|dns*) echo "dns" ;;
    http*|https*|ssl/http|ssl\|http|http-proxy) echo "http" ;;
    pop3*) echo "pop3" ;;
    imap*) echo "imap" ;;
    netbios-ssn|microsoft-ds|smb*|cifs*) echo "smb" ;;
    ms-sql-s|mssql*|mssql*) echo "mssql" ;;
    mysql*) echo "mysql" ;;
    *) echo "$raw" ;;
  esac
}

add_endpoint_if_missing() {
  local endpoint_key="$1"
  local stage="$2"
  if [[ -z "${ENDPOINT_SEEN[$endpoint_key]+x}" ]]; then
    ENDPOINT_SEEN["$endpoint_key"]=1
    ENDPOINT_ORDER+=("$endpoint_key")
  fi
  if [[ "$stage" == "quick" && -z "${QUICK_ENDPOINT_SEEN[$endpoint_key]+x}" ]]; then
    QUICK_ENDPOINT_SEEN["$endpoint_key"]=1
    QUICK_ENDPOINT_ORDER+=("$endpoint_key")
  fi
}

append_command_for_endpoint() {
  local endpoint_key="$1"
  local cmd="$2"
  local cmd_key="${endpoint_key}|${cmd}"
  local existing

  if [[ -n "${ALL_CMD_KEYS[$cmd_key]+x}" ]]; then
    return 0
  fi
  ALL_CMD_KEYS["$cmd_key"]=1

  existing="${ENDPOINT_COMMANDS[$endpoint_key]:-}"
  if [[ -z "$existing" ]]; then
    ENDPOINT_COMMANDS["$endpoint_key"]="$cmd"
  else
    ENDPOINT_COMMANDS["$endpoint_key"]="${existing}"$'\n'"${cmd}"
  fi
}

process_scan_recommendations() {
  local stage="$1"
  local file="$2"
  local line port proto service canonical_service commands cmd expanded endpoint_key cmd_key unhandled_key

  while IFS= read -r line; do
    port="$(awk -F'/' '{print $1}' <<< "$line")"
    proto="$(awk -F'/' '{print $2}' <<< "$line" | awk '{print $1}')"
    service="$(awk '{print $3}' <<< "$line")"
    [[ -z "$port" || -z "$proto" || -z "$service" ]] && continue

    canonical_service="$(map_service_name "$service")"
    commands="${REC_COMMANDS[$canonical_service]:-}"

    if [[ -z "$commands" ]]; then
      unhandled_key="${proto}:${port}:${service}"
      UNHANDLED_ENDPOINTS["$unhandled_key"]=1
      continue
    fi

    endpoint_key="${proto}:${port}:${canonical_service}"
    add_endpoint_if_missing "$endpoint_key" "$stage"

    while IFS= read -r cmd; do
      [[ -z "$cmd" ]] && continue
      expanded="${cmd//\{IP\}/$TARGET_IP}"
      expanded="${expanded//\{PORT\}/$port}"
      expanded="${expanded//\{OUTPUT_DIR\}/$OUTPUT_DIR}"

      if [[ "$stage" == "quick" ]]; then
        cmd_key="${endpoint_key}|${expanded}"
        QUICK_CMD_KEYS["$cmd_key"]=1
      else
        cmd_key="${endpoint_key}|${expanded}"
        if [[ -z "${ALL_CMD_KEYS[$cmd_key]+x}" ]]; then
          NEW_AFTER_DETAILED_KEYS["$cmd_key"]=1
        fi
      fi

      append_command_for_endpoint "$endpoint_key" "$expanded"
    done <<< "$commands"
  done < <(awk '/^[0-9]+\/(tcp|udp)[[:space:]]+open/ {print}' "$file")
}

print_grouped_recommendations() {
  local title="$1"
  local mode="$2"
  local endpoint_key proto port service pretty_service commands cmd cmd_key
  local -a endpoint_list=()

  if [[ "$mode" == "quick" ]]; then
    endpoint_list=("${QUICK_ENDPOINT_ORDER[@]}")
  else
    endpoint_list=("${ENDPOINT_ORDER[@]}")
  fi

  print_banner "$title"
  for endpoint_key in "${endpoint_list[@]}"; do
    IFS=':' read -r proto port service <<< "$endpoint_key"
    pretty_service="${service^^}"
    commands="${ENDPOINT_COMMANDS[$endpoint_key]:-}"
    [[ -z "$commands" ]] && continue

    printf "%b[%s - %s]%b\n" "$RED" "$pretty_service" "$port" "$RESET"
    while IFS= read -r cmd; do
      [[ -z "$cmd" ]] && continue
      cmd_key="${endpoint_key}|${cmd}"
      if [[ "$mode" == "all_after_detailed" && -n "${NEW_AFTER_DETAILED_KEYS[$cmd_key]+x}" ]]; then
        printf "%b%s%b\n" "$BRIGHT_CYAN" "$cmd" "$RESET"
      else
        printf "%s\n" "$cmd"
      fi
    done <<< "$commands"
    echo
  done
}

print_unhandled_services() {
  local key proto port service

  if [[ "${#UNHANDLED_ENDPOINTS[@]}" -eq 0 ]]; then
    log_success "All discovered open services have recommendation mappings."
    return 0
  fi

  printf "%b[Unhandled Services (no recommendations configured)]%b\n" "$RED" "$RESET"
  for key in "${!UNHANDLED_ENDPOINTS[@]}"; do
    IFS=':' read -r proto port service <<< "$key"
    echo "- ${port}/${proto} (${service})"
  done
}

collect_open_tcp_ports() {
  local file="$1"
  local port
  while IFS= read -r port; do
    [[ -z "$port" ]] && continue
    OPEN_TCP_PORTS+=("$port")
  done < <(awk '/^[0-9]+\/tcp[[:space:]]+open/ {split($1, p, "/"); print p[1]}' "$file")
}

run_nmap_streaming() {
  local output_file="$1"
  shift

  print_banner "Running: $*"
  "$@" 2>&1 | tee "$output_file"
}

require_tools
load_recommendations
mkdir -p "$OUTPUT_DIR"

run_nmap_streaming "$NMAP_QUICK_FILE" nmap -p- -sV -T4 -Pn -n "$TARGET_IP"
collect_open_tcp_ports "$NMAP_QUICK_FILE"
log_success "Saved quick scan: $NMAP_QUICK_FILE"

process_scan_recommendations "quick" "$NMAP_QUICK_FILE"
print_grouped_recommendations "[*] Recommendations based on quick scan services" "quick"

if [[ "${#OPEN_TCP_PORTS[@]}" -gt 0 ]]; then
  PORT_LIST="$(printf '%s\n' "${OPEN_TCP_PORTS[@]}" | awk '!seen[$0]++' | awk 'BEGIN{ORS=","} {print}' | sed 's/,$//')"
  run_nmap_streaming "$NMAP_DETAILED_FILE" nmap -p "$PORT_LIST" -A -T4 -Pn -n "$TARGET_IP"
else
  run_nmap_streaming "$NMAP_DETAILED_FILE" nmap -p- -A -T4 -Pn -n "$TARGET_IP"
fi
log_success "Saved detailed scan: $NMAP_DETAILED_FILE"

process_scan_recommendations "detailed" "$NMAP_DETAILED_FILE"
print_grouped_recommendations "[*] All recommendations after detailed scan (new commands in bright cyan)" "all_after_detailed"
print_unhandled_services

run_nmap_streaming "$NMAP_UDP_FILE" nmap -sU -Pn -n -v "$TARGET_IP"
log_success "Saved UDP scan: $NMAP_UDP_FILE"

log_success "Enumeration complete."
