#!/usr/bin/env bash

# ==========================================
# Subdomain Enumeration Script (v2.0)
# Author: Mark
# ==========================================

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# VirusTotal API Key
VT_API_KEY="e4222fd2efaf53cd712689bed1a7c75d5751cb54440e64dc68f1c63c0c0310da"

# Usage Function
usage() {
  echo -e "${YELLOW}Usage:${NC} $0 -d <domain> | -f <domain_file> -o <output_dir>"
  echo -e "Example: $0 -d example.com -o results"
  exit 1
}

# Argument Parsing
while getopts "d:f:o:" opt; do
  case "$opt" in
    d) domain=$OPTARG ;;
    f) domain_file=$OPTARG ;;
    o) output_dir=$OPTARG ;;
    *) usage ;;
  esac
done

if [[ -z "$domain" && -z "$domain_file" ]] || [[ -z "$output_dir" ]]; then
  usage
fi

mkdir -p "$output_dir"

# Helper Function to Count Lines
count_lines() {
  [[ -f "$1" ]] && wc -l < "$1" | tr -d ' ' || echo 0
}

# Core Enumeration Function
enumerate_domain() {
  local domain="$1"
  local dir="$output_dir/$domain"
  mkdir -p "$dir"

  echo -e "${CYAN}==============================="
  echo -e " Enumerating: ${YELLOW}$domain${NC}"
  echo -e "${CYAN}===============================${NC}"

  # Subfinder
  echo -e "${YELLOW}[+] Running Subfinder...${NC}"
  subfinder -d "$domain" -all  -silent -o "$dir/subfinder.txt" > /dev/null 2>&1
  subfinder_count=$(count_lines "$dir/subfinder.txt")
  echo -e "${GREEN}    ↳ Subfinder found ${subfinder_count}${NC}"

  # Assetfinder
  echo -e "${YELLOW}[+] Running Assetfinder...${NC}"
  assetfinder --subs-only "$domain" | sort -u > "$dir/assetfinder.txt"
  assetfinder_count=$(count_lines "$dir/assetfinder.txt")
  echo -e "${GREEN}    ↳ Assetfinder found ${assetfinder_count}${NC}"

  # crt.sh
  echo -e "${YELLOW}[+] Fetching from crt.sh...${NC}"
  curl -s -A "Mozilla/5.0" "https://crt.sh?q=${domain}&output=json" | jq -r '.[].name_value' 2>/dev/null | sed 's/^\*\.\?//' | grep -v '^$' | sort -u > "$dir/crtsh.txt"
  crtsh_count=$(count_lines "$dir/crtsh.txt")
  echo -e "${GREEN}    ↳ crt.sh found ${crtsh_count}${NC}"

 # Wayback Machine
echo -e "${YELLOW}[+] Fetching from Wayback Machine...${NC}"
curl -s "http://web.archive.org/cdx/search/cdx?url=*.$domain/*&output=text&fl=original&collapse=urlkey" |
  sort | sed -e 's_https*://__' -e 's/\/.*//' -e 's/:.*//' -e 's/^www\.//' | sort -u > "$dir/wayback.txt"
wayback_count=$(count_lines "$dir/wayback.txt")
echo -e "${GREEN}    ↳ Wayback found ${wayback_count}${NC}"


  # VirusTotal
  echo -e "${YELLOW}[+] Fetching from VirusTotal...${NC}"
  curl -s "https://www.virustotal.com/vtapi/v2/domain/report?apikey=${VT_API_KEY}&domain=${domain}" |
    jq -r '.subdomains[]?' 2>/dev/null | sort -u > "$dir/virustotal.txt"
  vt_count=$(count_lines "$dir/virustotal.txt")
  echo -e "${GREEN}    ↳ VirusTotal found ${vt_count}${NC}"

  # Merge & Clean
  echo -e "${YELLOW}[+] Merging and cleaning results...${NC}"
  cat "$dir"/*.txt | sed 's/^\*\.\?//' | sort -u > "$dir/all.txt"
  total_count=$(count_lines "$dir/all.txt")
  echo -e "${CYAN}[✓] Total unique subdomains: ${total_count}${NC}"
  echo -e "${CYAN}[→] Saved: ${dir}/all.txt${NC}\n"
}

# Handle single domain or file input
if [[ -n "$domain" ]]; then
  enumerate_domain "$domain"
elif [[ -n "$domain_file" ]]; then
  while read -r line; do
    [[ -n "$line" ]] && enumerate_domain "$line"
  done < "$domain_file"
fi

# Final summary
echo -e "${CYAN}==============================="
echo -e " All results saved to: ${output_dir}"
echo -e " Script completed successfully."
echo -e "${CYAN}===============================${NC}"

