#!/usr/bin/env bash

# ==========================================
# Subdomain Enumeration Script (v3.0)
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
VT_API_KEY="put here api-key"

usage() {
  echo -e "${YELLOW}Usage:${NC} $0 -d <domain> | -f <domain_file> -o <output_dir> [--skip-amass] [--skip-alterx]"
  exit 1
}

skip_amass=false
skip_alterx=false

# Parse args
while [[ "$1" ]]; do
  case "$1" in
    -d) domain="$2"; shift 2 ;;
    -f) domain_file="$2"; shift 2 ;;
    -o) output_dir="$2"; shift 2 ;;
    --skip-amass) skip_amass=true; shift ;;
    --skip-alterx) skip_alterx=true; shift ;;
    *) usage ;;
  esac
done

# Validate
if [[ -z "$output_dir" ]]; then usage; fi
if [[ -z "$domain" && -z "$domain_file" ]]; then usage; fi

mkdir -p "$output_dir"

count_lines() {
  [[ -f "$1" ]] && wc -l < "$1" || echo 0
}

enumerate_domain() {
  local domain="$1"
  local dir="$output_dir/$domain"

  mkdir -p "$dir"

  echo -e "${CYAN}==============================="
  echo -e " Enumerating: ${YELLOW}$domain${NC}"
  echo -e "${CYAN}===============================${NC}"

  ######## Subfinder ########
  echo -e "${YELLOW}[+] Running Subfinder...${NC}"
  subfinder -d "$domain" -all -silent -o "$dir/subfinder.txt" >/dev/null 2>&1
  echo -e "${GREEN}    ↳ $(count_lines "$dir/subfinder.txt") found${NC}"

  ######## Assetfinder ########
  echo -e "${YELLOW}[+] Running Assetfinder...${NC}"
  assetfinder --subs-only "$domain" | sort -u > "$dir/assetfinder.txt"
  echo -e "${GREEN}    ↳ $(count_lines "$dir/assetfinder.txt") found${NC}"

  ######## crt.sh ########
  echo -e "${YELLOW}[+] Fetching from crt.sh...${NC}"
  curl -s "https://crt.sh?q=$domain&output=json" |
    jq -r '.[].name_value?' | sed 's/^\*\.\?//' | sort -u > "$dir/crtsh.txt"
  echo -e "${GREEN}    ↳ $(count_lines "$dir/crtsh.txt") found${NC}"

  ######## Wayback ########
  echo -e "${YELLOW}[+] Fetching from Wayback Machine...${NC}"
  curl -s "http://web.archive.org/cdx/search/cdx?url=*.$domain/*&output=text&fl=original&collapse=urlkey" |
    sed -e 's_https*://__' -e 's/\/.*//' | sort -u > "$dir/wayback.txt"
  echo -e "${GREEN}    ↳ $(count_lines "$dir/wayback.txt") found${NC}"

  ######## VirusTotal ########
  echo -e "${YELLOW}[+] Fetching from VirusTotal...${NC}"
  curl -s "https://www.virustotal.com/vtapi/v2/domain/report?apikey=$VT_API_KEY&domain=$domain" |
    jq -r '.subdomains[]?' 2>/dev/null | sort -u > "$dir/virustotal.txt"
  echo -e "${GREEN}    ↳ $(count_lines "$dir/virustotal.txt") found${NC}"

  ######## Amass ########
  if [ "$skip_amass" = false ]; then
    echo -e "${YELLOW}[+] Running Amass Passive...${NC}"
    amass enum -passive -d "$domain" |
      cut -d']' -f 2 | awk '{print $1}' | sort -u > "$dir/amass_passive.txt"
    echo -e "${GREEN}    ↳ $(count_lines "$dir/amass_passive.txt") found${NC}"

    echo -e "${YELLOW}[+] Running Amass Active...${NC}"
    amass enum -active -d "$domain" |
      cut -d']' -f 2 | awk '{print $1}' | sort -u > "$dir/amass_active.txt"
    echo -e "${GREEN}    ↳ $(count_lines "$dir/amass_active.txt") found${NC}"
  else
    echo -e "${RED}[✗] Skipping Amass${NC}"
  fi

  ######## CREATE SEED ########
  echo -e "${YELLOW}[+] Building seed list...${NC}"
  cat "$dir"/*.txt 2>/dev/null | sort -u > "$dir/seed.txt"
  seed_count=$(count_lines "$dir/seed.txt")
  echo -e "${GREEN}    ↳ Seed subdomains: $seed_count${NC}"

  ######## ALTERX + DNSX ########
  if [ "$skip_alterx" = false ]; then
    if [[ "$seed_count" -eq 0 ]]; then
      echo -e "${RED}[!] AlterX skipped. Seed file empty.${NC}"
    else
      echo -e "${YELLOW}[+] Running AlterX + dnsx...${NC}"

      alterx -i "$dir/seed.txt" \
        -pp word="/mnt/d/offensive payloads/SecLists-master/SecLists-master/Discovery/DNS/subdomains-top1million-5000.txt" \
        | dnsx -silent | sort -u > "$dir/alterx_dnsx.txt"

      echo -e "${GREEN}    ↳ $(count_lines "$dir/alterx_dnsx.txt") found${NC}"
    fi
  else
    echo -e "${RED}[✗] Skipping AlterX + dnsx${NC}"
  fi

  ######## AlienVault OTX ########
  echo -e "${YELLOW}[+] Fetching from AlienVault OTX...${NC}"
  curl -s "https://otx.alienvault.com/api/v1/indicators/domain/$domain/passive_dns" |
    jq -r '.passive_dns[].hostname?' 2>/dev/null |
    grep -i "$domain" | sed 's/^\*\.\?//' | sort -u > "$dir/alienvault.txt"
  echo -e "${GREEN}    ↳ $(count_lines "$dir/alienvault.txt") found${NC}"

  ######## MERGE ########
  echo -e "${YELLOW}[+] Merging & cleaning results...${NC}"
  cat "$dir"/*.txt | sort -u > "$dir/all.txt"

  echo -e "${CYAN}[✓] Total unique subdomains: $(count_lines "$dir/all.txt")${NC}"
  echo -e "${CYAN}[→] Saved: $dir/all.txt${NC}\n"
}

# Single or multiple domain mode
if [[ -n "$domain" ]]; then
  enumerate_domain "$domain"
else
  while read -r d; do
    [[ -n "$d" ]] && enumerate_domain "$d"
  done < "$domain_file"
fi

echo -e "${CYAN}==============================="
echo -e " All results saved to: $output_dir"
echo -e " Script completed."
echo -e "${CYAN}===============================${NC}"
