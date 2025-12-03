                                                ** ABOUT TOOLS **  
------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
==============================================================================================================================================================================
This script performs fast and complete subdomain enumeration using multiple reliable data sources. It merges passive and active techniques, removes duplicates, and produces a clean list of unique subdomains for any target domain.

It uses the following sources:

Subfinder – fast passive enumeration from APIs and public datasets

Assetfinder – quick grab of known subdomains

crt.sh – certificate transparency logs

Wayback Machine – archived URLs containing subdomains

VirusTotal – subdomains seen across malware scans and crawlers

AlienVault OTX – passive DNS intelligence

Amass (optional) – deep passive and active enumeration
AlterX + dnsx (optional) – wordlist-based permutation expansion and DNS validation

The tool allows skipping Amass or AlterX if you want faster results. All findings are merged, sorted, deduplicated, and saved into a final output file.
==============================================================================================================================================================================
------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
                                           ** INSTALL & USE **
------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
==============================================================================================================================================================================
git clone https://github.com/mark403-A/subdomainfinder-.git
cd subdomainfinder-/
nano subdomain.sh (put api-key)
chmod +x subdomain.sh
bash subdomain.sh
Usage: subdomain.sh -d <domain> | -f <domain_file> -o <output_dir> [--skip-amass] [--skip-alterx] [--skip-alienvault]
bash subdomain.sh -d hostsailor.com -o heylala --skip-amass
