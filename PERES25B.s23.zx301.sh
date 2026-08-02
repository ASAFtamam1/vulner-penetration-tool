#!/bin/bash
# ==============================================================================
# Project      : VULNER - Automated Network Penetration Testing
# Program Code : ZX301
# Student      : Asaf Tamam 
# code student : s23
# Unit         : PERES25B
# Lecturer     : Tsach
#
# Description:
#   This script automates network reconnaissance and basic penetration
#   testing. It scans a given network range for open ports/services (TCP/UDP),
#   checks common login services for weak credentials, and (in Full mode)
#   maps potential vulnerabilities using Nmap's scripting engine (NSE) and
#   Searchsploit. All results are logged, searchable, and can be archived
#   into a zip file at the end.
#
#
# Usage: sudo ./PERES25B.s23.zx301.sh
#   (root/sudo is recommended - UDP scans and some NSE scripts need raw socket
#   privileges)
# ==============================================================================

set -uo pipefail

# ------------------------------------------------------------------------
# Global variables (populated during get_user_input)
# ------------------------------------------------------------------------
target_network=""
output_dir=""
mode_choice=""
password_list=""
LOGIN_SERVICES=("ssh" "rdp" "ftp" "telnet")
BUILTIN_PASS_LIST="password.lst"

# ------------------------------------------------------------------------
# Small helper: prints a stage banner so the user always knows what stage
# the script is currently in (requirement 4.1)
# ------------------------------------------------------------------------
print_stage() {
    echo ""
    echo "=============================================================="
    echo "  STAGE: $1"
    echo "=============================================================="
}

# ------------------------------------------------------------------------
# Checks that required external tools are installed before we start
# ------------------------------------------------------------------------
check_dependencies() {
    local missing=0
    for tool in nmap hydra searchsploit zip; do
        if ! command -v "$tool" &> /dev/null; then
            echo "Error: required tool '$tool' is not installed."
            missing=1
        fi
    done
    if [[ "$missing" -eq 1 ]]; then
        echo "Please install the missing tool(s) and try again."
        exit 1
    fi
}

# ------------------------------------------------------------------------
# 1. Getting the User Input
# ------------------------------------------------------------------------
get_user_input() {
    print_stage "Initialization / User Input"

    # 1.1 network to scan, validated as a plausible IPv4 / CIDR address
    local ip_regex='^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$'
    while true; do
        read -rp "Enter network to scan (e.g. 192.168.1.0/24): " target_network
        if [[ "$target_network" =~ $ip_regex ]]; then
            break
        else
            echo "Invalid format. Please use an IP or CIDR notation, e.g. 192.168.1.0/24"
        fi
    done

    # 1.2 output directory name
    while true; do
        read -rp "Enter output directory name: " output_dir
        if [[ -z "$output_dir" ]]; then
            echo "Output directory name cannot be empty."
        else
            break
        fi
    done
    mkdir -p "$output_dir"

    # 1.3 Basic / Full mode selection
    while true; do
        echo "Choose scan mode:"
        echo "  1) Basic - TCP/UDP port scan, service versions, weak passwords"
        echo "  2) Full  - Basic + NSE scripts + Searchsploit vulnerability mapping"
        read -rp "Selection [1/2]: " mode_choice
        if [[ "$mode_choice" == "1" || "$mode_choice" == "2" ]]; then
            break
        else
            echo "Invalid selection, please enter 1 or 2."
        fi
    done

    # 2.1.2 allow the user to supply their own password list (optional)
    read -rp "Path to custom password list (leave empty to use built-in list): " custom_pass
    if [[ -n "$custom_pass" ]]; then
        if [[ -f "$custom_pass" ]]; then
            password_list="$custom_pass"
        else
            echo "Warning: file not found, falling back to built-in password list."
            password_list="$BUILTIN_PASS_LIST"
        fi
    else
        password_list="$BUILTIN_PASS_LIST"
    fi

    # make sure the built-in list exists (create a small default one if missing)
    if [[ "$password_list" == "$BUILTIN_PASS_LIST" && ! -f "$BUILTIN_PASS_LIST" ]]; then
        echo "[*] Built-in password.lst not found, creating a default one."
        cat > "$BUILTIN_PASS_LIST" << 'EOF'
123456
password
admin
root
toor
qwerty
letmein
12345678
1234
changeme
EOF
    fi

    echo "[+] Input accepted: network=$target_network, output=$output_dir, mode=$mode_choice, passlist=$password_list"
}

# ------------------------------------------------------------------------
# Runs nmap host/port/service discovery (TCP + UDP), and if Full mode
# was selected, also runs the default NSE vuln scripts as part of the
# same scan for efficiency.
# ------------------------------------------------------------------------
scan_network() {
    print_stage "Port & Service Scanning (nmap)"

    local nmap_out="$output_dir/nmap_scan"

    echo "[*] Scanning TCP ports and service versions..."
    nmap -sS -sV -T4 -oA "${nmap_out}_tcp" "$target_network" > "$output_dir/nmap_tcp_console.log" 2>&1

    echo "[*] Scanning top UDP ports (this can take a while)..."
    nmap -sU --top-ports 50 -sV -T4 -oA "${nmap_out}_udp" "$target_network" > "$output_dir/nmap_udp_console.log" 2>&1

    if [[ "$mode_choice" == "2" ]]; then
        echo "[*] Full mode: running Nmap Scripting Engine (default + vuln scripts)..."
        nmap -sV --script "default,vuln" -oA "${nmap_out}_nse" "$target_network" > "$output_dir/nmap_nse_console.log" 2>&1
    fi

    echo "[+] Network scan complete. Raw output saved under $output_dir/"
}

# ------------------------------------------------------------------------
# 2. Weak Credentials
#    Uses hydra against SSH, FTP, TELNET, and RDP with the chosen
#    password list and a small built-in username list.
# ------------------------------------------------------------------------
check_weak_credentials() {
    print_stage "Weak Credential Check (hydra)"

    local userlist="userlist_temp.lst"
    cat > "$userlist" << 'EOF'
admin
root
user
test
EOF

    local creds_out="$output_dir/weak_credentials.txt"
    : > "$creds_out"  # truncate/create

    # Only test hosts that nmap found alive - extract IPs from the TCP scan's greppable output
    local grep_file="$output_dir/nmap_scan_tcp.gnmap"
    if [[ ! -f "$grep_file" ]]; then
        echo "[!] No nmap results found yet, skipping credential checks."
        rm -f "$userlist"
        return
    fi

    local live_hosts
    live_hosts=$(grep "Up" "$grep_file" | awk '{print $2}')

    if [[ -z "$live_hosts" ]]; then
        echo "[!] No live hosts detected, skipping credential checks."
        rm -f "$userlist"
        return
    fi

    for host in $live_hosts; do
        for service in "${LOGIN_SERVICES[@]}"; do
            # hydra doesn't have a native "rdp" module on all builds; it uses "rdp" via ncrack-style
            # module name "rdp" is provided by hydra when compiled with freerdp support.
            echo "[*] Testing $service on $host..."
            hydra_service="$service"
            if [[ "$service" == "rdp" ]]; then
                hydra_service="rdp"
            fi
            hydra -L "$userlist" -P "$password_list" -o "$output_dir/hydra_${service}_${host}.txt" -t 4 -f "$host" "$hydra_service" \
                >> "$output_dir/hydra_console.log" 2>&1

            if [[ -s "$output_dir/hydra_${service}_${host}.txt" ]]; then
                echo "[+] Weak credential(s) found for $service on $host:" | tee -a "$creds_out"
                cat "$output_dir/hydra_${service}_${host}.txt" | tee -a "$creds_out"
            fi
        done
    done

    rm -f "$userlist"
    echo "[+] Credential check complete. Details in $creds_out"
}

# ------------------------------------------------------------------------
# 3. Mapping Vulnerabilities (Full mode only)
#    Cross-references detected service/version banners against
#    Searchsploit's local exploit-db mirror.
# ------------------------------------------------------------------------
map_vulnerabilities() {
    if [[ "$mode_choice" != "2" ]]; then
        echo "[*] Basic mode selected - skipping vulnerability mapping stage."
        return
    fi

    print_stage "Vulnerability Mapping (Searchsploit)"

    local vuln_out="$output_dir/searchsploit_results.txt"
    : > "$vuln_out"

    local nmap_normal="$output_dir/nmap_scan_tcp.nmap"
    if [[ ! -f "$nmap_normal" ]]; then
        echo "[!] No nmap output found, skipping searchsploit stage."
        return
    fi

    # Extract "service version" strings from the nmap normal output,
    # e.g. "vsftpd 2.3.4" or "OpenSSH 7.6p1"
    local service_versions
    service_versions=$(grep -oP '(?<=open\s{1,20}).*' "$nmap_normal" | awk -F'  ' '{print $NF}' | sort -u)

    if [[ -z "$service_versions" ]]; then
        echo "[!] Could not extract service/version strings for searchsploit."
        return
    fi

    while IFS= read -r sv; do
        [[ -z "$sv" ]] && continue
        echo "[*] Searching exploits for: $sv"
        {
            echo "### $sv"
            searchsploit "$sv" 2>/dev/null
            echo ""
        } >> "$vuln_out"
    done <<< "$service_versions"

    echo "[+] Vulnerability mapping complete. Results in $vuln_out"
}

# ------------------------------------------------------------------------
# Creativity: quick executive-summary report combining the key findings
# from every stage into a single human-readable file.
# ------------------------------------------------------------------------
generate_summary_report() {
    print_stage "Generating Summary Report (Creativity)"

    local report="$output_dir/SUMMARY_REPORT.txt"
    {
        echo "VULNER Project - Scan Summary"
        echo "Target network : $target_network"
        echo "Scan mode      : $([[ $mode_choice == 2 ]] && echo Full || echo Basic)"
        echo "Date           : $(date)"
        echo "--------------------------------------------------"
        echo ""
        echo "Open TCP ports/services:"
        grep -E "^[0-9]+/tcp" "$output_dir/nmap_scan_tcp.nmap" 2>/dev/null || echo "  (none found / file missing)"
        echo ""
        if [[ -f "$output_dir/weak_credentials.txt" && -s "$output_dir/weak_credentials.txt" ]]; then
            echo "Weak credentials found:"
            cat "$output_dir/weak_credentials.txt"
        else
            echo "Weak credentials found: none"
        fi
        echo ""
        if [[ "$mode_choice" == "2" && -f "$output_dir/searchsploit_results.txt" ]]; then
            echo "Potential exploits (see searchsploit_results.txt for full detail):"
            grep -c "Exploit Title" "$output_dir/searchsploit_results.txt" 2>/dev/null | \
                xargs -I{} echo "  {} potential matches found"
        fi
    } > "$report"

    echo "[+] Summary report written to $report"
}

# ------------------------------------------------------------------------
# 4. Log Results
#    4.2 show findings, 4.3 let user search inside results, 4.4 zip it all
# ------------------------------------------------------------------------
log_results() {
    print_stage "Results & Logging"

    echo "[*] All output files saved in: $output_dir/"
    ls -la "$output_dir"

    echo ""
    read -rp "Would you like to search for a keyword inside the results? (y/n): " do_search
    if [[ "$do_search" == "y" || "$do_search" == "Y" ]]; then
        read -rp "Enter search term: " search_term
        echo "[*] Results matching '$search_term':"
        grep -ril "$search_term" "$output_dir" | while read -r match_file; do
            echo "--- $match_file ---"
            grep -i --color=never "$search_term" "$match_file"
        done
    fi

    echo ""
    read -rp "Save all results into a zip file? (y/n): " do_zip
    if [[ "$do_zip" == "y" || "$do_zip" == "Y" ]]; then
        local zip_name="${output_dir}_results.zip"
        zip -r -q "$zip_name" "$output_dir"
        echo "[+] Results archived to $zip_name"
    fi

    echo ""
    echo "[+] VULNER run complete."
}

# ==============================================================================
# Main execution flow
# ==============================================================================
main() {
    check_dependencies
    get_user_input
    scan_network
    check_weak_credentials
    map_vulnerabilities
    generate_summary_report
    log_results
}

main
