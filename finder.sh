#!/usr/bin/env bash

#############################################################################
# IP Camera Discovery Script (RTSP + ONVIF)
# Detects local network, installs dependencies, and discovers IP cameras
#############################################################################

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Banner function
print_banner() {
    echo -e "${BLUE}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║          IP Camera Discovery Tool (RTSP + ONVIF)             ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# Log function
log() {
    echo -e "${GREEN}[*]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[!]${NC} $1"
}

log_error() {
    echo -e "${RED}[✗]${NC} $1"
}

# Check if running as root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log_warn "This script requires root privileges for installation."
        echo -e "${YELLOW}Please run with sudo:${NC} sudo $0"
        exit 1
    fi
}

# Install required packages
install_dependencies() {
    log "Checking and installing required dependencies..."
    
    # Update package list
    apt-get update -qq 2>/dev/null
    
    # Required packages
    PACKAGES=(
        "nmap"
        "python3"
        "python3-pip"
        "arp-scan"
        "net-tools"
        "curl"
        "jq"
    )
    
    for package in "${PACKAGES[@]}"; do
        if ! dpkg -l | grep -q "^ii  $package "; then
            log "Installing $package..."
            apt-get install -y "$package" >/dev/null 2>&1
        else
            log "$package already installed"
        fi
    done
    
    # Install Python WS-Discovery for ONVIF
    log "Installing Python WS-Discovery for ONVIF detection..."
    pip3 install --quiet --upgrade WSDiscovery 2>/dev/null || true
    
    # Set arp-scan permissions
    if [[ -f /usr/sbin/arp-scan ]]; then
        chmod u+s /usr/sbin/arp-scan 2>/dev/null || true
    fi
    
    log "All dependencies installed successfully"
}

# Detect local network
detect_network() {
    log "Detecting local network..."
    
    # Get the default network interface
    DEFAULT_IFACE=$(ip route | grep default | awk '{print $5}' | head -n 1)
    
    if [[ -z "$DEFAULT_IFACE" ]]; then
        log_error "Could not detect default network interface"
        exit 1
    fi
    
    # Get IP address and calculate network
    LOCAL_IP=$(ip addr show "$DEFAULT_IFACE" | grep 'inet ' | awk '{print $2}' | cut -d'/' -f1 | head -n 1)
    NETMASK=$(ip addr show "$DEFAULT_IFACE" | grep 'inet ' | awk '{print $2}' | cut -d'/' -f2 | head -n 1)
    
    if [[ -z "$LOCAL_IP" ]]; then
        log_error "Could not detect local IP address"
        exit 1
    fi
    
    # Calculate network range
    NETWORK=$(echo "$LOCAL_IP" | cut -d'.' -f1-3)
    NETWORK_RANGE="${NETWORK}.0/${NETMASK}"
    
    log "Interface: $DEFAULT_IFACE"
    log "Local IP: $LOCAL_IP"
    log "Network Range: $NETWORK_RANGE"
    
    echo "$NETWORK_RANGE"
}

# Discover ONVIF cameras using WS-Discovery
discover_onvif() {
    local network=$1
    log "Scanning for ONVIF cameras using WS-Discovery..."
    
    # Create Python script for ONVIF discovery
    cat > /tmp/onvif_discover.py <<'PYEOF'
#!/usr/bin/env python3
import sys
try:
    from wsdiscovery.discovery import ThreadedWSDiscovery as WSDiscovery
    from wsdiscovery import QName
    import time
    
    wsd = WSDiscovery()
    wsd.start()
    
    # Search for ONVIF devices
    ttype = QName("http://www.onvif.org/ver10/network/wsdl", "NetworkVideoTransmitter")
    services = wsd.searchServices(types=[ttype], timeout=5)
    
    # Also search for generic devices
    if not services:
        services = wsd.searchServices(timeout=5)
    
    results = []
    for service in services:
        xaddrs = service.getXAddrs()
        epr = service.getEPR()
        
        # Filter for ONVIF-related services
        if xaddrs and any('onvif' in addr.lower() or '192.168' in addr or '10.' in addr for addr in xaddrs):
            for addr in xaddrs:
                if 'http://' in addr:
                    ip = addr.split('//')[1].split(':')[0].split('/')[0]
                    results.append(ip)
    
    wsd.stop()
    
    # Print unique IPs
    for ip in set(results):
        print(ip)
        
except ImportError:
    sys.exit(1)
except Exception as e:
    sys.exit(1)
PYEOF
    
    chmod +x /tmp/onvif_discover.py
    python3 /tmp/onvif_discover.py 2>/dev/null || echo ""
}

# Discover RTSP cameras using nmap
discover_rtsp() {
    local network=$1
    log "Scanning for RTSP cameras using nmap (this may take a few minutes)..."
    
    # Common RTSP and camera ports
    PORTS="80,443,554,555,5554,8000,8080,8081,8554,10554"
    
    # Scan for open RTSP ports
    nmap -sT -p $PORTS --open -T4 "$network" -oG /tmp/nmap_rtsp.txt >/dev/null 2>&1
    
    # Extract IPs with open ports
    grep "open" /tmp/nmap_rtsp.txt | awk '{print $2}' | sort -u
}

# Verify if device is a camera
verify_camera() {
    local ip=$1
    local cam_info=""
    
    # Check common RTSP ports
    for port in 554 8554 5554; do
        if timeout 2 bash -c "echo > /dev/tcp/$ip/$port" 2>/dev/null; then
            cam_info="${cam_info}RTSP:$port "
        fi
    done
    
    # Check HTTP ports for camera web interface
    for port in 80 8080; do
        response=$(timeout 2 curl -s -I "http://$ip:$port" 2>/dev/null | head -n 1)
        if [[ -n "$response" ]]; then
            cam_info="${cam_info}HTTP:$port "
        fi
    done
    
    echo "$cam_info"
}

# Display results in a box
display_results() {
    local -a cameras=("$@")
    
    clear
    print_banner
    
    echo ""
    echo -e "${GREEN}╔═══════════════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║                        DISCOVERED IP CAMERAS                              ║${NC}"
    echo -e "${GREEN}╠═══════════════════════════════════════════════════════════════════════════╣${NC}"
    
    if [[ ${#cameras[@]} -eq 0 ]]; then
        echo -e "${GREEN}║${NC}  ${YELLOW}No IP cameras found on the network${NC}                                    ${GREEN}║${NC}"
    else
        echo -e "${GREEN}║${NC}  ${BLUE}IP Address${NC}         ${BLUE}Protocols/Ports${NC}                                   ${GREEN}║${NC}"
        echo -e "${GREEN}╠═══════════════════════════════════════════════════════════════════════════╣${NC}"
        
        for cam in "${cameras[@]}"; do
            ip=$(echo "$cam" | cut -d'|' -f1)
            info=$(echo "$cam" | cut -d'|' -f2)
            printf "${GREEN}║${NC}  %-17s %-53s ${GREEN}║${NC}\n" "$ip" "$info"
        done
    fi
    
    echo -e "${GREEN}╠═══════════════════════════════════════════════════════════════════════════╣${NC}"
    echo -e "${GREEN}║${NC}  Total cameras found: ${YELLOW}${#cameras[@]}${NC}                                             ${GREEN}║${NC}"
    echo -e "${GREEN}╚═══════════════════════════════════════════════════════════════════════════╝${NC}"
    echo ""
}

# Main function
main() {
    print_banner
    
    # Check root privileges
    check_root
    
    # Install dependencies
    install_dependencies
    
    echo ""
    
    # Detect network
    NETWORK=$(detect_network)
    
    echo ""
    
    # Discover cameras
    declare -A camera_list
    
    # ONVIF Discovery
    while IFS= read -r ip; do
        if [[ -n "$ip" ]]; then
            camera_list["$ip"]="ONVIF "
        fi
    done < <(discover_onvif "$NETWORK")
    
    # RTSP Discovery
    while IFS= read -r ip; do
        if [[ -n "$ip" ]]; then
            if [[ -n "${camera_list[$ip]}" ]]; then
                camera_list["$ip"]="${camera_list[$ip]}+ RTSP "
            else
                camera_list["$ip"]="RTSP "
            fi
        fi
    done < <(discover_rtsp "$NETWORK")
    
    # Verify and enrich camera information
    log "Verifying discovered devices..."
    declare -a final_cameras
    
    for ip in "${!camera_list[@]}"; do
        cam_info=$(verify_camera "$ip")
        if [[ -n "$cam_info" ]]; then
            final_cameras+=("$ip|${camera_list[$ip]}($cam_info)")
        else
            final_cameras+=("$ip|${camera_list[$ip]}")
        fi
    done
    
    # Sort cameras by IP
    IFS=$'\n' sorted_cameras=($(sort <<<"${final_cameras[*]}"))
    unset IFS
    
    # Display results
    display_results "${sorted_cameras[@]}"
    
    # Save results to file
    {
        echo "IP Camera Discovery Results - $(date)"
        echo "Network: $NETWORK"
        echo "================================"
        for cam in "${sorted_cameras[@]}"; do
            echo "$cam" | tr '|' ' - '
        done
    } > /tmp/camera_discovery_results.txt
    
    log "Results saved to: /tmp/camera_discovery_results.txt"
}

# Run main function
main
