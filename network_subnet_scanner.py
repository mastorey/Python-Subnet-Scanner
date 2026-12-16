import subprocess
import concurrent.futures
import re
import ipaddress
import socket
from mac_vendor_lookup import MacLookup

mac_lookup = MacLookup()

def get_ip_subnet():
    try:
        output = subprocess.check_output("ipconfig", timeout=2).decode(errors="ignore")
        pattern = r"Wireless LAN adapter Wi-Fi:.*?IPv4 Address[^\r\n]*:\s*(\d{1,3}(?:\.\d{1,3}){3})"
        match = re.search(pattern, output, re.DOTALL | re.IGNORECASE)
        if match:
            ip_address = match.group(1)
            subnet_pattern = r"Wireless LAN adapter Wi-Fi:.*?Subnet Mask[^\r\n]*:\s*(\d{1,3}(?:\.\d{1,3}){3})"
            subnet_match = re.search(subnet_pattern, output, re.DOTALL | re.IGNORECASE)
            subnet_mask = subnet_match.group(1) if subnet_match else None
            return ip_address, subnet_mask
        return None, None
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None, None

def ping_ip(ip):
    """Pings a single IP quietly to force an ARP update in Windows."""
    subprocess.run(
        ["ping", "-n", "1", "-w", "500", ip],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

ports = [22, 80, 443, 8080]  # Common ports to scan

def port_scan(ip, port, timeout=0.5):
    """Attempts to connect to a specific port on the given IP address."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False

def calculate_subnet_range(ip_address, subnet_mask):
    network = ipaddress.IPv4Network(f"{ip_address}/{subnet_mask}", strict=False)
    return [str(host) for host in network.hosts()]


def main():
    ip_address, subnet_mask = get_ip_subnet()
    if not ip_address or not subnet_mask:
        print("Could not determine IP address or subnet mask.")
        return
    
    print(f"Detected IP Address: {ip_address} | Detected Subnet Mask: {subnet_mask}")

    # Calculate the subnet range
    ip_list = calculate_subnet_range(ip_address, subnet_mask)
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        executor.map(ping_ip, ip_list)

    # Pull updated ARP table from Windows
    arp_output = subprocess.check_output(["arp", "-a"]).decode()
    pattern = r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([0-9a-f]{2}(?:-[0-9a-f]{2}){5})"
    found_devices = re.findall(pattern, arp_output, re.IGNORECASE)

    # Filter output to only show IPs within your active subnet block
    live_ips = []

    print("\n--- Discovered Devices on Subnet ---")
    for ip, mac in found_devices:
            # Filter output to only show IPs within your active subnet block
        if ip in ip_list:
            try:
                vendor = mac_lookup.lookup(mac)
            except:
                vendor = "Unknown"
            print(f"IP Address: {ip:<15} | MAC Address: {mac} | Vendor: {vendor}")
            live_ips.append(ip)

    print("\n--- Port Scan Results ---")
    # Loop through only the valid IPs and check each port
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as executor:
        for ip in live_ips:
            results = executor.map(
            port_scan,
            [ip] * len(ports),
            ports
            )

            for port, is_open in zip(ports, results):
                if is_open:
                    print(f"[+] Open port {port:<5} found on {ip}")
                else:
                    print(f"[-] Port {port:<5} is closed on {ip}")
    
if __name__ == "__main__":
    main()
