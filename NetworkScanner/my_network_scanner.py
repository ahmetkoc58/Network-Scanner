#!/usr/bin/env python3
import scapy.all as scapy
import optparse
import ipaddress
import sys
import os
import csv
import ctypes  # windows admin check
from typing import List, Tuple



def user_input():
    parser = optparse.OptionParser()
    parser.add_option("-i", "--ip", dest="ip", help="IP address or range (e.g., 192.168.1.1/24)")
    parser.add_option("-t", "--timeout", dest="timeout", type="int", default=1, help="ARP timeout (seconds)")
    parser.add_option("-o", "--output", dest="output", help="Optional CSV file to save results")
    parser.add_option("-v", "--verbose", dest="verbose", action="store_true", default=False, help="Verbose output")
    (options, arguments) = parser.parse_args()

    if not options.ip:
        parser.error("Please specify an IP address or range, use --help for more info.")
    # Validate IP / network format
    try:
        # Accept either a single IP or a network like 192.168.1.0/24
        if "/" in options.ip:
            ipaddress.ip_network(options.ip, strict=False)
        else:
            ipaddress.ip_address(options.ip)
    except ValueError:
        parser.error(f"Invalid IP address or network: {options.ip}")

    return options

def scan(ip: str, timeout: int = 1, verbose: bool = False) -> List[Tuple[scapy.Packet, scapy.Packet]]:
    """Perform ARP scan, return answered list. Includes basic runtime error handling."""
    if verbose:
        print(f"[+] Preparing ARP request for: {ip} (timeout={timeout}s)")

    try:
        arp_request = scapy.ARP(pdst=ip)
        broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
        combined_packet = broadcast / arp_request
        # srp returns (answered, unanswered)
        answered, unanswered = scapy.srp(combined_packet, timeout=timeout, verbose=verbose)
        return answered
    except PermissionError:
        raise
    except Exception as e:
        # bubble up descriptive exception
        raise RuntimeError(f"ARP scan failed: {e}") from e

def print_result(answered):
    print("\nDevices in Network:")
    print("----------------------------------")
    if not answered:
        print("No devices responded to the ARP request.")
    else:
        for sent, received in answered:
            # received.psrc = IP, received.hwsrc = MAC
            print(f"IP: {received.psrc}\tMAC: {received.hwsrc}")
    print("----------------------------------")

def save_to_csv(answered, filename):
    try:
        with open(filename, "w", newline="") as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(["IP Address", "MAC Address"])
            for sent, received in answered:
                writer.writerow([received.psrc, received.hwsrc])
        print(f"[+] Results saved to {filename}")
    except Exception as e:
        print(f"[!] Failed to write CSV: {e}")

def main():
    print("Network Scanner is Starting...")
    options = user_input()


    try:
        answered = scan(options.ip, timeout=options.timeout, verbose=options.verbose)
    except PermissionError:
        print("[!] Permission denied: you must run this script as root/administrator to send raw packets.")
        sys.exit(1)
    except RuntimeError as e:
        print(f"[!] Error during scan: {e}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[!] Scan cancelled by user.")
        sys.exit(1)

    print_result(answered)

    if options.output:
        save_to_csv(answered, options.output)

if __name__ == "__main__":
    main()
