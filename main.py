import argparse
from vuln import VulnScanner
from analyzer import FileAnalyzer
from scanner import Recon_tool



parser = argparse.ArgumentParser(description = "AutoRecon - Penetration Testing Toolkit")
parser.add_argument("--target", help= "Target IP address")
parser.add_argument("--ports", help= "Port Range e.g 1-1000")
parser.add_argument("--url", help= "Target URL for web scanning")
parser.add_argument("--file", help= "File to Analyze")
args = parser.parse_args()

if args.target:
    recon=Recon_tool(args.target)
    first_port,last_port = args.ports.split("-")
    recon.scan_ports(int(first_port), int(last_port))
    recon.grab_banner()
    print(f"open ports: {recon.open_ports}")
    print(f"banners : {recon.banners}")




