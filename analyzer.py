import re
from urllib.parse import urlparse

# Terminal Colors (UI aesthetics for 0xCurSE tools)
GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
RESET = '\033[0m'

def analyze_link(url):
    print(f"\n{YELLOW}[*] Starting analysis for: {url} ...{RESET}")
    
    score = 0
    warnings = []

    # 1. Check for HTTPS
    if not url.startswith("https://"):
        score += 2
        warnings.append("Missing HTTPS encryption! (High Risk)")

    # 2. Check for suspicious keywords (English/Polish/Universal + targeted brands)
    suspicious_keywords = [
        'payment', 'verify', 'secure', 'account', 'login', 
        'bonus', 'free', 'confirm', 'wallet', 'update',
        'doplata', 'odbior', 'faktura', 'inpost', 'olx', 'vinted' 
    ]
    
    for word in suspicious_keywords:
        if word in url.lower():
            score += 3
            warnings.append(f"Suspicious keyword detected: '{word}'")

    # 3. Check if domain is an IP address
    domain = urlparse(url).netloc
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", domain):
        score += 5
        warnings.append("Domain is a raw IP address! (Critical)")

    # VERDICT
    print("-" * 30)
    if score == 0:
        print(f"{GREEN}[OK] Link appears clean (Stay vigilant).{RESET}")
    elif score < 3:
        print(f"{YELLOW}[!] CAUTION. Suspicious elements found.{RESET}")
    else:
        print(f"{RED}[!!!] ALARM. High probability of SCAM.{RESET}")
    
    if warnings:
        print("\nDetails:")
        for w in warnings:
            print(f"- {w}")

if __name__ == "__main__":
    print(f"{GREEN}=== SCAM LINK ANALYZER v1.0 by 0xCurSE ==={RESET}")
    user_url = input("Enter URL to scan: ")
    analyze_link(user_url)
