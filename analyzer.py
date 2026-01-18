import re
import socket
import ssl
import math
import requests
import whois
from urllib.parse import urlparse, urljoin
import datetime

# Terminal Colors
GREEN = '\033[92m'
RED = '\033[91m'
YELLOW = '\033[93m'
CYAN = '\033[96m'
RESET = '\033[0m'
MAGENTA = '\033[95m'

def calculate_entropy(string):
    """Calculates the Shannon entropy of a string."""
    prob = [float(string.count(c)) / len(string) for c in dict.fromkeys(list(string))]
    entropy = - sum([p * math.log(p) / math.log(2.0) for p in prob])
    return entropy

def get_final_url(url):
    """Follows redirects to find the final destination URL."""
    try:
        response = requests.head(url, allow_redirects=True, timeout=5)
        return response.url
    except requests.RequestException:
        return url

def check_ssl_certificate(hostname):
    """Checks if the SSL certificate is valid."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                return True, "SSL Certificate is valid."
    except Exception as e:
        return False, f"SSL Certificate Error: {str(e)}"

def format_date(date_obj):
    """Helper to format date objects or lists of dates."""
    if isinstance(date_obj, list):
        return date_obj[0].strftime('%Y-%m-%d')
    elif isinstance(date_obj, datetime.datetime):
        return date_obj.strftime('%Y-%m-%d')
    return str(date_obj)

def perform_whois_lookup(domain):
    """Fetches and displays WHOIS information."""
    print(f"\n{MAGENTA}[*] Fetching WHOIS data for: {domain} ...{RESET}")
    try:
        w = whois.whois(domain)
        
        print("\n" + "="*40)
        print(f"{MAGENTA}DOMAIN REGISTRATION DETAILS{RESET}")
        print("="*40)
        
        print(f"Registrar:    {w.registrar}")
        print(f"Organization: {w.org}")
        print(f"Country:      {w.country}")
        print(f"Created:      {format_date(w.creation_date)}")
        print(f"Expires:      {format_date(w.expiration_date)}")
        
        # Analyze creation date for risk (fresh domains are risky)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
            
        if isinstance(creation_date, datetime.datetime):
            age = (datetime.datetime.now() - creation_date).days
            print(f"Domain Age:   {age} days")
            if age < 30:
                print(f"{RED}[!!!] WARNING: Domain is very new (< 30 days)! High Scam Risk.{RESET}")
            elif age < 365:
                print(f"{YELLOW}[!] Notice: Domain is less than a year old.{RESET}")
            else:
                print(f"{GREEN}[OK] Domain was established over a year ago.{RESET}")
                
    except Exception as e:
        print(f"{RED}[!] WHOIS lookup failed: {e}{RESET}")

def analyze_link(url):
    print(f"\n{CYAN}[*] Starting deep analysis for: {url} ...{RESET}")
    
    score = 0
    warnings = []
    
    # Pre-check: Ensure URL has schema
    if not re.match(r'^https?://', url):
        url = 'http://' + url
    
    # 1. Expand Shortened URLs / Follow Redirects
    final_url = get_final_url(url)
    if final_url != url:
        print(f"{YELLOW}[!] Redirect detected: {url} -> {final_url}{RESET}")
        url = final_url
        score += 1 # Slight risk for redirects

    parsed = urlparse(url)
    domain = parsed.netloc
    
    # 2. Check for HTTPS
    if parsed.scheme != "https":
        score += 2
        warnings.append("Not using HTTPS (High Risk - Unencrypted communication)")
    else:
        # Check SSL validity
        is_valid_ssl, ssl_msg = check_ssl_certificate(domain)
        if not is_valid_ssl:
            score += 3
            warnings.append(ssl_msg)

    # 3. Suspicious Keywords (Enhanced List)
    suspicious_keywords = [
        'payment', 'verify', 'secure', 'account', 'login', 'signin', 'bank',
        'bonus', 'free', 'confirm', 'wallet', 'update', 'support', 'service',
        'doplata', 'odbior', 'faktura', 'inpost', 'olx', 'vinted', 'allegro',
        'netflix', 'paypal', 'amazon', 'delivery', 'kurier', 'paczka'
    ]
    
    found_keywords = [word for word in suspicious_keywords if word in url.lower()]
    if found_keywords:
        score += 3
        warnings.append(f"Suspicious keywords detected: {', '.join(found_keywords)}")

    # 4. Domain is an IP address
    if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", domain):
        score += 5
        warnings.append("Domain is a raw IP address (Critical - legitimate sites rarely use IPs)")

    # 5. Risky TLDs
    risky_tlds = ['.xyz', '.top', '.club', '.online', '.loan', '.win', '.info', '.ru', '.cn', '.gq', '.ml', '.cf', '.tk', '.ga']
    if any(domain.endswith(tld) for tld in risky_tlds):
        score += 2
        warnings.append(f"Suspicious Top-Level Domain (TLD) detected.")

    # 6. High Entropy (Random Domain Name)
    # Exclude common TLDs for entropy calc to focus on the name
    domain_name = domain
    if '.' in domain_name:
        domain_name = domain_name.rsplit('.', 1)[0]
    
    if calculate_entropy(domain_name) > 4.2: # Threshold for randomness
        score += 2
        warnings.append("Domain name appears random/generated (High Entropy)")

    # 7. Use of '@' in URL (Obfuscation attempt)
    if '@' in url:
        score += 5
        warnings.append("URL contains '@' symbol (Common credential theft technique)")

    # 8. Excessive Subdomains
    if domain.count('.') > 3:
        score += 2
        warnings.append("Excessive subdomains detected (URL structure suspicious)")

    # 9. Punycode / Homograph Attack Check
    if 'xn--' in domain:
        score += 3
        warnings.append("Punycode detected (Potential Homograph/Spoofing Attack)")

    # VERDICT
    print("-" * 40)
    print(f"Risk Score: {score}/10 (Approximate)")
    print("-" * 40)
    
    if score == 0:
        print(f"{GREEN}[OK] Link appears clean. (Safe){RESET}")
    elif score < 4:
        print(f"{YELLOW}[!] CAUTION. Some suspicious elements found.{RESET}")
    else:
        print(f"{RED}[!!!] ALARM. High probability of SCAM / PHISHING.{RESET}")
    
    if warnings:
        print("\nDetailed Analysis:")
        for w in warnings:
            print(f"- {w}")
    
    # Return domain for further checks
    return domain

if __name__ == "__main__":
    print(f"{CYAN}=== ADVANCED SCAM LINK ANALYZER v2.0 by 0xCurSE ==={RESET}")
    user_url = input("Enter URL to scan: ").strip()
    
    if user_url:
        domain_to_check = analyze_link(user_url)
        
        # Ask for deep WHOIS inspection
        print("\n" + "-"*40)
        choice = input("Do you want to see WHOIS registration details (owner, dates)? (y/n): ").lower()
        if choice in ['y', 'yes', 'tak', 't']:
            perform_whois_lookup(domain_to_check)
        else:
            print("Analysis complete.")
    else:
        print("No URL entered.")
