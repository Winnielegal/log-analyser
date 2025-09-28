import re
from collections import defaultdict
import os

def debug_analyze_logs(log_file_path):
    """
    A debug version of the log analyzer to see what's happening.
    """
    failed_attempts = defaultdict(int)
    successful_logins = 0
    total_lines = 0
    matched_lines = 0
    
    # Multiple patterns to try
    patterns = [
        r'Failed password for (?:invalid user )?(\S+) from (\S+)',
        r'Failed password for (.+) from (\S+)',
        r'failure|failed|invalid|authentication failure',
        r'(\S+) authentication failure for (\S+) from (\S+)'
    ]

    print(f"[+] Analyzing log file: {log_file_path}")
    print(f"[+] File exists: {os.path.exists(log_file_path)}")
    print(f"[+] File size: {os.path.getsize(log_file_path) if os.path.exists(log_file_path) else 0} bytes")
    print("-" * 50)

    try:
        with open(log_file_path, 'r') as file:
            print("RAW FILE CONTENT:")
            print("-" * 30)
            
            for line_num, line in enumerate(file, 1):
                total_lines += 1
                line = line.strip()
                
                if not line:  # Skip empty lines
                    continue
                    
                print(f"Line {line_num}: {line}")
                
                # Try each pattern
                for i, pattern in enumerate(patterns):
                    match = re.search(pattern, line, re.IGNORECASE)
                    if match:
                        matched_lines += 1
                        print(f"  ✓ MATCHED Pattern {i+1}: {pattern}")
                        
                        if i == 0 or i == 1:  # Failed password patterns
                            username = match.group(1)
                            ip_address = match.group(2)
                            failed_attempts[ip_address] += 1
                            print(f"  → Failed login: user='{username}', IP={ip_address}")
                        break
                else:
                    print(f"  ✗ No pattern matched")
                
                # Check for successful logins too
                if 'Accepted password' in line or 'successful' in line.lower():
                    successful_logins += 1
                    print(f"  → Successful login detected")

        # Print summary
        print("\n" + "=" * 50)
        print("ANALYSIS SUMMARY:")
        print(f"Total lines processed: {total_lines}")
        print(f"Lines matched patterns: {matched_lines}")
        print(f"Successful logins found: {successful_logins}")
        print(f"Unique IPs with failures: {len(failed_attempts)}")
        
        if failed_attempts:
            print("\nFAILED LOGIN ATTEMPTS BY IP:")
            for ip, count in failed_attempts.items():
                print(f"  {ip}: {count} attempts")

        # Suspicious activity report
        print("\n[!] SUSPICIOUS ACTIVITY REPORT:")
        print("-" * 30)
        threshold = 3  # Lower threshold for testing
        suspicious_found = False
        
        for ip, count in failed_attempts.items():
            if count >= threshold:
                print(f"🚨 IP: {ip} - {count} failed login attempts (Possible Brute-Force!)")
                suspicious_found = True
        
        if not suspicious_found:
            print("No suspicious activity detected above threshold.")
            if failed_attempts:
                print("(But some failed attempts were found)")

    except FileNotFoundError:
        print(f"Error: The file {log_file_path} was not found.")
        create_sample_log()
    except Exception as e:
        print(f"An error occurred: {e}")

def create_sample_log():
    """Create a sample log file that definitely works"""
    sample_data = """May 19 10:15:01 server sshd[12345]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2
May 19 10:15:02 server sshd[12346]: Accepted password for user john from 192.168.1.50 port 22 ssh2
May 19 10:15:03 server sshd[12347]: Failed password for root from 192.168.1.100 port 22 ssh2
May 19 10:15:04 server sshd[12348]: Failed password for invalid user test from 192.168.1.100 port 22 ssh2
May 19 10:15:05 server sshd[12349]: Failed password for admin from 192.168.1.100 port 22 ssh2
May 19 10:15:06 server sshd[12350]: Failed password for root from 192.168.1.100 port 22 ssh2
May 19 10:15:07 server sshd[12351]: Failed password for invalid user bob from 192.168.1.100 port 22 ssh2
May 19 10:15:08 server sshd[12352]: Failed password for admin from 192.168.1.100 port 22 ssh2
May 19 10:15:09 server sshd[12353]: Failed password for root from 192.168.1.101 port 22 ssh2
May 19 10:15:10 server sshd[12354]: Accepted password for user mary from 192.168.1.60 port 22 ssh2
May 19 10:15:11 server sshd[12355]: Failed password for test from 192.168.1.100 port 22 ssh2"""
    
    with open("sample_auth.log", "w") as f:
        f.write(sample_data)
    print("[+] Created sample_auth.log with test data")

if __name__ == "__main__":
    log_file = "sample_auth.log"
    
    # Check if file exists and has content
    if not os.path.exists(log_file):
        print("Log file not found. Creating sample...")
        create_sample_log()
    elif os.path.getsize(log_file) == 0:
        print("Log file is empty. Creating sample...")
        create_sample_log()
    
    debug_analyze_logs(log_file)