import socket

# Common ports mapped to service name, risk level, and remediation tip
PORT_PROFILES = {
    21: ("FTP", "High", "Disable plaintext FTP; use SFTP or FTPS instead."),
    22: ("SSH", "Low", "Use key-based auth and disable root login."),
    23: ("Telnet", "High", "Disable Telnet; replace with SSH (Port 22)."),
    25: (
        "SMTP",
        "Medium",
        "Restrict open relay and enforce TLS encryption.",
    ),
    53: (
        "DNS",
        "Low",
        "Ensure recursion is restricted to internal clients only.",
    ),
    80: ("HTTP", "Medium", "Redirect HTTP traffic to HTTPS (Port 443)."),
    110: (
        "POP3",
        "Medium",
        "Use encrypted POP3S (Port 995) instead of plaintext.",
    ),
    135: (
        "RPC",
        "Medium",
        "Block RPC from external networks using a firewall.",
    ),
    139: (
        "NetBIOS",
        "High",
        "Disable NetBIOS over TCP/IP if not required.",
    ),
    143: (
        "IMAP",
        "Medium",
        "Use encrypted IMAPS (Port 993) instead of plaintext.",
    ),
    443: (
        "HTTPS",
        "Low",
        "Keep TLS certificates valid and disable weak ciphers.",
    ),
    445: (
        "SMB",
        "High",
        "Restrict SMB to internal LAN and keep OS patched.",
    ),
    3306: (
        "MySQL",
        "High",
        "Bind database to localhost or internal network only.",
    ),
    3389: (
        "RDP",
        "High",
        "Place RDP behind a VPN and enable NLA + MFA.",
    ),
    5000: (
        "Flask/Dev",
        "Medium",
        "Do not expose dev servers to public networks.",
    ),
    8080: (
        "HTTP-Alt",
        "Medium",
        "Review exposed web service and enforce HTTPS.",
    ),
}


def scan_target(target="127.0.0.1", ports=None):
  """Scans common TCP ports and returns service, risk, and fix guidance."""
  if ports is None:
    ports = PORT_PROFILES

  results = []
  for port, (service, risk, recommendation) in ports.items():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(0.5)
    status_code = sock.connect_ex((target, port))
    if status_code == 0:
      results.append({
          "port": port,
          "service": service,
          "status": "Open",
          "risk": risk,
          "recommendation": recommendation,
      })
    sock.close()

  return results


if __name__ == "__main__":
  for item in scan_target("127.0.0.1"):
    print(item)