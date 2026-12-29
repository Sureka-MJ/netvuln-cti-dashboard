import os
import requests

# Optional: set ABUSEIPDB_API_KEY in your environment later for live lookups
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")


def score_risk(confidence_score):
  """Converts a 0-100 abuse confidence score into a simple risk label."""
  if confidence_score >= 70:
    return "High"
  if confidence_score >= 30:
    return "Medium"
  return "Low"


def check_ip_reputation(ip_address):
  """Checks an IP address using AbuseIPDB (if API key is set) or demo mode."""
  if ABUSEIPDB_API_KEY:
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {
        "Key": ABUSEIPDB_API_KEY,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": 90,
    }
    try:
      response = requests.get(url, headers=headers, params=params, timeout=5)
      response.raise_for_status()
      data = response.json().get("data", {})
      score = data.get("abuseConfidenceScore", 0)
      return {
          "ip": ip_address,
          "score": score,
          "risk": score_risk(score),
          "reports": data.get("totalReports", 0),
          "country": data.get("countryCode", "Unknown"),
          "source": "AbuseIPDB (Live)",
      }
    except requests.RequestException as err:
      return {
          "ip": ip_address,
          "score": 0,
          "risk": "Error",
          "reports": 0,
          "country": "N/A",
          "source": f"API error: {err}",
      }

  # Demo fallback when no API key is configured
  sample_flagged = {
      "185.220.101.1": {"score": 92, "reports": 148, "country": "DE"},
      "45.155.205.233": {"score": 78, "reports": 64, "country": "RU"},
      "8.8.8.8": {"score": 0, "reports": 0, "country": "US"},
      "127.0.0.1": {"score": 0, "reports": 0, "country": "LOCAL"},
  }
  info = sample_flagged.get(
      ip_address, {"score": 10, "reports": 1, "country": "Unknown"}
  )
  return {
      "ip": ip_address,
      "score": info["score"],
      "risk": score_risk(info["score"]),
      "reports": info["reports"],
      "country": info["country"],
      "source": "Demo Mode (Add ABUSEIPDB_API_KEY for live data)",
  }


if __name__ == "__main__":
  for test_ip in ["127.0.0.1", "8.8.8.8", "185.220.101.1"]:
    print(check_ip_reputation(test_ip))