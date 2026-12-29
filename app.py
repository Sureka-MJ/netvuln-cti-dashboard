import csv
import io
from flask import Flask, Response, jsonify, render_template, request

from cti_lookup import check_ip_reputation
from scanner import scan_target

app = Flask(__name__)

# Store latest results in memory for CSV export
last_scan_results = {"target": "127.0.0.1", "open_ports": []}
last_cti_results = []


@app.route("/")
def index():
  return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def api_scan():
  data = request.get_json(silent=True) or {}
  target = (data.get("target") or "127.0.0.1").strip()

  try:
    open_ports = scan_target(target)
    global last_scan_results
    last_scan_results = {"target": target, "open_ports": open_ports}
    return jsonify({"target": target, "open_ports": open_ports})
  except Exception as err:
    return jsonify({"error": f"Scan failed: {err}"}), 400


@app.route("/api/cti", methods=["POST"])
def api_cti():
  data = request.get_json(silent=True) or {}
  ip = (data.get("ip") or "").strip()

  if not ip:
    return jsonify({"error": "Please enter an IP address."}), 400

  try:
    result = check_ip_reputation(ip)
    return jsonify(result)
  except Exception as err:
    return jsonify({"error": f"Lookup failed: {err}"}), 400


@app.route("/api/cti/upload", methods=["POST"])
def api_cti_upload():
  file = request.files.get("file")
  if not file or not file.filename.endswith(".csv"):
    return jsonify({"error": "Please upload a valid .csv file."}), 400

  try:
    stream = io.StringIO(file.stream.read().decode("utf-8", errors="ignore"))
    reader = csv.DictReader(stream)

    if not reader.fieldnames:
      return jsonify({"error": "CSV file is empty."}), 400

    field_map = {col.strip().lower(): col for col in reader.fieldnames}
    ip_col = (
        field_map.get("dst_ip")
        or field_map.get("ip")
        or field_map.get("destination_ip")
        or reader.fieldnames[0]
    )

    unique_ips = []
    for row in reader:
      val = (row.get(ip_col) or "").strip()
      if val and val not in unique_ips:
        unique_ips.append(val)

    results = [check_ip_reputation(ip) for ip in unique_ips[:20]]
    global last_cti_results
    last_cti_results = results
    return jsonify({"column_used": ip_col, "results": results})
  except Exception as err:
    return jsonify({"error": f"Failed to parse CSV: {err}"}), 400


@app.route("/api/export/scan", methods=["GET"])
def export_scan_csv():
  output = io.StringIO()
  writer = csv.writer(output)
  writer.writerow(
      ["Target", "Port", "Service", "Status", "Risk", "Recommendation"]
  )

  for item in last_scan_results["open_ports"]:
    writer.writerow([
        last_scan_results["target"],
        item["port"],
        item["service"],
        item["status"],
        item["risk"],
        item["recommendation"],
    ])

  return Response(
      output.getvalue(),
      mimetype="text/csv",
      headers={"Content-Disposition": "attachment; filename=scan_report.csv"},
  )


@app.route("/api/export/cti", methods=["GET"])
def export_cti_csv():
  output = io.StringIO()
  writer = csv.writer(output)
  writer.writerow(["IP", "Risk", "Score", "Reports", "Country", "Source"])

  for item in last_cti_results:
    writer.writerow([
        item.get("ip", ""),
        item.get("risk", ""),
        item.get("score", ""),
        item.get("reports", ""),
        item.get("country", ""),
        item.get("source", ""),
    ])

  return Response(
      output.getvalue(),
      mimetype="text/csv",
      headers={"Content-Disposition": "attachment; filename=cti_report.csv"},
  )


if __name__ == "__main__":
  app.run(debug=True)