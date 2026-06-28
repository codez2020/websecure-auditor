import json
import time
import logging
from datetime import datetime
from threading import Thread

from flask import Blueprint, jsonify, request, send_file
from flask_socketio import SocketIO, emit

from core.scanner import ScannerEngine
from core.report import ReportGenerator

logger = logging.getLogger(__name__)

api_bp = Blueprint("api", __name__)
socketio = SocketIO()
scanner = ScannerEngine()
reporter = ReportGenerator()

def send_progress(job, value, message):
    socketio.emit("scan_progress", {
        "scan_id": job.scan_id,
        "progress": round(value * 100, 1),
        "message": message,
        "status": job.status,
    })

@api_bp.route("/scan", methods=["POST"])
def start_scan():
    data = request.get_json() or {}
    target = data.get("target", "").strip()
    if not target:
        return jsonify({"error": "Target URL is required"}), 400
    if not target.startswith(("http://", "https://")):
        target = "https://" + target

    plugins = data.get("plugins", None)
    job = scanner.create_job(target, plugins)

    def run():
        scanner.run_job(job, progress_callback=send_progress)
        summary = scanner.summarize(job.results)
        security_score = scanner.calculate_security_score(summary)
        report_data = {
            "target": target,
            "scan_id": job.scan_id,
            "timestamp": datetime.utcnow().isoformat(),
            "duration_ms": job.duration_ms,
            "status": job.status,
            "summary": summary,
            "security_score": security_score,
            "findings": summary["findings"],
        }
        json_path = reporter.generate_json(report_data, f"report_{job.scan_id}.json")
        html_path = reporter.generate_html(report_data, f"report_{job.scan_id}.html")
        report_data["report_json"] = json_path
        report_data["report_html"] = html_path
        socketio.emit("scan_complete", report_data)

    Thread(target=run, daemon=True).start()

    return jsonify({
        "scan_id": job.scan_id,
        "target": target,
        "status": "started",
        "plugins_count": len(scanner.plugin_manager.plugins),
    })

@api_bp.route("/scan/<scan_id>", methods=["GET"])
def get_scan(scan_id):
    job = scanner.get_job(scan_id)
    if not job:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify({
        "scan_id": job.scan_id,
        "target": job.target,
        "status": job.status,
        "progress": round(job.progress * 100, 1),
        "plugins_completed": len(job.results),
        "duration_ms": job.duration_ms,
        "results_count": sum(len(r.findings) for r in job.results if r),
    })

@api_bp.route("/scan/<scan_id>/results", methods=["GET"])
def get_results(scan_id):
    job = scanner.get_job(scan_id)
    if not job:
        return jsonify({"error": "Scan not found"}), 404
    summary = scanner.summarize(job.results)
    security_score = scanner.calculate_security_score(summary)
    return jsonify({
        "scan_id": job.scan_id,
        "target": job.target,
        "status": job.status,
        "duration_ms": job.duration_ms,
        "security_score": security_score,
        "summary": summary,
    })

@api_bp.route("/scan/<scan_id>/report", methods=["GET"])
def get_report(scan_id):
    fmt = request.args.get("format", "json")
    job = scanner.get_job(scan_id)
    if not job:
        return jsonify({"error": "Scan not found"}), 404
    summary = scanner.summarize(job.results)
    security_score = scanner.calculate_security_score(summary)
    data = {
        "target": job.target,
        "scan_id": job.scan_id,
        "timestamp": datetime.utcnow().isoformat(),
        "duration_ms": job.duration_ms,
        "status": job.status,
        "security_score": security_score,
        "summary": summary,
        "findings": summary["findings"],
    }
    if fmt == "html":
        path = reporter.generate_html(data, f"report_{job.scan_id}.html")
        return send_file(path, mimetype="text/html")
    path = reporter.generate_json(data, f"report_{job.scan_id}.json")
    return send_file(path, mimetype="application/json")

@api_bp.route("/plugins", methods=["GET"])
def list_plugins():
    return jsonify({"plugins": scanner.plugin_manager.list_plugins()})

@api_bp.route("/status", methods=["GET"])
def status():
    return jsonify({
        "active_scans": len(scanner.active_jobs),
        "completed_scans": len(scanner.completed_jobs),
        "plugins_loaded": len(scanner.plugin_manager.plugins),
        "active": {sid: {"target": j.target, "progress": round(j.progress * 100, 1)}
                   for sid, j in scanner.active_jobs.items()},
    })

@api_bp.route("/scan/<scan_id>/cancel", methods=["POST"])
def cancel_scan(scan_id):
    job = scanner.get_job(scan_id)
    if not job:
        return jsonify({"error": "Scan not found"}), 404
    if job.status != "running":
        return jsonify({"error": "Scan is not running"}), 400
    job.status = "cancelled"
    job.end_time = time.time()
    return jsonify({"status": "cancelled", "scan_id": scan_id})
