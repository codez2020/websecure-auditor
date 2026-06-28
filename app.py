#!/usr/bin/env python3
import logging
import sys
import warnings
from pathlib import Path

import urllib3
warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings("ignore", category=UserWarning, module="urllib3")

from flask import Flask, send_from_directory
from flask_socketio import SocketIO

from api.routes import api_bp, socketio
from config import load_config, BASE_DIR

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

def create_app(config_path=None):
    cfg = load_config(config_path)
    app = Flask(__name__, static_folder=str(BASE_DIR / "static"), static_url_path="")
    app.config["SECRET_KEY"] = cfg["secret_key"]

    app.register_blueprint(api_bp, url_prefix="/api")

    @app.route("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    @app.route("/<path:path>")
    def static_files(path):
        return send_from_directory(app.static_folder, path)

    socketio.init_app(app, cors_allowed_origins="*", async_mode="threading")
    return app, cfg

def main():
    app, cfg = create_app()
    host = cfg.get("host", "0.0.0.0")
    port = cfg.get("port", 8443)
    debug = cfg.get("debug", False)

    print(f"""
    ╔══════════════════════════════════════════╗
    ║        WebSecure Auditor v2.0.0          ║
    ║   Web Application Security Framework     ║
    ╠══════════════════════════════════════════╣
    ║  Dashboard: https://{host}:{port}         ║
    ║  API:       https://{host}:{port}/api     ║
    ║  Plugins:   {len(cfg)} loaded                ║
    ╚══════════════════════════════════════════╝
    """)

    socketio.run(app, host=host, port=port, debug=debug, allow_unsafe_werkzeug=True)

if __name__ == "__main__":
    main()
