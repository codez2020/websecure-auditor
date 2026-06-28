import os
import sys
import webbrowser
from pathlib import Path

os.environ["WERKZEUG_RUN_MAIN"] = "true"

if len(sys.argv) > 1:
    from cli import main as cli_main
    cli_main()
else:
    print("Starting WebSecure Auditor GUI...")
    from app import create_app
    app, cfg = create_app()
    host = cfg.get("host", "0.0.0.0")
    port = cfg.get("port", 8443)
    debug = cfg.get("debug", False)
    url = f"http://localhost:{port}"
    print(f"Dashboard: {url}")
    webbrowser.open(url)
    from api.routes import socketio
    socketio.run(app, host=host, port=port, debug=debug, allow_unsafe_werkzeug=True)
