"""Start PhishGuard.  python run.py   ->  http://127.0.0.1:5000"""
import os

from phishguard import create_app

app = create_app()

if __name__ == "__main__":
    host, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "5000"))
    print(f"\n  PhishGuard running at http://{host}:{port}\n  Press Ctrl+C to stop.\n")
    try:
        from waitress import serve
        serve(app, host=host, port=port, threads=8)
    except ImportError:
        app.run(host=host, port=port, threaded=True)
