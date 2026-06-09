"""
run.py -- Application startup script
Usage:
    python run.py [--seed] [--port 5000] [--env development]

Options:
    --seed   Seed the database with demo data before starting
    --port   Port number (default: 5000)
    --env    Environment: development | production (default: development)
"""
import os
import sys
import io
import argparse

# Force UTF-8 on Windows
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")


def main():
    parser = argparse.ArgumentParser(description="HybridSecOps Platform")
    parser.add_argument("--seed",  action="store_true", help="Seed database with demo data")
    parser.add_argument("--port",  type=int, default=5000, help="Port to run on")
    parser.add_argument("--env",   default="development", help="Environment")
    parser.add_argument("--host",  default="0.0.0.0", help="Host to bind")
    args = parser.parse_args()

    # Banner
    print("=" * 60)
    print("  [*] HybridSecOps Platform v2.1")
    print("  AI-Driven SAST + DAST + SCA + IAST Pipeline Security")
    print("=" * 60)

    # Seed if requested
    if args.seed:
        print("\n[*] Seeding database with demo data...")
        try:
            from seed_db import seed
            seed()
        except Exception as e:
            print(f"   [!] Seed failed: {e}")
            import traceback; traceback.print_exc()

    # Create and run app
    os.environ.setdefault("FLASK_ENV", args.env)
    from app import create_app
    application = create_app(args.env)

    print(f"\n[*] Starting server on http://{args.host}:{args.port}")
    print(f"    Environment : {args.env}")
    print(f"    Debug Mode  : {args.env == 'development'}")
    print(f"\n    Login URL   : http://localhost:{args.port}/login")
    print("    Admin creds : admin / admin123")
    print(f"    API health  : http://localhost:{args.port}/health\n")
    print("    Press Ctrl+C to stop.\n")

    application.run(
        host=args.host,
        port=args.port,
        debug=(args.env == "development"),
        use_reloader=False,
        threaded=True,
    )


if __name__ == "__main__":
    main()
