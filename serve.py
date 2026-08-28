"""Production entrypoint: run the portal behind Waitress.

Usage:  python serve.py [port]

Set production environment variables in the .env file (see .env.example).
"""

import os
import sys

from dotenv import load_dotenv

load_dotenv()

from waitress import serve  # noqa: E402

from secure_portal.wsgi import application  # noqa: E402


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", 8000))
    threads = int(os.environ.get("THREADS", 8))
    trust_proxy = os.environ.get("TRUST_PROXY", "True") == "True"
    print(f"[serve.py] Serving on 0.0.0.0:{port} with {threads} threads (trust_proxy={trust_proxy})")
    serve(
        application,
        host="0.0.0.0",
        port=port,
        threads=threads,
        # Perlu untuk HTTPS di belakang proxy (Render/Vercel/nginx): pakai
        # X-Forwarded-Proto/X-Forwarded-For agar SECURE_SSL_REDIRECT & rate
        # limit mengenali skema dan IP asli. Nonaktifkan (TRUST_PROXY=False)
        # hanya bila diakses langsung tanpa proxy.
        trust_proxy_headers=trust_proxy,
    )


if __name__ == "__main__":
    main()