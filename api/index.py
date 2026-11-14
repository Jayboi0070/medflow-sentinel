import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from main import app as fastapi_app

class StripPrefix:
    """Vercel may pass the rewritten path /api/index; remove it so normal routes match."""
    def __init__(self, app): self.app = app
    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket") and scope["path"].startswith("/api/index"):
            p = scope["path"][len("/api/index"):] or "/"
            scope = dict(scope, path=p, raw_path=p.encode())
        await self.app(scope, receive, send)

app = StripPrefix(fastapi_app)
