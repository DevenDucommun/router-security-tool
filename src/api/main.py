import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from api.routes import api_router
from api.routes.scan import ws_router as scan_ws_router
from api.routes.batch import ws_router as batch_ws_router


def _package_version() -> str:
    try:
        from importlib.metadata import PackageNotFoundError, version
        return version("router-security-tool")
    except PackageNotFoundError:
        return "0.0.0+source"


APP_VERSION = _package_version()


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield


app = FastAPI(
    title="Router Security Tool",
    version=APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
async def health():
    return {"status": "ok", "version": APP_VERSION}


app.include_router(api_router)
app.include_router(scan_ws_router)
app.include_router(batch_ws_router)

# The repo-relative default only works from a source checkout / editable
# install; a pip-installed package (e.g. the Docker image) sets
# ROUTER_SECURITY_WEB_DIST to where the built SPA lives.
static_path = Path(
    os.environ.get("ROUTER_SECURITY_WEB_DIST")
    or Path(__file__).parent.parent.parent / "web" / "dist"
)
if static_path.exists():
    app.mount("/assets", StaticFiles(directory=str(static_path / "assets")), name="assets")

    static_root = static_path.resolve()

    def _contained_file(relative: str):
        """Return the regular file `relative` names inside the built SPA, else None.

        Encoded "..", absolute paths, symlinks that leave the build folder, and
        paths that cannot be resolved at all (a NUL byte, or a symlink loop) all
        give None.
        """
        try:
            file = (static_root / relative).resolve()
        except (OSError, ValueError, RuntimeError):
            # RuntimeError: symlink loop on Python < 3.13 (OSError from 3.13 on).
            return None
        if file.is_relative_to(static_root) and file.is_file():
            return file
        return None

    @app.get("/{path:path}")
    async def spa_fallback(request: Request, path: str):
        # Serve a file only if it resolves inside the built SPA; anything else
        # gets the SPA entry point, which is held to the same rule.
        file = _contained_file(path) or _contained_file("index.html")
        if file is None:
            return PlainTextResponse("Web UI entry point is unavailable", status_code=404)
        return FileResponse(file)
