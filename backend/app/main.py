import asyncio
import logging
import os
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from prometheus_fastapi_instrumentator import Instrumentator

from app.api import drift, health, scan
from app.core.config import settings

logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)1.1s %(asctime)s %(pathname)s:%(lineno)d] %(message)s",
    datefmt="%y%m%d %H:%M:%S",
)

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    worker_task: asyncio.Task | None = None

    if settings.SQS_QUEUE_URL and not settings.DEMO_MODE:
        from app.services.factory import get_notifier, get_queue, get_store
        from app.services.worker import SQSWorker

        worker = SQSWorker(
            queue=get_queue(),
            store=get_store(),
            notifier=get_notifier(),
        )
        worker_task = asyncio.create_task(worker.run())

    yield

    if worker_task is not None:
        worker_task.cancel()
        try:
            await worker_task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="Driftwatch", lifespan=lifespan)

# API v1 routes under /api/v1 prefix
api_router = APIRouter(prefix=settings.API_V1_STR)
api_router.include_router(drift.router)
api_router.include_router(scan.router)
if settings.DEMO_MODE:
    from app.api import demo as demo_api

    api_router.include_router(demo_api.router)
app.include_router(api_router)

# Health check at /health (no prefix)
app.include_router(health.router)

# HTTP RED metrics (Rate, Errors, Duration). Exclude /metrics so scrapes
# do not inflate their own request counters.
Instrumentator(excluded_handlers=["/metrics"]).instrument(app).expose(
    app, endpoint="/metrics", include_in_schema=False
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["*"],
)

if os.path.exists("/app/frontend"):
    app.mount("/static", StaticFiles(directory="/app/frontend"), name="static")


@app.get("/")
def serve_dashboard():
    index = "/app/frontend/index.html"
    if not os.path.exists(index):
        return {
            "error": "Dashboard not found",
            "hint": "frontend/index.html missing from image",
        }
    return FileResponse(index)
