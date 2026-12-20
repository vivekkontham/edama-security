import os
from celery import Celery

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")

celery_app = Celery(
    "devsecops_agents",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=[
        "app.agents.scanner_agent",
        "app.agents.reporting_agent",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    result_expires=86400,
)
