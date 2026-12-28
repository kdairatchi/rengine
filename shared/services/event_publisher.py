import json
import logging
import uuid
from typing import Any

from shared.redis import async_client, sync_client

logger = logging.getLogger(__name__)

REDIS_SSE_CHANNEL = "rengine:sse_events"


def publish_android_run_message_sync(
    project_id: uuid.UUID | str,
    run_id: uuid.UUID | str,
    message: dict[str, Any],
) -> bool:
    """Push one frida live message onto the project SSE channel.

    Sync because the worker thread that owns the redroid container runs
    outside asyncio. The scoping is on `project:<project_id>` — the
    same gate every other project-scoped SSE event already uses.
    """
    from shared.enums.sse import SSEChannel, SSEEventType

    return SyncEventPublisher().publish(
        channel=SSEChannel.project(str(project_id)),
        event_type=SSEEventType.ANDROID_RUN_MESSAGE.value,
        data={"run_id": str(run_id), "msg": message},
    )


def _message(channel: str, event_type: str, data: dict[str, Any]) -> str:
    return json.dumps(
        {"channel": channel, "event_type": event_type, "data": data}, default=str
    )


class SyncEventPublisher:
    def publish(
        self,
        channel: str,
        event_type: str,
        data: dict[str, Any],
    ) -> bool:
        try:
            sync_client().publish(
                REDIS_SSE_CHANNEL, _message(channel, event_type, data)
            )
            return True
        except Exception:
            logger.exception(
                "Failed to publish event to Redis: channel=%s type=%s",
                channel,
                event_type,
            )
            return False


async def publish_async(channel: str, event_type: str, data: dict[str, Any]) -> bool:
    try:
        await async_client().publish(
            REDIS_SSE_CHANNEL, _message(channel, event_type, data)
        )
        return True
    except Exception:
        logger.exception(
            "Failed to publish event to Redis: channel=%s type=%s",
            channel,
            event_type,
        )
        return False
