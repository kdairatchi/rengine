from enum import StrEnum


class SSEChannel(StrEnum):
    BROADCAST = "broadcast"
    PROJECT = "project"

    @staticmethod
    def project(project_id: str) -> str:
        return f"{SSEChannel.PROJECT}:{project_id}"


class SSEEventType(StrEnum):
    NOTIFICATION = "notification"
    ACTIVITY = "activity"
    SCAN = "scan"
    # One frida send()/log/error message during a live Android run.
    # Payload shape: {"run_id": "<uuid>", "msg": {<frida message>}}.
    # Scoped to the project channel so cross-project viewers can't see
    # another tenant's runs.
    ANDROID_RUN_MESSAGE = "android_run_message"
