"""Shared resources for API handlers and isolated test stores."""
from .storage import SnapshotStore
from .response_cache import ResponseCache
from .snapshot_backup import MAX_BACKUP_BYTES

store = SnapshotStore()
matrix_cache = ResponseCache()
MAX_UPLOAD_BYTES = 20 * 1024 * 1024
MAX_ARCHIVE_BYTES = 50 * 1024 * 1024
MAX_CONFIG_FILES = 500
