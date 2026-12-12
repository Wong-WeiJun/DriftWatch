from __future__ import annotations

import logging

from models.drift import ScanResult

logger = logging.getLogger(__name__)


class NoOpNotifier:
    """INotifier that discards alerts — used in demo mode."""

    def notify(self, result: ScanResult) -> None:
        logger.info(
            "Demo mode: suppressing notification for scan %s (%d drift(s))",
            result.scan_id[:8],
            result.drifts_found,
        )
