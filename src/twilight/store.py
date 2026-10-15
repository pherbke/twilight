"""Local checkpoint history with rollback and equivocation detection."""

from collections import defaultdict

from .model import Checkpoint


class RollbackError(ValueError):
    pass


class EquivocationError(ValueError):
    pass


class GapError(ValueError):
    pass


class CheckpointStore:
    def __init__(self, window_size: int = 24) -> None:
        if window_size < 1:
            raise ValueError("window size must be positive")
        self._window_size = window_size
        self._by_issuer: dict[str, dict[int, Checkpoint]] = defaultdict(dict)
        self._high_water: dict[str, tuple[int, str]] = {}

    def observe(self, checkpoint: Checkpoint, *, gap_authorized: bool = False) -> None:
        history = self._by_issuer[checkpoint.issuer]
        existing = history.get(checkpoint.epoch)
        if existing and existing.root != checkpoint.root:
            raise EquivocationError("same issuer and epoch observed with different roots")
        high_water = self._high_water.get(checkpoint.issuer)
        if high_water and checkpoint.epoch < high_water[0]:
            raise RollbackError("checkpoint epoch regressed")
        if high_water and checkpoint.epoch == high_water[0]:
            if checkpoint.root != high_water[1]:
                raise EquivocationError("same issuer and epoch observed with different roots")
            return
        if high_water and checkpoint.epoch > high_water[0] + 1 and not gap_authorized:
            raise GapError("checkpoint gap requires an authenticated consistency decision")
        if high_water and checkpoint.epoch == high_water[0] + 1 and checkpoint.previous_root != high_water[1]:
            raise EquivocationError("checkpoint does not extend the locally observed chain")

        history[checkpoint.epoch] = checkpoint
        self._high_water[checkpoint.issuer] = (checkpoint.epoch, checkpoint.root)
        while len(history) > self._window_size:
            del history[min(history)]

    def checkpoints(self, issuer: str) -> tuple[Checkpoint, ...]:
        history = self._by_issuer.get(issuer, {})
        return tuple(history[epoch] for epoch in sorted(history))

    def high_water(self, issuer: str) -> int | None:
        value = self._high_water.get(issuer)
        return value[0] if value else None
