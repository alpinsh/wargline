from abc import ABC, abstractmethod
from typing import ClassVar

from wargline.core.context import SystemContext
from wargline.core.models import (
    ApplyResult,
    BlastRadius,
    DiffPreview,
    Explanation,
    ExportPlan,
    Finding,
    Layer,
    RollbackResult,
    SafetyManager,
    Severity,
)


class BaseRule(ABC):
    """Self-contained hardening rule contract.

    Every rule under wargline.rules implements this 5-method interface and
    declares static metadata so the engine can discover, filter, preview,
    apply, and roll back checks without rule-specific branching.
    """

    rule_id: ClassVar[str]
    layer: ClassVar[Layer]
    severity: ClassVar[Severity]
    mitre_attack: ClassVar[list[str]]
    requires_deadman_switch: ClassVar[bool]
    blast_radius: ClassVar[BlastRadius]

    @abstractmethod
    def detect(self, ctx: SystemContext) -> Finding | None:
        """Run a pure read-only check and return a Finding if non-compliant."""

    @abstractmethod
    def explain(self, finding: Finding, lang: str = "en") -> Explanation:
        """Return localized risk, evidence, and blast-radius details."""

    @abstractmethod
    def preview(
        self,
        ctx: SystemContext,
        finding: Finding,
        *,
        safety: SafetyManager | None = None,
        watchdog_timeout: int | None = None,
        allow_no_watchdog: bool = False,
    ) -> DiffPreview:
        """Return exact unified file diffs and commands without mutating state."""

    @abstractmethod
    def apply(
        self,
        ctx: SystemContext,
        finding: Finding,
        safety: SafetyManager,
        *,
        allow_no_watchdog: bool = False,
    ) -> ApplyResult:
        """Snapshot, write drop-in config, validate, arm watchdog, and reload."""

    @abstractmethod
    def rollback(self, snapshot_id: str, safety: SafetyManager) -> RollbackResult:
        """Restore a previous snapshot cleanly and reload affected services."""

    def export_plan(self, lang: str = "en") -> ExportPlan | None:
        """Return a host-independent export plan or manual guidance, or None if unsupported."""
        del lang
        return None

    def scan_notes(self) -> list[str]:
        """Return non-finding informational notes produced by the most recent detect() call."""
        return []
