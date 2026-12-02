from wargline.core.models import DiffPreview, ScanReport


def format_json(report: ScanReport) -> str:
    """Serialize a ScanReport to pretty-printed JSON."""
    return report.model_dump_json(indent=2)


def format_preview_json(preview: DiffPreview) -> str:
    """Serialize a DiffPreview to pretty-printed JSON."""
    return preview.model_dump_json(indent=2)
