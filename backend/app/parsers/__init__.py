"""Log parsers for Syslog, Auth, and Windows Event Logs."""

from app.parsers.detector import parse_logs

__all__ = ["parse_logs"]
