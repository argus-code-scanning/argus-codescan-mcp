"""Output formatters for scan reports."""

from argus.formatters.junit import aggregated_report_to_junit
from argus.formatters.sarif import aggregated_report_to_sarif

__all__ = ["aggregated_report_to_junit", "aggregated_report_to_sarif"]
