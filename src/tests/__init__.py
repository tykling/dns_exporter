"""Shared helpers for the dns_exporter test suite."""

import re


def assert_success_metric(text: str, value: str) -> None:
    """Assert that text contains the labeled dnsexp_dns_query_success metric with the given value."""
    assert re.search(rf"dnsexp_dns_query_success\{{.*\}} {value}\n", text), text
