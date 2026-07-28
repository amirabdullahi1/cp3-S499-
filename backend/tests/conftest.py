"""Shared pytest safeguards for rubric-backed test suites."""

from __future__ import annotations

import pytest


def pytest_addoption(parser: pytest.Parser) -> None:
    """Add a collection-size gate for CI suites with minimum-case requirements."""
    parser.getgroup("suite safeguards").addoption(
        "--minimum-test-count",
        action="store",
        dest="minimum_test_count",
        default=0,
        type=int,
        metavar="COUNT",
        help="Fail collection when fewer than COUNT selected tests are found.",
    )


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Enforce the minimum after marker expressions deselect tests."""
    minimum = config.getoption("minimum_test_count")
    if len(items) < minimum:
        raise pytest.UsageError(
            f"selected {len(items)} tests, but at least {minimum} are required"
        )
