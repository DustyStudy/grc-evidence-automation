"""internet_ranges judges source ranges by coverage, not by exact string."""

from __future__ import annotations

import pytest

from grcevidence.collectors.cidr import internet_ranges


@pytest.mark.parametrize(
    "ranges,covered",
    [
        (["0.0.0.0/1", "128.0.0.0/1"], ["0.0.0.0/0"]),
        (["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1", "10.0.0.0/8"], ["0.0.0.0/0"]),
        (["::/1", "8000::/1"], ["::/0"]),
        (["0::/0"], ["::/0"]),
        (["0:0:0:0:0:0:0:0/0"], ["::/0"]),
        (["1.2.3.4/0"], ["0.0.0.0/0"]),
        (["0.0.0.0/1", "128.0.0.0/1", "0::/0"], ["0.0.0.0/0", "::/0"]),
        (["0.0.0.0/1"], []),
        (["0.0.0.0/1", "8000::/1"], []),
        ([], []),
    ],
)
def test_only_ranges_covering_a_whole_family_are_internet_open(ranges, covered):
    assert internet_ranges(ranges) == covered


def test_malformed_range_raises():
    with pytest.raises(ValueError):
        internet_ranges(["not-a-cidr"])
