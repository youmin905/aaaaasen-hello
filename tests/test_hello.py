from __future__ import annotations

import pytest

mypkg = pytest.importorskip("mypkg")


def test_hello_prints_hello_world(capfd):
    mypkg.hello()
    out, _ = capfd.readouterr()
    assert out.replace("\r\n", "\n") == "hello world\n"


def test_build_id_format():
    bid = mypkg.build_id()
    assert bid.startswith("PKB-")
    assert len(bid) == 16
