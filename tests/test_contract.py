"""Behaviour shared by the cipher packages: see ``cofferfile_tests``."""
import pytest
import tink
from cofferfile_tests import CipherContract, CipherSpec, CompatContract

from tinkfile import TinkCryptor

SPEC = CipherSpec("tink", payload_size=lambda n: n + 78)


class TestContract(CipherContract):
    spec = SPEC


class TestCompat(CompatContract):
    spec = SPEC


def test_an_invalid_keyset_is_still_a_tink_error():
    """``except tink.TinkError`` written for 2.x keeps working."""
    with pytest.raises(tink.TinkError) as error:
        TinkCryptor(tink_key="not json")
    assert isinstance(error.value, ValueError)
