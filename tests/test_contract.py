"""Behaviour shared by the cipher packages: see ``cofferfile_tests``."""
from cofferfile_tests import CipherContract, CipherSpec, CompatContract

SPEC = CipherSpec("tink", payload_size=lambda n: n + 78)


class TestContract(CipherContract):
    spec = SPEC


class TestCompat(CompatContract):
    spec = SPEC
