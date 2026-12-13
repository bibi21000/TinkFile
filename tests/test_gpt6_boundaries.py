"""GPT-6 adversarial boundary regression tests for TinkFile."""
import io, struct
import pytest
from cofferfile import MAX_CHUNK_SIZE
from tinkfile import TinkFile, TinkCryptor

KEY = TinkCryptor.derive("GPT-6 boundary-test key", N=2**10, allow_weak=True)[1]
class Keep(io.BytesIO):
    def close(self): pass

def test_rejects_chunk_length_one_byte_over_limit_before_payload_read():
    hostile_header = struct.pack("<8I", MAX_CHUNK_SIZE + 1, 1, 1, 0, 0, 0, 0, 0)
    with TinkFile(fileobj=Keep(hostile_header), mode="rb", tink_key=KEY) as f:
        with pytest.raises(ValueError, match="too large"):
            f.read(1)
