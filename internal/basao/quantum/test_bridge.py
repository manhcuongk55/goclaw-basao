"""Quick smoke test for the Basao Quantum Bridge."""
import sys
sys.path.insert(0, r"C:\Users\admin\.gemini\antigravity\scratch\goclaw\internal\basao\quantum")
from bridge import quantum_random_hex, quantum_hash, quantum_sign, quantum_verify, bb84_generate_key

# Test 1: QRNG
rng = quantum_random_hex(8)
assert len(rng) == 16, "QRNG should return 8 bytes = 16 hex chars"
print(f"[PASS] QRNG: {rng}")

# Test 2: Quantum Hash
h = quantum_hash(b"Hello Basao Protocol", 4)
assert len(h) == 8, "4-qubit hash should be 4 bytes = 8 hex chars"
print(f"[PASS] Quantum Hash: {h}")

# Test 3: BB84 QKD
qkd = bb84_generate_key(32)
assert "key" in qkd and qkd["protocol"] == "BB84"
print(f"[PASS] BB84 QKD: key={qkd['key'][:16]}... secure={qkd['secure']}")

# Test 4: Sign
envelope = '{"domain":"finance.transfer","amount":5000000}'
sig = quantum_sign(envelope, "my-secret-seed")
assert sig["algorithm"] == "basao-quantum-v1"
print(f"[PASS] Quantum Sign: alg={sig['algorithm']}")

# Test 5: Verify correct
valid = quantum_verify(envelope, sig, "my-secret-seed")
assert valid is True, "Signature should verify"
print(f"[PASS] Verify (correct): {valid}")

# Test 6: Tamper detection
tampered = '{"domain":"finance.transfer","amount":9999999}'
invalid = quantum_verify(tampered, sig, "my-secret-seed")
assert invalid is False, "Tampered data should fail verification"
print(f"[PASS] Verify (tampered): {invalid}")

print("\n=== ALL 6 QUANTUM TESTS PASSED ===")
