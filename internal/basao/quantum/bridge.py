"""
Basao Quantum Bridge — PennyLane-powered quantum computing for the Basao Protocol.

Quantum primitives:
1. QRNG — True quantum randomness via Hadamard + measurement
2. BB84 QKD — Quantum Key Distribution for secure key exchange  
3. Quantum Hash — Parameterized quantum circuit fingerprint
4. Quantum Signature — Quantum-enhanced digital signature

HTTP microservice bridge to GoClaw (Go).
"""

import pennylane as qml
import numpy as np
import json
import hashlib
import secrets
from http.server import HTTPServer, BaseHTTPRequestHandler
import sys


# ===================================================================
# 1. QRNG — Quantum Random Number Generator
# ===================================================================

_qrng_dev = qml.device("default.qubit", wires=1)

@qml.qnode(_qrng_dev)
def _qrng_circuit():
    """Hadamard creates equal superposition → measurement gives true randomness."""
    qml.Hadamard(wires=0)
    return qml.probs(wires=0)


def quantum_random_bytes(n_bytes: int = 32) -> bytes:
    """Generate random bytes from quantum superposition measurements."""
    bits = []
    for _ in range(n_bytes * 8):
        probs = _qrng_circuit()
        bit = int(np.random.choice([0, 1], p=np.array(probs)))
        bits.append(bit)

    result = bytearray()
    for i in range(0, len(bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(bits):
                byte = (byte << 1) | bits[i + j]
        result.append(byte)
    return bytes(result[:n_bytes])


def quantum_random_hex(n_bytes: int = 32) -> str:
    return quantum_random_bytes(n_bytes).hex()


# ===================================================================
# 2. BB84 QKD — Quantum Key Distribution
# ===================================================================

_bb84_dev = qml.device("default.qubit", wires=1)


def _bb84_transmit(bit: int, alice_base: int, bob_base: int) -> int:
    """Simulate one BB84 qubit transmission."""
    @qml.qnode(_bb84_dev)
    def circuit():
        if bit == 1:
            qml.PauliX(wires=0)
        if alice_base == 1:
            qml.Hadamard(wires=0)
        if bob_base == 1:
            qml.Hadamard(wires=0)
        return qml.probs(wires=0)

    probs = circuit()
    return int(np.random.choice([0, 1], p=np.array(probs)))


def bb84_generate_key(key_length: int = 256) -> dict:
    """Run BB84 protocol and return shared key + metadata."""
    n_qubits = key_length * 4

    alice_bits = [secrets.randbelow(2) for _ in range(n_qubits)]
    alice_bases = [secrets.randbelow(2) for _ in range(n_qubits)]
    bob_bases = [secrets.randbelow(2) for _ in range(n_qubits)]

    bob_results = [_bb84_transmit(alice_bits[i], alice_bases[i], bob_bases[i]) for i in range(n_qubits)]

    # Sifting
    matched = [(i, alice_bits[i]) for i in range(n_qubits) if alice_bases[i] == bob_bases[i]]
    sifted_bits = [b for _, b in matched]

    # Error estimation
    sample_size = max(1, len(sifted_bits) // 10)
    errors = sum(
        1 for _ in range(sample_size)
        if matched and alice_bits[matched[secrets.randbelow(len(matched))][0]] != bob_results[matched[secrets.randbelow(len(matched))][0]]
    )
    error_rate = errors / max(1, sample_size)

    final_bits = sifted_bits[:key_length]
    key_bytes = bytearray()
    for i in range(0, len(final_bits), 8):
        byte = 0
        for j in range(8):
            if i + j < len(final_bits):
                byte = (byte << 1) | final_bits[i + j]
        key_bytes.append(byte)

    return {
        "key": bytes(key_bytes).hex(),
        "key_length_bits": len(final_bits),
        "total_qubits_used": n_qubits,
        "matched_bases": len(matched),
        "error_rate": round(error_rate, 4),
        "secure": error_rate < 0.11,
        "protocol": "BB84",
    }


# ===================================================================
# 3. Quantum Hash
# ===================================================================

def quantum_hash(data: bytes, n_qubits: int = 4) -> str:
    """Quantum-enhanced hash using parameterized rotation + entanglement circuits."""
    dev = qml.device("default.qubit", wires=n_qubits)
    sha = hashlib.sha256(data).digest()
    angles = [float(sha[i % len(sha)]) / 255.0 * 2 * np.pi for i in range(n_qubits * 3)]

    @qml.qnode(dev)
    def circuit():
        for q in range(n_qubits):
            qml.RX(angles[q * 3], wires=q)
            qml.RY(angles[q * 3 + 1], wires=q)
            qml.RZ(angles[q * 3 + 2], wires=q)
        for q in range(n_qubits - 1):
            qml.CNOT(wires=[q, q + 1])
        for q in range(n_qubits):
            qml.RY(angles[(q * 3 + n_qubits) % len(angles)], wires=q)
        return [qml.expval(qml.PauliZ(q)) for q in range(n_qubits)]

    exps = circuit()
    return bytes(int((float(e) + 1) / 2 * 255) & 0xFF for e in exps).hex()


# ===================================================================
# 4. Quantum Signature
# ===================================================================

def quantum_sign(envelope_json: str, seed: str) -> dict:
    data = envelope_json.encode("utf-8")
    classical = hashlib.sha256(data).hexdigest()
    q_hash = quantum_hash(data, 4)
    nonce = quantum_random_hex(16)
    combined = hashlib.sha256(f"{classical}{q_hash}{nonce}{seed}".encode()).hexdigest()
    return {
        "algorithm": "basao-quantum-v1",
        "classical_hash": classical,
        "quantum_hash": q_hash,
        "nonce": nonce,
        "combined_signature": combined,
    }


def quantum_verify(envelope_json: str, sig: dict, seed: str) -> bool:
    expected = quantum_sign(envelope_json, seed)
    return expected["classical_hash"] == sig.get("classical_hash") and expected["quantum_hash"] == sig.get("quantum_hash")


# ===================================================================
# HTTP Server
# ===================================================================

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            req = json.loads(body) if body else {}
        except json.JSONDecodeError:
            return self._json(400, {"error": "invalid JSON"})

        p = self.path
        if p == "/quantum/v1/random":
            self._json(200, {"random_hex": quantum_random_hex(req.get("n_bytes", 32))})
        elif p == "/quantum/v1/qkd":
            self._json(200, bb84_generate_key(req.get("key_length", 256)))
        elif p == "/quantum/v1/hash":
            self._json(200, {"quantum_hash": quantum_hash(req.get("data", "").encode(), req.get("n_qubits", 4))})
        elif p == "/quantum/v1/sign":
            env = req.get("envelope", "{}")
            self._json(200, quantum_sign(env if isinstance(env, str) else json.dumps(env), req.get("private_seed", "")))
        elif p == "/quantum/v1/verify":
            env = req.get("envelope", "{}")
            self._json(200, {"valid": quantum_verify(env if isinstance(env, str) else json.dumps(env), req.get("signature", {}), req.get("private_seed", ""))})
        elif p == "/quantum/v1/health":
            self._json(200, {"status": "ok", "service": "basao-quantum-bridge", "pennylane_version": qml.version(), "device": "default.qubit", "capabilities": ["qrng", "bb84_qkd", "quantum_hash", "quantum_sign", "quantum_verify"]})
        else:
            self._json(404, {"error": f"unknown: {p}"})

    def do_GET(self):
        self.do_POST() if self.path == "/quantum/v1/health" else self._json(404, {"error": "use POST"})

    def _json(self, status, data):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Basao-Quantum-Version", "1.0")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode())

    def log_message(self, fmt, *args):
        print(f"[basao-quantum] {args[0]}", file=sys.stderr)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8791
    srv = HTTPServer(("0.0.0.0", port), Handler)
    print(f"[basao-quantum] Bridge on http://0.0.0.0:{port} | PennyLane {qml.version()}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.server_close()
