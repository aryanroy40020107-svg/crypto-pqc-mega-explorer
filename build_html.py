#!/usr/bin/env python3
import difflib
import html
import json
import os
import pathlib
import re
import sys
from collections import defaultdict

VERSION_META = [
    # --- 1. OPENSSL (5 Milestones: 1.0.1 -> 1.0.2 -> 1.1.1 -> 3.0 -> Latest) ---
    {
        "tag": "openssl-1.0.1",
        "era": "OpenSSL Step 1 (2012): TLS 1.2 & Classic EVP Cipher Core",
        "notes": "Introduced TLS 1.2 and AES-NI assembly acceleration inside monolithic libcrypto/libssl.",
        "repo_label": "openssl/openssl",
        "start_files": ["crypto/evp/evp_enc.c", "ssl/s3_clnt.c", "ssl/s3_srvr.c"]
    },
    {
        "tag": "openssl-1.0.2",
        "era": "OpenSSL Step 2 (2015 LTS): ALPN, ECDSA & Hardened TLS 1.2",
        "notes": "Long-term support TLS 1.2 engine powering HTTP/2 ALPN negotiation and ECDHE-RSA/ECDSA suites.",
        "repo_label": "openssl/openssl",
        "start_files": ["crypto/evp/evp_enc.c", "ssl/s3_clnt.c", "ssl/t1_lib.c"]
    },
    {
        "tag": "openssl-1.1.1",
        "era": "OpenSSL Step 3 (2018 Breakthrough): TLS 1.3 1-RTT/0-RTT & ChaCha20-Poly1305",
        "notes": "Rewrote the TLS state machine (ssl/statem/) for TLS 1.3 1-RTT/0-RTT handshakes and X25519/Ed25519.",
        "repo_label": "openssl/openssl",
        "start_files": ["crypto/evp/evp_enc.c", "ssl/statem/statem_clnt.c", "ssl/statem/statem_srvr.c", "ssl/record/rec_layer_s3.c"]
    },
    {
        "tag": "openssl-3.0",
        "era": "OpenSSL Step 4 (2021 Breakthrough): OSSL_PROVIDER & FIPS Modular Core",
        "notes": "Decoupled algorithms into pluggable OSSL_PROVIDER modules (default, legacy, fips) and EVP_MAC/EVP_KDF.",
        "repo_label": "openssl/openssl",
        "start_files": ["crypto/evp/evp_enc.c", "crypto/provider_core.c", "ssl/statem/statem_clnt.c"]
    },
    {
        "tag": "openssl-latest",
        "era": "OpenSSL Step 5 (Modern): QUIC TLS Record Layer & Native ML-KEM / ML-DSA PQC",
        "notes": "Modern OpenSSL integrating RFC 9000 QUIC record transport and native NIST Post-Quantum ML-KEM & ML-DSA providers.",
        "repo_label": "openssl/openssl",
        "start_files": ["crypto/evp/evp_enc.c", "crypto/provider_core.c", "ssl/statem/statem_clnt.c", "ssl/quic/quic_impl.c"]
    },
    # --- 2. LIBOQS POST-QUANTUM CRYPTO (5 Milestones: 0.3.0 -> 0.5.0 -> 0.7.0 -> 0.10.0 -> Latest) ---
    {
        "tag": "liboqs-0.3.0",
        "era": "liboqs Step 1 (2020 Birth): NIST Round 2 Post-Quantum C Abstractions",
        "notes": "Early unified OQS_KEM and OQS_SIG C APIs wrapping NIST PQC Round 2 lattice & hash-based candidates.",
        "repo_label": "open-quantum-safe/liboqs",
        "start_files": ["src/kem/kem.c", "src/sig/sig.c", "src/common/sha3/sha3.c"]
    },
    {
        "tag": "liboqs-0.5.0",
        "era": "liboqs Step 2 (2021 NIST Round 3): Kyber, Dilithium, Falcon & SPHINCS+",
        "notes": "Consolidated Round 3 finalists (CRYSTALS-Kyber, CRYSTALS-Dilithium, Falcon, SPHINCS+) with clean C headers.",
        "repo_label": "open-quantum-safe/liboqs",
        "start_files": ["src/kem/kem.c", "src/sig/sig.c", "src/common/aes/aes.c", "src/common/sha3/sha3.c"]
    },
    {
        "tag": "liboqs-0.7.0",
        "era": "liboqs Step 3 (2022 Breakthrough): Constant-Time AVX2 & ARM NEON NTT",
        "notes": "Added runtime CPUID dispatch for AVX2 and ARM NEON Number-Theoretic Transform (NTT) polynomial multiplication.",
        "repo_label": "open-quantum-safe/liboqs",
        "start_files": ["src/kem/kem.c", "src/sig/sig.c", "src/common/common.c", "src/common/sha3/sha3.c"]
    },
    {
        "tag": "liboqs-0.10.0",
        "era": "liboqs Step 4 (2024 FIPS 203/204/205): Standardized ML-KEM, ML-DSA & SLH-DSA",
        "notes": "Aligned with NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA) constant-time C/assembly kernels.",
        "repo_label": "open-quantum-safe/liboqs",
        "start_files": ["src/kem/kem.c", "src/sig/sig.c", "src/kem/ml_kem/kem_ml_kem.h", "src/sig/ml_dsa/sig_ml_dsa.h"]
    },
    {
        "tag": "liboqs-latest",
        "era": "liboqs Step 5 (Modern): Production Post-Quantum KEMs, Signatures & SHAKE",
        "notes": "Modern constant-time ML-KEM, ML-DSA, Falcon, and SLH-DSA kernels with zero-branching side-channel guards.",
        "repo_label": "open-quantum-safe/liboqs",
        "start_files": ["src/kem/kem.c", "src/sig/sig.c", "src/common/common.c", "src/common/sha3/sha3.c"]
    },
    # --- 3. LIBSODIUM (5 Milestones: 1.0.0 -> 1.0.8 -> 1.0.12 -> 1.0.18 -> Latest) ---
    {
        "tag": "libsodium-1.0.0",
        "era": "libsodium Step 1 (2014 Birth): NaCl Constant-Time Curve25519 & Salsa20",
        "notes": "Portable misuse-resistant C library eliminating timing leaks via constant-time Curve25519 and crypto_box.",
        "repo_label": "jedisct1/libsodium",
        "start_files": ["src/libsodium/crypto_box/crypto_box.c", "src/libsodium/crypto_secretbox/crypto_secretbox.c", "src/libsodium/sodium/core.c"]
    },
    {
        "tag": "libsodium-1.0.8",
        "era": "libsodium Step 2 (2016): ChaCha20-Poly1305 IETF AEAD & BLAKE2b",
        "notes": "Added RFC 7539 ChaCha20-Poly1305 AEAD, BLAKE2b SIMD hashing, and secure memory allocation helpers.",
        "repo_label": "jedisct1/libsodium",
        "start_files": ["src/libsodium/crypto_aead/chacha20poly1305/sodium/aead_chacha20poly1305.c", "src/libsodium/sodium/core.c"]
    },
    {
        "tag": "libsodium-1.0.12",
        "era": "libsodium Step 3 (2017 Breakthrough): Argon2id KDF & XChaCha20-Poly1305",
        "notes": "Introduced memory-hard Argon2 password hashing and 192-bit extended-nonce XChaCha20-Poly1305 AEAD.",
        "repo_label": "jedisct1/libsodium",
        "start_files": ["src/libsodium/crypto_pwhash/crypto_pwhash.c", "src/libsodium/crypto_aead/xchacha20poly1305/sodium/aead_xchacha20poly1305.c"]
    },
    {
        "tag": "libsodium-1.0.18",
        "era": "libsodium Step 4 (2019): Ristretto255 Prime-Order Group & AVX-512 SIMD",
        "notes": "Added Ristretto255 cofactor-free elliptic curve group arithmetic and AVX2/AVX-512 ChaCha20/BLAKE2b kernels.",
        "repo_label": "jedisct1/libsodium",
        "start_files": ["src/libsodium/crypto_core/ed25519/ref10/ed25519_ref10.c", "src/libsodium/sodium/runtime.c"]
    },
    {
        "tag": "libsodium-latest",
        "era": "libsodium Step 5 (Modern): AEGIS-128L/256 Hardware AES & Constant-Time Guards",
        "notes": "Modern high-speed AEGIS authenticated encryption, sodium_mlock secure memory guards, and SIMD runtime dispatch.",
        "repo_label": "jedisct1/libsodium",
        "start_files": ["src/libsodium/sodium/core.c", "src/libsodium/sodium/runtime.c", "src/libsodium/crypto_pwhash/crypto_pwhash.c"]
    },
    # --- 4. PYCA/CRYPTOGRAPHY (5 Milestones: 1.0 -> 2.5 -> 35.0 -> 41.0 -> Latest) ---
    {
        "tag": "pyca-1.0",
        "era": "pyca/cryptography Step 1 (2015 Birth): CFFI Bindings to OpenSSL",
        "notes": "Replaced legacy PyOpenSSL wrappers with clean Python hazmat primitives bound via CFFI to OpenSSL.",
        "repo_label": "pyca/cryptography",
        "start_files": ["src/cryptography/hazmat/backends/openssl/backend.py", "src/cryptography/x509/base.py"]
    },
    {
        "tag": "pyca-2.5",
        "era": "pyca/cryptography Step 2 (2019): Ed25519/X448, ChaCha20Poly1305 & X.509",
        "notes": "Expanded modern elliptic curve key exchange, AEAD ciphers, and pure-Python X.509 certificate builders.",
        "repo_label": "pyca/cryptography",
        "start_files": ["src/cryptography/hazmat/backends/openssl/backend.py", "src/cryptography/x509/base.py", "src/cryptography/fernet.py"]
    },
    {
        "tag": "pyca-35.0",
        "era": "pyca/cryptography Step 3 (2021 Breakthrough): Memory-Safe Rust ASN.1 & X.509",
        "notes": "Rewrote memory-unsafe C ASN.1/DER and X.509 certificate parsers in zero-copy Rust via PyO3 + rust-asn1.",
        "repo_label": "pyca/cryptography",
        "start_files": ["src/rust/src/lib.rs", "src/rust/src/x509/certificate.rs", "src/rust/src/asn1.rs"]
    },
    {
        "tag": "pyca-41.0",
        "era": "pyca/cryptography Step 4 (2023): Rust PKCS#7, PKCS#12 & X.509 Path Verify",
        "notes": "Migrated PKCS#7/PKCS#12 serialization and RFC 5280 X.509 path validation into memory-safe Rust.",
        "repo_label": "pyca/cryptography",
        "start_files": ["src/rust/src/lib.rs", "src/rust/src/x509/certificate.rs", "src/rust/src/x509/verify.rs"]
    },
    {
        "tag": "pyca-latest",
        "era": "pyca/cryptography Step 5 (Modern): Unified Rust PyO3 + OpenSSL 3.x Engine",
        "notes": "Modern Rust-backed X.509/ASN.1 engine paired with OpenSSL 3.x / BoringSSL EVP cryptographic primitives.",
        "repo_label": "pyca/cryptography",
        "start_files": ["src/rust/src/lib.rs", "src/rust/src/x509/certificate.rs", "src/rust/src/x509/verify.rs", "src/cryptography/x509/base.py"]
    },
    # --- 5. BORINGSSL (3 Milestones: fips-2017 -> fips-2021 -> Latest Hybrid PQ TLS) ---
    {
        "tag": "boringssl-2017",
        "era": "BoringSSL Step 1 (2017): Hardened Minimalist Fork & Constant-Time C/ASM",
        "notes": "Google's stripped-down OpenSSL fork eliminating legacy TLS bloat and adding constant-time assembly primitives.",
        "repo_label": "google/boringssl",
        "start_files": ["ssl/handshake_client.cc", "ssl/handshake_server.cc", "crypto/evp/evp.c"]
    },
    {
        "tag": "boringssl-2021",
        "era": "BoringSSL Step 2 (2021): TLS 1.3 0-RTT, ECH & QUIC TLS Record API",
        "notes": "Pioneered TLS 1.3 Encrypted Client Hello (ECH) and the SSL_QUIC_METHOD interface adopted across QUIC stacks.",
        "repo_label": "google/boringssl",
        "start_files": ["ssl/handshake_client.cc", "ssl/tls13_client.cc", "ssl/ssl_quic.cc"]
    },
    {
        "tag": "boringssl-latest",
        "era": "BoringSSL Step 3 (Modern Breakthrough): Hybrid Post-Quantum X25519MLKEM768",
        "notes": "Production hybrid classical + post-quantum TLS 1.3 key exchange (X25519MLKEM768) protecting Chrome & Cloudflare.",
        "repo_label": "google/boringssl",
        "start_files": ["ssl/tls13_client.cc", "ssl/tls13_server.cc", "crypto/mlkem/mlkem.cc", "crypto/curve25519/curve25519.c"]
    },
    # --- 6. RING RUST CRYPTO (3 Milestones: 0.13.0 -> 0.16.0 -> Latest) ---
    {
        "tag": "ring-0.13",
        "era": "ring Step 1 (2018 Birth): Constant-Time BoringSSL ASM + Safe Rust API",
        "notes": "Wrapped BoringSSL's constant-time assembly routines in type-safe, zero-allocation Rust AEAD/ECDSA types.",
        "repo_label": "briansmith/ring",
        "start_files": ["src/aead.rs", "src/ec/curve25519/ops.rs", "src/agreement.rs"]
    },
    {
        "tag": "ring-0.16",
        "era": "ring Step 2 (2020 Breakthrough): LessSafeKey & Zero-Allocation Seal/Open",
        "notes": "Introduced nonce-misuse-resistant BoundKey / LessSafeKey APIs powering Rustls and Cloudflare Pingora.",
        "repo_label": "briansmith/ring",
        "start_files": ["src/aead.rs", "src/aead/aes_gcm.rs", "src/aead/chacha20_poly1305.rs"]
    },
    {
        "tag": "ring-latest",
        "era": "ring Step 3 (Modern): Multi-Arch Constant-Time Assembly & Safe Rust Crypto",
        "notes": "Modern constant-time AES-GCM, ChaCha20-Poly1305, Ed25519, and SHA-2/HMAC across x86_64, ARM64 & RISC-V.",
        "repo_label": "briansmith/ring",
        "start_files": ["src/aead.rs", "src/aead/aes_gcm.rs", "src/ec/curve25519/ed25519/signing.rs"]
    },
]

MACHINE_HOTSPOTS = [
    ("openssl-latest", "ssl/statem/statem_clnt.c", "TLS 1.3 & Hybrid Post-Quantum Client State Machine"),
    ("openssl-latest", "crypto/provider_core.c", "OSSL_PROVIDER dynamic algorithm & FIPS module loader"),
    ("liboqs-latest", "src/kem/kem.c", "Post-Quantum Key Encapsulation Mechanism (ML-KEM / Kyber) C dispatch"),
    ("liboqs-latest", "src/sig/sig.c", "Post-Quantum Digital Signature (ML-DSA / Dilithium / Falcon / SLH-DSA) dispatch"),
    ("boringssl-latest", "crypto/mlkem/mlkem.cc", "Google BoringSSL constant-time ML-KEM-768 C++ lattice kernel"),
    ("libsodium-latest", "src/libsodium/sodium/runtime.c", "Runtime CPUID detection for AVX2, AVX-512, AES-NI & ARM NEON"),
    ("pyca-latest", "src/rust/src/x509/certificate.rs", "Memory-safe zero-copy Rust ASN.1 / X.509 certificate parser"),
    ("ring-latest", "src/aead/aes_gcm.rs", "Constant-time Rust + hardware AES-NI / ARMv8 Crypto AEAD kernel"),
]

VERSIONS = [v["tag"] for v in VERSION_META]
VALID_EXTS = (".c", ".cc", ".h", ".rs", ".py")
SKIP_DIRS = {".git", "test", "tests", "doc", "docs", "fuzz", "util", "demos"}

IGNORE_WORDS = {
    "if", "else", "elif", "for", "while", "do", "switch", "case", "default", "break",
    "continue", "return", "goto", "sizeof", "typedef", "struct", "union", "enum",
    "static", "extern", "const", "volatile", "inline", "void", "char", "short",
    "int", "long", "float", "double", "signed", "unsigned", "NULL", "true", "false",
    "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int32_t", "int64_t", "size_t",
    "fn", "pub", "use", "mod", "impl", "trait", "let", "mut", "self", "Self",
    "def", "class", "import", "from", "as", "pass", "None", "True", "False", "cls"
}

CORE_PRIMITIVES = {
    "EVP_CIPHER_CTX", "EVP_MD_CTX", "OSSL_PROVIDER", "SSL_CTX", "SSL",
    "OQS_KEM", "OQS_SIG", "OQS_KEM_keypair", "OQS_KEM_encaps", "OQS_KEM_decaps",
    "MLKEM768_generate_key", "MLKEM768_encap", "MLKEM768_decap",
    "crypto_box", "crypto_secretbox", "crypto_pwhash", "sodium_init",
    "Certificate", "X509", "Fernet", "LessSafeKey", "UnboundKey"
}

MACRO_DEF_RE = re.compile(r"^\s*#\s*define\s+([a-zA-Z_]\w*)(.*)")
C_FUNC_RE = re.compile(r"^[a-zA-Z_][\w\s\*]*?\b([a-zA-Z_]\w*)\s*\([^;]*?\)\s*\{?\s*$")
RUST_FN_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|struct|enum|trait)\s+([a-zA-Z_]\w*)")
PY_DEF_RE = re.compile(r"^\s*(?:async\s+)?(?:def|class)\s+([a-zA-Z_]\w*)")
INCLUDE_RE = re.compile(r'^(\s*#\s*include\s*)(&quot;|&lt;)([^&]+)(&quot;|&gt;)')
ARCH_IFDEF_RE = re.compile(r"^\s*#\s*(?:if|ifdef|elif)\b.*(?:__AVX2__|__AVX512F__|__AES__|__ARM_NEON|OQS_ENABLE_|OPENSSL_NO_|OPENSSL_X86_64)")
def scan_dir(base_dir: pathlib.Path):
    files = {}
    if not base_dir.exists():
        return files
    for root, dirs, filenames in os.walk(base_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fname in filenames:
            if fname.endswith(VALID_EXTS) and not fname.startswith("test_"):
                full_path = pathlib.Path(root) / fname
                rel_path = full_path.relative_to(base_dir).as_posix()
                files[rel_path] = full_path.read_text(encoding="utf-8", errors="replace")
    return files


def index_version(files: dict):
    defs = defaultdict(list)
    tooltips = {}
    for path, text in files.items():
        for idx, line in enumerate(text.splitlines(), 1):
            for rx in (MACRO_DEF_RE, C_FUNC_RE, RUST_FN_RE, PY_DEF_RE):
                m = rx.match(line)
                if m and m.group(1) not in IGNORE_WORDS:
                    sym = m.group(1)
                    defs[sym].append([path, idx])
                    tooltips.setdefault(sym, line.strip()[:120])
                    break

    known = set(defs.keys())
    def_locs = {tuple(loc) for locs in defs.values() for loc in locs}
    refs = defaultdict(list)

    for path, text in files.items():
        for idx, line in enumerate(text.splitlines(), 1):
            code_part = line.split("//")[0].split("#")[0]
            for m in re.finditer(r"\b([a-zA-Z_]\w*)\b", code_part):
                w = m.group(1)
                if w in known and len(refs[w]) < 250 and (path, idx) not in def_locs:
                    refs[w].append([path, idx])

    xref = {sym: {"defs": defs[sym][:35], "refs": refs[sym]} for sym in known}
    return xref, tooltips


def resolve_include(inc_path: str, cur_path: str, all_paths: set):
    if inc_path in all_paths:
        return inc_path
    cur_dir = pathlib.PurePosixPath(cur_path).parent
    candidates = [
        str(cur_dir / inc_path),
        f"include/{inc_path}",
        f"src/{inc_path}",
        f"src/libsodium/include/{inc_path}",
    ]
    for cand in candidates:
        norm = os.path.normpath(cand).replace("\\", "/")
        if norm in all_paths:
            return norm
    return None


def compute_added_lines(prev_text: str | None, cur_text: str) -> set:
    if not prev_text:
        return set()
    added = set()
    matcher = difflib.SequenceMatcher(None, prev_text.splitlines(), cur_text.splitlines(), autojunk=False)
    for tag, _, _, j1, j2 in matcher.get_opcodes():
        if tag in ("insert", "replace"):
            added.update(range(j1 + 1, j2 + 1))
    return added


HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{tag} — {path}</title>
<style>
  body {{ margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0d1117; color: #c9d1d9; display: flex; flex-direction: column; height: 100vh; }}
  header {{ background: #161b22; padding: 10px 16px; border-bottom: 1px solid #30363d; display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }}
  select, button, input {{ background: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 6px; padding: 4px 10px; cursor: pointer; }}
  .pills {{ display: flex; flex-wrap: wrap; gap: 6px; padding: 6px 16px; background: #161b22; border-bottom: 1px solid #30363d; }}
  .pill {{ background: #1f6feb22; color: #58a6ff; padding: 2px 8px; border-radius: 12px; font-size: 12px; text-decoration: none; }}
  .workspace {{ display: flex; flex: 1; overflow: hidden; }}
  .code-pane {{ flex: 1; overflow: auto; padding: 12px 0; }}
  .line {{ display: flex; padding: 0 16px; line-height: 1.45; font-size: 13px; white-space: pre; }}
  .line:target {{ background: #bb800933; }}
  .line.added {{ border-left: 3px solid #3fb950; background: #2ea04315; }}
  .line.arch-hw {{ border-left: 3px solid #d29922; background: #d2992218; }}
  .lno {{ width: 52px; color: #6e7681; text-decoration: none; user-select: none; flex-shrink: 0; }}
  .sym {{ color: #79c0ff; cursor: pointer; }}
  .sym:hover {{ text-decoration: underline; }}
  .ipc {{ color: #ff7b72; font-weight: bold; cursor: pointer; }}
  .inc {{ color: #a5d6ff; text-decoration: underline; }}
  #xref-modal {{ display: none; position: fixed; bottom: 16px; right: 24px; width: 460px; max-height: 55vh; overflow: auto; background: #161b22; border: 1px solid #58a6ff; border-radius: 8px; padding: 12px; z-index: 50; box-shadow: 0 8px 24px #000000aa; }}
  #notes-drawer {{ width: 360px; background: #161b22; border-left: 1px solid #30363d; padding: 12px; display: none; flex-direction: column; gap: 8px; overflow-y: auto; }}
  textarea {{ flex: 1; min-height: 140px; background: #0d1117; color: #c9d1d9; border: 1px solid #30363d; border-radius: 6px; padding: 8px; font-family: sans-serif; }}
  .drop-zone {{ border: 1px dashed #58a6ff; border-radius: 6px; padding: 10px; text-align: center; font-size: 12px; color: #8b949e; }}
</style>
</head>
<body>
<header>
  <a href="{root_rel}index.html" style="color:#58a6ff;text-decoration:none;font-weight:bold;">Classical &amp; Post-Quantum Cryptography Mega-Explorer (OpenSSL, liboqs, BoringSSL, libsodium, Rust)</a>
  <select onchange="switchVersion(this.value)">{version_options}</select>
  <span>{path}</span>
  <button onclick="toggleNotes()">Notes &amp; Multi-PDF Vault</button>
</header>
<div class="pills">{pills_html}</div>
<div class="workspace">
  <div class="code-pane">{code_html}</div>
  <aside id="notes-drawer">
    <strong>Dual-Key Encrypted Notes &amp; Multi-PDF Vault</strong>
    <small style="color:#8b949e;">Default / Master Recovery Key: <code>GATE_CS_MASTER_2026</code></small>
    <input type="password" id="note-pass" value="GATE_CS_MASTER_2026" placeholder="Password (or Master Recovery Key)">
    <select id="note-scope">
      <option value="file:{path}">File: {path}</option>
      <option value="mod:{module_dir}">Module: {module_dir}/</option>
    </select>
    <textarea id="note-text" placeholder="Write TLS 1.3, OSSL_PROVIDER, ML-KEM/Kyber, ML-DSA/Dilithium, or Rust X.509 notes here..."></textarea>
    <div class="drop-zone">
      Add / Append PDFs or Diagrams:
      <input type="file" id="note-file" accept=".pdf,image/*" multiple style="margin-top:6px;width:100%;">
    </div>
    <div style="display:flex;gap:6px;">
      <button onclick="saveVault(false)" style="border-color:#3fb950;color:#3fb950;">Save / Append PDFs</button>
      <button onclick="loadVault()">Load / Decrypt</button>
    </div>
    <div id="attachments-list"></div>
  </aside>
</div>
<div id="xref-modal"></div>
<script src="{root_rel}{tag}/xref_index.js"></script>
<script>
const ROOT_REL = "{root_rel}";
const CUR_TAG = "{tag}";
const CUR_PATH = "{path}";
const MASTER_KEY = "GATE_CS_MASTER_2026";
let currentVaultState = {{ text: "", attachments: [] }};

function switchVersion(newTag) {{
  window.location.href = ROOT_REL + newTag + "/" + CUR_PATH + ".html";
}}

function showXref(sym) {{
  const data = window.XREF_INDEX && window.XREF_INDEX[sym];
  if (!data) return;
  const box = document.getElementById("xref-modal");
  let html = `<div style="display:flex;justify-content:space-between;"><strong>${{sym}}</strong><button onclick="this.parentElement.parentElement.style.display='none'">✕</button></div>`;
  html += `<div style="color:#3fb950;margin-top:6px;">Definitions (${{data.defs.length}})</div>`;
  data.defs.forEach(([f, l]) => {{
    html += `<div><a style="color:#58a6ff" href="${{ROOT_REL}}${{CUR_TAG}}/${{f}}.html#L${{l}}">${{f}}:${{l}}</a></div>`;
  }});
  html += `<div style="color:#d29922;margin-top:6px;">References (${{data.refs.length}})</div>`;
  data.refs.forEach(([f, l]) => {{
    html += `<div><a style="color:#c9d1d9" href="${{ROOT_REL}}${{CUR_TAG}}/${{f}}.html#L${{l}}">${{f}}:${{l}}</a></div>`;
  }});
  box.innerHTML = html;
  box.style.display = "block";
}}

function toggleNotes() {{
  const d = document.getElementById("notes-drawer");
  d.style.display = d.style.display === "none" ? "flex" : "none";
}}
function openDB() {{
  return new Promise((res, rej) => {{
    const req = indexedDB.open("CryptoPqcMegaVault", 1);
    req.onupgradeneeded = () => req.result.createObjectStore("notes");
    req.onsuccess = () => res(req.result);
    req.onerror = () => rej(req.error);
  }});
}}

async function deriveKey(password, salt) {{
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {{ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }},
    baseKey,
    {{ name: "AES-GCM", length: 256 }},
    false,
    ["encrypt", "decrypt"]
  );
}}

async function encryptWithPass(password, plainBytes) {{
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);
  const cipher = await crypto.subtle.encrypt({{ name: "AES-GCM", iv }}, key, plainBytes);
  return {{ salt: Array.from(salt), iv: Array.from(iv), cipher: Array.from(new Uint8Array(cipher)) }};
}}

async function decryptWithPass(password, slot) {{
  const key = await deriveKey(password, new Uint8Array(slot.salt));
  return crypto.subtle.decrypt({{ name: "AES-GCM", iv: new Uint8Array(slot.iv) }}, key, new Uint8Array(slot.cipher));
}}

function renderAttachments() {{
  const list = document.getElementById("attachments-list");
  list.innerHTML = "";
  currentVaultState.attachments.forEach((att, idx) => {{
    const blob = new Blob([new Uint8Array(att.bytes)], {{ type: att.type || "application/pdf" }});
    const url = URL.createObjectURL(blob);
    list.innerHTML += `<div style="display:flex;justify-content:space-between;align-items:center;margin-top:6px;background:#0d1117;padding:4px 8px;border-radius:4px;border:1px solid #30363d;">` +
      `<a style="color:#58a6ff;font-size:12px;overflow:hidden;text-overflow:ellipsis;" href="${{url}}" download="${{att.name}}" target="_blank">${{att.name}}</a>` +
      `<button style="padding:1px 6px;color:#ff7b72;font-size:11px;" onclick="removeAttachment(${{idx}})">✕</button></div>`;
  }});
}}

async function removeAttachment(idx) {{
  currentVaultState.attachments.splice(idx, 1);
  renderAttachments();
  await saveVault(true);
}}

async function saveVault(skipFileInput = false) {{
  const pass = document.getElementById("note-pass").value.trim() || MASTER_KEY;
  const scope = document.getElementById("note-scope").value;
  currentVaultState.text = document.getElementById("note-text").value;

  if (!skipFileInput) {{
    const fileInput = document.getElementById("note-file");
    for (const f of fileInput.files) {{
      const buf = await f.arrayBuffer();
      currentVaultState.attachments.push({{ name: f.name, type: f.type, bytes: Array.from(new Uint8Array(buf)) }});
    }}
    fileInput.value = "";
  }}

  const plainBytes = new TextEncoder().encode(JSON.stringify(currentVaultState));
  const userSlot = await encryptWithPass(pass, plainBytes);
  const masterSlot = await encryptWithPass(MASTER_KEY, plainBytes);
  const db = await openDB();
  const tx = db.transaction("notes", "readwrite");
  tx.objectStore("notes").put({{ userSlot, masterSlot }}, scope);
  renderAttachments();
  alert("Encrypted & saved locally (recoverable via your password OR Master Key)!");
}}

async function loadVault() {{
  const pass = document.getElementById("note-pass").value.trim() || MASTER_KEY;
  const scope = document.getElementById("note-scope").value;
  const db = await openDB();
  const tx = db.transaction("notes", "readonly");
  const req = tx.objectStore("notes").get(scope);
  req.onsuccess = async () => {{
    if (!req.result) {{
      currentVaultState = {{ text: "", attachments: [] }};
      renderAttachments();
      return alert("No saved notes or PDFs for this scope yet.");
    }}
    try {{
      let plain;
      if (req.result.userSlot) {{
        try {{
          plain = await decryptWithPass(pass, req.result.userSlot);
        }} catch (_) {{
          plain = await decryptWithPass(pass, req.result.masterSlot);
        }}
      }} else {{
        plain = await decryptWithPass(pass, req.result);
      }}
      currentVaultState = JSON.parse(new TextDecoder().decode(plain));
      document.getElementById("note-text").value = currentVaultState.text || "";
      renderAttachments();
    }} catch (e) {{
      alert("Wrong password. Tip: enter Master Recovery Key GATE_CS_MASTER_2026.");
    }}
  }};
}}
</script>
</body>
</html>
"""


def main():
    repos_root = pathlib.Path(sys.argv[1])
    out_dir = pathlib.Path(sys.argv[2])
    out_dir.mkdir(parents=True, exist_ok=True)

    version_files = {}
    for v in VERSION_META:
        tag = v["tag"]
        print(f"Scanning {tag}...")
        version_files[tag] = scan_dir(repos_root / tag)

    prev_files = {}
    prev_family = None
    for v in VERSION_META:
        tag = v["tag"]
        family = tag.split("-")[0]
        files = version_files[tag]
        if not files:
            continue
        print(f"Indexing & rendering {tag}...")
        all_paths = set(files.keys())
        xref, tooltips = index_version(files)
        known = set(xref.keys())

        tag_dir = out_dir / tag
        tag_dir.mkdir(parents=True, exist_ok=True)
        (tag_dir / "xref_index.js").write_text("window.XREF_INDEX = " + json.dumps(xref) + ";", encoding="utf-8")

        for path, text in files.items():
            prev_text = prev_files.get(path) if family == prev_family else None
            added_lines = compute_added_lines(prev_text if prev_text != text else None, text)

            depth = len(pathlib.PurePosixPath(path).parts)
            root_rel = "../" * depth
            pills = []
            code_rows = []

            for idx, raw_line in enumerate(text.splitlines(), 1):
                for rx in (CPP_FUNC_RE if "CPP_FUNC_RE" in globals() else C_FUNC_RE, RUST_FN_RE, PY_DEF_RE):
                    m = rx.match(raw_line)
                    if m and m.group(1) not in IGNORE_WORDS and len(pills) < 12:
                        pills.append(f'<a class="pill" href="#L{idx}">{html.escape(m.group(1))}</a>')
                        break

                esc = html.escape(raw_line)
                inc_m = INCLUDE_RE.match(esc)
                if inc_m:
                    target = resolve_include(inc_m.group(3), path, all_paths)
                    if target:
                        rel_href = os.path.relpath(f"{tag}/{target}.html", f"{tag}/{pathlib.PurePosixPath(path).parent}").replace("\\", "/")
                        rendered_line = f'{inc_m.group(1)}{inc_m.group(2)}<a class="inc" href="{rel_href}">{inc_m.group(3)}</a>{inc_m.group(4)}'
                    else:
                        rendered_line = esc
                else:
                    def repl(m):
                        w = m.group(1)
                        if w in CORE_PRIMITIVES:
                            return f'<span class="ipc" onclick="showXref(\'{w}\')">{w}</span>'
                        if w in known:
                            tip = html.escape(tooltips.get(w, ""), quote=True)
                            return f'<span class="sym" title="{tip}" onclick="showXref(\'{w}\')">{w}</span>'
                        return w
                    rendered_line = re.sub(r"\b([a-zA-Z_]\w*)\b", repl, esc)

                if ARCH_IFDEF_RE.match(raw_line):
                    cls = "line arch-hw"
                elif idx in added_lines:
                    cls = "line added"
                else:
                    cls = "line"
                code_rows.append(f'<div class="{cls}" id="L{idx}"><a class="lno" href="#L{idx}">{idx}</a><span>{rendered_line}</span></div>')

            ver_opts = "".join(f'<option value="{ver}" {"selected" if ver == tag else ""}>{ver}</option>' for ver in VERSIONS if version_files.get(ver))
            mod_dir = str(pathlib.PurePosixPath(path).parent)
            out_file = tag_dir / f"{path}.html"
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_text(
                HTML_TEMPLATE.format(
                    tag=tag, path=path, root_rel=root_rel, version_options=ver_opts,
                    pills_html="".join(pills), code_html="\n".join(code_rows), module_dir=mod_dir
                ),
                encoding="utf-8"
            )
        prev_files = files
        prev_family = family

        quick_links = "".join(
            f'<li><a href="{sf}.html" style="color:#58a6ff;">{sf}</a></li>'
            for sf in v["start_files"] if sf in all_paths
        )
        file_list = "".join(f'<li><a href="{p}.html" style="color:#c9d1d9;">{p}</a></li>' for p in sorted(files))
        (out_dir / tag / "index.html").write_text(
            f'<body style="background:#0d1117;color:#c9d1d9;font-family:monospace;padding:20px;">'
            f'<p><a href="../index.html" style="color:#58a6ff;">&larr; All 26 Classical &amp; Post-Quantum Crypto Milestones</a></p>'
            f'<h2>{tag} — {v["era"]}</h2>'
            f'<p style="color:#8b949e;">{v["notes"]}</p>'
            f'<h3 style="color:#3fb950;">Start Here</h3><ul>{quick_links}</ul>'
            f'<h3>All Indexed Files ({len(files)})</h3><ul>{file_list}</ul></body>',
            encoding="utf-8"
        )

    rows = []
    for v in VERSION_META:
        tag = v["tag"]
        count = len(version_files[tag])
        if not count:
            continue
        start_html = "<br>".join(
            f'<a href="{tag}/{sf}.html" style="color:#79c0ff;font-size:12px;">{pathlib.PurePosixPath(sf).name}</a>'
            for sf in v["start_files"] if sf in version_files[tag]
        )
        rows.append(
            f'<tr style="border-bottom:1px solid #30363d;">'
            f'<td style="padding:12px;"><a href="{tag}/index.html" style="color:#58a6ff;font-weight:bold;">{tag}</a></td>'
            f'<td style="padding:12px;color:#3fb950;">{v["era"]}</td>'
            f'<td style="padding:12px;">{v["repo_label"]}</td>'
            f'<td style="padding:12px;">{count} files</td>'
            f'<td style="padding:12px;">{start_html}</td>'
            f'<td style="padding:12px;color:#8b949e;font-family:sans-serif;">{v["notes"]}</td>'
            f'</tr>'
        )

    hw_rows = "".join(
        f'<tr style="border-bottom:1px solid #30363d;">'
        f'<td style="padding:10px;"><a href="{htag}/{hp}.html" style="color:#ff7b72;">{htag}/{hp}</a></td>'
        f'<td style="padding:10px;color:#d29922;">{desc}</td>'
        f'</tr>'
        for htag, hp, desc in MACHINE_HOTSPOTS if hp in version_files.get(htag, {})
    )

    front_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Classical &amp; Post-Quantum Cryptography Mega-Explorer (OpenSSL, liboqs, BoringSSL, libsodium, Rust)</title>
<style>
  body {{ background: #0d1117; color: #c9d1d9; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; padding: 32px; max-width: 1260px; margin: auto; }}
  h1, h2 {{ color: #f0f6fc; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 16px; background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; }}
  th {{ text-align: left; padding: 12px; background: #21262d; color: #f0f6fc; border-bottom: 1px solid #30363d; }}
</style>
</head>
<body>
  <h1>Classical &amp; Post-Quantum Cryptography Mega-Explorer (26 Milestones)</h1>
  <p style="color:#8b949e;font-family:sans-serif;line-height:1.6;">
    Traces 6 cryptographic engines from classic TLS 1.2 &amp; constant-time Curve25519 to Rust ASN.1/X.509 and NIST Post-Quantum Cryptography (<strong>ML-KEM/Kyber</strong>, <strong>ML-DSA/Dilithium</strong>, <strong>Falcon</strong>, <strong>SLH-DSA/SPHINCS+</strong>, and hybrid <strong>X25519MLKEM768</strong>).
  </p>
  <table>
    <thead>
      <tr>
        <th>Milestone</th>
        <th>Architectural Era</th>
        <th>Repository</th>
        <th>Indexed Files</th>
        <th>Start Here</th>
        <th>Key Breakthroughs</th>
      </tr>
    </thead>
    <tbody>{"".join(rows)}</tbody>
  </table>

  <h2 style="margin-top:32px;color:#ff7b72;">Post-Quantum Lattice Kernels, TLS 1.3 State Machines &amp; Constant-Time ASM Hotspots</h2>
  <table>
    <thead>
      <tr><th>Crypto / Hardware Boundary File</th><th>Architectural Role</th></tr>
    </thead>
    <tbody>{hw_rows}</tbody>
  </table>
</body>
</html>"""
    (out_dir / "index.html").write_text(front_html, encoding="utf-8")


if __name__ == "__main__":
    main()
