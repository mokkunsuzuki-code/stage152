# MIT License © 2025 Motohiro Suzuki
# Stage152 Specification — Algorithm Agility (Sig / KEM / AEAD)

## Title
Stage152: QSP Algorithm Agility — Negotiation + Transcript (TBS) Fixed

## Purpose
Stage152 upgrades Stage151 by making cryptographic choices **explicitly negotiable**
while enforcing a stable **security boundary** via a fixed transcript (TBS).

This is the core capability needed for QSP v1.0 research-grade design:
- Signature algorithm can swap (e.g., SPHINCS+ ↔ Dilithium ↔ Ed25519)
- KEM algorithm can swap
- AEAD algorithm can swap
…without changing protocol invariants or transcript definitions.

## Scope
- AlgorithmSuite and negotiation
- Handshake transcript (TBS) specification and canonical encoding
- Key derivation normalization (HKDF input is stable regardless of chosen KEM)
- SessionState must expose aead_encrypt/aead_decrypt

## Out of Scope
- Real PQC-KEM production deployment (stub allowed)
- Real QKD hardware integration (sim/stub allowed)
- Multi-cipher suite fallback policies beyond first match

## Protocol Overview (High level)
1) ClientHello:
- client_nonce
- supported_sigs / supported_kems / supported_aeads
- client_sig_public_key
- signature over handshake_tbs

2) ServerHello:
- server_nonce
- selected_sig / selected_kem / selected_aead
- server_sig_public_key
- signature over handshake_ack_tbs

3) Session Key:
K_session = HKDF( IKM_from_KeySource , salt="QSP152-SESSION", info=transcript_bytes )
- IKM_from_KeySource is normalized to bytes and independent from KEM implementation.
- transcript_bytes = canonical transcript serialization.

## Transcript (TBS) — canonical
The following TBS domains are fixed:
- handshake_tbs(client_hello_without_signature)
- handshake_ack_tbs(client_hello_without_signature || server_hello_without_signature)
- data_tbs(header || ciphertext)
- rekey_tbs(old_epoch || new_epoch || inputs)

Stage152 fixes the canonical encoding so that algorithm swapping does not change
the security boundary.

## Success Criteria
- Changing signature algorithm does not break handshake
- Changing KEM algorithm does not break key derivation normalization
- SessionState provides aead_encrypt/aead_decrypt and data echo works

## Run
Terminal 1:
python3 run_server152.py

Terminal 2:
python3 run_client152.py

Expected:
- server prints “handshake OK” and receives app data
- client prints “handshake OK” and receives echo
