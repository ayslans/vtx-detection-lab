import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from vtx_detection_lab.correlator import correlate_ti_and_triage


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _generate_ed25519_keypair(work_dir: Path) -> tuple[Path, Path]:
    priv = work_dir / "priv.pem"
    pub = work_dir / "pub.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "Ed25519", "-out", str(priv)],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
        text=True,
    )
    return priv, pub


def _build_signed_ledger(
    work_dir: Path,
    priv_key: Path,
    signer: str = "pytest-ed25519",
) -> tuple[Path, Path]:
    """Cria um evidence_ledger.jsonl válido com cadeia encadeada e assina seu head_hash."""
    ledger_path = work_dir / "evidence_ledger.jsonl"
    sig_path = work_dir / "evidence_ledger.head.sig.json"

    prev_hash = "0" * 64
    entries = [
        {
            "seq": 1,
            "asset_id": "pay-lnx-gw-01",
            "indicator": "198.51.100.22",
            "verdict": "suspicious",
        },
        {
            "seq": 2,
            "asset_id": "pay-lnx-gw-01",
            "indicator": "203.0.113.45",
            "verdict": "malicious",
        },
    ]

    lines: list[str] = []
    head_hash = prev_hash
    for item in entries:
        canonical = json.dumps(item, sort_keys=True, separators=(",", ":"))
        entry_hash = _sha256_text(canonical)
        chain_hash = _sha256_text(f"{prev_hash}:{entry_hash}")
        row = {
            **item,
            "prev_chain_hash": prev_hash,
            "entry_hash": entry_hash,
            "chain_hash": chain_hash,
        }
        lines.append(json.dumps(row, sort_keys=True))
        prev_hash = chain_hash
        head_hash = chain_hash

    ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    sign_script = Path("scripts/sign_ledger_head.sh")
    if sign_script.exists() and os.access(sign_script, os.X_OK):
        subprocess.run(
            [str(sign_script), str(ledger_path), str(sig_path), str(priv_key), signer],
            check=True,
            capture_output=True,
            text=True,
        )
    else:
        import base64

        sig_bin = work_dir / "head.sig"
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(priv_key),
                "-rawin",
                "-out",
                str(sig_bin),
            ],
            input=f"{head_hash}\n".encode("utf-8"),
            check=True,
        )
        sig_payload = {
            "ledger_path": str(ledger_path),
            "head_hash": head_hash,
            "entry_count": len(entries),
            "signer": signer,
            "algorithm": "Ed25519",
            "signature_b64": base64.b64encode(sig_bin.read_bytes()).decode("ascii"),
        }
        sig_path.write_text(json.dumps(sig_payload, indent=2) + "\n", encoding="utf-8")

    return ledger_path, sig_path


def _write_minimal_inputs(work_dir: Path) -> tuple[Path, Path]:
    ti_file = work_dir / "ti.json"
    triage_file = work_dir / "triage.json"

    ti_file.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "indicator": "203.0.113.45",
                        "indicator_type": "ipv4",
                        "verdict": "malicious",
                        "confidence": 0.9,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    triage_file.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "asset_id": "pay-lnx-gw-01",
                        "cve_id": "CVE-2025-0001",
                        "severity": "high",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return ti_file, triage_file


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl indisponível no ambiente")
def test_correlate_accepts_valid_ed25519_ledger_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv_key, pub_key = _generate_ed25519_keypair(tmp_path)
    ledger_path, _ = _build_signed_ledger(tmp_path, priv_key)
    ti_file, triage_file = _write_minimal_inputs(tmp_path)

    monkeypatch.setenv("VTX_REQUIRE_LEDGER_SIGNATURE", "1")
    monkeypatch.setenv("VTX_LEDGER_PUBLIC_KEY_PATH", str(pub_key))

    report = correlate_ti_and_triage(
        ti_paths=[ti_file],
        triage_paths=[triage_file],
        evidence_paths=[ledger_path],
        verify_evidence_chain=True,
    )
    assert report is not None


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl indisponível no ambiente")
def test_correlate_rejects_tampered_ed25519_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv_key, pub_key = _generate_ed25519_keypair(tmp_path)
    ledger_path, sig_path = _build_signed_ledger(tmp_path, priv_key)
    ti_file, triage_file = _write_minimal_inputs(tmp_path)

    sig_data = json.loads(sig_path.read_text(encoding="utf-8"))
    b64 = sig_data["signature_b64"]
    flipped = "A" if b64[-2] != "A" else "B"
    sig_data["signature_b64"] = b64[:-2] + flipped + b64[-1]
    sig_path.write_text(json.dumps(sig_data, indent=2) + "\n", encoding="utf-8")

    monkeypatch.setenv("VTX_REQUIRE_LEDGER_SIGNATURE", "1")
    monkeypatch.setenv("VTX_LEDGER_PUBLIC_KEY_PATH", str(pub_key))

    with pytest.raises(Exception):
        correlate_ti_and_triage(
            ti_paths=[ti_file],
            triage_paths=[triage_file],
            evidence_paths=[ledger_path],
            verify_evidence_chain=True,
        )
