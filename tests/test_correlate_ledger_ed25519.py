import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from vtx_detection_lab.correlator import (
    GENESIS_PREV_HASH,
    compute_evidence_entry_hash,
    correlate_ti_and_triage,
)

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("openssl") is None,
    reason="scripts de assinatura exigem bash e openssl",
)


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
    """Cria um evidence_ledger.jsonl válido e assina o head_hash com sign_ledger_head.sh."""
    ledger_path = work_dir / "evidence_ledger.jsonl"
    sig_path = work_dir / "evidence_ledger.head.sig.json"

    prev_hash = GENESIS_PREV_HASH
    lines: list[str] = []
    for seq, (indicator, verdict) in enumerate(
        [("198.51.100.22", "suspicious"), ("203.0.113.45", "malicious")], start=1
    ):
        body = {
            "seq": seq,
            "asset_id": "pay-lnx-gw-01",
            "indicator": indicator,
            "verdict": verdict,
            "prev_hash": prev_hash,
        }
        prev_hash = compute_evidence_entry_hash(body)
        lines.append(json.dumps({**body, "entry_hash": prev_hash}))

    ledger_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    subprocess.run(
        ["scripts/sign_ledger_head.sh", str(ledger_path), str(sig_path), str(priv_key), signer],
        check=True,
        capture_output=True,
        text=True,
    )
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


def test_correlate_rejects_tampered_ed25519_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv_key, pub_key = _generate_ed25519_keypair(tmp_path)
    ledger_path, sig_path = _build_signed_ledger(tmp_path, priv_key)
    ti_file, triage_file = _write_minimal_inputs(tmp_path)

    sig_data = json.loads(sig_path.read_text(encoding="utf-8"))
    b64 = sig_data["signature_b64"]
    sig_data["signature_b64"] = ("A" if b64[0] != "A" else "B") + b64[1:]
    sig_path.write_text(json.dumps(sig_data, indent=2) + "\n", encoding="utf-8")

    monkeypatch.setenv("VTX_REQUIRE_LEDGER_SIGNATURE", "1")
    monkeypatch.setenv("VTX_LEDGER_PUBLIC_KEY_PATH", str(pub_key))

    with pytest.raises(RuntimeError, match="assinatura Ed25519 inválida"):
        correlate_ti_and_triage(
            ti_paths=[ti_file],
            triage_paths=[triage_file],
            evidence_paths=[ledger_path],
            verify_evidence_chain=True,
        )
