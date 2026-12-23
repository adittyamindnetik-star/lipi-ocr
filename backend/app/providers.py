"""Explicit synthetic adapters for local acceptance tests; never enabled by default."""
from __future__ import annotations

import hashlib
from typing import Any, Protocol


class DocumentVerifier(Protocol):
    def assess(self, data: bytes, document_type: str, side: str) -> dict[str, Any]: ...


class PADProvider(Protocol):
    def assess(self, body: dict[str, Any]) -> dict[str, Any]: ...


class FaceVerifier(Protocol):
    async def compare(self, probe: str, reference: str) -> dict[str, Any]: ...


class MockDocumentVerifier:
    def assess(self, data: bytes, document_type: str, side: str) -> dict[str, Any]:
        return {"status": "passed", "score": 96, "classification": {"label": document_type, "source": "synthetic mock"}, "tamper": "not_assessed_by_mock", "flags": []}


class MockPADProvider:
    def assess(self, body: dict[str, Any]) -> dict[str, Any]:
        attack = str(body.get("mock_result", "")).casefold()
        species = {"photo_attack": "printed_photo", "replay_attack": "screen_replay", "mask_attack": "mask"}.get(attack, "not_tested")
        failed = attack in {"fail", "photo_attack", "replay_attack", "mask_attack"}
        return {"status": "fail" if failed else "passed", "score": 12 if failed else 94, "decision": "synthetic_mock_fail" if failed else "synthetic_mock_pass", "attack_species": species, "nonce_bound": bool(body.get("challenge_id") and body.get("nonce")), "provider": "synthetic mock"}


class MockFaceVerifier:
    async def compare(self, probe: str, reference: str) -> dict[str, Any]:
        same = hashlib.sha256(str(probe).encode()).digest() == hashlib.sha256(str(reference).encode()).digest()
        return {"status": "synthetic_mock", "score": 96 if same else 18, "provider": "synthetic mock", "images_retained": False}


class MockIntegrationProvider:
    def __init__(self, name: str): self.name = name
    def check(self, session: dict[str, Any]) -> dict[str, Any]:
        return {"status": "not_performed", "provider": self.name, "results": None, "mock": True}
