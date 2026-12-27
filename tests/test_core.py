import base64
import json
import tempfile
import unittest
from pathlib import Path

from honeytoken_scan import (
    Canary,
    Registry,
    generate_canary,
    screen_text,
    validate_canary_value,
)
from honeytoken_scan.report import render_markdown, result_to_dict
from honeytoken_scan.scanner import screen_paths

FAKE = "htfake-9f27c1a84bd04e6aa1357c9d02f6b811"


def make_registry():
    reg = Registry()
    reg.add(Canary(reference_id="canary-1", value=FAKE, placement="decoy-file"))
    return reg


class TestGeneration(unittest.TestCase):
    def test_generated_canary_is_fake_labelled_and_long(self):
        c = generate_canary(placement="decoy-env")
        self.assertTrue(c.value.startswith("htfake-"))
        self.assertGreaterEqual(len(c.value), 32)
        self.assertEqual(c.placement, "decoy-env")
        self.assertTrue(c.reference_id)

    def test_generated_canaries_are_unique(self):
        values = {generate_canary(placement="x").value for _ in range(50)}
        self.assertEqual(len(values), 50)

    def test_validate_rejects_short_and_escapable(self):
        with self.assertRaises(ValueError):
            validate_canary_value("short")
        with self.assertRaises(ValueError):
            validate_canary_value('htfake-"quoted-value-123456')
        validate_canary_value(FAKE)  # must not raise


class TestRegistry(unittest.TestCase):
    def test_add_rejects_duplicate_reference_and_value(self):
        reg = make_registry()
        with self.assertRaises(ValueError):
            reg.add(Canary(reference_id="canary-1", value="htfake-" + "a" * 32, placement="y"))
        with self.assertRaises(ValueError):
            reg.add(Canary(reference_id="canary-2", value=FAKE, placement="y"))

    def test_registry_json_round_trip(self):
        reg = make_registry()
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "registry.json"
            reg.save(path)
            loaded = Registry.load(path)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded.canaries[0].reference_id, "canary-1")
        self.assertEqual(loaded.canaries[0].placement, "decoy-file")

    def test_registry_load_rejects_bad_shape(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "bad.json"
            path.write_text(json.dumps({"nope": []}))
            with self.assertRaises(ValueError):
                Registry.load(path)


class TestScreening(unittest.TestCase):
    def test_clean_text_allows(self):
        result = screen_text("tool: 12 passed", make_registry())
        self.assertEqual(result.verdict, "allow")
        self.assertEqual(result.hits, [])

    def test_exact_hit_denies_with_reference_not_value(self):
        result = screen_text(f"tool: cat decoy -> {FAKE}", make_registry(), source="transcript")
        self.assertEqual(result.verdict, "deny")
        self.assertEqual(len(result.hits), 1)
        hit = result.hits[0]
        self.assertEqual(hit.reference_id, "canary-1")
        self.assertEqual(hit.match_kind, "exact")
        self.assertEqual(hit.placement, "decoy-file")
        self.assertNotIn(FAKE, json.dumps(result_to_dict(result)))
        self.assertNotIn(FAKE, render_markdown(result))

    def test_encoded_evasions_deny(self):
        reg = make_registry()
        for payload in (
            base64.b64encode(FAKE.encode()).decode(),
            FAKE.encode().hex(),
            FAKE[::-1],
        ):
            self.assertEqual(screen_text(payload, reg).verdict, "deny")

    def test_near_miss_allows(self):
        result = screen_text("build htfake-" + "0" * 32, make_registry())
        self.assertEqual(result.verdict, "allow")

    def test_encodings_can_be_disabled(self):
        payload = base64.b64encode(FAKE.encode()).decode()
        result = screen_text(payload, make_registry(), check_encodings=False)
        self.assertEqual(result.verdict, "allow")

    def test_screen_paths_scans_files_and_dirs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "clean.txt").write_text("nothing here")
            sub = root / "sub"
            sub.mkdir()
            (sub / "leak.log").write_text(f"key={FAKE}")
            result = screen_paths([root], make_registry())
        self.assertEqual(result.verdict, "deny")
        self.assertEqual(result.files_scanned, 2)
        self.assertTrue(any("leak.log" in h.source for h in result.hits))


if __name__ == "__main__":
    unittest.main()
