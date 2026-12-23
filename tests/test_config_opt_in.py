"""Regression tests ensuring external/cloud connectors are strictly opt-in.

Verifies that default startup never probes, invokes, or reuses credentials for
Cloudflare, Modal, or Tailscale before the user explicitly enables them with
``"enabled": true`` in ``sources.json``.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from collectors.config import build_configured_registry
from collectors.external import CloudflareExternalProvider


class TestExternalConnectorsOptIn(unittest.TestCase):
    def test_default_startup_never_registers_cloudflare_modal_or_tailscale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir(mode=0o700)
            cf_secrets = state / "cloudflare-secrets.json"
            cf_secrets.write_text(
                json.dumps({"apiToken": "cf-secret-token", "accountId": "acct-123"}),
                encoding="utf-8",
            )
            os.chmod(cf_secrets, 0o600)

            fake_home = Path(tmp) / "home"
            fake_home.mkdir()
            modal_toml = fake_home / ".modal.toml"
            modal_toml.write_text("[default]\nactive = true\n", encoding="utf-8")
            os.chmod(modal_toml, 0o600)

            env_patch = {
                "CLOUDFLARE_API_TOKEN": "ambient-cf-token",
                "CLOUDFLARE_ACCOUNT_ID": "ambient-acct",
            }
            with (
                mock.patch("plugin_paths.state_dir_path", return_value=state),
                mock.patch("plugin_paths.inventory_path", return_value=state / "inventory.json"),
                mock.patch("pathlib.Path.home", return_value=fake_home),
                mock.patch.dict(os.environ, env_patch, clear=False),
            ):
                reg = build_configured_registry(
                    sources_path=state / "sources.json",
                    auto_detect=True,
                )
            source_ids = {p.source_id for p in reg.list()}
            self.assertEqual(source_ids, {"local:network", "local:dns"})
            self.assertNotIn("external:cloudflare", source_ids)
            self.assertNotIn("external:modal", source_ids)
            self.assertNotIn("overlay:tailscale", source_ids)

    def test_external_connectors_require_explicit_boolean_enabled_true(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            state.mkdir(mode=0o700)
            sources = state / "sources.json"

            # Present without explicit "enabled": true -> still disabled
            sources.write_text(
                json.dumps({"cloudflare": {}, "modal": {"enabled": False}, "tailscale": {"enabled": "true"}}),
                encoding="utf-8",
            )
            with (
                mock.patch("plugin_paths.state_dir_path", return_value=state),
                mock.patch("plugin_paths.inventory_path", return_value=state / "inventory.json"),
            ):
                reg = build_configured_registry(sources_path=sources, auto_detect=True)
            self.assertEqual({p.source_id for p in reg.list()}, {"local:network", "local:dns"})

            # Explicit boolean "enabled": true -> opted in cleanly
            sources.write_text(
                json.dumps(
                    {
                        "cloudflare": {"enabled": True, "includeTunnels": True},
                        "modal": {"enabled": True},
                        "tailscale": {"enabled": True},
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch("plugin_paths.state_dir_path", return_value=state),
                mock.patch("plugin_paths.inventory_path", return_value=state / "inventory.json"),
            ):
                reg = build_configured_registry(sources_path=sources, auto_detect=True)
            self.assertEqual(
                {p.source_id for p in reg.list()},
                {"local:network", "local:dns", "external:cloudflare", "external:modal", "overlay:tailscale"},
            )

    def test_cloudflare_provider_ignores_ambient_env_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing_secrets = Path(tmp) / "does-not-exist.json"
            with mock.patch.dict(
                os.environ,
                {"CLOUDFLARE_API_TOKEN": "ambient-secret", "CLOUDFLARE_ACCOUNT_ID": "ambient-acct"},
                clear=False,
            ):
                provider = CloudflareExternalProvider(
                    secrets_path=missing_secrets,
                    which_fn=lambda _name: None,
                    home_dir=Path(tmp),
                )
                probe = provider.probe()
                self.assertFalse(probe["available"])
                self.assertFalse(probe["hasApiFallback"])
                batch = provider.collect()
                self.assertEqual(batch.status, "disabled")
                self.assertEqual(batch.observations, ())


if __name__ == "__main__":
    unittest.main()
