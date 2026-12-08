import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadConfig } from "./config.js";
import { assertSsrfSafeHttpsUrl } from "./mode-d.js";

describe("gateway-sidecar Mode D config & SSRF hardening", () => {
  it("loads GATEWAY_RESOURCE_URI, ALLOW_LIVE_WAG_JWKS_REFRESH, and WAG_ALLOW_LOCALHOST via loadConfig()", () => {
    const defaults = loadConfig({
      CONTROL_PLANE_URL: "https://agentregistrar.dev",
      GATEWAY_SYNC_TOKEN: "ar_gw_test",
    });
    assert.equal(defaults.gatewayResourceUri, null);
    assert.equal(defaults.allowLiveWagJwksRefresh, false);
    assert.equal(defaults.wagAllowLocalhost, false);

    const custom = loadConfig({
      CONTROL_PLANE_URL: "https://agentregistrar.dev/",
      GATEWAY_SYNC_TOKEN: "ar_gw_test",
      GATEWAY_RESOURCE_URI: "https://mcp.acme.example/wag/",
      ALLOW_LIVE_WAG_JWKS_REFRESH: "true",
      WAG_ALLOW_LOCALHOST: "true",
    });
    assert.equal(custom.gatewayResourceUri, "https://mcp.acme.example/wag");
    assert.equal(custom.allowLiveWagJwksRefresh, true);
    assert.equal(custom.wagAllowLocalhost, true);
  });

  it("blocks private, loopback, metadata, and IPv6 SSRF URLs", async () => {
    for (const url of [
      "https://127.0.0.1/.well-known/jwks.json",
      "https://localhost/.well-known/jwks.json",
      "https://169.254.169.254/latest/meta-data/",
      "https://10.0.0.5/jwks.json",
      "https://172.16.0.10/jwks.json",
      "https://192.168.1.1/jwks.json",
      "https://[::1]/jwks.json",
      "https://[fc00::1]/jwks.json",
      "https://[fe80::1]/jwks.json",
      "https://[::ffff:169.254.169.254]/jwks.json",
      "https://svc.cluster.local/jwks.json",
      "https://metadata.google.internal/jwks.json",
      "http://example.com/jwks.json",
    ]) {
      await assert.rejects(
        () => assertSsrfSafeHttpsUrl(url, false),
        `Expected SSRF block for ${url}`,
      );
    }

    const ok = await assertSsrfSafeHttpsUrl("https://127.0.0.1:8443/jwks.json", true);
    assert.equal(ok, "https://127.0.0.1:8443/jwks.json");
  });
});
