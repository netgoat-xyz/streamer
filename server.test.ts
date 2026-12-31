import { describe, expect, test } from "bun:test";
import {
  buildCachedState,
  buildDNSZones,
  normalizeAgentConfig,
  normalizePluginsConfig,
  normalizeRoutePolicy,
  parseWafStatName,
  readJSONBody,
  redactMongoUri,
  routeRequest,
  serializeCachedResponses,
  wafStatsAuthorized,
} from "./server";
import { normalizeSeedData } from "./scripts/seed-mongo";

describe("normalizeAgentConfig", () => {
  test("clamps numeric input and rejects unsafe headers", () => {
    const config = normalizeAgentConfig({
      cache: { enabled: true, ttl_seconds: -10, max_entries: "250" },
      rate_limit: { requests_per_minute: 2_000_000, key: "invalid" },
      metrics: { enabled: true, path: "https://example.com/metrics" },
      koda_waf: { threshold: 9, feature_header: "bad header" },
    });

    expect(config.cache.enabled).toBe(true);
    expect(config.cache.ttl_seconds).toBe(1);
    expect(config.cache.max_entries).toBe(250);
    expect(config.rate_limit.requests_per_minute).toBe(1_000_000);
    expect(config.rate_limit.key).toBe("ip");
    expect(config.metrics.path).toBe("/__netgoat/metrics");
    expect(config.koda_waf.threshold).toBe(1);
    expect(config.koda_waf.feature_header).toBe("X-KodaWaf-Features");
  });

  test("does not partially parse malformed numbers", () => {
    const config = normalizeAgentConfig({ cache: { max_entries: "250garbage" } });
    expect(config.cache.max_entries).toBe(1024);
  });

  test("enables bounded traffic controls by default", () => {
    const config = normalizeAgentConfig({});
    expect(config.rate_limit.enabled).toBe(true);
    expect(config.rate_limit.requests_per_minute).toBeGreaterThan(0);
    expect(config.request_queue.enabled).toBe(true);
    expect(config.request_queue.max_concurrent).toBeGreaterThan(0);
    expect(config.bandwidth.enabled).toBe(false);

    const disabled = normalizeAgentConfig({
      rate_limit: { enabled: false },
      request_queue: { enabled: false },
    });
    expect(disabled.rate_limit.enabled).toBe(false);
    expect(disabled.request_queue.enabled).toBe(false);
  });

  test("rejects agent file paths that escape the agent directory", () => {
    const config = normalizeAgentConfig({
      koda_waf: {
        model_path: "../../../../etc/shadow",
        scaler_path: "/etc/passwd",
        python_script: "~/evil.py",
      },
      koda_2: {
        model_path: "C:\\Windows\\System32\\config\\SAM",
        python_script: "ai/../../escape.py",
      },
    });

    expect(config.koda_waf.model_path).toBe("ai/smart_waf_model.pkl");
    expect(config.koda_waf.scaler_path).toBe("ai/model_features.pkl");
    expect(config.koda_waf.python_script).toBe("ai/koda_waf_server.py");
    expect(config.koda_2.model_path).toBe("ai/koda2.keras");
    expect(config.koda_2.python_script).toBe("ai/koda2_server.py");
  });

  test("keeps legitimate relative agent file paths", () => {
    const config = normalizeAgentConfig({
      koda_waf: { model_path: "ai/custom/model.pkl" },
    });
    expect(config.koda_waf.model_path).toBe("ai/custom/model.pkl");
  });

  test("publishes bounded dynamic rules without unsafe source", () => {
    const config = normalizeAgentConfig({
      dynamic_rules: {
        enabled: true,
        max_rules: 2,
        max_execution_milliseconds: 9999,
        rules: [
          { name: "block-admin", language: "js", source: "module.exports = () => ({ action: 'block' });" },
          { name: "bad\u0000name", source: "module.exports = () => null" },
          { name: "second", language: "typescript", source: "export default () => null" },
          { name: "third", source: "module.exports = () => null" },
        ],
      },
    });

    expect(config.dynamic_rules.enabled).toBe(true);
    expect(config.dynamic_rules.max_rules).toBe(2);
    expect(config.dynamic_rules.max_execution_milliseconds).toBe(500);
    expect(config.dynamic_rules.rules).toEqual([
      { name: "block-admin", language: "javascript", source: "module.exports = () => ({ action: 'block' });" },
      { name: "second", language: "typescript", source: "export default () => null" },
    ]);
  });

  test("defaults abuse detection to enabled with bounded limits", () => {
    const config = normalizeAgentConfig({});
    expect(config.abuse_detection).toEqual({
      enabled: true,
      window_seconds: 60,
      threshold: 20,
      block_seconds: 300,
      max_block_seconds: 3600,
      repeat_offense_seconds: 1800,
      max_tracked_clients: 4096,
      allowlist: [],
    });

    const disabled = normalizeAgentConfig({ abuse_detection: { enabled: false } });
    expect(disabled.abuse_detection.enabled).toBe(false);
    expect(disabled.abuse_detection.threshold).toBe(20);
  });

  test("clamps abuse detection bounds and keeps max block above block duration", () => {
    const config = normalizeAgentConfig({
      abuse_detection: {
        window_seconds: 1,
        threshold: 5000,
        block_seconds: 100000,
        max_block_seconds: 10,
        repeat_offense_seconds: 1,
        max_tracked_clients: 0,
      },
    });

    expect(config.abuse_detection.window_seconds).toBe(5);
    expect(config.abuse_detection.threshold).toBe(1000);
    expect(config.abuse_detection.block_seconds).toBe(86400);
    expect(config.abuse_detection.max_block_seconds).toBe(86400);
    expect(config.abuse_detection.repeat_offense_seconds).toBe(60);
    expect(config.abuse_detection.max_tracked_clients).toBe(1);

    const coerced = normalizeAgentConfig({
      abuse_detection: { block_seconds: 600, max_block_seconds: 120 },
    });
    expect(coerced.abuse_detection.max_block_seconds).toBe(600);
  });

  test("publishes only valid, deduplicated, bounded allowlist entries", () => {
    const config = normalizeAgentConfig({
      abuse_detection: {
        allowlist: [
          "127.0.0.1",
          " 10.0.0.1/8 ",
          "10.0.0.0/8",
          "2001:db8::1",
          "2001:0db8::1",
          "2001:db8:1::1/32",
          "2001:db8:2::2/32",
          "::ffff:198.51.100.7",
          "::ffff:198.51.100.0/120",
          "::ffff:198.51.100.0/64",
          "fe80::1%eth0",
          "10.0.0.0/99",
          "not-an-ip",
          42,
        ],
      },
    });

    expect(config.abuse_detection.allowlist).toEqual([
      "127.0.0.1",
      "10.0.0.0/8",
      "2001:db8::1",
      "2001:db8::/32",
      "198.51.100.7",
      "198.51.100.0/24",
    ]);

    const many = normalizeAgentConfig({
      abuse_detection: {
        allowlist: Array.from({ length: 70 }, (_, index) => `198.51.100.${index + 1}`),
      },
    });
    expect(many.abuse_detection.allowlist).toHaveLength(64);
    expect(many.abuse_detection.allowlist[0]).toBe("198.51.100.1");
    expect(many.abuse_detection.allowlist[63]).toBe("198.51.100.64");
  });
});

describe("normalizePluginsConfig", () => {
  const sha256 = "A".repeat(64);

  test("publishes a bounded, canonical deployment plan", () => {
    const plugins = normalizePluginsConfig({
      installations: [
        {
          plugin_id: "zeta.audit",
          factory_id: "audit-gate",
          version: "1.2.3",
          sha256,
          api_version: "netgoat.dev/middleware/v1",
          granted_capabilities: ["response.write", "request.read", "request.read", "unknown"],
          config: { nested: { beta: true, alpha: 1 }, rules: ["one", "two"] },
        },
        {
          plugin_id: "alpha.guard",
          factory_id: "guard",
          version: "2.0.0-beta.1",
          sha256: "b".repeat(64),
          api_version: "netgoat.dev/middleware/v2",
          granted_capabilities: ["route.read"],
          config: {},
        },
      ],
    });

    expect(plugins).toEqual({
      installations: [
        {
          plugin_id: "alpha.guard",
          factory_id: "guard",
          version: "2.0.0-beta.1",
          sha256: "b".repeat(64),
          api_version: "netgoat.dev/middleware/v2",
          granted_capabilities: ["route.read"],
          config: {},
        },
        {
          plugin_id: "zeta.audit",
          factory_id: "audit-gate",
          version: "1.2.3",
          sha256: "a".repeat(64),
          api_version: "netgoat.dev/middleware/v1",
          granted_capabilities: ["request.read", "response.write"],
          config: { nested: { alpha: 1, beta: true }, rules: ["one", "two"] },
        },
      ],
    });
  });

  test("rejects unsafe or malformed installations and removes duplicates", () => {
    const plugins = normalizePluginsConfig({
      installations: [
        {
          plugin_id: "safe.plugin",
          factory_id: "safe-factory",
          version: "1.0.0",
          sha256: "c".repeat(64),
          api_version: "netgoat.dev/middleware/v1",
          granted_capabilities: [],
          config: { enabled: true },
        },
        {
          plugin_id: "safe.plugin",
          factory_id: "another-factory",
          version: "1.0.1",
          sha256: "d".repeat(64),
          api_version: "netgoat.dev/middleware/v1",
          granted_capabilities: [],
          config: {},
        },
        {
          plugin_id: "bad/hash",
          factory_id: "bad-factory",
          version: "1.0.0",
          sha256: "not-a-digest",
          api_version: "netgoat.dev/middleware/v1",
          granted_capabilities: [],
          config: {},
        },
        {
          plugin_id: "bad.config",
          factory_id: "bad-config",
          version: "1.0.0",
          sha256: "e".repeat(64),
          api_version: "netgoat.dev/middleware/v1",
          granted_capabilities: [],
          config: ["must be an object"],
        },
        {
          plugin_id: "unsafe..id",
          factory_id: "unsafe",
          version: "1.0.0",
          sha256: "f".repeat(64),
          api_version: "netgoat.dev/middleware/v1",
          granted_capabilities: [],
          config: {},
        },
      ],
    });

    expect(plugins.installations).toEqual([]);
  });

  test("caps the installation list and rejects over-sized config objects", () => {
    const installations = Array.from({ length: 66 }, (_, index) => ({
      plugin_id: `plugin-${index}`,
      factory_id: `factory-${index}`,
      version: "1.0.0",
      sha256: index === 65 ? "f".repeat(64) : "a".repeat(63) + (index % 10),
      api_version: "netgoat.dev/middleware/v1",
      granted_capabilities: [],
      config: index === 0 ? { source: "x".repeat(16 * 1024) } : {},
    }));

    const plugins = normalizePluginsConfig({ installations });
    expect(plugins.installations).toHaveLength(64);
    expect(plugins.installations.some((plugin) => plugin.plugin_id === "plugin-0")).toBe(false);
  });
});

describe("request parsing and secret redaction", () => {
  test("parses a bounded JSON request", async () => {
    const request = new Request("http://localhost/agent-config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ metrics: { enabled: true } }),
    });
    expect(await readJSONBody(request)).toEqual({ metrics: { enabled: true } });
  });

  test("rejects declared and streamed oversized bodies", async () => {
    const declared = new Request("http://localhost/agent-config", {
      method: "PUT",
      headers: { "Content-Length": "65537", "Content-Type": "application/json" },
      body: "{}",
    });
    await expect(readJSONBody(declared)).rejects.toThrow("request body too large");

    const streamed = new Request("http://localhost/agent-config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: `"${"x".repeat(65537)}"`,
    });
    await expect(readJSONBody(streamed)).rejects.toThrow("request body too large");
  });

  test("rejects unsupported media types and malformed JSON", async () => {
    const wrongType = new Request("http://localhost/agent-config", {
      method: "PUT",
      headers: { "Content-Type": "text/plain" },
      body: "{}",
    });
    await expect(readJSONBody(wrongType)).rejects.toThrow("content-type must be application/json");

    const malformed = new Request("http://localhost/agent-config", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: "{",
    });
    await expect(readJSONBody(malformed)).rejects.toThrow("invalid JSON body");
  });

  test("gates PUT /agent-config on the write key before generic read auth", async () => {
    const response = await routeRequest(
      new Request("http://localhost/agent-config", {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-API-Key": "some-read-key" },
        body: JSON.stringify({ metrics: { enabled: true } }),
      }),
    );
    // Missing/unset write key is 403, never a 401 read-auth failure and never
    // a successful write via a read key.
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "forbidden" });
  });

  test("redacts MongoDB credentials", () => {
    const redacted = redactMongoUri("mongodb+srv://alice:secret@cluster.example/netgoat");
    expect(redacted).not.toContain("alice");
    expect(redacted).not.toContain("secret");
    expect(redacted).toContain("cluster.example");
  });
});

describe("buildCachedState", () => {
  test("publishes only active routes, users, rules, and healthy upstreams", () => {
    const state = buildCachedState({
      domainDocs: [
        {
          _id: "domain-1",
          domain: "Example.COM",
          target_url: "https://primary.internal",
          active: true,
          subdomains: [
            {
              _id: "sub-1",
              subdomain: "API",
              full_domain: "api.example.com",
              target_url: "https://api-primary.internal",
              active: true,
            },
            { subdomain: "old", full_domain: "old.example.com", active: false },
          ],
          waf_rules: [
            { _id: "rule-1", name: "block bots", expression: 'request.path starts_with "/bot"', language: "wafl", priority: 10 },
            { name: "disabled", expression: 'request.path == "/disabled"', enabled: false },
          ],
        },
        { _id: "domain-2", domain: "disabled.example", active: false },
      ],
      proxyConfigDocs: [
        {
          domain_id: "domain-1",
          upstream_servers: [
            { url: "https://primary.internal" },
            { url: "https://secondary.internal" },
            { url: "https://down.internal", down: true },
          ],
        },
        {
          domain_id: "domain-1",
          subdomain: "api",
          upstream_servers: [{ url: "https://api-secondary.internal" }],
        },
      ],
      globalRuleDocs: [
        { _id: "global-1", name: "global", expression: 'request.path starts_with "/api"', language: "wafl", action: "allow", priority: 20 },
      ],
      userDocs: [
        { _id: "user-1", name: "Alice", email: "ALICE@example.com" },
        { _id: "user-2", name: "Banned", banned: true },
      ],
      settingsDoc: {
        zeroTrustEnabled: true,
        casEnabled: true,
        agentConfig: { metrics: { enabled: true, path: "/metrics" } },
      },
    });

    expect(state.domains).toHaveLength(1);
    expect(state.domains[0]?.domain).toBe("example.com");
    expect(state.domains[0]?.target_urls).toEqual(["https://secondary.internal"]);
    expect(state.domains[0]?.subdomains).toHaveLength(1);
    expect(state.domains[0]?.subdomains[0]?.target_urls).toEqual(["https://api-secondary.internal"]);
    expect(state.waf_rules.map((rule) => rule.name)).toEqual(["global", "block bots"]);
    expect(state.waf_rules[0]?.action).toBe("ALLOW");
    expect(state.waf_rules.find((rule) => rule.name === "block bots")?.hosts).toEqual([
      "example.com",
      "api.example.com",
    ]);
    expect(state.users).toEqual([
      { id: "user-1", username: "Alice", email: "alice@example.com", role: "user" },
    ]);
    expect(state.zero_trust_enabled).toBe(true);
    expect(state.cas_enabled).toBe(true);
    expect(state.agent_config.metrics).toEqual({ enabled: true, path: "/metrics" });
    const published = JSON.parse(serializeCachedResponses(state).domains);
    expect(published.cas_enabled).toBe(true);
  });

  test("publishes valid WAFL rules unchanged to the edge", () => {
    const state = buildCachedState({
      domainDocs: [],
      proxyConfigDocs: [],
      globalRuleDocs: [{
        _id: "global-wafl",
        name: "header block",
        expression: 'request.headers["x-netgoat-test"] == "block"',
        language: "wafl",
        action: "block",
        priority: 80,
      }],
      userDocs: [],
      settingsDoc: {},
    });
    expect(state.waf_rules.find((rule) => rule.name === "header block")?.expression)
      .toBe('request.headers["x-netgoat-test"] == "block"');
  });

  test("rejects invalid or legacy WAF rules before publishing a snapshot", () => {
    const base = {
      domainDocs: [],
      proxyConfigDocs: [],
      userDocs: [],
      settingsDoc: {},
    };
    expect(() => buildCachedState({
      ...base,
      globalRuleDocs: [{
        _id: "global-bad",
        name: "bad wafl",
        expression: 'Path == "/admin"',
        language: "wafl",
        action: "block",
        priority: 80,
      }],
    })).toThrow("UNKNOWN_FIELD");
    expect(() => buildCachedState({
      ...base,
      globalRuleDocs: [{
        _id: "global-legacy",
        name: "legacy language",
        expression: 'request.path == "/admin"',
        language: "wafscript",
        action: "block",
        priority: 80,
      }],
    })).toThrow("unsupported language");
  });

  test("scopes proxy WAF rules to their resolved route host", () => {
    const state = buildCachedState({
      domainDocs: [{ _id: "domain-1", domain: "example.com", subdomains: [{ subdomain: "api" }] }],
      proxyConfigDocs: [{ _id: "proxy-1", domain_id: "domain-1", subdomain: "api" }],
      globalRuleDocs: [
        { _id: "scoped", name: "api only", expression: 'request.path == "/private"', language: "wafl", proxy_config_id: "proxy-1" },
        { _id: "stale", name: "stale scope", expression: "true", language: "wafl", proxy_config_id: "missing" },
      ],
      userDocs: [],
      settingsDoc: {},
    });
    expect(state.waf_rules).toHaveLength(1);
    expect(state.waf_rules[0]?.hosts).toEqual(["api.example.com"]);
  });

  test("reads the legacy zero-trust settings record", () => {
    const state = buildCachedState({
      domainDocs: [],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [],
      settingsDoc: {},
      legacyZeroTrustDoc: { value: "true" },
    });

    expect(state.zero_trust_enabled).toBe(true);
  });

  test("only makes password-backed agent users authoritative on explicit opt-in", () => {
    const state = buildCachedState({
      domainDocs: [{
        _id: "domain-1",
        user_id: "user-1",
        domain: "example.com",
        target_url: "https://upstream.internal",
      }],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [{
        _id: "user-1",
        name: "alice",
        email: "alice@example.com",
        password_hash: "$2b$12$credential-hash",
        zero_trust_enabled: false,
      }],
      settingsDoc: {
        agentUsersConfigured: true,
        agentUserDomainsConfigured: true,
      },
    });

    expect(state.users_configured).toBe(true);
    expect(state.user_domains_configured).toBe(true);
    expect(state.agent_users).toEqual([{
      id: "user-1",
      username: "alice",
      email: "alice@example.com",
      password_hash: "$2b$12$credential-hash",
      zero_trust_enabled: false,
    }]);
    expect(state.user_domains).toEqual([{
      id: "domain-1",
      user_id: "user-1",
      username: "alice",
      domain: "example.com",
      target_url: "https://upstream.internal",
      active: true,
    }]);
  });

  test("does not claim user ownership when a credential-backed source is incomplete", () => {
    const state = buildCachedState({
      domainDocs: [{ _id: "domain-1", user_id: "user-1", domain: "example.com" }],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [{ _id: "user-1", name: "alice" }],
      settingsDoc: {
        agentUsersConfigured: true,
        agentUserDomainsConfigured: true,
      },
    });

    expect(state.agent_users).toEqual([]);
    expect(state.users_configured).toBe(false);
    expect(state.user_domains_configured).toBe(false);
  });

  test("can explicitly publish an intentionally empty user snapshot", () => {
    const state = buildCachedState({
      domainDocs: [],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [],
      settingsDoc: {
        agentUsersConfigured: true,
        agentUserDomainsConfigured: true,
      },
    });

    expect(state.users_configured).toBe(true);
    expect(state.user_domains_configured).toBe(true);
    expect(state.agent_users).toEqual([]);
    expect(state.user_domains).toEqual([]);
  });

  test("publishes an explicit global plugin deployment plan", () => {
    const state = buildCachedState({
      domainDocs: [],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [],
      settingsDoc: {
        pluginsConfigured: true,
        plugins: {
          installations: [{
            plugin_id: "acme.guard",
            factory_id: "acme-guard",
            version: "1.0.0",
            sha256: "a".repeat(64),
            api_version: "netgoat.dev/middleware/v1",
            granted_capabilities: ["route.read", "request.read"],
            config: { mode: "block" },
          }],
        },
      },
    });

    expect(state.plugins_configured).toBe(true);
    expect(state.plugins.installations).toEqual([{
      plugin_id: "acme.guard",
      factory_id: "acme-guard",
      version: "1.0.0",
      sha256: "a".repeat(64),
      api_version: "netgoat.dev/middleware/v1",
      granted_capabilities: ["request.read", "route.read"],
      config: { mode: "block" },
    }]);

    const published = JSON.parse(serializeCachedResponses(state).domains);
    expect(published.plugins_configured).toBe(true);
    expect(published.plugins).toEqual(state.plugins);
  });

  test("does not claim plugin ownership without the explicit replacement flag", () => {
    const state = buildCachedState({
      domainDocs: [],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [],
      settingsDoc: {
        plugins: {
          installations: [{
            plugin_id: "acme.guard",
            factory_id: "acme-guard",
            version: "1.0.0",
            sha256: "a".repeat(64),
            api_version: "netgoat.dev/middleware/v1",
            granted_capabilities: [],
            config: {},
          }],
        },
      },
    });

    expect(state.plugins_configured).toBe(false);
    expect(state.plugins.installations).toHaveLength(1);
  });

  test("publishes bounded route policies without inventing an override", () => {
    const state = buildCachedState({
      domainDocs: [{
        _id: "domain-1",
        domain: "example.com",
        route_policy: {
          cache: { enabled: false, ttl_seconds: 30 },
          bandwidth: { enabled: true, bytes_per_second: 4096, burst_bytes: 8192, key: "ip" },
        },
        subdomains: [{
          subdomain: "api",
          route_policy: { cache: { enabled: true, max_entries: 12 } },
        }],
      }],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [],
      settingsDoc: {},
    });

    expect(state.domains[0]?.policy).toEqual({
      cache: { enabled: false, ttl_seconds: 30, max_entries: undefined, max_body_bytes: undefined },
      bandwidth: { enabled: true, bytes_per_second: 4096, burst_bytes: 8192, key: "ip" },
    });
    expect(state.domains[0]?.subdomains[0]?.policy).toEqual({
      cache: { enabled: true, ttl_seconds: undefined, max_entries: 12, max_body_bytes: undefined },
    });
    expect(normalizeRoutePolicy({ cache: { ttl_seconds: 0 } })).toBeUndefined();
  });

  test("publishes subdomain certificates, scoped WAF rules, and resolved access", () => {
    const state = buildCachedState({
      domainDocs: [{
        _id: "domain-1",
        domain: "example.com",
        certificate_pem: "DOMAIN CERT",
        private_key_pem: "DOMAIN KEY",
        access_control: { mode: "allowlist", cidrs: ["10.0.0.0/8"] },
        waf_rules: [{ name: "zone", expression: 'request.path contains "/zone"', language: "wafl" }],
        subdomains: [{
          _id: "sub-1",
          subdomain: "api",
          full_domain: "api.example.com",
          target_url: "https://api.internal",
          certificate_pem: "API CERT",
          private_key_pem: "API KEY",
          access_control: { mode: "inherit" },
          waf_rules: [{ name: "api only", expression: 'request.path == "/admin"', language: "wafl" }],
        }, {
          subdomain: "cdn",
          full_domain: "cdn.example.com",
          target_url: "https://cdn.internal",
          access_control: { mode: "off" },
        }, {
          subdomain: "office",
          full_domain: "office.example.com",
          target_url: "https://office.internal",
          access_control: { mode: "blocklist", cidrs: ["1.1.1.1"] },
        }],
      }],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [],
      settingsDoc: {},
    });

    expect(state.domains[0]?.policy?.access).toEqual({ mode: "allowlist", cidrs: ["10.0.0.0/8"] });
    const api = state.domains[0]?.subdomains.find((entry) => entry.subdomain === "api");
    const cdn = state.domains[0]?.subdomains.find((entry) => entry.subdomain === "cdn");
    const office = state.domains[0]?.subdomains.find((entry) => entry.subdomain === "office");
    expect(api?.certificate_pem).toBe("API CERT");
    expect(api?.private_key_pem).toBe("API KEY");
    expect(api?.policy?.access).toEqual({ mode: "allowlist", cidrs: ["10.0.0.0/8"] });
    expect(cdn?.policy?.access).toBeUndefined();
    expect(office?.policy?.access).toEqual({ mode: "blocklist", cidrs: ["1.1.1.1/32"] });
    expect(state.waf_rules.find((rule) => rule.name === "api only")?.hosts).toEqual(["api.example.com"]);
    expect(state.waf_rules.find((rule) => rule.name === "zone")?.hosts).toEqual([
      "example.com",
      "api.example.com",
      "cdn.example.com",
      "office.example.com",
    ]);
  });

  test("publishes an identity scope alongside the IP filter", () => {
    const state = buildCachedState({
      domainDocs: [{
        _id: "domain-1",
        domain: "example.com",
        access_control: { mode: "allowlist", cidrs: ["10.0.0.0/8"], identity: "authenticated" },
        subdomains: [{
          subdomain: "owner-only",
          full_domain: "owner-only.example.com",
          target_url: "https://internal",
          access_control: { mode: "inherit", identity: "owner" },
        }, {
          subdomain: "inherit-both",
          full_domain: "inherit-both.example.com",
          target_url: "https://internal",
          access_control: { mode: "inherit" },
        }],
      }],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [],
      settingsDoc: {},
    });

    expect(state.domains[0]?.policy?.access).toEqual({
      mode: "allowlist",
      cidrs: ["10.0.0.0/8"],
      identity: "authenticated",
    });
    const inheriting = state.domains[0]?.subdomains.find(
      (entry) => entry.subdomain === "inherit-both",
    );
    expect(inheriting?.policy?.access?.identity).toBe("authenticated");
    const ownerOnly = state.domains[0]?.subdomains.find(
      (entry) => entry.subdomain === "owner-only",
    );
    // A subdomain may narrow the identity scope while inheriting the IP filter.
    expect(ownerOnly?.policy?.access?.identity).toBe("owner");
    expect(ownerOnly?.policy?.access?.mode).toBe("allowlist");
  });

  test("rejects an unknown identity scope instead of trusting it", () => {
    const state = buildCachedState({
      domainDocs: [{
        _id: "domain-1",
        domain: "example.com",
        access_control: { mode: "off", identity: "root" },
      }],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [],
      settingsDoc: {},
    });
    expect(state.domains[0]?.policy?.access?.identity).toBeUndefined();
  });

  test("marks a user-owned domain owner-scoped", () => {
    const state = buildCachedState({
      domainDocs: [{
        _id: "domain-1",
        domain: "alice.example.com",
        target_url: "https://internal",
        user_id: "user-1",
      }],
      proxyConfigDocs: [],
      globalRuleDocs: [],
      userDocs: [{
        _id: "user-1",
        email: "alice@example.test",
        password_hash: "hash",
      }],
      settingsDoc: {},
    });
    // Ownership is an authorization boundary, so the edge is told explicitly.
    expect(state.domains[0]?.policy?.access?.identity).toBe("owner");
  });
});

describe("buildDNSZones", () => {
  test("projects active records into stable, sorted zones", () => {
    const zones = buildDNSZones([
      {
        domain: "Example.COM",
        type: "A",
        name: "www",
        value: "203.0.113.10",
        ttl: 300,
        proxied: true,
        active: true,
      },
      {
        domain: "example.com",
        type: "MX",
        name: "@",
        value: "mail.example.com",
        ttl: 3600,
        priority: 10,
        proxied: false,
        active: true,
      },
      {
        domain: "example.com",
        type: "TXT",
        name: "old",
        value: "decommissioned",
        active: false,
      },
      {
        domain: "other.test",
        type: "CNAME",
        name: "blog",
        value: "example.com",
        active: true,
      },
      {
        domain: "",
        type: "A",
        name: "@",
        value: "203.0.113.11",
        active: true,
      },
      {
        domain: "example.com",
        type: "BOGUS",
        name: "@",
        value: "ignored",
        active: true,
      },
    ]);

    expect(zones.zones.map((zone) => zone.name)).toEqual(["example.com", "other.test"]);
    expect(zones.zones[0]?.records).toEqual([
      {
        type: "MX",
        name: "@",
        value: "mail.example.com",
        ttl: 3600,
        priority: 10,
        proxied: false,
      },
      {
        type: "A",
        name: "www",
        value: "203.0.113.10",
        ttl: 300,
        priority: 0,
        proxied: true,
      },
    ]);
    expect(zones.zones[1]?.records).toEqual([
      {
        type: "CNAME",
        name: "blog",
        value: "example.com",
        ttl: 3600,
        priority: 0,
        proxied: false,
      },
    ]);
  });

  test("returns an empty zone list for an empty snapshot", () => {
    expect(buildDNSZones([])).toEqual({ zones: [] });
  });
});

describe("normalizeSeedData", () => {
  test("keeps embedded route data and maps users to the frontend collection schema", () => {
    const seed = normalizeSeedData({
      domains: [{ domain: "example.com", subdomains: [{ subdomain: "api" }] }],
      waf_rules: [{ name: "global", expression: 'request.path contains "/attack"', language: "wafl" }],
      users: [{ username: "alice", email: "alice@example.com" }],
      users_configured: true,
      user_domains_configured: true,
      plugins: { installations: [] },
      plugins_configured: true,
      zero_trust_enabled: true,
    });

    expect(seed.domains[0]?.active).toBe(true);
    expect((seed.domains[0]?.subdomains as Array<Record<string, unknown>>)[0]?.active).toBe(true);
    expect(seed.waf_rules[0]?.enabled).toBe(true);
    expect(seed.users[0]?.name).toBe("alice");
    expect(seed.users[0]?.username).toBeUndefined();
    expect(seed.users_configured).toBe(true);
    expect(seed.user_domains_configured).toBe(true);
    expect(seed.plugins).toEqual({ installations: [] });
    expect(seed.plugins_configured).toBe(true);
    expect(seed.zero_trust_enabled).toBe(true);
  });
});

describe("parseWafStatName", () => {
  test("splits host-scoped agent rule names", () => {
    expect(parseWafStatName("block admin [api.example.com]")).toEqual({
      name: "block admin",
      hosts: ["api.example.com"],
    });
    expect(parseWafStatName("zone [example.com,api.example.com]")).toEqual({
      name: "zone",
      hosts: ["example.com", "api.example.com"],
    });
    expect(parseWafStatName("global")).toEqual({ name: "global", hosts: [] });
  });
});

describe("wafStatsAuthorized", () => {
  const statsKey = "dedicated-waf-stats-key";

  test("accepts only the dedicated stats key", () => {
    expect(wafStatsAuthorized(statsKey, statsKey)).toBe(true);
  });

  test("rejects an empty key so an unconfigured server stays closed", () => {
    expect(wafStatsAuthorized("", "")).toBe(false);
    expect(wafStatsAuthorized(statsKey, "")).toBe(false);
    expect(wafStatsAuthorized("", statsKey)).toBe(false);
  });

  test("rejects a read or write key that happens to be presented here", () => {
    // The point of the separation: presenting the snapshot read key (or the
    // config write key) on the stats endpoint must fail.
    expect(wafStatsAuthorized("read-key", statsKey)).toBe(false);
    expect(wafStatsAuthorized("write-key", statsKey)).toBe(false);
    expect(wafStatsAuthorized(statsKey, "read-key")).toBe(false);
  });

  test("rejects length- and prefix-differing keys", () => {
    expect(wafStatsAuthorized(`${statsKey}x`, statsKey)).toBe(false);
    expect(wafStatsAuthorized(statsKey.slice(0, -1), statsKey)).toBe(false);
  });
});
