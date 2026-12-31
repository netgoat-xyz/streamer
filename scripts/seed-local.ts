#!/usr/bin/env bun
/**
 * Seeds deterministic local fixtures for the full NetGoat Compose stack.
 *
 * Local development only. This creates two Better Auth accounts (with matching
 * edge-agent bcrypt credentials), their personal teams, demo domains/routes,
 * WAF rules, DNS records, and the singleton settings document. Re-running the
 * script is idempotent and resets only these fixture records.
 *
 * Credentials are read from the process environment (Bun auto-loads `.env` in
 * the repository root when this runs from there). Nothing secret is printed.
 */
import { randomBytes, scryptSync } from "node:crypto";
import { MongoClient, ObjectId, type Collection, type Document } from "mongodb";

const MONGO_DB = process.env.MONGO_DB || "netgoat";

const ADMIN_EMAIL = "admin@netgoat.local";
const ADMIN_PASSWORD = "NetGoatAdmin!2026";
const DEMO_EMAIL = "demo@netgoat.local";
const DEMO_PASSWORD = "NetGoatDemo!2026";

const ids = {
  adminUser: new ObjectId("670000000000000000000001"),
  demoUser: new ObjectId("670000000000000000000002"),
  adminAccount: new ObjectId("670000000000000000000003"),
  demoAccount: new ObjectId("670000000000000000000004"),
  adminTeam: new ObjectId("670000000000000000000011"),
  demoTeam: new ObjectId("670000000000000000000012"),
  localhostDomain: new ObjectId("670000000000000000000101"),
  loopbackDomain: new ObjectId("670000000000000000000102"),
  frontendLocalDomain: new ObjectId("670000000000000000000103"),
  publicDomain: new ObjectId("670000000000000000000104"),
  ownerDomain: new ObjectId("670000000000000000000105"),
  blockedDomain: new ObjectId("670000000000000000000106"),
  publicApiSubdomain: new ObjectId("670000000000000000000107"),
  ownerAppSubdomain: new ObjectId("670000000000000000000108"),
  proxyConfig: new ObjectId("670000000000000000000201"),
  headerWafRule: new ObjectId("670000000000000000000301"),
  dnsRootA: new ObjectId("670000000000000000000401"),
  dnsWwwA: new ObjectId("670000000000000000000402"),
  dnsApiA: new ObjectId("670000000000000000000403"),
  dnsTxt: new ObjectId("670000000000000000000404"),
  settings: new ObjectId("670000000000000000000901"),
};

function buildMongoUri(): string {
  const explicit = process.env.MONGODB_URI?.trim();
  if (explicit) return explicit;

  const username = process.env.MONGO_ROOT_USER;
  const password = process.env.MONGO_ROOT_PASSWORD;
  if (!username || !password) {
    throw new Error("Set MONGODB_URI or MONGO_ROOT_USER and MONGO_ROOT_PASSWORD");
  }
  const port = process.env.MONGO_PUBLISH_PORT || "27017";
  const credentials =
    `${encodeURIComponent(username)}:${encodeURIComponent(password)}`;
  return `mongodb://${credentials}@127.0.0.1:${port}/${encodeURIComponent(MONGO_DB)}?authSource=admin`;
}

function scryptHash(password: string): string {
  const salt = randomBytes(16).toString("hex");
  const key = scryptSync(password.normalize("NFKC"), salt, 64, {
    N: 16384,
    r: 16,
    p: 1,
    maxmem: 128 * 16384 * 16 * 2 + 1024 * 1024,
  });
  return `${salt}:${key.toString("hex")}`;
}

async function bcryptHash(password: string): Promise<string> {
  return Bun.password.hash(password, { algorithm: "bcrypt", cost: 10 });
}

function agentConfig() {
  return {
    cache: {
      enabled: false,
      ttl_seconds: 60,
      max_entries: 1024,
      max_body_bytes: 1048576,
    },
    rate_limit: {
      enabled: true,
      requests_per_minute: 1200,
      burst: 200,
      key: "ip",
    },
    request_queue: {
      enabled: true,
      max_concurrent: 256,
      max_queued: 512,
      timeout_seconds: 5,
    },
    bandwidth: {
      enabled: false,
      bytes_per_second: 1048576,
      burst_bytes: 1048576,
      key: "ip",
    },
    abuse_detection: {
      enabled: true,
      window_seconds: 60,
      threshold: 20,
      block_seconds: 300,
      max_block_seconds: 3600,
      repeat_offense_seconds: 1800,
      max_tracked_clients: 4096,
      allowlist: [],
    },
    metrics: {
      enabled: true,
      path: "/__netgoat/metrics",
    },
    koda_waf: {
      enabled: false,
      threshold: 0.7,
      model_path: "ai/smart_waf_model.pkl",
      scaler_path: "ai/model_features.pkl",
      python_script: "ai/koda_waf_server.py",
      feature_header: "X-KodaWaf-Features",
    },
    koda_2: {
      enabled: false,
      threshold: 0.7,
      model_path: "ai/koda2.keras",
      scaler_path: "ai/koda2_scaler.pkl",
      python_script: "ai/koda2_server.py",
      feature_header: "X-Koda2-Features",
    },
    dynamic_rules: {
      enabled: false,
      rules: [],
      max_rules: 64,
      max_source_bytes: 65536,
      max_compiled_bytes: 262144,
      max_input_bytes: 65536,
      max_result_bytes: 4096,
      max_execution_milliseconds: 25,
    },
  };
}

function domainWafRule(
  name: string,
  expression: string,
  action: "BLOCK" | "ALLOW",
  priority: number,
  now: Date,
) {
  return {
    name,
    expression,
    language: "wafl",
    action,
    priority,
    enabled: true,
    description: "Local stack verification fixture",
    avg_eval_ns: 0,
    eval_samples: 0,
    created_at: now,
    updated_at: now,
  };
}

function fixtureDomain(
  id: ObjectId,
  input: {
    domain: string;
    targetUrl: string;
    teamId: ObjectId;
    userId?: ObjectId;
    accessControl: Record<string, unknown>;
    wafRules?: ReturnType<typeof domainWafRule>[];
    subdomains?: Record<string, unknown>[];
  },
  now: Date,
) {
  return {
    _id: id,
    ...(input.userId ? { user_id: input.userId } : {}),
    team_id: input.teamId,
    domain: input.domain,
    target_url: input.targetUrl,
    ssl_enabled: false,
    auto_ssl: false,
    access_control: input.accessControl,
    active: true,
    verified: true,
    verification_attempts: 0,
    waf_rules: input.wafRules || [],
    subdomains: input.subdomains || [],
    reverse_proxies: [],
    settings: {
      rate_limit: 100,
      cache_enabled: true,
      cache_ttl: 300,
      compression_enabled: true,
      log_level: "errors",
    },
    stats: {
      total_requests: 0,
      total_blocked: 0,
      bandwidth_used: 0,
    },
    created_at: now,
    updated_at: now,
  };
}

async function upsertReplacingConflicts(
  collection: Collection<Document>,
  doc: Record<string, unknown> & { _id: ObjectId },
  conflictFilter?: Document,
): Promise<void> {
  if (conflictFilter) {
    await collection.deleteMany({ ...conflictFilter, _id: { $ne: doc._id } });
  }
  await collection.replaceOne({ _id: doc._id }, doc, { upsert: true });
}

async function main(): Promise<void> {
  const mongoUri = buildMongoUri();
  const client = new MongoClient(mongoUri, {
    serverSelectionTimeoutMS: 5000,
    connectTimeoutMS: 5000,
  });

  const now = new Date();
  const [adminBcrypt, demoBcrypt] = await Promise.all([
    bcryptHash(ADMIN_PASSWORD),
    bcryptHash(DEMO_PASSWORD),
  ]);

  const adminScrypt = scryptHash(ADMIN_PASSWORD);
  const demoScrypt = scryptHash(DEMO_PASSWORD);

  try {
    await client.connect();
    const db = client.db(MONGO_DB);

    const users = db.collection("user");
    const accounts = db.collection("account");
    const sessions = db.collection("session");
    const twoFactor = db.collection("twoFactor");
    const teams = db.collection("teams");
    const domains = db.collection("domains");
    const proxyConfigs = db.collection("proxyconfigs");
    const wafRules = db.collection("waf_rules");
    const dnsRecords = db.collection("dnsrecords");
    const settings = db.collection("settings");

    const userFixtures = [
      {
        userId: ids.adminUser,
        accountId: ids.adminAccount,
        name: "admin",
        email: ADMIN_EMAIL,
        role: "admin",
        bcryptHash: adminBcrypt,
        scryptHash: adminScrypt,
        maxDomains: 5,
        teamId: ids.adminTeam,
      },
      {
        userId: ids.demoUser,
        accountId: ids.demoAccount,
        name: "demo",
        email: DEMO_EMAIL,
        role: "user",
        bcryptHash: demoBcrypt,
        scryptHash: demoScrypt,
        maxDomains: 5,
        teamId: ids.demoTeam,
      },
    ];

    // Remove only conflicting versions of these local fixture identities.
    const seedEmails = userFixtures.map((fixture) => fixture.email);
    const seedUserIds = userFixtures.map((fixture) => fixture.userId);
    const conflictingUsers = await users
      .find({ email: { $in: seedEmails }, _id: { $nin: seedUserIds } })
      .project<{ _id: ObjectId }>({ _id: 1 })
      .toArray();
    const conflictingUserIds = conflictingUsers.map((doc) => doc._id);
    if (conflictingUserIds.length > 0) {
      await Promise.all([
        accounts.deleteMany({ userId: { $in: conflictingUserIds } }),
        sessions.deleteMany({ userId: { $in: conflictingUserIds } }),
        twoFactor.deleteMany({ userId: { $in: conflictingUserIds } }),
      ]);
      await users.deleteMany({ _id: { $in: conflictingUserIds } });
    }

    for (const fixture of userFixtures) {
      const userIdHex = fixture.userId.toHexString();
      await Promise.all([
        accounts.deleteMany({
          _id: { $ne: fixture.accountId },
          $or: [
            { userId: fixture.userId },
            { accountId: userIdHex, providerId: "credential" },
          ],
        }),
        sessions.deleteMany({ userId: fixture.userId }),
        twoFactor.deleteMany({ userId: fixture.userId }),
      ]);

      await users.replaceOne(
        { _id: fixture.userId },
        {
          _id: fixture.userId,
          name: fixture.name,
          email: fixture.email,
          emailVerified: true,
          image: null,
          role: fixture.role,
          banned: false,
          twoFactorEnabled: false,
          password_hash: fixture.bcryptHash,
          zero_trust_enabled: true,
          experiments: [],
          domain_count: 0,
          max_domains: fixture.maxDomains,
          total_bandwidth: 0,
          total_requests: 0,
          createdAt: now,
          updatedAt: now,
        },
        { upsert: true },
      );

      await accounts.replaceOne(
        { _id: fixture.accountId },
        {
          _id: fixture.accountId,
          accountId: userIdHex,
          providerId: "credential",
          userId: fixture.userId,
          password: fixture.scryptHash,
          createdAt: now,
          updatedAt: now,
        },
        { upsert: true },
      );

      const slug = `@me-${userIdHex}`;
      await upsertReplacingConflicts(
        teams,
        {
          _id: fixture.teamId,
          name: `${fixture.name}'s Personal Team`,
          slug,
          description: "Your personal team",
          members: [
            {
              user_id: fixture.userId,
              role: "owner",
              joined_at: now,
            },
          ],
          invites: [],
          custom_roles: [],
          max_domains: fixture.maxDomains,
          max_members: 5,
          domain_count: 0,
          total_requests: 0,
          total_blocked: 0,
          total_bandwidth: 0,
          settings: {
            allow_member_invites: false,
            require_2fa: false,
            ip_whitelist: [],
            access_groups: [],
            webhooks: { events: [] },
            auth_methods: { magic_link: true, email_code: true },
            retention_days: 90,
            billing: {
              auto_recharge: true,
              billing_interval: "monthly",
              seat_count: 1,
            },
          },
          plan: "free",
          active: true,
          created_at: now,
          updated_at: now,
        },
        { slug },
      );
    }

    const frontend = "http://frontend:3000";

    const localDomains = [
      fixtureDomain(
        ids.localhostDomain,
        {
          domain: "localhost",
          targetUrl: frontend,
          teamId: ids.adminTeam,
          accessControl: { mode: "off", cidrs: [] },
        },
        now,
      ),
      fixtureDomain(
        ids.loopbackDomain,
        {
          domain: "127.0.0.1",
          targetUrl: frontend,
          teamId: ids.adminTeam,
          accessControl: { mode: "off", cidrs: [] },
        },
        now,
      ),
      fixtureDomain(
        ids.frontendLocalDomain,
        {
          domain: "frontend.local",
          targetUrl: frontend,
          teamId: ids.adminTeam,
          accessControl: { mode: "off", cidrs: [] },
        },
        now,
      ),
    ];

    const publicDomain = fixtureDomain(
      ids.publicDomain,
      {
        domain: "public.netgoat.test",
        targetUrl: frontend,
        teamId: ids.adminTeam,
        accessControl: { mode: "off", cidrs: [] },
        wafRules: [
          domainWafRule(
            "Block /blocked prefix",
            'request.path starts_with "/blocked"',
            "BLOCK",
            100,
            now,
          ),
          domainWafRule(
            "Block attack query parameter",
            'request.query["attack"] == "1"',
            "BLOCK",
            90,
            now,
          ),
          domainWafRule(
            "Allow API health check",
            'request.path == "/api/health"',
            "ALLOW",
            200,
            now,
          ),
        ],
        subdomains: [
          {
            _id: ids.publicApiSubdomain,
            subdomain: "api",
            full_domain: "api.public.netgoat.test",
            target_url: frontend,
            active: true,
            waf_rules: [
              domainWafRule(
                "Block /secret prefix on API",
                'request.path starts_with "/secret"',
                "BLOCK",
                100,
                now,
              ),
            ],
            access_control: { mode: "inherit", cidrs: [] },
            request_count: 0,
            blocked_count: 0,
            created_at: now,
            updated_at: now,
          },
        ],
      },
      now,
    );

    const ownerDomain = fixtureDomain(
      ids.ownerDomain,
      {
        domain: "owner.netgoat.test",
        targetUrl: frontend,
        teamId: ids.demoTeam,
        userId: ids.demoUser,
        accessControl: { mode: "off", cidrs: [], identity: "owner" },
        subdomains: [
          {
            _id: ids.ownerAppSubdomain,
            subdomain: "app",
            full_domain: "app.owner.netgoat.test",
            target_url: frontend,
            active: true,
            waf_rules: [],
            access_control: { mode: "inherit", cidrs: [] },
            request_count: 0,
            blocked_count: 0,
            created_at: now,
            updated_at: now,
          },
        ],
      },
      now,
    );

    const blockedDomain = fixtureDomain(
      ids.blockedDomain,
      {
        domain: "blocked.netgoat.test",
        targetUrl: frontend,
        teamId: ids.adminTeam,
        accessControl: {
          mode: "allowlist",
          cidrs: ["198.51.100.0/24"],
          identity: "public",
        },
      },
      now,
    );

    for (const domainDoc of [
      ...localDomains,
      publicDomain,
      ownerDomain,
      blockedDomain,
    ]) {
      await upsertReplacingConflicts(domains, domainDoc, {
        domain: domainDoc.domain,
      });
    }

    await upsertReplacingConflicts(proxyConfigs, {
      _id: ids.proxyConfig,
      team_id: ids.adminTeam,
      domain_id: ids.publicDomain,
      name: "api upstream",
      subdomain: "api",
      upstream_servers: [
        {
          url: frontend,
          weight: 1,
          max_fails: 3,
          fail_timeout: 30,
          backup: false,
          down: false,
          health_status: "unknown",
        },
      ],
      load_balancing: "round_robin",
      health_check: {
        enabled: true,
        interval: 30,
        timeout: 5,
        path: "/",
        expected_status: 200,
        fall: 3,
        rise: 2,
      },
      connect_timeout: 60,
      send_timeout: 60,
      read_timeout: 60,
      keepalive_timeout: 75,
      keepalive_requests: 100,
      max_idle_connections: 100,
      ssl_verify: true,
      ssl_protocols: ["TLSv1.2", "TLSv1.3"],
      custom_headers: [],
      preserve_host: true,
      path_rewrites: [],
      strip_path: false,
      buffer_requests: false,
      buffer_responses: false,
      buffer_size: 4096,
      retry_attempts: 0,
      retry_timeout: 0,
      websocket_enabled: false,
      total_requests: 0,
      total_errors: 0,
      avg_response_time: 0,
      enabled: true,
      createdAt: now,
      updatedAt: now,
    });

    await upsertReplacingConflicts(
      wafRules,
      {
        _id: ids.headerWafRule,
        name: "Test header block",
        expression: 'request.headers["x-netgoat-test"] == "block"',
        action: "BLOCK",
        priority: 80,
        language: "wafl",
        proxy_config_id: ids.proxyConfig,
        enabled: true,
        created_at: now,
        updated_at: now,
      },
      { name: "Test header block" },
    );

    const dnsFixtures = [
      {
        _id: ids.dnsRootA,
        team_id: ids.adminTeam,
        domain_id: ids.publicDomain,
        domain: "public.netgoat.test",
        type: "A",
        name: "@",
        value: "203.0.113.10",
        ttl: 300,
        proxied: true,
        active: true,
        propagated: true,
        last_checked: now,
        created_at: now,
        updated_at: now,
        created_by: ids.adminUser,
      },
      {
        _id: ids.dnsWwwA,
        team_id: ids.adminTeam,
        domain_id: ids.publicDomain,
        domain: "public.netgoat.test",
        type: "A",
        name: "www",
        value: "203.0.113.10",
        ttl: 300,
        proxied: true,
        active: true,
        propagated: true,
        last_checked: now,
        created_at: now,
        updated_at: now,
        created_by: ids.adminUser,
      },
      {
        _id: ids.dnsApiA,
        team_id: ids.adminTeam,
        domain_id: ids.publicDomain,
        domain: "public.netgoat.test",
        type: "A",
        name: "api",
        value: "203.0.113.20",
        ttl: 300,
        proxied: false,
        active: true,
        propagated: true,
        last_checked: now,
        created_at: now,
        updated_at: now,
        created_by: ids.adminUser,
      },
      {
        _id: ids.dnsTxt,
        team_id: ids.adminTeam,
        domain_id: ids.publicDomain,
        domain: "public.netgoat.test",
        type: "TXT",
        name: "@",
        value: "v=spf1 -all",
        ttl: 300,
        proxied: false,
        active: true,
        propagated: true,
        last_checked: now,
        created_at: now,
        updated_at: now,
        created_by: ids.adminUser,
      },
    ];
    const fixtureDnsIds = dnsFixtures.map((record) => record._id);
    await dnsRecords.deleteMany({
      domain: "public.netgoat.test",
      _id: { $nin: fixtureDnsIds },
    });
    for (const record of dnsFixtures) {
      await dnsRecords.replaceOne({ _id: record._id }, record, {
        upsert: true,
      });
    }

    await settings.deleteMany({
      _id: { $ne: ids.settings },
      $or: [{ key: { $exists: false } }, { key: null }, { key: "" }],
    });
    await settings.replaceOne(
      { _id: ids.settings },
      {
        _id: ids.settings,
        siteName: "NetGoat",
        registrationEnabled: true,
        maintenanceMode: false,
        sentryEnabled: false,
        sentryDsn: "",
        proEnabled: false,
        dnsEnabled: true,
        reverseProxyEnabled: true,
        zeroTrustEnabled: true,
        casEnabled: true,
        agentUsersConfigured: true,
        agentUserDomainsConfigured: true,
        pluginsConfigured: true,
        plugins: { installations: [] },
        userDomainLimit: 3,
        dnsRecordLimit: 50,
        organizationLimit: 1,
        auditLogRetentionDays: 30,
        globalBannerEnabled: false,
        globalBannerText: "",
        globalBannerVariant: "info",
        featureFlags: [],
        agentConfig: agentConfig(),
        createdAt: now,
        updatedAt: now,
      },
      { upsert: true },
    );

    const [userCount, accountCount, teamCount, domainCount, wafCount, dnsCount, settingsCount] =
      await Promise.all([
        users.countDocuments({ _id: { $in: seedUserIds } }),
        accounts.countDocuments({
          _id: { $in: [ids.adminAccount, ids.demoAccount] },
        }),
        teams.countDocuments({ _id: { $in: [ids.adminTeam, ids.demoTeam] } }),
        domains.countDocuments({
          _id: {
            $in: [
              ids.localhostDomain,
              ids.loopbackDomain,
              ids.frontendLocalDomain,
              ids.publicDomain,
              ids.ownerDomain,
              ids.blockedDomain,
            ],
          },
        }),
        wafRules.countDocuments({ _id: ids.headerWafRule }),
        dnsRecords.countDocuments({ _id: { $in: fixtureDnsIds } }),
        settings.countDocuments({ _id: ids.settings }),
      ]);

    console.log(
      `Seeded local fixtures: ${userCount} users, ${accountCount} accounts, ${teamCount} teams, ${domainCount} domains, ${wafCount} global WAF rule, ${dnsCount} DNS records, ${settingsCount} settings document`,
    );
  } finally {
    await client.close();
  }
}

if (import.meta.main) {
  main().catch((error: unknown) => {
    console.error(
      error instanceof Error ? error.message : "Local fixture seeding failed",
    );
    process.exitCode = 1;
  });
}
