import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

import {
  bootstrapSlipwayRuntime,
  buildLiskovRuntimeBootstrapRequest,
  buildLiskovSecretBootstrapRequest,
  classifyLiskovRuntimeBootstrapFailure,
  createAcurastHttpPostFetch,
  createAcurastRuntimeAdapter,
  DEFAULT_LISKOV_SECRETS_URL,
  decryptProofLogRecord,
  generateProofLogEncryptionKey,
  liskovSignedBootstrapUrls,
  liskovRuntimeBootstrapRequestMessage,
  liskovSecretBootstrapRequestMessage,
  loadLiskovRuntimeBootstrap,
  parseLiskovRuntimeBootstrapResponse,
  SlipwayRuntimeNotReadyError,
  lockboxEncryptedPayloadDigest,
  lockboxRuntimeResponseAad,
  type BlackboxLogBatch,
  type LockboxRuntimeJobSecretPlaintextPayload,
  type RuntimeIdentityProvider
} from "../src/index.js";

type LockboxPlaintextSecret = LockboxRuntimeJobSecretPlaintextPayload["secrets"][number];
const APPLICATION_UID = "app-0123456789abcdef0123456789abcdef";
const contextBootstrapFixture = JSON.parse(readFileSync(new URL("./fixtures/runtime-bootstrap-context.json", import.meta.url), "utf8"));

describe("runtime context bootstrap", () => {
  it("parses optional v2 context and tolerates older servers", () => {
    const parsed = parseLiskovRuntimeBootstrapResponse(contextBootstrapFixture);
    assert.deepEqual(parsed.context, contextBootstrapFixture.context);
    const { context: _context, ...older } = contextBootstrapFixture;
    assert.equal(parseLiskovRuntimeBootstrapResponse(older).context, undefined);
    const { applicationUid: _uid, ...v1 } = older;
    assert.equal(parseLiskovRuntimeBootstrapResponse({ ...v1,
      domain: "proof.liskov.runtime-bootstrap-response.v1" }).context, undefined);
  });

  it("drops malformed context and records a breadcrumb without passing the value", () => {
    for (const context of [null, [], { ...contextBootstrapFixture.context, serverTimeMs: "bad" }]) {
      const breadcrumbs: unknown[][] = [];
      const parsed = parseLiskovRuntimeBootstrapResponse({ ...contextBootstrapFixture, context }, {
        onInvalidContext: (...args) => { breadcrumbs.push(args); }
      });
      assert.equal(parsed.context, undefined);
      assert.equal(parsed.jobId, "job-1");
      assert.deepEqual(breadcrumbs, [[]]);
    }
  });

  it("caches bootstrap context, replaces it only after success, and never logs or polls it", async () => {
    const dek = generateProofLogEncryptionKey();
    const loggingRecords: unknown[] = [];
    const diagnosticRecords: unknown[] = [];
    const paths: string[] = [];
    let refreshes = 0;
    let timers = 0;
    let byte = 6;
    const refreshed = { ...contextBootstrapFixture.context, serverTimeMs: 2000,
      network: { ...contextBootstrapFixture.context.network, observedWanIp: "203.0.113.43" } };
    const handle = await bootstrapSlipwayRuntime({
      env: { BLACKBOX_LOG_CONFIG: JSON.stringify({ factoryToken: "bbx_sf_test_secret",
        baseUrl: "https://logging.slipway.proof.computer", applicationId: "generic-worker", dek }) },
      std: blackboxRuntimeStd(), identityProvider: fakeIdentityProvider(),
      bootstrap: { mode: "signed", coreUrl: "https://core.test" },
      secrets: { mode: "off" }, logging: { mode: "required", spoolMode: "memory" },
      runtimeHealth: { intervalMs: 0 }, nowMs: () => 1000,
      randomBytes: (size) => new Uint8Array(size).fill(++byte),
      diagnostics: (event) => { diagnosticRecords.push(event); },
      setTimeoutImpl: ((...args: Parameters<typeof setTimeout>) => {
        timers++;
        return setTimeout(...args);
      }) as typeof setTimeout,
      fetchImpl: (async (url, init) => {
        const path = new URL(String(url)).pathname;
        paths.push(path);
        if (path === "/api/jobs/runtime-bootstrap") return jsonResponse(contextBootstrapFixture);
        if (path === "/api/jobs/runtime-diagnostics") {
          diagnosticRecords.push(JSON.parse(String(init?.body)));
          return jsonResponse({ ok: true });
        }
        if (path === "/api/jobs/runtime-context") {
          refreshes++;
          if (refreshes === 2) return new Response(JSON.stringify({ error: "runtime_context_rate_limited" }), { status: 429 });
          const request = JSON.parse(String(init?.body));
          return jsonResponse({ ok: true, domain: "proof.liskov.runtime-context-response.v1", requestNonce: request.nonce,
            jobId: request.jobId, processorId: request.processorId, applicationUid: APPLICATION_UID, context: refreshed });
        }
        if (path.endsWith("/job-sinks")) return blackboxRegistration("context-test");
        if (path.endsWith("/events")) {
          const batch = JSON.parse(String(init?.body)) as BlackboxLogBatch;
          loggingRecords.push(...batch.encrypted.map((item) => decryptProofLogRecord(dek, item)));
          return blackboxWriteResponse(init);
        }
        throw new Error(`Unexpected path ${path}`);
      }) as typeof fetch
    });
    try {
      assert.deepEqual(handle.context, contextBootstrapFixture.context);
      assert.ok(Object.isFrozen(handle.context));
      assert.equal(paths.includes("/api/jobs/runtime-context"), false);
      await handle.log("context-test", { ok: true });
      assert.equal(loggingRecords.length, 1); // Exercise the logger stub before checking no extra writes.
      const loggerCalls = loggingRecords.length;
      const diagnosticCalls = diagnosticRecords.length;
      const scheduled = timers;
      assert.deepEqual(await handle.refreshRuntimeContext(), refreshed);
      assert.deepEqual(handle.context, refreshed);
      await assert.rejects(handle.refreshRuntimeContext(), { name: "LiskovRuntimeContextRefusedError", retryable: true });
      assert.deepEqual(handle.context, refreshed);
      await new Promise<void>((resolve) => setImmediate(resolve));
      assert.equal(refreshes, 2);
      assert.equal(timers, scheduled);
      assert.equal(loggingRecords.length, loggerCalls);
      assert.equal(diagnosticRecords.length, diagnosticCalls);
      const records = JSON.stringify([loggingRecords, diagnosticRecords]);
      assert.equal(records.includes("203.0.113.42"), false);
      assert.equal(records.includes("203.0.113.43"), false);
      assert.equal(records.includes("proof.liskov.runtime-context.v1"), false);
    } finally { handle.stop(); }
  });

  it("reports malformed optional context without failing bootstrap or leaking the IP", async () => {
    const events: Array<{ code?: string }> = [];
    const handle = await bootstrapSlipwayRuntime({
      env: {}, identityProvider: fakeIdentityProvider(), bootstrap: { mode: "signed", coreUrl: "https://core.test" },
      secrets: { mode: "off" }, logging: { mode: "off" }, runtimeHealth: { intervalMs: 0 },
      diagnostics: (event) => { events.push(event); },
      fetchImpl: (async (url) => new URL(String(url)).pathname === "/api/jobs/runtime-bootstrap"
        ? jsonResponse({ ...contextBootstrapFixture,
          context: { ...contextBootstrapFixture.context, serverTimeMs: "203.0.113.42" } })
        : jsonResponse({ ok: true })) as typeof fetch
    });
    try {
      assert.equal(handle.context, undefined);
      assert.equal(events.filter((event) => event.code === "runtime_context_invalid").length, 1);
      assert.equal(JSON.stringify(events).includes("203.0.113.42"), false);
    } finally { handle.stop(); }
  });

  it("allows an explicit refresh against an older bootstrap without context", async () => {
    const { context: _context, ...older } = contextBootstrapFixture;
    const handle = await bootstrapSlipwayRuntime({
      env: {}, identityProvider: fakeIdentityProvider(), bootstrap: { mode: "signed", coreUrl: "https://core.test" },
      secrets: { mode: "off" }, logging: { mode: "off" }, runtimeHealth: { intervalMs: 0 },
      fetchImpl: (async (url, init) => {
        const path = new URL(String(url)).pathname;
        if (path === "/api/jobs/runtime-bootstrap") return jsonResponse(older);
        if (path === "/api/jobs/runtime-context") {
          const request = JSON.parse(String(init?.body));
          return jsonResponse({ ok: true, domain: "proof.liskov.runtime-context-response.v1", requestNonce: request.nonce,
            jobId: request.jobId, processorId: request.processorId, applicationUid: APPLICATION_UID,
            context: contextBootstrapFixture.context });
        }
        return jsonResponse({ ok: true });
      }) as typeof fetch
    });
    try {
      assert.equal(handle.context, undefined);
      assert.deepEqual(await handle.refreshRuntimeContext(), contextBootstrapFixture.context);
      assert.deepEqual(handle.context, contextBootstrapFixture.context);
    } finally { handle.stop(); }
  });

  it("refuses refresh before a signed bootstrap binds the job", async () => {
    let calls = 0;
    const handle = await bootstrapSlipwayRuntime({ env: {}, bootstrap: { mode: "off" }, logging: { mode: "off" },
      identityProvider: fakeIdentityProvider(), fetchImpl: (async () => { calls++; return jsonResponse({}); }) as typeof fetch });
    try {
      assert.equal(handle.context, undefined);
      await assert.rejects(handle.refreshRuntimeContext(), SlipwayRuntimeNotReadyError);
      assert.equal(calls, 0);
    } finally { handle.stop(); }
  });
});

describe("top-level Slipway runtime bootstrap", () => {
  it("loads Slipway runtime env before Lockbox secrets and returns a refresh handle", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42"
      }),
      LISKOV_LOCKBOX_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://lockbox.test",
        a: "generic-worker",
        g: "grant-1",
        p: "1".repeat(64),
        d: "42",
        s: ["api-token"]
      })
    };
    const order: string[] = [];
    const identityProvider = fakeIdentityProvider();
    const handle = await bootstrapSlipwayRuntime({
      env,
      identityProvider,
      nowMs: () => 1_000,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        // ADR-0003 5b: signed runtime-diagnostics check-ins now flow without a token; they're
        // best-effort observability, orthogonal to the bootstrap ordering asserted here.
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
        order.push(parsed.pathname);
        if (parsed.pathname === "/api/jobs/runtime-env") {
          return jsonResponse(runtimeEnvResponse());
        }
        const request = JSON.parse(String(init?.body)) as { requestedSecretIds: string[] };
        return jsonResponse(lockboxResponse(request));
      }) as typeof fetch
    });
    try {
      assert.deepEqual(order, ["/api/jobs/runtime-env", "/api/jobs/secret-requests"]);
      assert.equal(env.RUNTIME_VALUE, "ok");
      assert.equal(env.API_TOKEN, "secret");
      assert.equal(handle.runtimeEnv?.response.revision, "runtime-revision-1");
      assert.equal(handle.lockbox?.installed.env[0]?.name, "API_TOKEN");
    } finally {
      handle.stop();
    }
  });

  it("does not implicitly allowlist bootstrap hosts before network requests", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42"
      }),
      LISKOV_LOCKBOX_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://lockbox.test",
        a: "generic-worker",
        g: "grant-1",
        p: "1".repeat(64),
        d: "42",
        s: ["api-token"]
      })
    };
    const order: string[] = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      std: {
        net: {
          addAllowedHostnames: async (hostnames) => {
            order.push(`allow:${hostnames.join(",")}`);
          }
        }
      },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
        order.push(`fetch:${parsed.pathname}`);
        if (parsed.pathname === "/api/jobs/runtime-env") {
          return jsonResponse(runtimeEnvResponse());
        }
        const request = JSON.parse(String(init?.body)) as { requestedSecretIds: string[] };
        return jsonResponse(lockboxResponse(request));
      }) as typeof fetch
    });
    try {
      assert.deepEqual(order, [
        "fetch:/api/jobs/runtime-env",
        "fetch:/api/jobs/secret-requests"
      ]);
    } finally {
      handle.stop();
    }
  });

  it("does not call Acurast hostname allowlisting when it is present", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42"
      })
    };
    let fetchedRuntimeEnv = false;
    let allowlistCalled = false;
    const startedAt = Date.now();
    const handle = await bootstrapSlipwayRuntime({
      env,
      std: {
        net: {
          addAllowedHostnames: () => {
            allowlistCalled = true;
            return new Promise<never>(() => undefined);
          }
        }
      },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      fetchImpl: (async (url) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
        fetchedRuntimeEnv = parsed.pathname === "/api/jobs/runtime-env";
        return jsonResponse(runtimeEnvResponse());
      }) as typeof fetch
    });
    try {
      assert.equal(fetchedRuntimeEnv, true);
      assert.equal(allowlistCalled, false);
      assert.ok(Date.now() - startedAt < 2_500);
    } finally {
      handle.stop();
    }
  });

  it("defaults signed secret bootstrap to the Liskov secrets host", () => {
    assert.equal(DEFAULT_LISKOV_SECRETS_URL, "https://secrets.liskov.proof.computer");
    assert.equal(liskovSignedBootstrapUrls({ env: {} }).secretsUrl, "https://secrets.liskov.proof.computer");
  });

  it("matches v2 bootstrap canonical bytes and fails closed on response downgrade", async () => {
    const identityProvider = fakeIdentityProvider();
    const runtimeRequest = await buildLiskovRuntimeBootstrapRequest({
      identityProvider,
      nowMs: 1_000,
      nonce: "runtime-nonce"
    });
    assert.equal(
      Buffer.from(liskovRuntimeBootstrapRequestMessage(runtimeRequest)).toString("utf8"),
      '{"domain":"proof.liskov.runtime-bootstrap-request.v2","expiresAtMs":61000,"issuedAtMs":1000,"jobId":"job-1","nonce":"runtime-nonce","processorId":"processor-1"}'
    );
    const secretRequest = await buildLiskovSecretBootstrapRequest({
      identityProvider,
      nowMs: 1_000,
      nonce: "secret-nonce"
    });
    assert.equal(
      Buffer.from(liskovSecretBootstrapRequestMessage(secretRequest)).toString("utf8"),
      `{"domain":"proof.liskov.secret-bootstrap-request.v2","expiresAtMs":61000,"issuedAtMs":1000,"jobId":"job-1","nonce":"secret-nonce","processorId":"processor-1","responseEncryptionKey":"${"ab".repeat(33)}"}`
    );

    await assert.rejects(() => loadLiskovRuntimeBootstrap({
      identityProvider,
      coreUrl: "https://liskov.test",
      nowMs: () => 1_000,
      randomBytes: (size) => new Uint8Array(size).fill(7),
      fetchImpl: (async () => jsonResponse({
        ...liskovRuntimeBootstrapResponse(),
        domain: "proof.liskov.runtime-bootstrap-response.v1",
        applicationUid: undefined
      })) as typeof fetch
    }), /protocol downgrade/u);
  });

  it("discovers runtime env and secrets with signed Liskov bootstrap when env bootstrap is absent", async () => {
    const env: Record<string, string | undefined> = {};
    const order: string[] = [];
    const signedMessages: string[] = [];
    const diagnosticBodies: Record<string, unknown>[] = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      bootstrap: {
        coreUrl: "https://liskov.test",
        secretsUrl: "https://secrets.liskov.test"
      },
      identityProvider: fakeIdentityProvider(plaintextPayload(), { signedMessages }),
      nowMs: () => 1_000,
      randomBytes: (size) => new Uint8Array(size).fill(7),
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        const request = JSON.parse(String(init?.body)) as Record<string, unknown>;
        // ADR-0003 5b: signed runtime-diagnostics check-ins now flow without a token; they're
        // best-effort observability, orthogonal to the bootstrap ordering asserted here.
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          diagnosticBodies.push(request);
          return jsonResponse({ ok: true });
        }
        order.push(parsed.pathname);
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
          assert.equal(request.domain, "proof.liskov.runtime-bootstrap-request.v2");
          assert.equal(request.applicationId, undefined);
          assert.equal(request.policyDigest, undefined);
          return jsonResponse(liskovRuntimeBootstrapResponse());
        }
        if (parsed.pathname === "/api/jobs/runtime-env") {
          assert.equal(request.applicationId, "generic-worker");
          assert.equal(request.policyDigest, "1".repeat(64));
          assert.equal(request.applicationUid, APPLICATION_UID);
          return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
        }
        if (parsed.pathname === "/api/jobs/secret-bootstrap") {
          assert.equal(request.domain, "proof.liskov.secret-bootstrap-request.v2");
          assert.equal(request.grantId, undefined);
          assert.equal(request.responseEncryptionKey, "ab".repeat(33));
          return jsonResponse(liskovSecretBootstrapResponse());
        }
        if (parsed.pathname === "/api/jobs/secret-requests") {
          assert.equal(request.grantId, "grant-1");
          return jsonResponse(lockboxResponse(request as { requestedSecretIds: string[] }));
        }
        throw new Error(`unexpected path ${parsed.pathname}`);
      }) as typeof fetch
    });
    try {
      assert.deepEqual(order, [
        "/api/jobs/runtime-bootstrap",
        "/api/jobs/secret-bootstrap",
        "/api/jobs/runtime-env",
        "/api/jobs/secret-requests"
      ]);
      assert.equal(env.RUNTIME_VALUE, "ok");
      assert.equal(env.API_TOKEN, "secret");
      assert.equal(handle.runtimeEnv?.response.revision, "runtime-revision-1");
      assert.equal(handle.lockbox?.installed.env[0]?.name, "API_TOKEN");
      assert.equal(handle.status().capabilities.runtimeEnv.state, "ready");
      assert.equal(handle.status().capabilities.secrets.state, "ready");
      assert.equal(handle.status().applicationUid, APPLICATION_UID);
      const runtimeBootstrapMessage = JSON.parse(signedMessages[0]!) as Record<string, unknown>;
      const secretBootstrapMessage = JSON.parse(signedMessages[1]!) as Record<string, unknown>;
      const runtimeDiagnosticMessage = JSON.parse(signedMessages[2]!) as Record<string, unknown>;
      assert.equal(runtimeBootstrapMessage.domain, "proof.liskov.runtime-bootstrap-request.v2");
      assert.equal(runtimeBootstrapMessage.applicationId, undefined);
      assert.equal(secretBootstrapMessage.domain, "proof.liskov.secret-bootstrap-request.v2");
      assert.equal(secretBootstrapMessage.responseEncryptionKey, "ab".repeat(33));
      assert.equal(runtimeDiagnosticMessage.domain, "proof.liskov.runtime-diagnostic.v4");
      assert.equal(runtimeDiagnosticMessage.applicationUid, APPLICATION_UID);
      assert.equal(runtimeDiagnosticMessage.runtimeInstanceId, "07".repeat(16));
      assert.equal(runtimeDiagnosticMessage.stage, "runtime.start");
      const startDiagnostic = diagnosticBodies.find((body) => body.stage === "runtime.start");
      assert.ok(startDiagnostic);
      assert.equal(startDiagnostic.token, undefined);
      assert.equal(startDiagnostic.signature, "0x" + "11".repeat(64));
      assert.equal(startDiagnostic.jobId, "job-1");
      assert.equal(startDiagnostic.processorId, "processor-1");
      assert.equal((startDiagnostic.attrs as Record<string, unknown>).applicationUid, APPLICATION_UID);
    } finally {
      handle.stop();
    }
  });

  it("keeps the signed health loop when core delivers no runtime environment", async () => {
    // BKLG-20260907-vq4x: a V5 job with no slipway-delivered environment got
    // `runtimeEnv.enabled: false`, which used to drop the whole runtime config
    // and with it the 30 s health loop — so core never heard from a healthy
    // runtime after bootstrap and reported every one as contact lost.
    const env: Record<string, string | undefined> = {};
    const paths: string[] = [];
    const diagnosticBodies: Record<string, unknown>[] = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      bootstrap: { coreUrl: "https://liskov.test" },
      secrets: { mode: "off" },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      randomBytes: (size) => new Uint8Array(size).fill(7),
      runtimeHealth: { intervalMs: 0 },
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        const request = JSON.parse(String(init?.body)) as Record<string, unknown>;
        paths.push(parsed.pathname);
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          diagnosticBodies.push(request);
          return jsonResponse({ ok: true });
        }
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
          return jsonResponse({
            ...liskovRuntimeBootstrapResponse(),
            runtimeEnv: { enabled: false, url: "https://slipway.test" },
            secrets: { required: false, url: "https://secrets.liskov.test" }
          });
        }
        throw new Error(`unexpected path ${parsed.pathname}`);
      }) as typeof fetch
    });
    try {
      assert.ok(!paths.includes("/api/jobs/runtime-env"), "no environment is requested");
      assert.equal(handle.status().capabilities.runtimeEnv.state, "off");
      assert.ok(handle.runtimeHealth, "the signed health loop exists without an environment");
      await handle.runtimeHealth.sendNow();
      const health = diagnosticBodies.find((body) => body.stage === "runtime.health");
      assert.ok(health, "a signed runtime.health check-in was sent");
      assert.equal(health.domain, "proof.liskov.runtime-diagnostic.v4");
      assert.equal(health.runtimeInstanceId, "07".repeat(16));
      assert.equal(health.applicationUid, APPLICATION_UID);
      assert.equal(health.status, "info");
    } finally {
      handle.stop();
    }
  });

  for (const applicationReadiness of [undefined, false, true]) {
    it(`reports application readiness only when opted in (${applicationReadiness})`, async () => {
      const diagnosticBodies: Record<string, unknown>[] = [];
      const handle = await bootstrapSlipwayRuntime({
        env: {},
        bootstrap: { coreUrl: "https://liskov.test" },
        secrets: { mode: "off" },
        logging: { mode: "off" },
        runtimeHealth: { intervalMs: 0 },
        applicationReadiness,
        onCease() {},
        identityProvider: fakeIdentityProvider(),
        nowMs: () => 1_000,
        randomBytes: (size) => new Uint8Array(size).fill(7),
        fetchImpl: (async (url, init) => {
          const path = new URL(String(url)).pathname;
          if (path === "/api/jobs/runtime-bootstrap") {
            return jsonResponse({
              ...liskovRuntimeBootstrapResponse(),
              runtimeEnv: { enabled: false, url: "https://slipway.test" }
            });
          }
          if (path === "/api/jobs/runtime-diagnostics") {
            diagnosticBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
            return jsonResponse({ ok: true });
          }
          throw new Error(`unexpected path ${path}`);
        }) as typeof fetch
      });
      try {
        const start = diagnosticBodies.find((body) => body.stage === "runtime.start");
        assert.ok(start);
        assert.equal(Object.keys(start.attrs as object).length, applicationReadiness ? 21 : 20);
        assert.ok(handle.runtimeHealth);
        await handle.runtimeHealth.sendNow();
        assert.equal(diagnosticBodies.at(-1)?.stage, "runtime.health");
        for (const body of diagnosticBodies) {
          assert.equal(body.domain, "proof.liskov.runtime-diagnostic.v4");
          const attrs = body.attrs as Record<string, unknown>;
          assert.equal(attrs.applicationReadiness, applicationReadiness ? "pending" : undefined);
          assert.equal(attrs.capabilities, "cooperative_cease.v1");
          assert.ok(Object.keys(attrs).length <= 32);
        }
        // SDK readiness is independent of the application's pending report.
        assert.equal(handle.status().ready, true);
        assert.equal((await handle.whenReady()).ready, true);
        const beforeReady = diagnosticBodies.length;
        assert.doesNotThrow(() => { handle.applicationReady(); handle.applicationReady(); });
        assert.equal(diagnosticBodies.length, beforeReady);
        for (let beat = 0; beat < 2; beat += 1) await handle.runtimeHealth.sendNow();
        await handle.diagnostics.report({ stage: "application.serving", status: "succeeded" });
        for (const body of diagnosticBodies.slice(beforeReady)) {
          const attrs = body.attrs as Record<string, unknown>;
          assert.equal(attrs.applicationReadiness, applicationReadiness ? "ready" : undefined);
          assert.equal(attrs.capabilities, "cooperative_cease.v1");
        }
        assert.equal(handle.status().ready, true);
        assert.equal((await handle.whenReady()).ready, true);
      } finally {
        handle.stop();
      }
      assert.doesNotThrow(() => handle.applicationReady());
    });
  }

  it("passes cooperative cease through the supported bootstrap options", async () => {
    const diagnosticBodies: Record<string, unknown>[] = [];
    let ceaseCalls = 0;
    let acknowledged!: () => void;
    const acknowledgement = new Promise<void>((resolve) => { acknowledged = resolve; });
    const control = {
      schema: "proof.liskov.runtime-control.v1",
      command: {
        kind: "cease",
        commandId: "cease-bootstrap-1",
        reason: "rollout_started",
        issuedAtMs: 999,
        expiresAtMs: 61_000,
        binding: {
          applicationUid: APPLICATION_UID,
          policyDigest: "1".repeat(64),
          deploymentId: "42",
          jobId: "job-1",
          runtimeInstanceId: "07".repeat(16)
        }
      }
    };
    const handle = await bootstrapSlipwayRuntime({
      env: {},
      bootstrap: { coreUrl: "https://liskov.test" },
      secrets: { mode: "off" },
      runtimeHealth: { intervalMs: 0 },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      randomBytes: (size) => new Uint8Array(size).fill(7),
      async onCease(command) {
        ceaseCalls += 1;
        assert.equal(command.commandId, "cease-bootstrap-1");
      },
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
          return jsonResponse(liskovRuntimeBootstrapResponse());
        }
        if (parsed.pathname === "/api/jobs/runtime-env") {
          return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
        }
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          diagnosticBodies.push(body);
          if (body.stage === "runtime.ceased") acknowledged();
          return jsonResponse(body.stage === "runtime.start" ? { ok: true, control } : { ok: true });
        }
        throw new Error(`unexpected path ${parsed.pathname}`);
      }) as typeof fetch
    });
    try {
      await acknowledgement;
      assert.equal(ceaseCalls, 1);
      const start = diagnosticBodies.find((body) => body.stage === "runtime.start");
      assert.equal((start?.attrs as Record<string, unknown>).capabilities, "cooperative_cease.v1");
      assert.equal(diagnosticBodies.filter((body) => body.stage === "runtime.ceased").length, 1);
    } finally {
      handle.stop();
    }
  });

  it("replaces legacy handoff configs with UID-bound signed bootstrap authority", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://legacy-slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42"
      }),
      LISKOV_LOCKBOX_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://legacy-lockbox.test",
        a: "generic-worker",
        g: "grant-1",
        p: "1".repeat(64),
        d: "42",
        s: ["api-token"]
      })
    };
    const paths: string[] = [];
    const signedMessages: string[] = [];
    const diagnosticBodies: Record<string, unknown>[] = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      bootstrap: {
        mode: "signed",
        coreUrl: "https://liskov.test",
        secretsUrl: "https://secrets.liskov.test"
      },
      secrets: { mode: "required" },
      identityProvider: fakeIdentityProvider(plaintextPayload(), { signedMessages }),
      nowMs: () => 1_000,
      randomBytes: (size) => new Uint8Array(size).fill(7),
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        const request = JSON.parse(String(init?.body)) as Record<string, unknown>;
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          diagnosticBodies.push(request);
          return jsonResponse({ ok: true });
        }
        paths.push(parsed.pathname);
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
          return jsonResponse(liskovRuntimeBootstrapResponse());
        }
        if (parsed.pathname === "/api/jobs/secret-bootstrap") {
          return jsonResponse(liskovSecretBootstrapResponse());
        }
        if (parsed.pathname === "/api/jobs/runtime-env") {
          assert.equal(request.domain, "proof.liskov.runtime-env-request.v2");
          assert.equal(request.applicationUid, APPLICATION_UID);
          return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
        }
        if (parsed.pathname === "/api/jobs/secret-requests") {
          assert.equal(request.domain, "proof.lockbox.job-secret-request.v2");
          assert.equal(request.applicationUid, APPLICATION_UID);
          return jsonResponse(lockboxResponse(request as {
            requestedSecretIds: string[];
            domain?: string;
            applicationUid?: string;
          }));
        }
        throw new Error(`unexpected path ${parsed.pathname}`);
      }) as typeof fetch
    });
    try {
      assert.deepEqual(paths, [
        "/api/jobs/runtime-bootstrap",
        "/api/jobs/secret-bootstrap",
        "/api/jobs/runtime-env",
        "/api/jobs/secret-requests"
      ]);
      assert.equal(env.RUNTIME_VALUE, "ok");
      assert.equal(env.API_TOKEN, "secret");
      const runtimeDiagnosticMessage = JSON.parse(signedMessages[2]!) as Record<string, unknown>;
      assert.equal(runtimeDiagnosticMessage.domain, "proof.liskov.runtime-diagnostic.v4");
      assert.equal(runtimeDiagnosticMessage.applicationUid, APPLICATION_UID);
      assert.equal(runtimeDiagnosticMessage.runtimeInstanceId, "07".repeat(16));
      const startDiagnostic = diagnosticBodies.find((body) => body.stage === "runtime.start");
      assert.equal(startDiagnostic?.domain, "proof.liskov.runtime-diagnostic.v4");
      assert.equal(startDiagnostic?.applicationUid, APPLICATION_UID);
    } finally {
      handle.stop();
    }
  });

  it("replaces stale cross-job Blackbox config before background logging attaches", async () => {
    const staleDek = generateProofLogEncryptionKey();
    const currentDek = generateProofLogEncryptionKey();
    const currentConfig = JSON.stringify({
      sinkId: "sink-current",
      jobId: "job-1",
      writeUrl: "https://logging.slipway.proof.computer/v1/sinks/sink-current/events",
      resumeUrl: "https://logging.slipway.proof.computer/v1/sinks/sink-current/resume",
      dek: currentDek
    });
    const payload = plaintextPayload([{
      secretId: "blackbox-log-config",
      versionId: "version-blackbox-current",
      target: "env",
      name: "BLACKBOX_LOG_CONFIG",
      required: true,
      bundleId: "blackbox-log-config",
      value: currentConfig
    }]);
    const env: Record<string, string | undefined> = {
      BLACKBOX_LOG_CONFIG: JSON.stringify({
        sinkId: "sink-stale",
        jobId: "job-stale",
        writeUrl: "https://logging.slipway.proof.computer/v1/sinks/sink-stale/events",
        resumeUrl: "https://logging.slipway.proof.computer/v1/sinks/sink-stale/resume",
        dek: staleDek
      })
    };
    const timers: Array<{ delayMs?: number; callback: () => void }> = [];
    const loggingPaths: string[] = [];
    const batches: BlackboxLogBatch[] = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      bootstrap: {
        coreUrl: "https://liskov.test",
        secretsUrl: "https://secrets.liskov.test"
      },
      secrets: {
        mode: "background",
        retry: { intervalMs: 25, maxAttempts: 2, maxElapsedMs: 1_000 }
      },
      logging: { mode: "background", spoolMode: "memory" },
      identityProvider: fakeIdentityProvider(payload),
      nowMs: () => 1_000,
      randomBytes: (size) => new Uint8Array(size).fill(7),
      setTimeoutImpl: (((callback: () => void, delayMs?: number) => {
        timers.push({ delayMs, callback });
        return { unref() {} };
      }) as unknown) as typeof setTimeout,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
          return jsonResponse(liskovRuntimeBootstrapResponse());
        }
        if (parsed.pathname === "/api/jobs/secret-bootstrap") {
          return jsonResponse(liskovSecretBootstrapResponse(["blackbox-log-config"]));
        }
        if (parsed.pathname === "/api/jobs/runtime-env") return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
        if (parsed.pathname === "/api/jobs/secret-requests") {
          const request = JSON.parse(String(init?.body)) as { requestedSecretIds: string[] };
          return jsonResponse(lockboxResponse(request, payload));
        }
        loggingPaths.push(parsed.pathname);
        if (parsed.pathname.endsWith("/resume")) {
          return jsonResponse({
            ok: true,
            sinkId: "sink-current",
            chain: { nextSequence: 1, previousHash: null }
          });
        }
        batches.push(JSON.parse(String(init?.body)) as BlackboxLogBatch);
        return blackboxWriteResponse(init);
      }) as typeof fetch
    });
    try {
      await handle.log("before-current-grant");
      assert.deepEqual(loggingPaths, [], "does not attach the ambient stale config");

      const backgroundLoad = timers.find((timer) => timer.delayMs === 0);
      assert.ok(backgroundLoad);
      backgroundLoad.callback();
      await flushAsyncWork();
      await flushAsyncWork();

      assert.equal(env.BLACKBOX_LOG_CONFIG, currentConfig);
      assert.deepEqual(loggingPaths, [
        "/v1/sinks/sink-current/resume",
        "/v1/sinks/sink-current/events"
      ]);
      assert.equal(batches[0]?.sinkId, "sink-current");
      assert.equal(batches[0]?.jobId, "job-1");
      const record = decryptProofLogRecord<Record<string, unknown>>(
        currentDek,
        batches[0]!.encrypted[0]!
      );
      assert.equal(record.event, "before-current-grant");
      assert.equal(record.applicationUid, APPLICATION_UID);
    } finally {
      handle.stop();
    }
  });

  it("does not touch legacy environment lookup before signed bootstrap", async () => {
    const env: Record<string, string | undefined> = {};
    const order: string[] = [];
    const std = {
      job: {
        getId: () => "job-1",
        getEncryptionKeys: () => ({ p256: "0x" + "ab".repeat(33) })
      },
      device: {
        getAddress: () => "processor-1"
      },
      signers: {
        ed25519: {
          sign: () => "0x" + "11".repeat(64)
        },
        secp256r1: {
          encrypt: () => "0x00",
          decrypt: () => "0x" + Buffer.from(
            JSON.stringify(uidPlaintextPayload(plaintextPayload())),
            "utf8"
          ).toString("hex")
        }
      }
    };
    const handle = await bootstrapSlipwayRuntime({
      env,
      std,
      environment() {
        throw new Error("legacy environment lookup should not run for signed bootstrap");
      },
      bootstrap: {
        coreUrl: "https://liskov.test",
        secretsUrl: "https://secrets.liskov.test"
      },
      nowMs: () => 1_000,
      randomBytes: (size) => new Uint8Array(size).fill(7),
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        // ADR-0003 5b: signed runtime-diagnostics check-ins now flow without a token; they're
        // best-effort observability, orthogonal to the bootstrap ordering asserted here.
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
        order.push(parsed.pathname);
        const request = JSON.parse(String(init?.body)) as Record<string, unknown>;
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
          assert.equal(request.jobId, "job-1");
          assert.equal(request.processorId, "processor-1");
          return jsonResponse(liskovRuntimeBootstrapResponse());
        }
        if (parsed.pathname === "/api/jobs/secret-bootstrap") {
          assert.equal(request.responseEncryptionKey, "ab".repeat(33));
          return jsonResponse(liskovSecretBootstrapResponse());
        }
        if (parsed.pathname === "/api/jobs/runtime-env") return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
        if (parsed.pathname === "/api/jobs/secret-requests") {
          return jsonResponse(lockboxResponse(request as { requestedSecretIds: string[] }));
        }
        throw new Error(`unexpected path ${parsed.pathname}`);
      }) as typeof fetch
    });
    try {
      assert.deepEqual(order, [
        "/api/jobs/runtime-bootstrap",
        "/api/jobs/secret-bootstrap",
        "/api/jobs/runtime-env",
        "/api/jobs/secret-requests"
      ]);
      assert.equal(env.RUNTIME_VALUE, "ok");
      assert.equal(env.API_TOKEN, "secret");
      assert.equal(handle.status().ready, true);
    } finally {
      handle.stop();
    }
  });

  it("retries transient signed bootstrap misses while Liskov catches up", async () => {
    const env: Record<string, string | undefined> = {};
    const sleeps: number[] = [];
    let runtimeBootstrapAttempts = 0;
    const handle = await bootstrapSlipwayRuntime({
      env,
      bootstrap: {
        coreUrl: "https://liskov.test",
        secretsUrl: "https://secrets.liskov.test",
        retry: { initialDelayMs: 5, intervalMs: 5, maxElapsedMs: 100, maxAttempts: 3 }
      },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      setTimeoutImpl: (((callback: () => void, delayMs?: number) => {
        sleeps.push(delayMs ?? 0);
        callback();
        return { unref() {} };
      }) as unknown) as typeof setTimeout,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
          runtimeBootstrapAttempts += 1;
          if (runtimeBootstrapAttempts === 1) {
            return new Response(JSON.stringify({
              ok: false,
              error: "runtime_bootstrap_job_not_found",
              reason: "not observed yet"
            }), {
              status: 404,
              headers: { "content-type": "application/json" }
            });
          }
          return jsonResponse(liskovRuntimeBootstrapResponse());
        }
        if (parsed.pathname === "/api/jobs/runtime-env") return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
        if (parsed.pathname === "/api/jobs/secret-bootstrap") return jsonResponse(liskovSecretBootstrapResponse());
        const request = JSON.parse(String(init?.body)) as { requestedSecretIds: string[] };
        return jsonResponse(lockboxResponse(request));
      }) as typeof fetch
    });
    try {
      assert.equal(runtimeBootstrapAttempts, 2);
      assert.equal(sleeps[0], 5);
      assert.equal(handle.status().ready, true);
      assert.equal(env.API_TOKEN, "secret");
    } finally {
      handle.stop();
    }
  });

  for (const automatic of [false, true]) it(`tolerates an absent optional grant (automatic=${automatic})`, async () => {
    // Prod 2026-07-06: an app without a lockbox grant 404'd secret-bootstrap
    // (job_grant_not_found) and the whole job died even though core had said
    // secrets.required=false. Optional discovery must resolve without lockbox.
    const env: Record<string, string | undefined> = {};
    let secretBootstrapAttempts = 0;
    const handle = await bootstrapSlipwayRuntime({
      env,
      bootstrap: {
        coreUrl: "https://liskov.test",
        secretsUrl: "https://secrets.liskov.test",
        retry: { initialDelayMs: 1, intervalMs: 1, maxElapsedMs: 50, maxAttempts: 2 }
      },
      ...(automatic ? {} : { secrets: { mode: "background" as const } }),
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      setTimeoutImpl: (((callback: () => void) => {
        callback();
        return { unref() {} };
      }) as unknown) as typeof setTimeout,
      fetchImpl: (async (url) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
          return jsonResponse({
            ...liskovRuntimeBootstrapResponse(),
            secrets: { required: automatic, ...(automatic ? { customerRequired: false } : {}), url: "https://secrets.liskov.test" }
          });
        }
        if (parsed.pathname === "/api/jobs/secret-bootstrap") {
          secretBootstrapAttempts += 1;
          return new Response(
            JSON.stringify({ ok: false, error: "job_grant_not_found", reason: "no grant recorded" }),
            { status: 404, headers: { "content-type": "application/json" } }
          );
        }
        if (parsed.pathname === "/api/jobs/runtime-env") return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
        throw new Error(`unexpected path ${parsed.pathname}`);
      }) as typeof fetch
    });
    try {
      assert.equal(secretBootstrapAttempts, 2, "retries the optional probe before giving up");
      assert.equal(env.RUNTIME_VALUE, "ok", "runtime-env still delivered");
      assert.equal(env.API_TOKEN, undefined, "no lockbox secrets without a grant");
    } finally {
      handle.stop();
    }
  });

  it("honors the server's explicit retryable:false verdict without retrying", async () => {
    // The secrets service marks a genuinely absent grant retryable:false; the
    // _not_found heuristic must not override it into pointless retries.
    const env: Record<string, string | undefined> = {};
    let secretBootstrapAttempts = 0;
    const handle = await bootstrapSlipwayRuntime({
      env,
      bootstrap: {
        coreUrl: "https://liskov.test",
        secretsUrl: "https://secrets.liskov.test",
        retry: { initialDelayMs: 1, intervalMs: 1, maxElapsedMs: 50, maxAttempts: 5 }
      },
      secrets: { mode: "background" },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      setTimeoutImpl: (((callback: () => void) => {
        callback();
        return { unref() {} };
      }) as unknown) as typeof setTimeout,
      fetchImpl: (async (url) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
          return jsonResponse({
            ...liskovRuntimeBootstrapResponse(),
            secrets: { required: false, url: "https://secrets.liskov.test" }
          });
        }
        if (parsed.pathname === "/api/jobs/secret-bootstrap") {
          secretBootstrapAttempts += 1;
          return new Response(
            JSON.stringify({
              ok: false,
              error: "job_grant_not_found",
              retryable: false,
              reason: "no grant recorded"
            }),
            { status: 404, headers: { "content-type": "application/json" } }
          );
        }
        if (parsed.pathname === "/api/jobs/runtime-env") return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
        throw new Error(`unexpected path ${parsed.pathname}`);
      }) as typeof fetch
    });
    try {
      assert.equal(secretBootstrapAttempts, 1, "no retry after an explicit non-retryable verdict");
      assert.equal(env.RUNTIME_VALUE, "ok");
    } finally {
      handle.stop();
    }
  });

  it("keeps a missing grant fatal when core declares secrets required", async () => {
    await assert.rejects(
      bootstrapSlipwayRuntime({
        env: {},
        bootstrap: {
          coreUrl: "https://liskov.test",
          secretsUrl: "https://secrets.liskov.test",
          retry: { initialDelayMs: 1, intervalMs: 1, maxElapsedMs: 50, maxAttempts: 2 }
        },
        secrets: { mode: "background" },
        identityProvider: fakeIdentityProvider(),
        nowMs: () => 1_000,
        setTimeoutImpl: (((callback: () => void) => {
          callback();
          return { unref() {} };
        }) as unknown) as typeof setTimeout,
        fetchImpl: (async (url) => {
          const parsed = new URL(String(url));
          if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
          // Default fixture: secrets.required = true.
          if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
            return jsonResponse(liskovRuntimeBootstrapResponse());
          }
          if (parsed.pathname === "/api/jobs/secret-bootstrap") {
            return new Response(
              JSON.stringify({ ok: false, error: "job_grant_not_found", reason: "no grant recorded" }),
              { status: 404, headers: { "content-type": "application/json" } }
            );
          }
          if (parsed.pathname === "/api/jobs/runtime-env") return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
          throw new Error(`unexpected path ${parsed.pathname}`);
        }) as typeof fetch
      }),
      /job_grant_not_found|404/u
    );
  });

  it("keeps a missing grant fatal when the caller demands secrets", async () => {
    await assert.rejects(
      bootstrapSlipwayRuntime({
        env: {},
        bootstrap: {
          coreUrl: "https://liskov.test",
          secretsUrl: "https://secrets.liskov.test",
          retry: { initialDelayMs: 1, intervalMs: 1, maxElapsedMs: 50, maxAttempts: 2 }
        },
        secrets: { mode: "required" },
        identityProvider: fakeIdentityProvider(),
        nowMs: () => 1_000,
        setTimeoutImpl: (((callback: () => void) => {
          callback();
          return { unref() {} };
        }) as unknown) as typeof setTimeout,
        fetchImpl: (async (url) => {
          const parsed = new URL(String(url));
          if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
          if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
            return jsonResponse({
              ...liskovRuntimeBootstrapResponse(),
              secrets: { required: false, url: "https://secrets.liskov.test" }
            });
          }
          if (parsed.pathname === "/api/jobs/secret-bootstrap") {
            return new Response(
              JSON.stringify({ ok: false, error: "job_grant_not_found", reason: "no grant recorded" }),
              { status: 404, headers: { "content-type": "application/json" } }
            );
          }
          if (parsed.pathname === "/api/jobs/runtime-env") return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
          throw new Error(`unexpected path ${parsed.pathname}`);
        }) as typeof fetch
      }),
      /job_grant_not_found|404/u
    );
  });

  it("retries through the Acurast httpPOST adapter when core reports a transient miss", async () => {
    // Regression: Acurast `httpPOST` surfaces a 404 through `onError` as a
    // formatted string. The adapter must recover the 404 so the bootstrap retry
    // fires instead of crashing on the first attempt.
    const env: Record<string, string | undefined> = {};
    const sleeps: number[] = [];
    const signedMessages: string[] = [];
    const runtimeBootstrapBodies: string[] = [];
    let runtimeBootstrapAttempts = 0;
    const adapterFetch = createAcurastHttpPostFetch({
      httpPOST(url, _body, _headers, onSuccess, onError) {
        const parsed = new URL(url);
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") {
          runtimeBootstrapBodies.push(_body);
          runtimeBootstrapAttempts += 1;
          if (runtimeBootstrapAttempts === 1) {
            onError(
              'HTTP Post failed with {"ok":false,"error":"runtime_bootstrap_job_not_found","reason":"not observed yet"} (404)'
            );
            return;
          }
          onSuccess(JSON.stringify(liskovRuntimeBootstrapResponse()), "cert");
          return;
        }
        if (parsed.pathname === "/api/jobs/runtime-env") {
          onSuccess(JSON.stringify(runtimeEnvResponse(APPLICATION_UID)), "cert");
          return;
        }
        if (parsed.pathname === "/api/jobs/secret-bootstrap") {
          onSuccess(JSON.stringify(liskovSecretBootstrapResponse()), "cert");
          return;
        }
        onSuccess(JSON.stringify(lockboxResponse(
          JSON.parse(_body) as Parameters<typeof lockboxResponse>[0]
        )), "cert");
      }
    });
    const handle = await bootstrapSlipwayRuntime({
      env,
      bootstrap: {
        coreUrl: "https://liskov.test",
        secretsUrl: "https://secrets.liskov.test",
        retry: { initialDelayMs: 5, intervalMs: 5, maxElapsedMs: 100, maxAttempts: 3 }
      },
      identityProvider: fakeIdentityProvider(plaintextPayload(), { signedMessages }),
      nowMs: () => 1_000,
      setTimeoutImpl: (((callback: () => void, delayMs?: number) => {
        sleeps.push(delayMs ?? 0);
        callback();
        return { unref() {} };
      }) as unknown) as typeof setTimeout,
      fetchImpl: adapterFetch
    });
    try {
      assert.equal(runtimeBootstrapAttempts, 2);
      assert.equal(runtimeBootstrapBodies.length, 2);
      assert.equal(runtimeBootstrapBodies[0], runtimeBootstrapBodies[1]);
      assert.equal(
        signedMessages.filter((message) => JSON.parse(message).domain === "proof.liskov.runtime-bootstrap-request.v2").length,
        1
      );
      assert.equal(sleeps[0], 5);
      assert.equal(handle.status().ready, true);
      assert.equal(env.API_TOKEN, "secret");
    } finally {
      handle.stop();
    }
  });

  it("skips Lockbox when no Lockbox bootstrap is present", async () => {
    const env: Record<string, string | undefined> = {
      HOME: "/home/runtime",
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42"
      })
    };
    const paths: string[] = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      fetchImpl: (async (url) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
        paths.push(parsed.pathname);
        return jsonResponse(runtimeEnvResponse());
      }) as typeof fetch
    });
    try {
      assert.equal(handle.home, "/home/runtime/.slipway");
      assert.deepEqual(paths, ["/api/jobs/runtime-env"]);
      assert.equal(handle.lockbox, undefined);
      assert.equal(handle.env.get("RUNTIME_VALUE"), "ok");
      assert.equal(handle.env.require("RUNTIME_VALUE"), "ok");
      const status = handle.status();
      assert.equal(status.ready, true);
      assert.equal(status.capabilities.runtimeEnv.state, "ready");
      assert.equal(status.capabilities.secrets.state, "off");
      assert.equal(status.capabilities.logging.state, "off");
      assert.equal((await handle.whenReady()).ready, true);
    } finally {
      handle.stop();
    }
  });

  it("fails closed when required Lockbox secrets are rejected", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_LOCKBOX_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://lockbox.test",
        a: "generic-worker",
        g: "grant-1",
        p: "1".repeat(64),
        d: "42",
        s: ["api-token"]
      })
    };
    const diagnostics: Array<{ code?: string; message?: string; error?: string; attrs?: Record<string, unknown> }> = [];
    await assert.rejects(() => bootstrapSlipwayRuntime({
      env,
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      diagnostics: (event) => {
        diagnostics.push({
          code: event.code,
          message: event.message,
          error: event.error,
          attrs: event.attrs
        });
      },
      fetchImpl: (async () => new Response(JSON.stringify({
        ok: false,
        error: "grant_pending",
        retryable: true
      }), {
        status: 409,
        headers: { "content-type": "application/json" }
      })) as typeof fetch
    }), /Lockbox rejected secret request/u);
    assert.equal(env.API_TOKEN, undefined);
    assert.equal(diagnostics.some((event) => event.code === "lockbox_secret_request_failed"), true);
    assert.equal(JSON.stringify(diagnostics).includes("api-token"), false);
    assert.equal(JSON.stringify(diagnostics).includes("API_TOKEN"), false);
  });

  it("returns before background secrets load, then retries and installs env secrets", async () => {
    const dek = generateProofLogEncryptionKey();
    const payload = plaintextPayload([
      {
        secretId: "api-token",
        versionId: "version-1",
        target: "env",
        name: "API_TOKEN",
        required: true,
        bundleId: "default",
        value: "secret"
      },
      {
        secretId: "blackbox-log-config",
        versionId: "version-blackbox-1",
        target: "env",
        name: "BLACKBOX_LOG_CONFIG",
        required: true,
        bundleId: "blackbox-log-config",
        value: JSON.stringify({
          factoryToken: "bbx_sf_background_secret",
          baseUrl: "https://logging.slipway.proof.computer",
          dek
        })
      }
    ]);
    const env: Record<string, string | undefined> = {
      LISKOV_LOCKBOX_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://lockbox.test",
        a: "generic-worker",
        g: "grant-1",
        p: "1".repeat(64),
        d: "42",
        s: ["api-token", "blackbox-log-config"]
      })
    };
    const timers: Array<{ delayMs?: number; callback: () => void; timer: { unref(): void } }> = [];
    const paths: string[] = [];
    let secretRequests = 0;
    const handle = await bootstrapSlipwayRuntime({
      env,
      std: blackboxRuntimeStd(),
      secrets: {
        mode: "background",
        retry: { intervalMs: 25, maxAttempts: 2, maxElapsedMs: 1_000 }
      },
      logging: { mode: "background", spoolMode: "memory" },
      identityProvider: fakeIdentityProvider(payload),
      nowMs: () => 1_000,
      setTimeoutImpl: (((callback: () => void, delayMs?: number) => {
        const timer = { unref() {} };
        timers.push({ delayMs, callback, timer });
        return timer;
      }) as unknown) as typeof setTimeout,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        paths.push(parsed.pathname);
        if (parsed.pathname === "/api/jobs/secret-requests") {
          secretRequests += 1;
          if (secretRequests === 1) {
            return new Response(JSON.stringify({ ok: false, error: "grant_pending", retryable: true }), {
              status: 409,
              headers: { "content-type": "application/json" }
            });
          }
          const request = JSON.parse(String(init?.body)) as { requestedSecretIds: string[] };
          return jsonResponse(lockboxResponse(request, payload));
        }
        if (parsed.pathname.endsWith("/job-sinks")) return blackboxRegistration("sink-background-777");
        if (parsed.pathname.endsWith("/events")) return blackboxWriteResponse(init);
        return jsonResponse({ ok: true });
      }) as typeof fetch
    });
    try {
      assert.equal(secretRequests, 0);
      assert.equal(handle.status().ready, true);
      assert.equal(handle.status().capabilities.secrets.state, "pending");
      assert.equal(timers[0]?.delayMs, 0);

      timers[0]!.callback();
      await flushAsyncWork();
      assert.equal(secretRequests, 1);
      assert.equal(env.API_TOKEN, undefined);
      assert.equal(handle.status().capabilities.secrets.state, "degraded");
      assert.equal(handle.status().capabilities.secrets.code, "lockbox_secret_request_retrying");
      assert.equal(timers[1]?.delayMs, 25);

      timers[1]!.callback();
      await flushAsyncWork();
      assert.equal(secretRequests, 2);
      assert.equal(env.API_TOKEN, "secret");
      assert.equal(handle.lockbox?.installed.env.length, 2);
      assert.equal(handle.status().capabilities.secrets.state, "ready");
      assert.equal(handle.status().capabilities.logging.state, "ready");

      await handle.log("diagnostic.background");
      assert.deepEqual(paths.slice(-2), [
        "/v1/sink-factories/background/job-sinks",
        "/v1/sinks/sink-background-777/events"
      ]);
    } finally {
      handle.stop();
    }
  });

  it("keeps background secret failure non-blocking after retry exhaustion", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_LOCKBOX_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://lockbox.test",
        a: "generic-worker",
        g: "grant-1",
        p: "1".repeat(64),
        d: "42",
        s: ["api-token"]
      })
    };
    const diagnostics: Array<{ code?: string; message?: string; error?: string; attrs?: Record<string, unknown> }> = [];
    const timers: Array<{ delayMs?: number; callback: () => void; timer: { unref(): void } }> = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      secrets: {
        mode: "background",
        retry: { maxAttempts: 1, maxElapsedMs: 1_000 }
      },
      identityProvider: fakeIdentityProvider(plaintextPayload([{
        secretId: "api-token",
        versionId: "version-1",
        target: "env",
        name: "API_TOKEN",
        required: true,
        bundleId: "default",
        value: "super-secret-background-value"
      }])),
      nowMs: () => 1_000,
      diagnostics: (event) => {
        diagnostics.push({
          code: event.code,
          message: event.message,
          error: event.error,
          attrs: event.attrs
        });
      },
      setTimeoutImpl: (((callback: () => void, delayMs?: number) => {
        const timer = { unref() {} };
        timers.push({ delayMs, callback, timer });
        return timer;
      }) as unknown) as typeof setTimeout,
      fetchImpl: (async () => new Response(JSON.stringify({
        ok: false,
        error: "grant_pending",
        retryable: true
      }), {
        status: 409,
        headers: { "content-type": "application/json" }
      })) as typeof fetch
    });
    try {
      assert.equal(handle.status().ready, true);
      timers[0]!.callback();
      await handle.refreshNow();
      const status = handle.status();
      assert.equal(status.ready, true);
      assert.equal(status.capabilities.secrets.state, "failed");
      assert.equal(status.capabilities.secrets.required, false);
      assert.equal(status.capabilities.secrets.code, "lockbox_secret_request_failed");
      assert.equal(env.API_TOKEN, undefined);
      assert.equal(timers.filter((timer) => timer.delayMs === 0).length, 1);
      assert.equal(timers.some((timer) => timer.delayMs === 5_000), false);
      assert.equal(JSON.stringify(diagnostics).includes("super-secret-background-value"), false);
    } finally {
      handle.stop();
    }
  });

  it("reports a typed signed fatal before a runtime-bootstrap handle exists", async () => {
    const diagnosticBodies: Record<string, unknown>[] = [];
    let caught: unknown;
    try {
      await bootstrapSlipwayRuntime({
        env: {},
        bootstrap: {
          mode: "signed",
          coreUrl: "https://liskov.test",
          retry: { maxAttempts: 1, maxElapsedMs: 1_000 }
        },
        identityProvider: fakeIdentityProvider(),
        nowMs: () => 1_000,
        fetchImpl: (async (url, init) => {
          const path = new URL(String(url)).pathname;
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          if (path === "/api/jobs/runtime-diagnostics") {
            diagnosticBodies.push(body);
            return jsonResponse({ ok: true });
          }
          if (path === "/api/jobs/runtime-bootstrap") {
            return new Response(JSON.stringify({
              ok: false,
              error: "runtime_bootstrap_policy_mismatch",
              retryable: false
            }), {
              status: 409,
              headers: { "content-type": "application/json" }
            });
          }
          throw new Error(`unexpected path ${path}`);
        }) as typeof fetch
      });
    } catch (error) {
      caught = error;
    }
    assert.ok(caught instanceof Error);
    assert.equal(diagnosticBodies.length, 1);
    assert.equal(diagnosticBodies[0].domain, "proof.liskov.runtime-diagnostic.v2");
    assert.equal(diagnosticBodies[0].stage, "runtime.fatal.bootstrap");
    assert.equal(diagnosticBodies[0].status, "failed");
    assert.equal(diagnosticBodies[0].code, "runtime_bootstrap_policy_mismatch");
    assert.equal(diagnosticBodies[0].jobId, "job-1");
    assert.equal(diagnosticBodies[0].processorId, "processor-1");
  });

  it("preserves the original stage-zero identity error after the bounded fatal attempt", async () => {
    const original = new Error("Acurast response encryption key is required for runtime bootstrap");
    const localDiagnostics: Array<{ stage: string; code?: string }> = [];
    const identityProvider: RuntimeIdentityProvider = {
      async resolveIdentity() { throw original; },
      async sign() { throw new Error("must not sign without identity"); },
      async decryptGrantPayload() { throw new Error("must not decrypt without identity"); }
    };
    let caught: unknown;
    try {
      await bootstrapSlipwayRuntime({
        env: {},
        bootstrap: { mode: "signed", coreUrl: "https://liskov.test" },
        identityProvider,
        diagnosticSendTimeoutMs: 20,
        diagnostics(event) { localDiagnostics.push(event); }
      });
    } catch (error) {
      caught = error;
    }
    assert.equal(caught, original);
    assert.deepEqual(localDiagnostics.map(({ stage, code }) => ({ stage, code })), [{
      stage: "runtime.fatal.bootstrap",
      code: "lockbox_response_key_missing"
    }]);
  });

  it("classifies an Acurast std exposing neither a p256 nor a secp256k1 key as lockbox_response_key_missing", async () => {
    const adapter = createAcurastRuntimeAdapter({
      env: {},
      std: {
        job: { getId: () => "job-1", getEncryptionKeys: () => ({}) },
        device: { getAddress: () => "processor-1" },
        signers: {
          secp256r1: { encrypt: () => "0x00", decrypt: () => "0x00" },
          secp256k1: { encrypt: () => "0x00", decrypt: () => "0x00" }
        }
      }
    });
    let caught: unknown;
    try {
      await adapter.resolveIdentity({ requireEncryptionKey: true });
    } catch (error) {
      caught = error;
    }
    assert.ok(caught instanceof Error);
    assert.equal(classifyLiskovRuntimeBootstrapFailure(caught), "lockbox_response_key_missing");
  });

  it("stops scheduled background secret retries", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_LOCKBOX_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://lockbox.test",
        a: "generic-worker",
        g: "grant-1",
        p: "1".repeat(64),
        d: "42",
        s: ["api-token"]
      })
    };
    let scheduled = 0;
    let cleared = 0;
    let secretRequests = 0;
    const timer = { unref() {} } as unknown as ReturnType<typeof setTimeout>;
    const handle = await bootstrapSlipwayRuntime({
      env,
      secrets: { mode: "background" },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      setTimeoutImpl: ((() => {
        scheduled += 1;
        return timer;
      }) as unknown) as typeof setTimeout,
      clearTimeoutImpl: ((seen) => {
        assert.equal(seen, timer);
        cleared += 1;
      }) as typeof clearTimeout,
      fetchImpl: (async () => {
        secretRequests += 1;
        return jsonResponse({});
      }) as typeof fetch
    });
    handle.stop();
    assert.equal(scheduled, 1);
    assert.equal(cleared, 1);
    assert.equal(secretRequests, 0);
  });

  it("uses LISKOV_HOME and attaches env-delivered factory-token logging", async () => {
    const dek = generateProofLogEncryptionKey();
    const env: Record<string, string | undefined> = {
      LISKOV_HOME: "/runtime/slipway",
      BLACKBOX_LOG_CONFIG: JSON.stringify({
        factoryToken: "bbx_sf_test_secret",
        baseUrl: "https://logging.slipway.proof.computer",
        applicationId: "diagnostic",
        dek
      })
    };
    const calls: Array<{ url: string; headers: Record<string, string>; body: string }> = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      std: blackboxRuntimeStd(),
      bootstrap: { mode: "off" },
      logging: { mode: "background", spoolMode: "memory" },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      fetchImpl: (async (url, init) => {
        calls.push({
          url: String(url),
          headers: init?.headers as Record<string, string>,
          body: String(init?.body)
        });
        return String(url).endsWith("/job-sinks")
          ? blackboxRegistration("sink-job-777")
          : blackboxWriteResponse(init);
      }) as typeof fetch
    });
    try {
      assert.equal(handle.home, "/runtime/slipway");
      const status = handle.status();
      assert.equal(status.ready, true);
      assert.equal(status.capabilities.logging.state, "ready");
      assert.equal(status.capabilities.logging.required, false);
      assert.match(status.capabilities.logging.fingerprint ?? "", /^0x[0-9a-f]{64}$/u);
      await handle.log("diagnostic.boot", { ok: true }, { severity: "debug", labels: { app: "diagnostic" } });
      assert.equal(calls[0]?.url, "https://logging.slipway.proof.computer/v1/sink-factories/test/job-sinks");
      assert.equal(calls[0]?.headers["x-blackbox-sink-factory-token"], "bbx_sf_test_secret");
      assert.deepEqual(JSON.parse(calls[0]!.body), { applicationId: "diagnostic", jobId: "777" });

      assert.equal(calls[1]?.url, "https://logging.slipway.proof.computer/v1/sinks/sink-job-777/events");
      const batch = JSON.parse(calls[1]!.body) as BlackboxLogBatch;
      assert.notEqual(batch.writerPublicKey, "a".repeat(64));
      assert.match(
        calls[0]?.headers.authorization ?? "",
        new RegExp(`^Ed25519 ${batch.writerPublicKey}:`, "u")
      );
      const record = decryptProofLogRecord<Record<string, unknown>>(dek, batch.encrypted[0]!);
      const details = record.details as { ok?: boolean; _slipwayRuntime?: { severity?: string; labels?: Record<string, string> } };
      assert.equal(record.event, "diagnostic.boot");
      assert.deepEqual(details.ok, true);
      assert.deepEqual(details._slipwayRuntime?.severity, "debug");
      assert.deepEqual(details._slipwayRuntime?.labels, { app: "diagnostic" });
      assert.deepEqual(await handle.flush(), { ok: true, state: "ready", flushed: 0, pending: 0, dropped: 0, message: undefined });
    } finally {
      handle.stop();
    }
  });

  it("attaches Lockbox-delivered logging config before runtime.log writes", async () => {
    const dek = generateProofLogEncryptionKey();
    const payload = plaintextPayload([{
      secretId: "blackbox-log-config",
      versionId: "version-blackbox-1",
      target: "env",
      name: "BLACKBOX_LOG_CONFIG",
      required: true,
      bundleId: "blackbox-log-config",
      value: JSON.stringify({
        factoryToken: "bbx_sf_lockbox_secret",
        baseUrl: "https://logging.slipway.proof.computer",
        dek
      })
    }]);
    const env: Record<string, string | undefined> = {
      LISKOV_LOCKBOX_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://lockbox.test",
        a: "generic-worker",
        g: "grant-1",
        p: "1".repeat(64),
        d: "42",
        s: ["blackbox-log-config"]
      })
    };
    const calls: string[] = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      std: blackboxRuntimeStd(),
      logging: { mode: "required", spoolMode: "memory" },
      identityProvider: fakeIdentityProvider(payload),
      nowMs: () => 1_000,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        calls.push(parsed.pathname);
        if (parsed.pathname === "/api/jobs/secret-requests") {
          const request = JSON.parse(String(init?.body)) as { requestedSecretIds: string[] };
          return jsonResponse(lockboxResponse(request, payload));
        }
        if (parsed.pathname.endsWith("/job-sinks")) return blackboxRegistration("sink-lockbox-777");
        if (parsed.pathname.endsWith("/events")) return blackboxWriteResponse(init);
        return jsonResponse({ ok: true });
      }) as typeof fetch
    });
    try {
      const status = handle.status();
      assert.equal(status.ready, true);
      assert.equal(status.capabilities.logging.state, "ready");
      assert.equal(env.BLACKBOX_LOG_CONFIG, payload.secrets[0]?.value);
      await handle.log("diagnostic.lockbox");
      assert.deepEqual(calls, [
        "/api/jobs/secret-requests",
        "/v1/sink-factories/lockbox/job-sinks",
        "/v1/sinks/sink-lockbox-777/events"
      ]);
    } finally {
      handle.stop();
    }
  });

  it("drains logs buffered before config appears on refresh", async () => {
    const dek = generateProofLogEncryptionKey();
    const env: Record<string, string | undefined> = {};
    const batches: BlackboxLogBatch[] = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      std: blackboxRuntimeStd(),
      bootstrap: { mode: "off" },
      logging: { mode: "background", spoolMode: "memory", earlyBufferMaxRecords: 2 },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      fetchImpl: (async (url, init) => {
        if (String(url).endsWith("/job-sinks")) return blackboxRegistration("sink-refresh-777");
        batches.push(JSON.parse(String(init?.body)) as BlackboxLogBatch);
        return blackboxWriteResponse(init);
      }) as typeof fetch
    });
    try {
      await handle.log("before-config", { boot: true });
      assert.equal(handle.status().capabilities.logging.state, "pending");
      env.BLACKBOX_LOG_CONFIG = JSON.stringify({
        factoryToken: "bbx_sf_refresh_secret",
        baseUrl: "https://logging.slipway.proof.computer",
        dek
      });
      await handle.refreshNow();
      assert.equal(handle.status().capabilities.logging.state, "ready");
      assert.equal(batches.length, 1);
      const events = batches[0]!.encrypted.map((record) =>
        decryptProofLogRecord<Record<string, unknown>>(dek, record).event
      );
      assert.deepEqual(events, ["before-config"]);
      assert.deepEqual(await handle.flush(), { ok: true, state: "ready", flushed: 0, pending: 0, dropped: 0, message: undefined });
    } finally {
      handle.stop();
    }
  });

  it("reports invalid required logging config as a readiness blocker", async () => {
    const diagnostics: Array<{ code?: string; stage: string; status: string }> = [];
    const env: Record<string, string | undefined> = {
      BLACKBOX_LOG_CONFIG: JSON.stringify({ mystery: true })
    };
    const handle = await bootstrapSlipwayRuntime({
      env,
      std: blackboxRuntimeStd(),
      bootstrap: { mode: "off" },
      logging: { mode: "required", spoolMode: "memory" },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      diagnostics: (event) => {
        diagnostics.push({ code: event.code, stage: event.stage, status: event.status });
      }
    });
    try {
      const status = handle.status();
      assert.equal(status.ready, false);
      assert.equal(status.capabilities.logging.state, "failed");
      assert.equal(status.blockers[0]?.capability, "logging");
      assert.equal(status.blockers[0]?.code, "slipway_logging_config_invalid");
      assert.equal(diagnostics.some((event) => event.code === "slipway_logging_config_invalid"), true);
      await assert.rejects(() => handle.whenReady(), /slipway_logging_config_invalid/u);
    } finally {
      handle.stop();
    }
  });

  it("recreates the logger after refreshed logging config changes", async () => {
    const firstDek = generateProofLogEncryptionKey();
    const secondDek = generateProofLogEncryptionKey();
    const env: Record<string, string | undefined> = {
      BLACKBOX_LOG_CONFIG: JSON.stringify({
        factoryToken: "bbx_sf_first_secret",
        baseUrl: "https://logging.slipway.proof.computer",
        dek: firstDek
      })
    };
    const registerPaths: string[] = [];
    const batches: BlackboxLogBatch[] = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      std: blackboxRuntimeStd(),
      bootstrap: { mode: "off" },
      logging: { mode: "background", spoolMode: "memory" },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        if (parsed.pathname.endsWith("/job-sinks")) {
          registerPaths.push(parsed.pathname);
          return blackboxRegistration(`sink-${registerPaths.length}`);
        }
        batches.push(JSON.parse(String(init?.body)) as BlackboxLogBatch);
        return blackboxWriteResponse(init);
      }) as typeof fetch
    });
    try {
      await handle.log("first");
      const firstFingerprint = handle.status().capabilities.logging.fingerprint;
      env.BLACKBOX_LOG_CONFIG = JSON.stringify({
        factoryToken: "bbx_sf_second_secret",
        baseUrl: "https://logging.slipway.proof.computer",
        dek: secondDek
      });
      await handle.refreshNow();
      await handle.log("second");
      assert.deepEqual(registerPaths, [
        "/v1/sink-factories/first/job-sinks",
        "/v1/sink-factories/second/job-sinks"
      ]);
      assert.notEqual(handle.status().capabilities.logging.fingerprint, firstFingerprint);
      assert.equal(decryptProofLogRecord<Record<string, unknown>>(firstDek, batches[0]!.encrypted[0]!).event, "first");
      assert.equal(decryptProofLogRecord<Record<string, unknown>>(secondDek, batches[1]!.encrypted[0]!).event, "second");
    } finally {
      handle.stop();
    }
  });

  it("stops scheduled refresh timers", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42"
      })
    };
    let scheduled = 0;
    let cleared = 0;
    const timer = { unref() {} } as unknown as ReturnType<typeof setTimeout>;
    const handle = await bootstrapSlipwayRuntime({
      env,
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      setTimeoutImpl: ((() => {
        scheduled += 1;
        return timer;
      }) as unknown) as typeof setTimeout,
      clearTimeoutImpl: ((seen) => {
        assert.equal(seen, timer);
        cleared += 1;
      }) as typeof clearTimeout,
      fetchImpl: (async () => jsonResponse(runtimeEnvResponse())) as typeof fetch
    });
    handle.stop();
    // ADR-0003 5b: more timers schedule now — the runtime-env refresh, the runtime-health loop
    // (which authenticates check-ins by signature, so it runs without a token), and a per-send
    // timeout for each signed bootstrap diagnostic. The exact count is incidental; the invariant
    // under test is that stop() leaks nothing — every scheduled timer is cleared (and at least
    // the refresh + health timers exist and are torn down).
    assert.ok(scheduled >= 2);
    assert.ok(cleared >= 2);
  });

  it("posts best-effort runtime diagnostics when the Slipway bootstrap carries a token", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42",
        x: { t: "diagnostic-token" }
      })
    };
    const diagnosticBodies: Array<Record<string, unknown>> = [];
    await assert.rejects(() => bootstrapSlipwayRuntime({
      env,
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          diagnosticBodies.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
          return jsonResponse({ ok: true });
        }
        return new Response(JSON.stringify({ ok: false, error: "missing_job" }), {
          status: 404,
          headers: { "content-type": "application/json" }
        });
      }) as typeof fetch
    }), /rejected request/u);
    assert.equal(diagnosticBodies.some((body) => body.domain === "proof.slipway.runtime-diagnostic.v1"), true);
    assert.equal(diagnosticBodies.some((body) => body.status === "failed"), true);
  });

  it("starts and stops configurable runtime health diagnostics", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42",
        x: { t: "diagnostic-token", h: { i: 7, d: 5, to: 11 } }
      })
    };
    const scheduled: Array<{ delayMs?: number; callback: () => void; timer: { unref(): void } }> = [];
    let cleared = 0;
    let sawHealth: () => void;
    const healthSeen = new Promise<void>((resolve) => {
      sawHealth = resolve;
    });
    const diagnosticBodies: Array<Record<string, unknown>> = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      setTimeoutImpl: (((callback: () => void, delayMs?: number) => {
        const timer = { unref() {} };
        scheduled.push({ delayMs, callback, timer });
        return timer;
      }) as unknown) as typeof setTimeout,
      clearTimeoutImpl: ((timer) => {
        assert.equal(typeof timer, "object");
        cleared += 1;
      }) as typeof clearTimeout,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          diagnosticBodies.push(body);
          if (body.stage === "runtime.health") sawHealth();
          return jsonResponse({ ok: true });
        }
        return jsonResponse(runtimeEnvResponse());
      }) as typeof fetch
    });
    try {
      const healthTimer = scheduled.find((item) => item.delayMs === 5);
      assert.ok(healthTimer);
      healthTimer.callback();
      await healthSeen;
      await new Promise<void>((resolve) => setImmediate(resolve));
      assert.equal(diagnosticBodies.some((body) => body.stage === "runtime.health"), true);
      assert.equal(scheduled.some((item) => item.delayMs === 7), true);
    } finally {
      handle.stop();
    }
    assert.equal(cleared >= 2, true);
  });

  it("disables runtime health when interval is zero", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42",
        x: { t: "diagnostic-token", h: { i: 0 } }
      })
    };
    const scheduled: Array<number | undefined> = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      setTimeoutImpl: (((_callback: () => void, delayMs?: number) => {
        scheduled.push(delayMs);
        return { unref() {} };
      }) as unknown) as typeof setTimeout,
      fetchImpl: (async (url) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
        return jsonResponse(runtimeEnvResponse());
      }) as typeof fetch
    });
    try {
      assert.equal(scheduled.filter((delayMs) => delayMs === 30_000).length, 1);
    } finally {
      handle.stop();
    }
  });

  it("bounds remote diagnostic sends with a timeout", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42",
        x: { t: "diagnostic-token" }
      })
    };
    const handle = await bootstrapSlipwayRuntime({
      env,
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      runtimeHealth: { intervalMs: 0 },
      diagnosticSendTimeoutMs: 1,
      fetchImpl: (async (url) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          return new Promise<Response>((resolve) => {
            setTimeout(() => resolve(jsonResponse({ ok: true })), 25);
          });
        }
        return jsonResponse(runtimeEnvResponse());
      }) as typeof fetch
    });
    try {
      assert.equal(handle.runtimeEnv?.response.revision, "runtime-revision-1");
    } finally {
      handle.stop();
    }
  });

  it("bounds local diagnostic callbacks so they cannot block runtime env handoff", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42"
      })
    };
    const paths: string[] = [];
    const handle = await bootstrapSlipwayRuntime({
      env,
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      diagnosticSendTimeoutMs: 1,
      diagnostics: () => new Promise<void>((resolve) => {
        setTimeout(resolve, 25);
      }),
      fetchImpl: (async (url) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") return jsonResponse({ ok: true });
        paths.push(parsed.pathname);
        return jsonResponse(runtimeEnvResponse());
      }) as typeof fetch
    });
    try {
      assert.deepEqual(paths, ["/api/jobs/runtime-env"]);
      assert.equal(handle.runtimeEnv?.response.revision, "runtime-revision-1");
    } finally {
      handle.stop();
    }
  });

  it("backs off remote diagnostics after a failed send and resumes after the backoff window", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42",
        x: { t: "diagnostic-token", h: { i: 0 } }
      })
    };
    let now = 1_000;
    let diagnosticAttempts = 0;
    const handle = await bootstrapSlipwayRuntime({
      env,
      identityProvider: fakeIdentityProvider(),
      nowMs: () => now,
      diagnosticRemoteBackoffMs: 30_000,
      fetchImpl: (async (url) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          diagnosticAttempts += 1;
          return new Response("temporary failure", { status: 503 });
        }
        return jsonResponse(runtimeEnvResponse());
      }) as typeof fetch
    });
    try {
      assert.equal(diagnosticAttempts, 1);
      await handle.runtimeHealth?.sendNow();
      assert.equal(diagnosticAttempts, 1);
      now = 31_001;
      await handle.runtimeHealth?.sendNow();
      assert.equal(diagnosticAttempts, 2);
    } finally {
      handle.stop();
    }
  });

  it("emits no runtime.health when a required secret refuses startup", async () => {
    const stages: string[] = [];
    await assert.rejects(() => bootstrapSlipwayRuntime({
      env: {},
      bootstrap: {
        coreUrl: "https://liskov.test",
        secretsUrl: "https://secrets.liskov.test"
      },
      secrets: { mode: "required" },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          const body = JSON.parse(String(init?.body)) as { stage?: string };
          stages.push(body.stage ?? "");
          return jsonResponse({ ok: true });
        }
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") return jsonResponse(liskovRuntimeBootstrapResponse());
        if (parsed.pathname === "/api/jobs/secret-bootstrap") return jsonResponse(liskovSecretBootstrapResponse());
        if (parsed.pathname === "/api/jobs/runtime-env") return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
        if (parsed.pathname === "/api/jobs/secret-requests") {
          return new Response(JSON.stringify({ ok: false, error: "grant_pending", retryable: true }), {
            status: 409,
            headers: { "content-type": "application/json" }
          });
        }
        throw new Error(`unexpected path ${parsed.pathname}`);
      }) as typeof fetch
    }), /Lockbox rejected secret request|grant_pending/u);
    assert.equal(stages.includes("runtime.start"), true);
    assert.equal(stages.includes("runtime.health"), false);
  });

  it("holds the first health check-in until logging startup finishes, then sends it without a timer", async () => {
    const env: Record<string, string | undefined> = { BLACKBOX_LOG_CONFIG: "not-json" };
    const paths: string[] = [];
    const stages: string[] = [];
    let releaseLogging: (() => void) | undefined;
    const loggingGate = new Promise<void>((resolve) => { releaseLogging = resolve; });
    let loggingHeld = false;
    const pending = bootstrapSlipwayRuntime({
      env,
      bootstrap: {
        coreUrl: "https://liskov.test",
        secretsUrl: "https://secrets.liskov.test"
      },
      secrets: { mode: "required" },
      logging: { mode: "required", spoolMode: "memory" },
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      randomBytes: (size) => new Uint8Array(size).fill(7),
      setTimeoutImpl: (((_callback: () => void) => {
        return { unref() {} };
      }) as unknown) as typeof setTimeout,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          const body = JSON.parse(String(init?.body)) as { stage?: string; status?: string };
          stages.push(body.stage ?? "");
          if (body.stage === "slipway.logging.attach" && body.status === "started" && !loggingHeld) {
            loggingHeld = true;
            await loggingGate;
          }
          return jsonResponse({ ok: true });
        }
        paths.push(parsed.pathname);
        if (parsed.pathname === "/api/jobs/runtime-bootstrap") return jsonResponse(liskovRuntimeBootstrapResponse());
        if (parsed.pathname === "/api/jobs/secret-bootstrap") return jsonResponse(liskovSecretBootstrapResponse());
        if (parsed.pathname === "/api/jobs/runtime-env") return jsonResponse(runtimeEnvResponse(APPLICATION_UID));
        if (parsed.pathname === "/api/jobs/secret-requests") {
          const request = JSON.parse(String(init?.body)) as { requestedSecretIds: string[] };
          return jsonResponse(lockboxResponse(request));
        }
        throw new Error(`unexpected path ${parsed.pathname}`);
      }) as typeof fetch
    });
    try {
      for (let attempt = 0; attempt < 20 && !loggingHeld; attempt += 1) await flushAsyncWork();
      assert.equal(loggingHeld, true, "logging startup was reached");
      assert.equal(paths.includes("/api/jobs/secret-requests"), true);
      assert.equal(stages.includes("runtime.health"), false);
      releaseLogging?.();
      const handle = await pending;
      await flushAsyncWork();
      assert.equal(stages.filter((stage) => stage === "runtime.health").length, 1);
      handle.stop();
    } finally {
      releaseLogging?.();
    }
  });

  it("returns from bootstrap while the first health check-in hangs, then continues after the send timeout", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42",
        x: { t: "diagnostic-token" }
      })
    };
    const unhandled: unknown[] = [];
    const onUnhandled = (error: unknown) => { unhandled.push(error); };
    process.on("unhandledRejection", onUnhandled);
    const timers = installManualTimers();
    let healthStarted = false;
    const handle = await bootstrapSlipwayRuntime({
      env,
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      logging: { mode: "off" },
      diagnosticSendTimeoutMs: 20,
      setTimeoutImpl: timers.setTimeoutImpl,
      clearTimeoutImpl: timers.clearTimeoutImpl,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          const body = JSON.parse(String(init?.body)) as { stage?: string };
          if (body.stage === "runtime.health") {
            healthStarted = true;
            return new Promise<Response>(() => undefined);
          }
          return jsonResponse({ ok: true });
        }
        return jsonResponse(runtimeEnvResponse());
      }) as typeof fetch
    });
    try {
      await flushAsyncWork();
      assert.equal(healthStarted, true);
      assert.equal(handle.runtimeEnv?.response.revision, "runtime-revision-1");
      const intervalTimers = () => timers.pending().filter((timer) => timer.delayMs === 30_000);
      assert.equal(intervalTimers().length, 1, "only the runtime-env refresh is armed while health is in flight");
      const timeout = timers.pending().find((timer) => timer.delayMs === 20);
      assert.ok(timeout, "the in-flight health send is bounded by the existing send timeout");
      timeout.callback();
      await flushAsyncWork();
      assert.equal(intervalTimers().length, 2, "the next check-in is armed after the send settles");
      assert.deepEqual(unhandled, []);
    } finally {
      handle.stop();
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("keeps bootstrap independent of a rejected first health check-in", async () => {
    const env: Record<string, string | undefined> = {
      LISKOV_BOOTSTRAP: JSON.stringify({
        v: 1,
        u: "https://slipway.test",
        a: "generic-worker",
        p: "1".repeat(64),
        d: "42",
        x: { t: "diagnostic-token" }
      })
    };
    const unhandled: unknown[] = [];
    const onUnhandled = (error: unknown) => { unhandled.push(error); };
    process.on("unhandledRejection", onUnhandled);
    const timers = installManualTimers();
    let healthAttempts = 0;
    const handle = await bootstrapSlipwayRuntime({
      env,
      identityProvider: fakeIdentityProvider(),
      nowMs: () => 1_000,
      logging: { mode: "off" },
      setTimeoutImpl: timers.setTimeoutImpl,
      clearTimeoutImpl: timers.clearTimeoutImpl,
      fetchImpl: (async (url, init) => {
        const parsed = new URL(String(url));
        if (parsed.pathname === "/api/jobs/runtime-diagnostics") {
          const body = JSON.parse(String(init?.body)) as { stage?: string };
          if (body.stage === "runtime.health") {
            healthAttempts += 1;
            return new Response("temporary failure", { status: 503 });
          }
          return jsonResponse({ ok: true });
        }
        return jsonResponse(runtimeEnvResponse());
      }) as typeof fetch
    });
    try {
      await flushAsyncWork();
      assert.equal(handle.status().ready, true);
      assert.equal(healthAttempts, 1);
      assert.equal(timers.pending().filter((timer) => timer.delayMs === 30_000).length, 2);
      assert.deepEqual(unhandled, []);
    } finally {
      handle.stop();
      process.off("unhandledRejection", onUnhandled);
    }
  });
});

async function flushAsyncWork(): Promise<void> {
  await new Promise<void>((resolve) => setImmediate(resolve));
  await Promise.resolve();
}

function installManualTimers() {
  const timers: Array<{ delayMs: number; callback: () => void; cleared: boolean }> = [];
  return {
    setTimeoutImpl: ((callback: () => void, delayMs?: number) => {
      const timer = { delayMs: delayMs ?? 0, callback, cleared: false };
      timers.push(timer);
      return timer as unknown as ReturnType<typeof setTimeout>;
    }) as typeof setTimeout,
    clearTimeoutImpl: ((timer: ReturnType<typeof setTimeout>) => {
      (timer as unknown as { cleared: boolean }).cleared = true;
    }) as typeof clearTimeout,
    pending() {
      return timers.filter((timer) => !timer.cleared);
    }
  };
}

function fakeIdentityProvider(
  payload: LockboxRuntimeJobSecretPlaintextPayload = plaintextPayload(),
  options: { signedMessages?: string[] } = {}
): RuntimeIdentityProvider {
  return {
    async resolveIdentity() {
      return { jobId: "job-1", processorId: "processor-1", responseEncryptionKey: "ab".repeat(33) };
    },
    async sign(message) {
      options.signedMessages?.push(Buffer.from(message).toString("utf8"));
      return "0x" + "11".repeat(64);
    },
    async decryptGrantPayload(encryptedPayload) {
      const encryptedDomain = (encryptedPayload as { domain?: string }).domain;
      return Buffer.from(JSON.stringify(
        encryptedDomain === "proof.lockbox.job-secret-response.encrypted-payload.v2"
          ? uidPlaintextPayload(payload)
          : payload
      ), "utf8");
    }
  };
}

function blackboxRuntimeStd() {
  return {
    job: {
      getId: () => "777",
      getPublicKeys: () => ({ ed25519: "a".repeat(64) })
    },
    signers: {
      ed25519: {
        sign: () => "b".repeat(128)
      }
    }
  };
}

function blackboxRegistration(sinkId: string): Response {
  return jsonResponse({
    sinkId,
    chain: { nextSequence: 1, previousHash: null }
  });
}

function blackboxWriteResponse(init: RequestInit | undefined): Response {
  const batch = JSON.parse(String(init?.body)) as BlackboxLogBatch;
  return jsonResponse({
    ok: true,
    chain: {
      nextSequence: batch.sequenceEnd + 1,
      previousHash: batch.batchId
    }
  });
}

function runtimeEnvResponse(applicationUid?: string): Record<string, unknown> {
  return {
    ok: true,
    domain: applicationUid === undefined
      ? "proof.slipway.runtime-env-response.v1"
      : "proof.liskov.runtime-env-response.v2",
    requestId: "runtime-env-request-1",
    ...(applicationUid === undefined ? {} : { applicationUid }),
    applicationId: "generic-worker",
    policyDigest: "1".repeat(64),
    jobId: "job-1",
    deploymentId: "42",
    processorId: "processor-1",
    revision: "runtime-revision-1",
    issuedAtMs: 1_000,
    expiresAtMs: 61_000,
    refreshAfterMs: 30_000,
    values: {
      RUNTIME_VALUE: "ok"
    }
  };
}

function liskovRuntimeBootstrapResponse(): Record<string, unknown> {
  return {
    ok: true,
    domain: "proof.liskov.runtime-bootstrap-response.v2",
    applicationUid: APPLICATION_UID,
    applicationId: "generic-worker",
    policyDigest: "1".repeat(64),
    deploymentId: "42",
    jobId: "job-1",
    processorId: "processor-1",
    runtimeInstanceId: "07".repeat(16),
    slipwayUrl: "https://slipway.test",
    runtimeEnv: {
      enabled: true,
      url: "https://slipway.test"
    },
    secrets: {
      required: true,
      url: "https://secrets.liskov.test"
    }
  };
}

function liskovSecretBootstrapResponse(
  requestedSecretIds: string[] = ["api-token"]
): Record<string, unknown> {
  return {
    ok: true,
    domain: "proof.liskov.secret-bootstrap-response.v2",
    lockboxUrl: "https://lockbox.test",
    applicationUid: APPLICATION_UID,
    applicationId: "generic-worker",
    grantId: "grant-1",
    policyDigest: "1".repeat(64),
    deploymentId: "42",
    jobId: "job-1",
    processorId: "processor-1",
    requestedSecretIds,
    fileBaseDir: "./.slipway-lockbox"
  };
}

function plaintextPayload(secrets: LockboxPlaintextSecret[] = [{
  secretId: "api-token",
  versionId: "version-1",
  target: "env",
  name: "API_TOKEN",
  required: true,
  bundleId: "default",
  value: "secret"
}]): LockboxRuntimeJobSecretPlaintextPayload {
  return {
    domain: "proof.lockbox.job-secret-response.v1",
    requestId: "lockbox-request-1",
    grantId: "grant-1",
    applicationId: "generic-worker",
    repository: "proof-computer/generic-worker",
    policyDigest: "1".repeat(64),
    jobId: "job-1",
    deploymentId: "42",
    processorId: "processor-1",
    issuedAtMs: 1_000,
    secrets
  };
}

function uidPlaintextPayload(
  payload: LockboxRuntimeJobSecretPlaintextPayload
): LockboxRuntimeJobSecretPlaintextPayload {
  return {
    ...payload,
    domain: "proof.lockbox.job-secret-response.v2",
    applicationUid: APPLICATION_UID
  };
}

function lockboxResponse(
  request: {
    domain?: string;
    applicationUid?: string;
    applicationId?: string;
    grantId?: string;
    policyDigest?: string;
    jobId?: string;
    deploymentId?: string;
    processorId?: string;
    requestedSecretIds: string[];
  },
  plaintext: LockboxRuntimeJobSecretPlaintextPayload = plaintextPayload()
) {
  const isV2 = request.domain === "proof.lockbox.job-secret-request.v2";
  const effectivePlaintext = isV2 ? uidPlaintextPayload(plaintext) : plaintext;
  const plaintextText = JSON.stringify(effectivePlaintext);
  const encryptedBase = {
    domain: isV2
      ? "proof.lockbox.job-secret-response.encrypted-payload.v2" as const
      : "proof.lockbox.job-secret-response.encrypted-payload.v1" as const,
    version: isV2
      ? "acurast-p256-hkdf-aes-256-gcm-v2" as const
      : "acurast-p256-hkdf-aes-256-gcm-v1" as const,
    curveName: "secp256r1" as const,
    senderPublicKey: "0x" + "cd".repeat(33),
    saltHex: "0x" + "00".repeat(16),
    ciphertextHex: "0x" + "ef".repeat(16),
    plaintextDigest: `sha256:${createHash("sha256").update(plaintextText).digest("hex")}`,
    ...(isV2
      ? {
          aadDigest: `sha256:${createHash("sha256").update(lockboxRuntimeResponseAad({
            request: request as Parameters<typeof lockboxRuntimeResponseAad>[0]["request"],
            response: { requestId: effectivePlaintext.requestId }
          })).digest("hex")}`
        }
      : {})
  };
  return {
    ok: true,
    ...(isV2
      ? {
          domain: "proof.lockbox.job-secret-response.v2",
          applicationUid: APPLICATION_UID
        }
      : {}),
    requestId: effectivePlaintext.requestId,
    grantId: effectivePlaintext.grantId,
    applicationId: effectivePlaintext.applicationId,
    repository: effectivePlaintext.repository,
    policyDigest: effectivePlaintext.policyDigest,
    jobId: effectivePlaintext.jobId,
    deploymentId: effectivePlaintext.deploymentId,
    processorId: effectivePlaintext.processorId,
    requestedSecretIds: request.requestedSecretIds,
    responseKeyDigest: `sha256:${"1".repeat(64)}`,
    secretVersions: effectivePlaintext.secrets.map((secret) => ({
      secretId: secret.secretId,
      versionId: secret.versionId,
      target: secret.target,
      name: secret.name,
      required: secret.required,
      bundleId: secret.bundleId,
      encryptedPayloadDigest: `sha256:${"2".repeat(64)}`
    })),
    encryptedPayload: {
      ...encryptedBase,
      encryptedPayloadDigest: lockboxEncryptedPayloadDigest(encryptedBase)
    }
  };
}

function jsonResponse(value: unknown): Response {
  return new Response(JSON.stringify(value), {
    status: 200,
    headers: { "content-type": "application/json" }
  });
}
