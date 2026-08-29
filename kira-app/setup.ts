import {
  T3nClient,
  setEnvironment,
  loadWasmComponent,
  eth_get_address,
  metamask_sign,
  createEthAuthInput,
  fetchTrustedManifest,
  TenantClient,
  getNodeUrl,
  getContractVersion,
} from "@terminal3/t3n-sdk";
import { readFile } from "fs/promises";

setEnvironment("testnet");

const WASM_PATH = "../z-kira/target/wasm32-wasip2/release/z_kira.wasm";
const CONTRACT_TAIL = "screen";
const CONTRACT_VERSION = "0.1.3";

const SECRETS_MAP = "kira-secrets";
const POLICY_MAP = "kira-policy";
const AUDIT_MAP = "kira-audit";

const DEFAULT_POLICY = JSON.stringify({
  policy_version: "1.0.0",
  dataset: "default",
  hit_threshold: 0.85,
  review_threshold: 0.6,
  sanction_topics: ["sanction", "sanction.linked"],
  pep_topics: ["role.pep", "role.rca"],
  cap_pep_at_review: true,
});

const T3N_API_KEY = process.env.T3N_API_KEY!;
const wasmComponent = await loadWasmComponent();
const address = eth_get_address(T3N_API_KEY);

const t3n = new T3nClient({
  trustAnchor: await fetchTrustedManifest("testnet"),
  wasmComponent,
  handlers: {
    EthSign: metamask_sign(address, undefined, T3N_API_KEY),
  },
});

await t3n.handshake();
const did = await t3n.authenticate(createEthAuthInput(address));
const tenantDid = did.value;
console.log("Connected as:", tenantDid);

const tenant = new TenantClient({ t3n, baseUrl: getNodeUrl(), tenantDid });
await tenant.tenant.me();
console.log("TenantClient ready.");

async function ensureMap(tail: string, contractId: number) {
  try {
    await tenant.maps.create({
      tail,
      visibility: "private",
      writers: { only: [contractId] },
      readers: { only: [contractId] },
    });
    console.log(`  ${tail} created`);
  } catch (e: any) {
    if (e?.detail === "map already exists") {
      console.log(`  ${tail} already exists — skipping`);
    } else {
      throw e;
    }
  }
}

const wasmBytes = await readFile(WASM_PATH);
const result = await tenant.contracts.register({
  tail: CONTRACT_TAIL,
  version: CONTRACT_VERSION,
  wasm: wasmBytes,
});
const contractId = result.contract_id;
const tenantId = tenantDid.slice("did:t3n:".length);
const TENANT_SCRIPT = `z:${tenantId}:${CONTRACT_TAIL}`;
console.log(`Registered ${TENANT_SCRIPT} as contract id ${contractId}`);

console.log("Maps:");
await ensureMap(SECRETS_MAP, contractId);
await ensureMap(POLICY_MAP, contractId);
await ensureMap(AUDIT_MAP, contractId);
// Re-registering a tail allocates a NEW contract id, which silently orphans
// map ACLs scoped to the previous one — the contract then fails to read its
// own secret. Re-granting unconditionally on every run makes redeploys safe.
for (const tail of [SECRETS_MAP, POLICY_MAP, AUDIT_MAP]) {
  await tenant.maps.update(tail, {
    visibility: "private",
    writers: { only: [contractId] },
    readers: { only: [contractId] },
  });
}
console.log("Map ACLs re-granted to contract", contractId);


await tenant.executeControl("map-entry-set", {
  map_name: tenant.canonicalName(SECRETS_MAP),
  key: "opensanctions_api_key",
  value: process.env.OPENSANCTIONS_API_KEY!,
});
console.log("OpenSanctions key sealed in", SECRETS_MAP);

await tenant.executeControl("map-entry-set", {
  map_name: tenant.canonicalName(POLICY_MAP),
  key: "active",
  value: DEFAULT_POLICY,
});
console.log("Risk policy seeded — retune it here, no rebuild needed");

const scriptVersion = await getContractVersion(getNodeUrl(), TENANT_SCRIPT);
const userContractVersion = await getContractVersion(getNodeUrl(), "tee:user/contracts");
await t3n.execute({
  contract_id: "tee:user/contracts",
  contract_version: userContractVersion,
  function_name: "agent-auth-update",
  input: {
    agents: [{
      agentDid: tenantDid,
      scripts: [{
        scriptName: TENANT_SCRIPT,
        versionReq: scriptVersion,
        functions: ["screen-entity", "get-screening"],
        allowedHosts: ["api.opensanctions.org"],
      }],
    }],
  },
});
console.log("Egress authorized for api.opensanctions.org");

console.log("\nSetup complete.");
console.log("  contract:", TENANT_SCRIPT);
console.log("  contract id:", contractId, "(record this — needed to re-grant map ACLs if you re-register)");
console.log("  version:", scriptVersion);
