import {
  T3nClient,
  setEnvironment,
  loadWasmComponent,
  eth_get_address,
  metamask_sign,
  createEthAuthInput,
  fetchTrustedManifest,
  getNodeUrl,
  getContractVersion,
} from "@terminal3/t3n-sdk";

setEnvironment("testnet");

const CONTRACT_TAIL = "screen";

const T3N_API_KEY = process.env.T3N_API_KEY!;
const wasmComponent = await loadWasmComponent();
const address = eth_get_address(T3N_API_KEY);

const t3n = new T3nClient({
  trustAnchor: await fetchTrustedManifest("testnet"),
  wasmComponent,
  handlers: { EthSign: metamask_sign(address, undefined, T3N_API_KEY) },
});

await t3n.handshake();
const did = await t3n.authenticate(createEthAuthInput(address));
const tenantDid = did.value;

const tenantId = tenantDid.slice("did:t3n:".length);
const TENANT_SCRIPT = `z:${tenantId}:${CONTRACT_TAIL}`;
const scriptVersion = await getContractVersion(getNodeUrl(), TENANT_SCRIPT);

const [ref, name, schema, birthDate, country] = process.argv.slice(2);

if (!ref || !name) {
  console.error('usage: npx tsx invoke.ts <screening_ref> <name> [schema] [birth_date] [country]');
  process.exit(1);
}

const input: Record<string, string> = { screening_ref: ref, name };
if (schema) input.schema = schema;
if (birthDate) input.birth_date = birthDate;
if (country) input.country = country;

console.log(`Screening "${name}" (ref ${ref})...\n`);

const res = await t3n.executeAndDecode({
  contract_id: TENANT_SCRIPT,
  contract_version: scriptVersion,
  function_name: "screen-entity",
  input,
});

console.log("VERDICT:", String(res.verdict).toUpperCase());
console.log("reason: ", res.reason);
console.log("score:  ", res.top_score);
console.log("matched:", res.matched_id ?? "—");
console.log("policy: ", res.policy_version, "/", res.dataset);
console.log("\ncandidates:");
for (const c of res.candidates ?? []) {
  console.log(`  ${c.score.toFixed(3)}  ${c.caption}  [${c.topics.join(", ") || "no topics"}]  ${c.id}`);
}
