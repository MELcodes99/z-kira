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
} from "@terminal3/t3n-sdk";

setEnvironment("testnet");

const CONTRACT_ID = Number(process.argv[2]);
if (!CONTRACT_ID) {
  console.error("usage: npx tsx regrant.ts <contract_id>");
  process.exit(1);
}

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
const tenant = new TenantClient({ t3n, baseUrl: getNodeUrl(), tenantDid: did.value });
await tenant.tenant.me();

for (const tail of ["kira-secrets", "kira-policy", "kira-audit"]) {
  await tenant.maps.update(tail, {
    visibility: "private",
    writers: { only: [CONTRACT_ID] },
    readers: { only: [CONTRACT_ID] },
  });
  console.log(`${tail} re-granted to contract ${CONTRACT_ID}`);
}
