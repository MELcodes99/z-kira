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

const ref = process.argv[2];
if (!ref) {
  console.error("usage: npx tsx getrecord.ts <screening_ref>");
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
const TENANT_SCRIPT = `z:${did.value.slice("did:t3n:".length)}:screen`;
const scriptVersion = await getContractVersion(getNodeUrl(), TENANT_SCRIPT);

const res = await t3n.executeAndDecode({
  contract_id: TENANT_SCRIPT,
  contract_version: scriptVersion,
  function_name: "get-screening",
  input: { screening_ref: ref },
});

console.log(JSON.stringify(res, null, 2));
