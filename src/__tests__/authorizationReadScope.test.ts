import {
  ApiRequest,
  GetIdentityRequest,
  I_ADDR_VERSION,
  R_ADDR_VERSION,
  toBase58Check,
} from "verus-typescript-primitives";
import { createAuthorizationReadScope } from "../authorization/readScope";
import { loadCurrentIdentityContent } from "../identity/identityContent";

const address = (value: number) =>
  toBase58Check(Buffer.alloc(20, value), I_ADDR_VERSION);
const SYSTEM = address(1);
const IDENTITY = address(2);
const CONTENT_KEY = address(3);
const READ_HEIGHT = 100;
const BLOCK_HASH = "ab".repeat(32);

/** Count transport round trips separately from the commands in each batch. */
function fixture(batch = true) {
  const state = {
    info: { chainid: SYSTEM, blocks: READ_HEIGHT, longestchain: READ_HEIGHT },
    block: { hash: BLOCK_HASH, height: READ_HEIGHT, confirmations: 1 },
    revision: {
      identity: {
        version: 3,
        flags: 0,
        identityaddress: IDENTITY,
        parent: SYSTEM,
        systemid: SYSTEM,
        name: "scope",
        primaryaddresses: [toBase58Check(Buffer.alloc(20, 9), R_ADDR_VERSION)],
        minimumsignatures: 1,
        revocationauthority: IDENTITY,
        recoveryauthority: IDENTITY,
        contentmap: {},
        contentmultimap: {},
        timelock: 0,
      },
      txid: "cd".repeat(32),
      vout: 0,
      blockheight: READ_HEIGHT,
      status: "active",
      cansignfor: false,
      canspendfor: false,
    },
    transaction: {
      txid: "cd".repeat(32),
      hex: "00",
      height: READ_HEIGHT,
      blockhash: BLOCK_HASH,
      confirmations: 1,
    },
    history: { identities: [{ txid: "ef".repeat(32), vout: 0 }] },
  };
  const commands: string[] = [];
  let http = 0;
  let fail = false;
  const respond = (command: string) => {
    commands.push(command);
    if (fail)
      return {
        id: null,
        error: { code: -1, message: "unavailable" },
        result: null,
      };
    const result =
      command === "getinfo"
        ? state.info
        : command === "getblock"
        ? state.block
        : command === "getrawtransaction"
        ? state.transaction
        : command === "getidentityhistory"
        ? state.history
        : command === "getidentitycontent"
        ? {
            ...state.revision,
            fromheight: 0,
            toheight: READ_HEIGHT,
          }
        : state.revision;
    return {
      id: null,
      error: null,
      result: JSON.parse(JSON.stringify(result)),
    };
  };
  const rpc: any = {
    chain: SYSTEM,
    instance: { defaults: { baseURL: "http://fixture.invalid" } },
    request: async (request: ApiRequest) => {
      http++;
      return respond(request.cmd);
    },
  };
  for (const name of [
    "getInfo",
    "getBlock",
    "getIdentity",
    "getIdentityContent",
    "getRawTransaction",
  ])
    rpc[name] = async () => {
      http++;
      return respond(name.toLowerCase());
    };
  if (batch)
    rpc.requestMany = async (requests: ApiRequest[]) => {
      http++;
      return requests.map((request) => respond(request.cmd));
    };
  return {
    rpc,
    state,
    commands,
    count: () => ({ rpc: commands.length, http }),
    setFailure: (value: boolean) => {
      fail = value;
    },
  };
}

class HistoryRequest extends ApiRequest {
  constructor() {
    super(SYSTEM, "getidentityhistory");
  }
  getParams() {
    return [IDENTITY, 0, READ_HEIGHT];
  }
  toJson() {
    return {};
  }
}

test.each([true, false])(
  "shares pending reads and batches the final check (batch=%s)",
  async (batch) => {
    const f = fixture(batch);
    const scope = createAuthorizationReadScope(f.rpc);
    expect(createAuthorizationReadScope(scope.rpc)).toBe(scope);
    const [first, second] = await Promise.all([
      scope.rpc.getIdentity(IDENTITY),
      scope.rpc.getIdentity(IDENTITY, undefined),
      scope.rpc.getInfo(),
    ]);
    first.result.identity.name = "consumer mutation";
    expect(second.result.identity.name).toBe("scope");
    expect(f.count()).toEqual({ rpc: 2, http: batch ? 1 : 2 });
    await scope.assertCurrent();
    expect(f.count()).toEqual({ rpc: 4, http: batch ? 2 : 4 });
    expect(() => scope.rpc.getIdentity(IDENTITY)).toThrow(/closed/);
    await expect(scope.assertCurrent()).rejects.toThrow(/closed/);
    await createAuthorizationReadScope(f.rpc).rpc.getIdentity(IDENTITY);
    expect(
      f.commands.filter((command) => command === "getidentity")
    ).toHaveLength(3);
  }
);

test("explicit requestMany callers join the same read scope", async () => {
  const f = fixture();
  const scope = createAuthorizationReadScope(f.rpc);
  await Promise.all([
    scope.rpc.getIdentity(IDENTITY),
    scope.rpc.requestMany([new GetIdentityRequest(SYSTEM, IDENTITY)]),
  ]);
  expect(f.count()).toEqual({ rpc: 1, http: 1 });
  await scope.assertCurrent();
  expect(f.count()).toEqual({ rpc: 3, http: 2 });
});

test.each([
  "authority",
  "outpoint",
  "historical",
  "block",
  "history",
  "sync",
  "endpoint",
  "chain",
])("rejects changed %s evidence at the final boundary", async (change) => {
  const f = fixture();
  const scope = createAuthorizationReadScope(f.rpc);
  await Promise.all([
    scope.rpc.getIdentity(IDENTITY, change === "historical" ? 90 : undefined),
    scope.rpc.getInfo(),
    scope.rpc.getBlock(String(READ_HEIGHT), 1),
    scope.rpc.request(new HistoryRequest()),
  ]);
  if (change === "authority") f.state.revision.identity.minimumsignatures = 2;
  if (change === "outpoint" || change === "historical")
    f.state.revision.txid = "12".repeat(32);
  if (change === "block") f.state.block.hash = "34".repeat(32);
  if (change === "history") f.state.history.identities = [];
  if (change === "sync") f.state.info.longestchain++;
  if (change === "endpoint") f.rpc.instance.defaults.baseURL += "/changed";
  if (change === "chain") f.rpc.chain = address(4);
  await expect(scope.assertCurrent()).rejects.toThrow(/changed/);
  f.rpc.chain = SYSTEM;
  f.rpc.instance.defaults.baseURL = "http://fixture.invalid";
  expect(() => scope.rpc.getInfo()).toThrow(/closed/);
});

test("allows normal tip advancement while rechecking the observed active block", async () => {
  const f = fixture();
  const scope = createAuthorizationReadScope(f.rpc);
  await Promise.all([
    scope.rpc.getInfo(),
    scope.rpc.getBlock(String(READ_HEIGHT), 1),
  ]);
  f.state.info.blocks++;
  f.state.info.longestchain++;
  await expect(scope.assertCurrent()).resolves.toBeUndefined();
});

test("evicts failures and closes cancelled phases without final RPCs", async () => {
  const f = fixture();
  const scope = createAuthorizationReadScope(f.rpc);
  f.setFailure(true);
  expect((await scope.rpc.getIdentity(IDENTITY)).error).toBeTruthy();
  f.setFailure(false);
  expect((await scope.rpc.getIdentity(IDENTITY)).error).toBeNull();
  scope.close();
  expect(f.count()).toEqual({ rpc: 2, http: 2 });
  expect(() => scope.rpc.getIdentity(IDENTITY)).toThrow(/closed/);
});

test("joins repeated profile/content reads to one final revision check", async () => {
  const f = fixture();
  const scope = createAuthorizationReadScope(f.rpc);
  const source = { rpc: scope.rpc, systemID: SYSTEM };
  const binding = { identityID: IDENTITY, systemID: SYSTEM };
  await loadCurrentIdentityContent(source, binding, CONTENT_KEY);
  await loadCurrentIdentityContent(source, binding, CONTENT_KEY);
  expect(f.count()).toEqual({ rpc: 3, http: 3 });
  await scope.assertCurrent();
  expect(f.count()).toEqual({ rpc: 6, http: 4 });
  expect(
    f.commands.filter((command) => command === "getidentitycontent")
  ).toHaveLength(1);
});

test("detects an identity update after the scoped content snapshot was returned", async () => {
  const f = fixture();
  const scope = createAuthorizationReadScope(f.rpc);
  await loadCurrentIdentityContent(
    { rpc: scope.rpc, systemID: SYSTEM },
    { identityID: IDENTITY, systemID: SYSTEM },
    CONTENT_KEY
  );
  f.state.revision.txid = "56".repeat(32);
  await expect(scope.assertCurrent()).rejects.toThrow(/changed/);
});

test("a signing-only scope still checks node synchronization before completion", async () => {
  const f = fixture();
  const scope = createAuthorizationReadScope(f.rpc);
  await scope.rpc.getIdentity(IDENTITY);
  f.state.info.longestchain++;
  await expect(scope.assertCurrent()).rejects.toThrow(/changed/);
});

test.each([true, false])(
  "shares verbose transaction reads and includes one final freshness check (batch=%s)",
  async (batch) => {
    const f = fixture(batch);
    const scope = createAuthorizationReadScope(f.rpc);
    const txid = f.state.transaction.txid;
    const [first, second] = await Promise.all([
      scope.rpc.getRawTransaction(txid, 1),
      scope.rpc.getRawTransaction(txid, 1),
    ]);
    expect(f.count()).toEqual({ rpc: 1, http: 1 });
    first.result.height = 1;
    expect(second.result.height).toBe(READ_HEIGHT);
    f.state.transaction.confirmations++;
    await scope.assertCurrent();
    expect(
      f.commands.filter((command) => command === "getrawtransaction")
    ).toHaveLength(2);
    expect(f.count()).toEqual({ rpc: 3, http: batch ? 2 : 3 });
  }
);

test.each([
  { confirmations: 0 },
  { confirmations: -1 },
  { height: READ_HEIGHT + 1 },
  { blockhash: "ff".repeat(32) },
  { txid: "ff".repeat(32) },
  { hex: "01" },
])(
  "rejects changed verbose transaction evidence on final: %j",
  async (changed) => {
    const f = fixture();
    const scope = createAuthorizationReadScope(f.rpc);
    await scope.rpc.getRawTransaction(f.state.transaction.txid, 1);
    Object.assign(f.state.transaction, changed);
    await expect(scope.assertCurrent()).rejects.toThrow(/changed/);
  }
);

test("an already unconfirmed transaction is not retained as accepted authority", async () => {
  const f = fixture();
  const scope = createAuthorizationReadScope(f.rpc);
  f.state.transaction.confirmations = 0;
  await scope.rpc.getRawTransaction(f.state.transaction.txid, 1);
  await scope.rpc.getIdentity(IDENTITY);
  await expect(scope.assertCurrent()).resolves.toBeUndefined();
  expect(
    f.commands.filter((command) => command === "getrawtransaction")
  ).toHaveLength(1);
});

test.each([undefined, {}, { displayOnly: false }])(
  "rechecks observed reads by default (options=%j)",
  async (options) => {
    const f = fixture();
    const scope = createAuthorizationReadScope(f.rpc, options);
    await Promise.all([scope.rpc.getIdentity(IDENTITY), scope.rpc.getInfo()]);
    expect(f.count()).toEqual({ rpc: 2, http: 1 });
    await scope.assertCurrent();
    expect(f.count()).toEqual({ rpc: 4, http: 2 });
  }
);

test("a display-only scope shares reads and closes without a final reread", async () => {
  const f = fixture();
  const scope = createAuthorizationReadScope(f.rpc, { displayOnly: true });
  // Nested helpers join the owner's phase and inherit its mode.
  expect(createAuthorizationReadScope(scope.rpc)).toBe(scope);
  const [first, second] = await Promise.all([
    scope.rpc.getIdentity(IDENTITY),
    scope.rpc.getIdentity(IDENTITY),
    scope.rpc.getInfo(),
    scope.rpc.request(new HistoryRequest()),
    scope.rpc.request(new HistoryRequest()),
  ]);
  first.result.identity.name = "consumer mutation";
  expect(second.result.identity.name).toBe("scope");
  await scope.rpc.getIdentity(IDENTITY);
  expect(f.count()).toEqual({ rpc: 3, http: 2 });
  // A change that a default scope would reject is not reread here.
  f.state.revision.txid = "12".repeat(32);
  await expect(scope.assertCurrent()).resolves.toBeUndefined();
  expect(f.count()).toEqual({ rpc: 3, http: 2 });
  expect(() => scope.rpc.getIdentity(IDENTITY)).toThrow(/closed/);
  await expect(scope.assertCurrent()).rejects.toThrow(/closed/);
});
