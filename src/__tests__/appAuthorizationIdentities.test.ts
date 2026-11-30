import { ECPair, networks, Transaction } from "@bitgo/utxo-lib";
import {
  AuthorizationCredential,
  DEFAULT_VERUS_CHAINID,
  TESTNET_VERUS_CHAINID,
  Identity,
  IdentityID,
  IdentityScript,
  TxDestination,
  nameAndParentAddrToIAddr,
  toIAddress,
} from "verus-typescript-primitives";
import { resolveAppAuthorizationIdentities } from "../authorization/identities";
import { createAuthorizationReadScope } from "../authorization/readScope";

const SYSTEM = toIAddress("VRSCTEST", "VRSCTEST");
const KEY = ECPair.fromPrivateKeyBuffer(Buffer.alloc(32, 1), networks.verus);
let sequence = 0;

function fixture(systemID = SYSTEM) {
  const index = ++sequence;
  const height = 100 + index;
  const definitions = new Map<string, any>();
  const bytes = new Map<string, string>();
  const confirmations = new Map<string, any>();
  const define = (name: string) => {
    const id = nameAndParentAddrToIAddr(name, SYSTEM);
    const identity = {
      version: 3,
      flags: 0,
      name,
      parent: SYSTEM,
      systemid: SYSTEM,
      identityaddress: id,
      minimumsignatures: 1,
      primaryaddresses: [KEY.getAddress()],
      revocationauthority: id,
      recoveryauthority: id,
      contentmap: {},
      timelock: 0,
    };
    const tx = new Transaction(networks.verus);
    tx.version = 1;
    tx.locktime = height;
    tx.addInput(Buffer.alloc(32, 7), 0);
    tx.addOutput(
      IdentityScript.fromIdentity(Identity.fromJson(identity)).toBuffer(),
      0
    );
    const revision = {
      identity,
      status: "active",
      blockheight: height,
      txid: tx.getId(),
      vout: 0,
      cansignfor: false,
      canspendfor: false,
    };
    definitions.set(id, revision);
    bytes.set(revision.txid, tx.toHex());
    confirmations.set(revision.txid, {
      txid: revision.txid,
      height,
      confirmations: 1,
      blockhash: "ab".repeat(32),
    });
    return {
      revision,
      tx,
      reference: { txid: revision.txid, vout: 0 },
    };
  };
  const delegate = define(`delegate${index}`);
  const delegator = define(`app${index}`);
  const rpc: any = {
    chain: systemID,
    getRawTransaction: jest.fn(async (txid: string) => ({
      result: { hex: bytes.get(txid), ...confirmations.get(txid) },
      error: null,
    })),
    getIdentity: jest.fn(async (id: string) => ({
      result: definitions.has(id)
        ? JSON.parse(JSON.stringify(definitions.get(id)))
        : undefined,
      error: null,
    })),
    request: jest.fn(async () => ({ result: { history: [] }, error: null })),
    getTxOut: jest.fn(),
    getInfo: jest.fn(async () => ({
      result: { chainid: systemID, blocks: 1000, longestchain: 1000 },
      error: null,
    })),
  };
  const source = { systemID, rpc };
  const grant = new AuthorizationCredential({
    version: AuthorizationCredential.VERSION_CURRENT,
    flags: AuthorizationCredential.FLAGS_NONE,
    grantID: "aa".repeat(32),
    delegateSystemID: systemID,
    delegateRevision: delegate.reference,
    delegatorRevision: delegator.reference,
  });
  const changeTransaction = (change: (tx: any) => void) => {
    const previous = confirmations.get(delegate.revision.txid);
    change(delegate.tx);
    delegate.revision.txid = delegate.tx.getId();
    grant.data.delegateRevision.txid = delegate.revision.txid;
    bytes.set(delegate.revision.txid, delegate.tx.toHex());
    confirmations.set(delegate.revision.txid, {
      ...previous,
      txid: delegate.revision.txid,
    });
  };
  return {
    source,
    grant,
    definitions,
    bytes,
    confirmations,
    delegate,
    delegator,
    changeTransaction,
  };
}

test("recovers IDs and approved keys from defining outputs without requiring them to remain unspent", async () => {
  const f = fixture();
  const resolved = await resolveAppAuthorizationIdentities(f.source, f.grant);
  expect(resolved.appID).toBe(f.delegator.revision.identity.identityaddress);
  expect(resolved.delegateID).toBe(
    f.delegate.revision.identity.identityaddress
  );
  expect(resolved.delegate.identity.primaryaddresses).toEqual([
    KEY.getAddress(),
  ]);
  expect(f.source.rpc.getTxOut).not.toHaveBeenCalled();
  expect(f.source.rpc.getRawTransaction).toHaveBeenCalledTimes(4);
});

test("reads delegate and delegator revisions on their own systems and checks each tip", async () => {
  const local = fixture();
  const remote = fixture(toIAddress("remote", "VRSCTEST"));
  local.grant.data.delegatorSystemID = remote.source.systemID;
  local.grant.data.delegatorRevision = remote.delegator.reference;

  await expect(resolveAppAuthorizationIdentities(local.source, local.grant)).rejects.toThrow(/delegator's system/);
  expect(local.source.rpc.getRawTransaction).not.toHaveBeenCalled();

  const result = await resolveAppAuthorizationIdentities(local.source, local.grant, remote.source);
  expect(result.delegate.systemID).toBe(local.source.systemID);
  expect(result.delegator.systemID).toBe(remote.source.systemID);
  expect(result.appID).toBe(remote.delegator.revision.identity.identityaddress);
  expect(local.source.rpc.getRawTransaction).not.toHaveBeenCalledWith(remote.delegator.reference.txid, 1);

  remote.source.rpc.getInfo.mockResolvedValue({
    result: { chainid: remote.source.systemID, blocks: remote.delegator.revision.blockheight - 1 }, error: null,
  });
  await expect(resolveAppAuthorizationIdentities(local.source, local.grant, remote.source)).rejects.toThrow(/configured system/);
});

test("rechecks remote delegator confirmation during finalization", async () => {
  const local = fixture();
  const remote = fixture(toIAddress("remote", "VRSCTEST"));
  local.grant.data.delegatorSystemID = remote.source.systemID;
  local.grant.data.delegatorRevision = remote.delegator.reference;

  const getTransaction = remote.source.rpc.getRawTransaction.getMockImplementation();
  let calls = 0;
  remote.source.rpc.getRawTransaction.mockImplementation((txid: string) => {
    if (++calls > 1) remote.confirmations.get(txid).confirmations = 0;
    return getTransaction(txid);
  });
  await expect(resolveAppAuthorizationIdentities(local.source, local.grant, remote.source)).rejects.toThrow(/changed/);
});

test("reuses immutable definitions but refreshes confirmation and historical membership, without caching caller mutations", async () => {
  const f = fixture();
  const first = await resolveAppAuthorizationIdentities(f.source, f.grant);
  first.delegate.identity.primaryaddresses = [];
  const lookups = f.source.rpc.getIdentity.mock.calls.length;
  const second = await resolveAppAuthorizationIdentities(f.source, f.grant);
  expect(second.delegate.identity.primaryaddresses).toEqual([KEY.getAddress()]);
  expect(f.source.rpc.getRawTransaction).toHaveBeenCalledTimes(8);
  expect(f.source.rpc.getIdentity.mock.calls.length).toBeGreaterThan(lookups);

  f.delegate.revision.txid = "ff".repeat(32);
  await expect(
    resolveAppAuthorizationIdentities(f.source, f.grant)
  ).rejects.toThrow(/exact original/);
  expect(f.source.rpc.getRawTransaction).toHaveBeenCalledTimes(10);
});

test.each([
  "transaction hash",
  "output index",
  "trailing bytes",
  "identity payload",
  "script destination",
])("rejects mismatched or noncanonical %s", async (failure) => {
  const f = fixture();
  if (failure === "transaction hash")
    f.bytes.set(f.delegate.revision.txid, f.delegator.tx.toHex());
  if (failure === "output index") f.grant.data.delegateRevision.vout = 1;
  if (failure === "trailing bytes")
    f.bytes.set(f.delegate.revision.txid, `${f.delegate.tx.toHex()}00`);
  if (failure === "identity payload")
    f.changeTransaction((tx) => {
      const script = new IdentityScript();
      script.fromBuffer(tx.outs[0].script);
      script.paramsOptCC.vData[0] = Buffer.concat([
        script.paramsOptCC.vData[0],
        Buffer.from([0]),
      ]);
      tx.outs[0].script = script.toBuffer();
    });
  if (failure === "script destination")
    f.changeTransaction((tx) => {
      const script = new IdentityScript();
      script.fromBuffer(tx.outs[0].script);
      script.paramsOptCC.destinations[0] = new TxDestination(
        IdentityID.fromAddress(f.delegator.revision.identity.identityaddress)
      );
      tx.outs[0].script = script.toBuffer();
    });
  await expect(
    resolveAppAuthorizationIdentities(f.source, f.grant)
  ).rejects.toThrow();
});

test.each(["height", "RPC keys", "lookup system", "nonidentity output"])(
  "rejects inconsistent %s",
  async (failure) => {
    const f = fixture();
    if (failure === "height")
      f.confirmations.get(f.delegate.revision.txid).height++;
    if (failure === "RPC keys")
      f.delegate.revision.identity.primaryaddresses = [
        ECPair.fromPrivateKeyBuffer(
          Buffer.alloc(32, 2),
          networks.verus
        ).getAddress(),
      ];
    if (failure === "lookup system")
      f.source.systemID = toIAddress("other", "VRSCTEST");
    if (failure === "nonidentity output")
      f.changeTransaction((tx) => {
        tx.outs[0].script = Buffer.from([0x51]);
      });
    await expect(
      resolveAppAuthorizationIdentities(f.source, f.grant)
    ).rejects.toThrow();
  }
);

test("rejects historical evidence removed during the final shared read check", async () => {
  const f = fixture();
  const read = f.source.rpc.getIdentity.getMockImplementation();
  let calls = 0;
  f.source.rpc.getIdentity.mockImplementation(
    async (id: string, height: number) => {
      if (++calls > 2) f.delegate.revision.txid = "ee".repeat(32);
      return read(id, height);
    }
  );
  await expect(
    resolveAppAuthorizationIdentities(f.source, f.grant)
  ).rejects.toThrow(/changed/);
});

test.each(["chain", "tip"])("rejects a wrong RPC %s", async (failure) => {
  const f = fixture();
  f.source.rpc.getInfo.mockResolvedValue({
    result: {
      chainid: failure === "chain" ? toIAddress("other", "VRSCTEST") : SYSTEM,
      blocks: failure === "tip" ? 1 : 1000,
      longestchain: 1000,
    },
    error: null,
  });
  await expect(
    resolveAppAuthorizationIdentities(f.source, f.grant)
  ).rejects.toThrow(/configured system/);
});

test("accepts the same confirmed outpoint at a new height after re-mining", async () => {
  const f = fixture();
  await resolveAppAuthorizationIdentities(f.source, f.grant);
  const metadata = f.confirmations.get(f.delegate.revision.txid);
  metadata.height += 1;
  metadata.blockhash = "bc".repeat(32);
  f.delegate.revision.blockheight = metadata.height;

  const resolved = await resolveAppAuthorizationIdentities(f.source, f.grant);
  expect(resolved.delegate.blockheight).toBe(metadata.height);
  expect(resolved.delegate.txid).toBe(f.grant.data.delegateRevision.txid);
  expect(f.source.rpc.getIdentity).toHaveBeenCalledWith(
    resolved.delegateID,
    metadata.height
  );
});

test.each([
  { confirmations: 0 },
  { confirmations: -1 },
  { height: -1 },
  { height: undefined },
  { height: 0 },
  { blockhash: undefined },
  { blockhash: "123" },
  { txid: "dd".repeat(32) },
])(
  "rejects unavailable or inconsistent confirmation metadata %j even with a warm definition",
  async (changed) => {
    const f = fixture();
    await resolveAppAuthorizationIdentities(f.source, f.grant);
    Object.assign(f.confirmations.get(f.delegate.revision.txid), changed);

    await expect(
      resolveAppAuthorizationIdentities(f.source, f.grant)
    ).rejects.toThrow();
  }
);

test("rechecks active transaction confirmation in the final shared batch", async () => {
  const f = fixture();
  const read = f.source.rpc.getRawTransaction.getMockImplementation();
  let calls = 0;
  f.source.rpc.getRawTransaction.mockImplementation(async (txid: string) => {
    if (++calls > 2)
      f.confirmations.get(f.delegate.revision.txid).confirmations = 0;
    return read(txid);
  });

  await expect(
    resolveAppAuthorizationIdentities(f.source, f.grant)
  ).rejects.toThrow(/changed/);
});

test("does not use cached decoded authority to accept different transaction bytes", async () => {
  const f = fixture();
  await resolveAppAuthorizationIdentities(f.source, f.grant);
  f.bytes.set(f.delegate.revision.txid, f.delegator.tx.toHex());

  await expect(
    resolveAppAuthorizationIdentities(f.source, f.grant)
  ).rejects.toThrow(/bytes changed/);
});

test("an already orphaned grant does not poison valid grants in the same read phase", async () => {
  const valid = fixture();
  const orphan = fixture();
  for (const [id, revision] of orphan.definitions)
    valid.definitions.set(id, revision);
  for (const [txid, hex] of orphan.bytes) valid.bytes.set(txid, hex);
  for (const [txid, metadata] of orphan.confirmations)
    valid.confirmations.set(txid, metadata);
  valid.confirmations.get(orphan.delegate.revision.txid).confirmations = 0;
  const reads = createAuthorizationReadScope(valid.source.rpc);
  const source = { ...valid.source, rpc: reads.rpc };

  await expect(
    resolveAppAuthorizationIdentities(source, orphan.grant)
  ).rejects.toThrow(/not confirmed/);
  const result = await resolveAppAuthorizationIdentities(source, valid.grant);
  expect(result.appID).toBe(valid.delegator.revision.identity.identityaddress);
  await expect(reads.assertCurrent()).resolves.toBeUndefined();
});

test.each([undefined, TESTNET_VERUS_CHAINID])(
  "resolves an omitted grant system from known testnet context (%s)",
  async (rootSystemID) => {
    const f = fixture();
    f.grant.data.delegateSystemID = undefined;
    const result = await resolveAppAuthorizationIdentities(
      { ...f.source, rootSystemID },
      f.grant
    );
    expect(result.delegate.systemID).toBe(TESTNET_VERUS_CHAINID);
    expect(f.grant.data.delegateSystemID).toBeUndefined();
    expect(f.grant.toPayload()).not.toHaveProperty("s");
  }
);

test.each([
  { systemID: TESTNET_VERUS_CHAINID, rootSystemID: DEFAULT_VERUS_CHAINID },
  { systemID: toIAddress("subsystem", "VRSCTEST"), rootSystemID: undefined },
  {
    systemID: toIAddress("subsystem", "VRSCTEST"),
    rootSystemID: TESTNET_VERUS_CHAINID,
  },
])(
  "never substitutes a host chain or different network for an omitted system (%j)",
  async (context) => {
    const f = fixture();
    f.grant.data.delegateSystemID = undefined;
    await expect(
      resolveAppAuthorizationIdentities({ ...f.source, ...context }, f.grant)
    ).rejects.toThrow();
    expect(f.source.rpc.getRawTransaction).not.toHaveBeenCalled();
  }
);
