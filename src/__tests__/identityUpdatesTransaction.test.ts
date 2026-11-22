import BN from "bn.js";
import {
  ECPair,
  ECSignature,
  Transaction,
  networks,
  script,
  smarttxs,
  SmartTransactionSignatures,
} from "@bitgo/utxo-lib";
import {
  ContentMultiMap,
  DataDescriptor,
  DataDescriptorKey,
  DEST_ID,
  DEST_PKH,
  FLAG_DEST_AUX,
  Identity,
  IdentityScript,
  IdentityUpdateRequestDetails,
  PartialIdentity,
  TransferDestination,
  VdxfUniValue,
  fromBase58Check,
  nameAndParentAddrToIAddr,
} from "verus-typescript-primitives";
import VerusIdInterface, {
  CurrencyTransferOutput,
  IdentityUpdatesTransactionOptions,
} from "../VerusIdInterface";
import {
  IdentityUpdatesFundingApproval,
  verifyIdentityUpdateFunding,
} from "../identity/updateFundingVerification";
import { VERUSTEST_I_ADDR } from "./fixtures/verusid";

const SYSTEM = VERUSTEST_I_ADDR;
const HEIGHT = 30000;
const FEE = 100000;
const BALANCE = 200000000;
const TOKEN = nameAndParentAddrToIAddr("batch-reserve", SYSTEM);
const CONTENT_KEY = nameAndParentAddrToIAddr("batch-credentials", SYSTEM);
const donor = ECPair.fromPrivateKeyBuffer(Buffer.alloc(32, 1), networks.verus);
const wallet = ECPair.fromPrivateKeyBuffer(Buffer.alloc(32, 2), networks.verus);
const delegate = ECPair.fromPrivateKeyBuffer(
  Buffer.alloc(32, 3),
  networks.verus
);
const destination = (address: string, type = DEST_PKH) =>
  new TransferDestination({
    type,
    destinationBytes: fromBase58Check(address).hash,
  });
const paymentOutputs = (
  values: Record<string, string>,
  address = wallet.getAddress()
) =>
  Transaction.fromHex(
    VerusIdInterface.createUnfundedCurrencyTransferTransaction(
      SYSTEM,
      [{ currencies: values, address: destination(address) }],
      HEIGHT + 20
    ),
    networks.verus
  ).outs;

/** Synthetic source bytes and an untrusted funding provider; never a live RPC. */
function fixture(reserve = false) {
  const userID = nameAndParentAddrToIAddr("batch-user", SYSTEM);
  const storageID = nameAndParentAddrToIAddr("batch-storage", SYSTEM);
  const identity = (name: string) =>
    Identity.fromJson({
      version: 3,
      flags: 0,
      name,
      parent: SYSTEM,
      systemid: SYSTEM,
      primaryaddresses: [donor.getAddress()],
      minimumsignatures: 1,
      recoveryauthority: userID,
      revocationauthority: userID,
      contentmap: {},
      contentmultimap: {},
      timelock: 0,
    });
  const user = identity("batch-user");
  const storage = identity("batch-storage");
  // Deliberately share the source transaction and use nonzero definition vouts.
  const balances = {
    [SYSTEM]: String(BALANCE),
    ...(reserve ? { [TOKEN]: "1234567" } : {}),
  };
  const source = Transaction.fromHex(
    VerusIdInterface.createUnfundedCurrencyTransferTransaction(
      SYSTEM,
      [{ currencies: balances, address: destination(donor.getAddress()) }],
      HEIGHT + 20
    ),
    networks.verus
  );
  source.addInput(Buffer.alloc(32, 99), 0);
  source.outs.push({
    script: IdentityScript.fromIdentity(user).toBuffer(),
    value: 0,
  });
  source.outs.push({
    script: IdentityScript.fromIdentity(storage).toBuffer(),
    value: 0,
  });

  const content = new VdxfUniValue({
    values: [
      {
        [DataDescriptorKey.vdxfid]: new DataDescriptor({
          objectdata: Buffer.from("encrypted credential fixture"),
        }),
      },
    ],
  }).toBuffer();
  const nextUser = Identity.fromJson({
    ...user.toJson(),
    primaryaddresses: [wallet.getAddress()],
  });
  nextUser.contentMultiMap = ContentMultiMap.fromJson({
    [CONTENT_KEY]: content.toString("hex"),
  });
  const nextStorage = Identity.fromJson({
    ...storage.toJson(),
    primaryaddresses: [wallet.getAddress(), delegate.getAddress()],
    minimumsignatures: 1,
  });
  const updates = [nextUser, nextStorage].map((identity) => ({
    identity,
    rawIdentityTransaction: source.toHex(),
    identityTransactionHeight: HEIGHT - 1,
  }));
  const utxos = [
    {
      address: donor.getAddress(),
      txid: source.getId(),
      outputIndex: 0,
      script: source.outs[0].script.toString("hex"),
      satoshis: source.outs[0].value,
      height: HEIGHT - 1,
      blocktime: 1,
      isspendable: true,
    },
  ];
  const calls: string[] = [];
  const hooks = {
    onHeight: () => {},
    mutateFunding: (_tx: any) => {},
    substituteRaw: false,
    changeFirst: false,
    explicitNative: 0,
    explicitReserve: 0,
  };
  const client = new VerusIdInterface(
    SYSTEM,
    "https://offline.invalid",
    undefined,
    async (request) => {
      calls.push(request.method);
      if (request.method === "getinfo") {
        hooks.onHeight();
        return {
          id: request.id,
          error: null,
          result: { blocks: HEIGHT, longestchain: HEIGHT + 100 },
        } as any;
      }
      if (request.method === "getrawtransaction") {
        const raw = source.clone();
        if (hooks.substituteRaw) raw.ins[0].index++;
        return { id: request.id, error: null, result: raw.toHex() } as any;
      }
      if (request.method === "fundrawtransaction") {
        const tx = Transaction.fromHex(
          request.params![0] as string,
          networks.verus
        );
        const candidates = request.params![1] as Array<{
          txid: string;
          voutnum: number;
        }>;
        expect(candidates).toEqual([{ txid: source.getId(), voutnum: 0 }]);
        tx.addInput(Buffer.from(source.getId(), "hex").reverse(), 0);
        const change = paymentOutputs({
          [SYSTEM]: String(BALANCE - FEE - hooks.explicitNative),
          ...(reserve
            ? { [TOKEN]: String(1234567 - hooks.explicitReserve) }
            : {}),
        });
        if (hooks.changeFirst) tx.outs.unshift(...change);
        else tx.outs.push(...change);
        hooks.mutateFunding(tx);
        return {
          id: request.id,
          error: null,
          result: {
            hex: tx.toHex(),
            fee: FEE / 1e8,
            changepos: hooks.changeFirst ? 0 : 2,
          },
        } as any;
      }
      throw new Error("Unexpected RPC: " + request.method);
    }
  );
  const build = (
    options: IdentityUpdatesTransactionOptions = {},
    changeAddress = wallet.getAddress()
  ) =>
    client.createUpdateIdentitiesTransaction(
      updates,
      changeAddress,
      utxos,
      {
        chainIAddr: SYSTEM,
        currentHeight: HEIGHT,
        parseVdxfObjects: false,
        ...options,
      }
    );
  return {
    client,
    calls,
    hooks,
    updates,
    utxos,
    source,
    userID,
    storageID,
    content,
    build,
  };
}

const lockContext = { chainId: SYSTEM, nextBlockHeight: HEIGHT + 1 };
const copyApproval = (
  approval: IdentityUpdatesFundingApproval
): IdentityUpdatesFundingApproval => JSON.parse(JSON.stringify(approval));

// Change both retained unsigned/template bytes to exercise independent receipt
// validation, not merely equality against a previously approved candidate.
function replaceApprovedOutput(
  approval: IdentityUpdatesFundingApproval,
  index: number,
  output: any
) {
  for (const field of ["txHex", "unfundedTxHex"] as const) {
    const tx = Transaction.fromHex(approval[field], networks.verus);
    tx.outs[index] = output;
    approval[field] = tx.toHex();
  }
}

test.each([false, true])(
  "funds and signs two handoffs with one UTXO, actual vouts, and change first=%s",
  async (changeFirst) => {
    const f = fixture();
    f.hooks.changeFirst = changeFirst;
    const built = await f.build();
    expect(f.calls).toEqual(["fundrawtransaction", "getrawtransaction"]);
    expect(built.fundingApproval.identities).toEqual([
      { txid: f.source.getId(), outputIndex: 1, identityAddress: f.userID },
      { txid: f.source.getId(), outputIndex: 2, identityAddress: f.storageID },
    ]);
    expect(built.identities.map((value) => value.vout)).toEqual(
      changeFirst ? [1, 2] : [0, 1]
    );
    expect(built.identities[0].identity.contentMultiMap.toBuffer()).toEqual(
      f.updates[0].identity.contentMultiMap.toBuffer()
    );
    expect(
      built.identities[1].identity.primaryAddresses!.map((address) =>
        address.toAddress()
      )
    ).toEqual([wallet.getAddress(), delegate.getAddress()]);
    expect(built.fundingApproval.nativeFee).toBe(String(FEE));
    expect(Object.isFrozen(built.fundingApproval.identities[1])).toBe(true);
    expect(
      verifyIdentityUpdateFunding(
        built.fundingApproval,
        built.hex,
        built.utxos,
        lockContext
      )
    ).toBe(true);

    const signed = f.client.signUpdateIdentityTransaction(
      built.hex,
      built.utxos,
      built.utxos.map(() => [donor.toWIF()]),
      built.fundingApproval,
      lockContext
    );
    const tx = Transaction.fromHex(signed, networks.verus);
    expect(tx.ins).toHaveLength(3);
    expect(tx.outs).toHaveLength(3);
    for (const index of [1, 2]) {
      const signatures = SmartTransactionSignatures.fromChunk(
        script.decompile(tx.ins[index].script)[0]
      );
      expect(signatures.signatures).toHaveLength(1);
      const hash = tx.hashForZcashSignature(
        index,
        f.source.outs[index].script,
        0,
        Transaction.SIGHASH_ALL
      );
      const signature = ECSignature.fromRSBuffer(
        signatures.signatures[0].oneSignature
      );
      expect(donor.verify(hash, signature)).toBe(true);
      expect(wallet.verify(hash, signature)).toBe(false);
    }
    expect(
      verifyIdentityUpdateFunding(
        built.fundingApproval,
        signed,
        built.utxos,
        lockContext
      )
    ).toBe(true);
    tx.outs[0].value++;
    expect(() =>
      verifyIdentityUpdateFunding(
        built.fundingApproval,
        tx.toHex(),
        built.utxos,
        lockContext
      )
    ).toThrow();
  }
);

test("preserves reserve balances and explicit transfers with one funding approval", async () => {
  const f = fixture(true);
  f.hooks.explicitNative = 20000;
  f.hooks.explicitReserve = 77;
  const built = await f.build({
    currencyTransferOutputs: [
      {
        currencies: { [SYSTEM]: "20000", [TOKEN]: "77" },
        address: destination(donor.getAddress()),
      },
    ],
  });
  expect(built.fundingApproval.fees).toEqual({
    [SYSTEM]: String(FEE),
    [TOKEN]: "0",
  });
  expect(
    verifyIdentityUpdateFunding(
      built.fundingApproval,
      built.hex,
      built.utxos,
      lockContext
    )
  ).toBe(true);
  const receipt = copyApproval(built.fundingApproval);
  const tx = Transaction.fromHex(receipt.txHex, networks.verus);
  // Drop reserve change while keeping the template, nominal fee and all inputs.
  tx.outs[tx.outs.length - 1] = paymentOutputs({
    [SYSTEM]: String(BALANCE - FEE - 20000),
  })[0];
  receipt.txHex = tx.toHex();
  expect(() => verifyIdentityUpdateFunding(receipt)).toThrow(/conserve/i);
});

test("snapshots all edits before the first await and reads active height once", async () => {
  const f = fixture();
  const original = f.updates[1].identity.toBuffer();
  f.hooks.onHeight = () => {
    f.updates[1].identity.name = "mutated-after-review";
    f.utxos[0].satoshis = 1;
  };
  const built = await f.build({ currentHeight: undefined });
  expect(built.identities[1].identity.toBuffer()).toEqual(original);
  expect(f.calls).toEqual([
    "getinfo",
    "fundrawtransaction",
    "getrawtransaction",
  ]);
  expect(Transaction.fromHex(built.hex, networks.verus).expiryHeight).toBe(
    HEIGHT + 20
  );
});

test.each([
  "missing",
  "duplicate",
  "future",
  "unconfirmed",
  "wrong system",
  "upload",
  "external template",
])("rejects %s batch intent before funding", async (kind) => {
  const f = fixture();
  if (kind === "missing") f.updates.length = 0;
  if (kind === "duplicate") f.updates[1] = f.updates[0];
  if (kind === "future") f.updates[1].identityTransactionHeight = HEIGHT + 1;
  if (kind === "unconfirmed") f.updates[1].identityTransactionHeight = 0;
  if (kind === "wrong system") {
    const otherSystem = nameAndParentAddrToIAddr("other-system", SYSTEM);
    const current = Identity.fromJson({
      ...f.updates[1].identity.toJson(),
      systemid: otherSystem,
    });
    const source = f.source.clone();
    source.outs[2].script = IdentityScript.fromIdentity(current).toBuffer();
    f.updates[1] = {
      ...f.updates[1],
      identity: current,
      rawIdentityTransaction: source.toHex(),
    };
  }
  if (kind === "upload") {
    const request = new IdentityUpdateRequestDetails({
      identity: new PartialIdentity({
        name: "batch-storage",
        parent: f.updates[1].identity.parent,
      }),
    });
    request.toggleContainsSignData();
    (f.updates[1] as any).identity = request;
  }
  const options =
    kind === "external template"
      ? ({ updateIdentityTransactionHex: "00" } as any)
      : {};
  await expect(f.build(options)).rejects.toThrow();
  expect(f.calls).not.toContain("fundrawtransaction");
});

test("rejects stale request source bindings before funding", async () => {
  const f = fixture();
  const request = new IdentityUpdateRequestDetails({
    identity: new PartialIdentity({
      name: "batch-storage",
      parent: f.updates[1].identity.parent,
    }),
  });
  request.setTxidFromString("aa".repeat(32));
  (f.updates[1] as any).identity = request;
  await expect(f.build()).rejects.toThrow(/txid does not match/i);
  expect(f.calls).not.toContain("fundrawtransaction");
});

test.each([
  "substituted ID",
  "extra ID",
  "missing ID",
  "overspent fee",
  "wrong change",
])("rejects provider %s before signing", async (kind) => {
  const f = fixture();
  f.hooks.mutateFunding = (tx) => {
    if (kind === "substituted ID") tx.outs[1].script = tx.outs[0].script;
    if (kind === "extra ID") tx.outs.push(tx.outs[1]);
    if (kind === "missing ID") tx.outs.splice(1, 1);
    if (kind === "overspent fee") tx.outs[2].value -= 1000000;
    if (kind === "wrong change")
      tx.outs[2].script = paymentOutputs(
        { [SYSTEM]: "1" },
        delegate.getAddress()
      )[0].script;
  };
  await expect(f.build()).rejects.toThrow();
});

test("verifies raw funding bytes rather than trusting reported value and script", async () => {
  const f = fixture();
  f.hooks.substituteRaw = true;
  await expect(f.build()).rejects.toThrow(/hash mismatch/i);
});

test.each([
  "duplicate identity",
  "duplicate outpoint",
  "wrong source vout",
  "partial approval",
  "ambiguous shape",
  "signing script",
])("rejects independently supplied %s", async (kind) => {
  const f = fixture();
  const built = await f.build();
  const approval = copyApproval(built.fundingApproval);
  const inputs = built.utxos.map((input) => ({ ...input }));
  if (kind === "duplicate identity")
    approval.identities[1].identityAddress =
      approval.identities[0].identityAddress;
  if (kind === "duplicate outpoint")
    approval.identities[1].outputIndex = approval.identities[0].outputIndex;
  if (kind === "wrong source vout") approval.identities[1].outputIndex = 99;
  if (kind === "partial approval") approval.identities.pop();
  if (kind === "ambiguous shape")
    (approval as any).identity = approval.identities[0];
  if (kind === "signing script") inputs[2].script = inputs[1].script;
  expect(() =>
    verifyIdentityUpdateFunding(approval, approval.txHex, inputs, lockContext)
  ).toThrow();
});

test.each([
  "duplicate target",
  "invalid second transition",
  "malformed second authorization",
])("checks every definition in an independent receipt: %s", async (kind) => {
  const f = fixture();
  const built = await f.build();
  const approval = copyApproval(built.fundingApproval);
  const tx = Transaction.fromHex(approval.unfundedTxHex, networks.verus);
  if (kind === "duplicate target")
    replaceApprovedOutput(approval, 1, tx.outs[0]);
  if (kind === "invalid second transition") {
    const next = Identity.fromJson(f.updates[1].identity.toJson());
    next.flags = new BN(1); // Active-currency state cannot be introduced by an ordinary edit.
    replaceApprovedOutput(approval, 1, {
      value: 0,
      script: IdentityScript.fromIdentity(next).toBuffer(),
    });
  }
  if (kind === "malformed second authorization") {
    const output = new IdentityScript();
    output.fromBuffer(tx.outs[1].script);
    output.masterOptCC.destinations[0] = output.masterOptCC.destinations[1];
    replaceApprovedOutput(approval, 1, { value: 0, script: output.toBuffer() });
  }
  expect(() =>
    verifyIdentityUpdateFunding(
      approval,
      approval.txHex,
      built.utxos,
      lockContext
    )
  ).toThrow();
});

test("keeps the existing single-identity receipt shape and signer compatible", async () => {
  const f = fixture();
  f.hooks.mutateFunding = () => {};
  const update = f.updates[0];
  const built = await f.client.createUpdateIdentityTransaction(
    update.identity,
    wallet.getAddress(),
    update.rawIdentityTransaction,
    update.identityTransactionHeight,
    f.utxos,
    SYSTEM,
    undefined,
    undefined,
    HEIGHT,
    undefined,
    false,
    true
  );
  expect(built.fundingApproval!.identity.outputIndex).toBe(1);
  expect("identities" in built.fundingApproval!).toBe(false);
  const signed = f.client.signUpdateIdentityTransaction(
    built.hex,
    built.utxos,
    built.utxos.map(() => [donor.toWIF()]),
    built.fundingApproval,
    lockContext
  );
  expect(
    verifyIdentityUpdateFunding(
      built.fundingApproval!,
      signed,
      built.utxos,
      lockContext
    )
  ).toBe(true);
});

test.each([false, true])(
  "supports a user-only atomic update with all-input funding=%s",
  async (useAllFundingInputs) => {
    const f = fixture();
    f.updates.pop();
    f.hooks.changeFirst = true;
    const extraBalance = useAllFundingInputs ? 25000000 : 0;

    if (useAllFundingInputs) {
      f.source.outs.push({
        script: f.source.outs[0].script,
        value: extraBalance,
      });
      f.updates[0].rawIdentityTransaction = f.source.toHex();
      f.utxos[0].txid = f.source.getId();
      f.utxos.push({ ...f.utxos[0], outputIndex: 3, satoshis: extraBalance });
    }

    const built = await f.build({ useAllFundingInputs });
    const tx = Transaction.fromHex(built.hex, networks.verus);
    expect(built.fundingApproval.identities).toEqual([
      { txid: f.source.getId(), outputIndex: 1, identityAddress: f.userID },
    ]);
    expect(built.identities).toHaveLength(1);
    expect(built.identities[0].vout).toBe(useAllFundingInputs ? 0 : 1);
    expect(built.utxos.map((input) => input.outputIndex)).toEqual(
      useAllFundingInputs ? [0, 3, 1] : [0, 1]
    );
    expect(tx.outs).toHaveLength(2);
    expect(tx.outs[useAllFundingInputs ? 1 : 0].value).toBe(
      BALANCE + extraBalance - FEE
    );
    const signed = f.client.signUpdateIdentityTransaction(
      built.hex,
      built.utxos,
      built.utxos.map(() => [donor.toWIF()]),
      built.fundingApproval,
      lockContext
    );
    expect(
      verifyIdentityUpdateFunding(
        built.fundingApproval,
        signed,
        built.utxos,
        lockContext
      )
    ).toBe(true);

    const emptyApproval = copyApproval(built.fundingApproval);
    emptyApproval.identities = [];
    expect(() => verifyIdentityUpdateFunding(emptyApproval)).toThrow(
      /missing approved identity definitions/i
    );
  }
);

test.each([undefined, "150000"])(
  "locally sweeps every verified native input with selected fee %s",
  async (nativeFee) => {
    const f = fixture();
    const extraBalance = 25000000;
    f.source.outs.push({
      script: f.source.outs[0].script,
      value: extraBalance,
    });
    f.updates.forEach((update) => {
      update.rawIdentityTransaction = f.source.toHex();
    });
    f.utxos[0].txid = f.source.getId();
    f.utxos.push({ ...f.utxos[0], outputIndex: 3, satoshis: extraBalance });
    // Reported amounts/scripts are deliberately wrong. The builder must replace
    // them from the authenticated raw transaction before calculating the sweep.
    f.utxos.forEach((input) => {
      input.satoshis = 1;
      input.script = "00";
    });
    const built = await f.build({
      useAllFundingInputs: true,
      nativeFee,
      maxFee: 0.02,
    });
    const selectedFee = nativeFee === undefined ? FEE : Number(nativeFee);
    const tx = Transaction.fromHex(built.hex, networks.verus);
    expect(f.calls).toEqual(["getrawtransaction"]);
    expect(built.utxos.map((input) => input.outputIndex)).toEqual([0, 3, 1, 2]);
    expect(tx.ins).toHaveLength(4);
    expect(tx.outs).toHaveLength(3);
    expect(tx.outs[2].value).toBe(BALANCE + extraBalance - selectedFee);
    expect(built.fundingApproval.nativeFee).toBe(String(selectedFee));
    // A larger caller cap must never silently become the chosen fee.
    expect(built.fundingApproval.nativeFee).not.toBe(
      built.fundingApproval.maxFee
    );
    const signed = f.client.signUpdateIdentityTransaction(
      built.hex,
      built.utxos,
      built.utxos.map(() => [donor.toWIF()]),
      built.fundingApproval,
      lockContext
    );
    expect(
      verifyIdentityUpdateFunding(
        built.fundingApproval,
        signed,
        built.utxos,
        lockContext
      )
    ).toBe(true);
  }
);

test.each([
  "reserve",
  "duplicate",
  "empty",
  "insufficient",
  "fee cap",
  "invalid fee",
  "provider result",
  "reserve payment",
  "mixed payment",
  "conversion",
  "flagged destination",
  "insufficient for payment",
])("rejects unsafe local all-input funding: %s", async (kind) => {
  const f = fixture(kind === "reserve");
  const options: IdentityUpdatesTransactionOptions = {
    useAllFundingInputs: true,
  };
  if (kind === "duplicate") f.utxos.push({ ...f.utxos[0] });
  if (kind === "empty") f.utxos.length = 0;
  if (kind === "insufficient") {
    options.nativeFee = String(BALANCE + 1);
    options.maxFee = 3;
  }
  if (kind === "fee cap") options.maxFee = 0.000001;
  if (kind === "invalid fee") options.nativeFee = "1.5";
  if (kind === "provider result")
    options.fundRawTransactionResult = {
      hex: f.source.toHex(),
      fee: 0,
      changepos: 0,
    };
  if (
    [
      "reserve payment",
      "mixed payment",
      "conversion",
      "flagged destination",
      "insufficient for payment",
    ].includes(kind)
  ) {
    const transfer: CurrencyTransferOutput = {
      currencies: { [SYSTEM]: "1" },
      address: destination(wallet.getAddress()),
    };
    if (kind === "reserve payment") transfer.currencies = { [TOKEN]: "1" };
    if (kind === "mixed payment") transfer.currencies[TOKEN] = "1";
    if (kind === "insufficient for payment")
      transfer.currencies[SYSTEM] = String(BALANCE);
    if (kind === "flagged destination")
      transfer.address = destination(
        wallet.getAddress(),
        DEST_PKH.or(FLAG_DEST_AUX)
      );
    options.currencyTransferOutputs = [
      {
        ...transfer,
        ...(kind === "conversion" ? { convertto: TOKEN } : {}),
      },
    ];
  }
  await expect(f.build(options)).rejects.toThrow();
  expect(f.calls).not.toContain("fundrawtransaction");
});

test.each([DEST_PKH, DEST_ID])(
  "pays the owner's reserve and sweeps remaining gift funds to storage (destination type %s)",
  async (type) => {
    const f = fixture();
    const ownerReserve = 500000;
    const ownerAddress = type.eq(DEST_ID) ? f.userID : wallet.getAddress();
    const built = await f.build(
      {
        useAllFundingInputs: true,
        currencyTransferOutputs: [
          {
            currencies: { [SYSTEM]: String(ownerReserve) },
            address: destination(ownerAddress, type),
          },
        ],
      },
      f.storageID
    );
    const tx = Transaction.fromHex(built.hex, networks.verus);
    const reserve = smarttxs.unpackOutput(tx.outs[2], SYSTEM);
    const change = smarttxs.unpackOutput(tx.outs[3], SYSTEM);

    expect(f.calls).toEqual(["getrawtransaction"]);
    expect(tx.ins).toHaveLength(3);
    expect(tx.outs).toHaveLength(4);
    expect(reserve.destinations).toEqual([ownerAddress]);
    expect(tx.outs[2].value).toBe(ownerReserve);
    expect(change.destinations).toEqual([f.storageID]);
    expect(tx.outs[3].value).toBe(BALANCE - ownerReserve - FEE);
    expect(built.fundingApproval.changeAddress).toBe(f.storageID);
    expect(built.fundingApproval.nativeFee).toBe(String(FEE));
    expect(built.deltas.get(SYSTEM)!.toFixed(0)).toBe(
      String(-ownerReserve - FEE)
    );

    const signed = f.client.signUpdateIdentityTransaction(
      built.hex,
      built.utxos,
      built.utxos.map(() => [donor.toWIF()]),
      built.fundingApproval,
      lockContext
    );
    expect(
      verifyIdentityUpdateFunding(
        built.fundingApproval,
        signed,
        built.utxos,
        lockContext
      )
    ).toBe(true);

    // Neither the explicit owner payment nor the storage remainder can be
    // redirected or resized after the wallet has retained the funding approval.
    for (const index of [2, 3]) {
      for (const tampering of ["recipient", "amount"]) {
        const changed = Transaction.fromHex(built.hex, networks.verus);
        if (tampering === "recipient")
          changed.outs[index].script = paymentOutputs(
            { [SYSTEM]: String(changed.outs[index].value) },
            delegate.getAddress()
          )[0].script;
        else changed.outs[index].value--;
        expect(() =>
          verifyIdentityUpdateFunding(
            built.fundingApproval,
            changed.toHex(),
            built.utxos,
            lockContext
          )
        ).toThrow();
      }
    }
  }
);

test("omits change when native payments and the selected fee spend every gift input", async () => {
  const f = fixture();
  const built = await f.build(
    {
      useAllFundingInputs: true,
      currencyTransferOutputs: [
        {
          currencies: { [SYSTEM]: String(BALANCE - FEE) },
          address: destination(f.userID, DEST_ID),
        },
      ],
    },
    f.storageID
  );
  const tx = Transaction.fromHex(built.hex, networks.verus);
  expect(tx.outs).toHaveLength(3);
  expect(built.fundingApproval.nativeFee).toBe(String(FEE));
  expect(
    verifyIdentityUpdateFunding(
      built.fundingApproval,
      built.hex,
      built.utxos,
      lockContext
    )
  ).toBe(true);
});

test("rejects local fee options when funding is delegated to a provider", async () => {
  await expect(fixture().build({ nativeFee: "100000" })).rejects.toThrow(
    /requires local/i
  );
});
