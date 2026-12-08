import BN from "bn.js";
import { createCipheriv, createDecipheriv, randomBytes } from "crypto";
import { ECPair, networks, Transaction } from "@bitgo/utxo-lib";
import {
  AppAuthorizationIdentity,
  AuthenticationRequestDetails,
  AuthenticationRequestOrdinalVDXFObject,
  AuthenticationResponseDetails,
  AuthenticationResponseOrdinalVDXFObject,
  VerifiableSignatureData,
  AppAuthorizationOutcome,
  AppAuthorizationResponseOrdinalVDXFObject,
  AuthorizationCredential,
  AuthorizationStorageBindingCredential,
  deriveAppAuthorizationStorageManifest,
  DEFAULT_VERUS_CHAINID,
  TESTNET_VERUS_CHAINID,
  CompactIAddressObject,
  DataDescriptor,
  DataDescriptorKey,
  DataResponseDetails,
  DataResponseOrdinalVDXFObject,
  DataDescriptorOrdinalVDXFObject,
  DELEGATOR_PROFILE_VDXF_KEY,
  GenericRequest,
  GenericResponse,
  I_ADDR_VERSION,
  Identity,
  IdentityScript,
  nameAndParentAddrToIAddr,
  IDENTITY_FLAG_REVOKED,
  RecipientConstraint,
  SaplingPaymentAddress,
  UnsupportedDelegatorProfileError,
  VDXFDataDescriptor,
  VerusPayInvoiceDetails,
  VerusPayInvoiceDetailsOrdinalVDXFObject,
  toBase58Check,
} from "verus-typescript-primitives";
import VerusIdInterface, {
  VerifyDelegatedGenericRequestOptions,
} from "../VerusIdInterface";
import {
  CreateAppAuthorizationRequestParams,
  createAppAuthorizationRequest,
  createAppAuthorizationResponse,
} from "../authorization/handshake";
import { decodeAppAuthorizationRecords } from "../authorization/grants";
import { resolveAppAuthorizationIdentities } from "../authorization/identities";
import { TEST_SAPLING_ADDR } from "./fixtures/genericenvelope";

const NOW = 1800000000;
const SIGNED_HEIGHT = 100;
const ORIGINAL_HEIGHT = 90;
const READ_HEIGHT = 110;
const READ_BLOCK_HASH = "aa".repeat(32);
const identityAddress = (value: number) =>
  toBase58Check(Buffer.alloc(20, value), I_ADDR_VERSION);
const SYSTEM = identityAddress(1);
const APP = nameAndParentAddrToIAddr("app", SYSTEM);
const DELEGATE = nameAndParentAddrToIAddr("delegate", SYSTEM);
const USER = { systemID: identityAddress(4), identityID: identityAddress(5) };
const KEY = ECPair.fromPrivateKeyBuffer(Buffer.alloc(32, 1), networks.verus);
const NEW_KEY = ECPair.fromPrivateKeyBuffer(
  Buffer.alloc(32, 2),
  networks.verus
);

function identity(
  id = DELEGATE,
  height = SIGNED_HEIGHT,
  keys = [KEY.getAddress()]
) {
  const revision = {
    identity: {
      version: 3,
      flags: 0,
      identityaddress: id,
      name: id === APP ? "app" : id === DELEGATE ? "delegate" : "fixture",
      parent: SYSTEM,
      systemid: SYSTEM,
      primaryaddresses: keys,
      minimumsignatures: 1,
      revocationauthority: id,
      recoveryauthority: id,
      contentmap: {},
      timelock: 0,
    },
    status: "active",
    blockheight: height,
    txid: height.toString(16).padStart(64, "0"),
    vout: 0,
    cansignfor: false,
    canspendfor: false,
  };
  // Real defining bytes let grant reconstruction prove both identity IDs.
  if (id === APP || id === DELEGATE) revision.txid = definingTransaction(revision).getId();
  return revision;
}

function definingTransaction(revision: any): any {
  const tx = new Transaction(networks.verus);
  tx.version = 1;
  tx.locktime = revision.blockheight;
  tx.addInput(Buffer.alloc(32, 7), 0);
  tx.addOutput(IdentityScript.fromIdentity(Identity.fromJson(revision.identity)).toBuffer(), 0);
  return tx;
}

function fixture(system = SYSTEM, signer = DELEGATE) {
  const client = new VerusIdInterface(system, "http://unused.invalid");
  const signed = identity(signer);
  const current = identity(signer);
  const original = identity(signer, ORIGINAL_HEIGHT);
  const app = identity(APP);
  const approvedApp = identity(APP, ORIGINAL_HEIGHT);
  const effectiveCmm: Record<string, unknown> = {};
  const transactions = new Map(
    [original, approvedApp, app].map(revision => [revision.txid, definingTransaction(revision).toHex()])
  );
  client.interface.getRawTransaction = jest.fn(async (txid: string) => ({
    result: {
      hex: transactions.get(txid),
      txid,
      height: [original, approvedApp, app].find(revision => revision.txid === txid)?.blockheight,
      blockhash: READ_BLOCK_HASH,
      confirmations: 1,
    },
    error: null,
  })) as any;
  client.interface.getIdentity = jest.fn(
    async (id: string, height?: number) => ({
      result:
        id === APP
          ? height === ORIGINAL_HEIGHT ? approvedApp : app
          : id !== signer
          ? identity(id)
          : height === ORIGINAL_HEIGHT
          ? original
          : height == null
          ? current
          : signed,
      error: null,
    })
  ) as any;
  client.interface.getInfo = jest.fn(async () => ({
    result: { blocks: READ_HEIGHT, longestchain: READ_HEIGHT, chainid: system },
    error: null,
  })) as any;
  client.interface.getBlock = jest.fn(async (height: string) => ({
    result: {
      time: NOW,
      height: Number(height),
      hash: READ_BLOCK_HASH,
      confirmations: 1,
    },
    error: null,
  })) as any;
  client.interface.getIdentityContent = jest.fn(async () => ({
    result: {
      ...app,
      fromheight: 0,
      toheight: READ_HEIGHT,
      identity: { ...app.identity, contentmultimap: { ...effectiveCmm } },
    },
    error: null,
  })) as any;

  return { client, signed, current, original, app, approvedApp, effectiveCmm };
}

async function request(
  client: VerusIdInterface,
  signed: ReturnType<typeof identity>,
  bootstrap = true,
  recipientConstraints?: RecipientConstraint[],
  delegateSystemID = SYSTEM,
  options: Pick<CreateAppAuthorizationRequestParams, "delegatorSystemID" | "appEncryption"> &
    { returnStorageIdentities?: boolean } = {}
) {
  const { returnStorageIdentities, ...authorizationOptions } = options;
  const envelope = createAppAuthorizationRequest({
    appID: APP,
    delegate: { systemID: delegateSystemID, identityID: DELEGATE },
    ...authorizationOptions,
    requestID: identityAddress(6),
    createdAt: new BN(NOW),
    expiryTime: new BN(NOW + 3600),
    recipientConstraints,
    encryptResponseToAddress:
      SaplingPaymentAddress.fromAddressString(TEST_SAPLING_ADDR),
  });

  if (!bootstrap) {
    // An ordinary later authentication request uses the same delegated scope.
    envelope.details = [envelope.details[0]];
    envelope.flags = envelope.flags.xor(GenericRequest.FLAG_MULTI_DETAILS);
  }

  if (returnStorageIdentities) {
    const login = (envelope.details[0] as AuthenticationRequestOrdinalVDXFObject).data;
    login.flags = login.flags!.or(AuthenticationRequestDetails.FLAG_RETURN_STORAGE_IDENTITIES);
  }

  return client.signGenericRequest(
    envelope,
    KEY.toWIF(),
    signed,
    SIGNED_HEIGHT
  );
}

function approval(
  original: ReturnType<typeof identity>,
  delegatorSystemID?: string
): VerifyDelegatedGenericRequestOptions {
  const grant = new AuthorizationCredential({
    version: AuthorizationCredential.VERSION_CURRENT,
    flags: AuthorizationCredential.FLAGS_NONE,
    grantID: "ab".repeat(32),
    delegateSystemID: SYSTEM,
    delegatorSystemID,
    delegateRevision: {
      txid: original.txid,
      vout: original.vout,
    },
    delegatorRevision: {
      txid: identity(APP, ORIGINAL_HEIGHT).txid,
      vout: 0,
    },
  });

  return {
    records: decodeAppAuthorizationRecords([
      {
        credential: grant.toCredential(),
        source: {
          ...USER,
          outerKey: identityAddress(7),
          storedValue: Buffer.from("encrypted stored value"),
        },
      },
    ]),
    user: USER,
    verifyUserControl: jest.fn(async () => true),
    verifyStorageControl: jest.fn(async () => true),
  };
}

beforeEach(() => jest.spyOn(Date, "now").mockReturnValue(NOW * 1000));
afterEach(() => jest.restoreAllMocks());

describe("authorization admission through VerusIdInterface", () => {
  test.each([true, false])("routes the signed delegator system to its own RPC (bootstrap=%s)", async bootstrap => {
    const delegate = fixture();
    const systemID = identityAddress(9);
    const delegator = fixture(systemID);
    const envelope = await request(delegate.client, delegate.signed, bootstrap, undefined, SYSTEM, { delegatorSystemID: systemID });
    const resolveSystem = jest.fn(async () => delegator.client);
    const options = approval(delegate.original, systemID);
    const verify = () => bootstrap
      ? delegate.client.verifyGenericRequest(envelope, undefined, undefined, undefined, false, resolveSystem)
      : delegate.client.verifyDelegatedGenericRequest(envelope, { ...options, resolveSystem });

    // A same-named identity on the delegate RPC has no say in the remote app's policy.
    delegate.effectiveCmm[DELEGATOR_PROFILE_VDXF_KEY.vdxfid] = [];
    expect(await verify()).toBe(true);
    expect(resolveSystem).toHaveBeenCalledWith(systemID);
    expect(delegator.client.interface.getIdentityContent).toHaveBeenCalled();
    expect(delegate.client.interface.getIdentityContent).not.toHaveBeenCalled();

    delegator.effectiveCmm[DELEGATOR_PROFILE_VDXF_KEY.vdxfid] = [];
    await expect(verify()).rejects.toBeInstanceOf(UnsupportedDelegatorProfileError);
    resolveSystem.mockResolvedValue(delegate.client);
    expect(await verify()).toBe(false);
  });

  test("requires the current delegate authority and resolves A on the request system", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed);
    expect(await f.client.verifyGenericRequest(envelope)).toBe(true);
    expect(f.client.interface.getIdentity).toHaveBeenCalledWith(APP);

    f.current.identity.primaryaddresses = [NEW_KEY.getAddress()];
    expect(
      await f.client.verifyGenericRequest(envelope, f.signed, SYSTEM, NOW, true)
    ).toBe(false);
  });

  test("checkExpiry false waives only the deadline of an admitted request", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed);
    const late = { checkExpiry: false };
    const verify = (options?: { checkExpiry?: boolean }) =>
      f.client.verifyGenericRequest(envelope, undefined, undefined, undefined, false, undefined, options);

    (Date.now as jest.Mock).mockReturnValue((NOW + 3600) * 1000);
    expect(await verify()).toBe(false);
    expect(await verify({ checkExpiry: true })).toBe(false);
    expect(await verify(late)).toBe(true);

    // The signature and current delegate authority are still enforced.
    f.current.identity.primaryaddresses = [NEW_KEY.getAddress()];
    expect(await verify(late)).toBe(false);
  });

  test("cannot use acceptUnsigned for bootstrap, while preserving other unsigned requests", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed);
    envelope.signature!.signatureAsVch = Buffer.alloc(0);
    expect(
      await f.client.verifyGenericRequest(
        envelope,
        undefined,
        SYSTEM,
        NOW,
        true
      )
    ).toBe(false);
    expect(
      await f.client.verifyGenericRequest(
        new GenericRequest({ details: [] }),
        undefined,
        SYSTEM,
        NOW,
        true
      )
    ).toBe(true);
  });

  test("rejects a mismatched RPC system and envelope mutations during admission", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed);
    f.client.interface.chain = USER.systemID;
    expect(await f.client.verifyGenericRequest(envelope)).toBe(false);
    f.client.interface.chain = SYSTEM;
    (f.client.interface.getBlock as jest.Mock).mockImplementation(
      async (height: string) => {
        if (height === SIGNED_HEIGHT.toString()) envelope.salt![0] ^= 1;
        return {
          result: {
            time: NOW,
            height: Number(height),
            hash: READ_BLOCK_HASH,
            confirmations: 1,
          },
          error: null,
        };
      }
    );
    expect(await f.client.verifyGenericRequest(envelope)).toBe(false);
  });
});

describe("delegated handler admission", () => {
  test("returns only the verified grant's storage, in relationship order", async () => {
    const f = fixture();
    const login = await request(f.client, f.signed, false, undefined, SYSTEM, { returnStorageIdentities: true });
    const options = approval(f.original);
    const lookup = () => f.client.getDelegatedStorageIdentities(login, options);

    expect(await lookup()).toEqual([]);
    const { record, source } = options.records[0];
    const grant = record as AuthorizationCredential;
    const storage = [SYSTEM, identityAddress(21)].map((systemID, index) =>
      new AuthorizationStorageBindingCredential({
        version: AuthorizationStorageBindingCredential.VERSION_CURRENT,
        grantID: grant.data.grantID,
        relationshipIndex: index,
        storageID: identityAddress(22),
        storageSystemID: systemID,
      })
    );
    grant.data.flags = AuthorizationCredential.FLAG_CONTAINS_STORAGE_BINDINGS;
    grant.data.storageManifestHash = deriveAppAuthorizationStorageManifest(storage);
    options.records.push(...storage.slice().reverse().map(record => ({ record, source })));

    expect(await lookup()).toEqual(storage.map(({ data }) => ({
      identityID: data.storageID, systemID: data.storageSystemID,
    })));

    // Losing control of one binding invalidates this grant, including its other binding.
    options.verifyStorageControl = async binding => binding.data.relationshipIndex === 0;
    expect(await lookup()).toBeUndefined();
    options.records = [];
    expect(await lookup()).toBeUndefined();
  });

  test("requires an opted-in, scoped, signed basic login with an encrypted reply and a matching user", async () => {
    const f = fixture();
    const options = approval(f.original);
    const discover = { returnStorageIdentities: true };
    const lookup = (login: GenericRequest) => f.client.getDelegatedStorageIdentities(login, options);

    expect(await lookup(await request(f.client, f.signed, false))).toBeUndefined();
    expect(await lookup(await request(f.client, f.signed, true, undefined, SYSTEM, discover))).toBeUndefined();

    const otherUser = [RecipientConstraint.requiredIDFromAddress(identityAddress(99))];
    expect(await lookup(await request(f.client, f.signed, false, otherUser, SYSTEM, discover))).toBeUndefined();

    const login = await request(f.client, f.signed, false, undefined, SYSTEM, discover);
    login.encryptResponseToAddress = undefined;
    login.flags = login.flags.xor(GenericRequest.FLAG_HAS_ENCRYPT_RESPONSE_TO_ADDRESS);
    await f.client.signGenericRequest(login, KEY.toWIF(), f.signed, SIGNED_HEIGHT);
    expect(await lookup(login)).toBeUndefined();

    const unsigned = await request(f.client, f.signed, false, undefined, SYSTEM, discover);
    unsigned.signature = undefined;
    unsigned.flags = unsigned.flags.xor(GenericRequest.FLAG_SIGNED);
    expect(await f.client.verifyGenericRequest(unsigned, undefined, undefined, undefined, true)).toBe(false);
    expect(await lookup(unsigned)).toBeUndefined();
  });

  test("combines real signed-height signatures, the saved baseline, and current wallet control", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    const options = approval(f.original);
    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, options)
    ).toBe(true);
    expect(f.client.interface.getIdentity).toHaveBeenCalledWith(
      DELEGATE,
      ORIGINAL_HEIGHT
    );
    expect(options.verifyUserControl).toHaveBeenCalledWith(USER);

    f.original.identity.primaryaddresses = [NEW_KEY.getAddress()];
    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, options)
    ).toBe(false);
  });

  test.each([DEFAULT_VERUS_CHAINID, TESTNET_VERUS_CHAINID])(
    "verifies omitted grant systems with the configured network root %s",
    async (rootSystemID) => {
      const f = fixture(rootSystemID);
      const envelope = await request(
        f.client,
        f.signed,
        false,
        undefined,
        rootSystemID
      );
      const options = approval(f.original);
      options.rootSystemID = rootSystemID;
      (
        options.records[0].record as AuthorizationCredential
      ).data.delegateSystemID = undefined;
      expect(
        await f.client.verifyDelegatedGenericRequest(envelope, options)
      ).toBe(true);
      expect(
        (options.records[0].record as AuthorizationCredential).data
          .delegateSystemID
      ).toBeUndefined();

      options.rootSystemID =
        rootSystemID === DEFAULT_VERUS_CHAINID
          ? TESTNET_VERUS_CHAINID
          : DEFAULT_VERUS_CHAINID;
      expect(
        await f.client.verifyDelegatedGenericRequest(envelope, options)
      ).toBe(false);
    }
  );

  test("rejects a network context changed during asynchronous wallet checks", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    const options = approval(f.original);
    options.rootSystemID = TESTNET_VERUS_CHAINID;
    options.verifyUserControl = async () => {
      options.rootSystemID = DEFAULT_VERUS_CHAINID;
      return true;
    };
    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, options)
    ).toBe(false);
  });

  test("deleted or mismatched grants do not fall back to ordinary signature validity", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    expect(await f.client.verifyGenericRequest(envelope)).toBe(true);
    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, {
        ...approval(f.original),
        records: [],
      })
    ).toBe(false);
    const options = approval(f.original);
    options.user = { ...USER, identityID: APP };
    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, options)
    ).toBe(false);
  });

  test("checks current expiry and cannot override an expired authentication contract", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    const options = {
      ...approval(f.original),
      verifyFreshness: jest.fn(async () => true),
    };
    (Date.now as jest.Mock).mockReturnValue((NOW + 3600) * 1000);
    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, options)
    ).toBe(false);
    expect(options.verifyFreshness).not.toHaveBeenCalled();
  });

  test("rejects request changes made while awaiting private wallet checks", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    const options = approval(f.original);
    options.verifyUserControl = async () => {
      envelope.appOrDelegatorID = CompactIAddressObject.fromAddress(
        USER.identityID
      );
      return true;
    };
    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, options)
    ).toBe(false);
  });

  test("rechecks a handler freshness contract after asynchronous authorization", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    const invoice = new VerusPayInvoiceDetails({ requestedcurrencyid: SYSTEM });
    invoice.setFlags({ acceptsAnyAmount: true, acceptsAnyDestination: true });
    envelope.details = [
      new VerusPayInvoiceDetailsOrdinalVDXFObject({ data: invoice }),
    ];
    await f.client.signGenericRequest(
      envelope,
      KEY.toWIF(),
      f.signed,
      SIGNED_HEIGHT
    );
    let controlChecked = false;
    const verifyFreshness = jest.fn(async () => !controlChecked);
    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, {
        ...approval(f.original),
        verifyUserControl: async () => { controlChecked = true; return true; },
        verifyFreshness,
      })
    ).toBe(false);
    expect(verifyFreshness).toHaveBeenCalledTimes(1);
  });

  test("rejects a changed selected user even when the earlier user passed control checks", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    const options = approval(f.original);
    options.user = { ...USER };
    options.verifyUserControl = async () => {
      options.user.identityID = APP;
      return true;
    };
    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, options)
    ).toBe(false);
  });
});

describe("delegator state in request admission", () => {
  test("rejects an initially revoked app without requiring its signature", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed);
    f.app.status = "revoked";
    f.app.identity.flags = IDENTITY_FLAG_REVOKED.toNumber();

    expect(await f.client.verifyGenericRequest(envelope)).toBe(false);
  });

  test.each(["revoked", "removedKey", "raisedThreshold", "missingRevision"])(
    "rejects a delegated request after the app policy becomes %s",
    async (failure) => {
      const f = fixture();
      const envelope = await request(f.client, f.signed, false);
      const options = approval(f.original);

      if (failure === "revoked") {
        f.app.status = "revoked";
        f.app.identity.flags = IDENTITY_FLAG_REVOKED.toNumber();
      }
      if (failure === "removedKey")
        f.app.identity.primaryaddresses = [NEW_KEY.getAddress()];
      if (failure === "raisedThreshold") {
        f.app.identity.primaryaddresses.push(NEW_KEY.getAddress());
        f.app.identity.minimumsignatures = 2;
      }
      if (failure === "missingRevision") {
        (
          options.records[0].record as AuthorizationCredential
        ).data.delegatorRevision.txid = "ff".repeat(32);
        f.client.interface.request = jest.fn(async () => ({
          result: { history: [] },
          error: null,
        })) as any;
      }

      expect(
        await f.client.verifyDelegatedGenericRequest(envelope, options)
      ).toBe(false);
    }
  );

  test("accepts an app update retaining the approved policy and resolves its exact saved revision", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    f.app.identity.primaryaddresses.push(NEW_KEY.getAddress());
    f.app.identity.revocationauthority = USER.identityID;
    f.app.identity.recoveryauthority = USER.identityID;

    expect(
      await f.client.verifyDelegatedGenericRequest(
        envelope,
        approval(f.original)
      )
    ).toBe(true);
    expect(f.client.interface.getIdentity).toHaveBeenCalledWith(
      APP,
      ORIGINAL_HEIGHT
    );
  });

  test("resolves an unchanged app at its approved height without scanning history", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    const options = approval(f.original);
    (
      options.records[0].record as AuthorizationCredential
    ).data.delegatorRevision = {
      txid: f.app.txid,
      vout: f.app.vout,
    };

    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, options)
    ).toBe(true);
    expect(f.client.interface.getIdentity).toHaveBeenCalledWith(
      APP,
      SIGNED_HEIGHT
    );
    expect(f.client.interface.getIdentity).not.toHaveBeenCalledWith(
      APP,
      ORIGINAL_HEIGHT
    );
  });

  test("does not admit a changed current app after the final freshness callback", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    const options = approval(f.original);
    options.verifyFreshness = async () => {
      f.app.identity.primaryaddresses = [NEW_KEY.getAddress()];
      f.app.txid = "ff".repeat(32);
      return true;
    };

    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, options)
    ).toBe(false);
  });
});
describe("future delegator profile compatibility", () => {
  test.each([
    { description: "empty", value: [] },
    { description: "null", value: null },
    { description: "encrypted", value: ["ciphertext"] },
    { description: "malformed", value: { unknownVersion: true } },
  ])(
    "rejects an initial authorization with a $description profile value",
    async ({ value }) => {
      const f = fixture();
      const envelope = await request(f.client, f.signed);
      f.effectiveCmm[DELEGATOR_PROFILE_VDXF_KEY.vdxfid] = value;

      await expect(
        f.client.verifyGenericRequest(envelope)
      ).rejects.toMatchObject({
        name: "UnsupportedDelegatorProfileError",
        code: "UNSUPPORTED_DELEGATOR_PROFILE",
      });
      expect(f.client.interface.getIdentityContent).toHaveBeenCalledWith(
        APP,
        0,
        READ_HEIGHT,
        false,
        0,
        DELEGATOR_PROFILE_VDXF_KEY.vdxfid
      );
    }
  );

  test("recognizes the qualified outer key without interpreting its contents", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed);
    f.effectiveCmm[DELEGATOR_PROFILE_VDXF_KEY.qualifiedname.name] = undefined;

    await expect(
      f.client.verifyGenericRequest(envelope)
    ).rejects.toBeInstanceOf(UnsupportedDelegatorProfileError);
  });

  test("checks existing grants at the final boundary and permits effective removal", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    const options = approval(f.original);
    f.effectiveCmm[DELEGATOR_PROFILE_VDXF_KEY.vdxfid] = [];

    await expect(
      f.client.verifyDelegatedGenericRequest(envelope, options)
    ).rejects.toMatchObject({
      code: "UNSUPPORTED_DELEGATOR_PROFILE",
    });
    expect(options.verifyUserControl).toHaveBeenCalledTimes(1);
    expect(options.verifyStorageControl).not.toHaveBeenCalled();

    delete f.effectiveCmm[DELEGATOR_PROFILE_VDXF_KEY.vdxfid];
    expect(
      await f.client.verifyDelegatedGenericRequest(envelope, options)
    ).toBe(true);
  });

  test("rechecks current profile presence after asynchronous grant verification", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    const options = approval(f.original);
    options.verifyUserControl = async () => {
      f.effectiveCmm[DELEGATOR_PROFILE_VDXF_KEY.vdxfid] = ["new profile"];
      return true;
    };

    await expect(
      f.client.verifyDelegatedGenericRequest(envelope, options)
    ).rejects.toMatchObject({
      code: "UNSUPPORTED_DELEGATOR_PROFILE",
    });
  });

  test("does not release a delegated approval after a final freshness callback sees a new profile", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed, false);
    const options = approval(f.original);
    options.verifyFreshness = async () => {
      f.effectiveCmm[DELEGATOR_PROFILE_VDXF_KEY.vdxfid] = [];
      // Changing effective content requires an identity update. The phase shares
      // its content read and detects the new outpoint in its final state check.
      f.app.txid = "ff".repeat(32);
      return true;
    };

    expect(await f.client.verifyDelegatedGenericRequest(envelope, options)).toBe(false);
  });

  test("ignores unrelated outer keys and nested profile-shaped content", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed);
    f.effectiveCmm[identityAddress(8)] = [
      { [DELEGATOR_PROFILE_VDXF_KEY.vdxfid]: null },
    ];

    expect(await f.client.verifyGenericRequest(envelope)).toBe(true);
  });

  test.each([
    "rpcError",
    "missingMap",
    "malformedMap",
    "wrongIdentity",
    "unconfirmedRevision",
    "partialRange",
  ])("does not treat %s content as profile absence", async (failure) => {
    const f = fixture();
    const envelope = await request(f.client, f.signed);
    const result: any = {
      ...f.app,
      fromheight: 0,
      toheight: READ_HEIGHT,
      identity: { ...f.app.identity, contentmultimap: {} },
    };

    if (failure === "missingMap") delete result.identity.contentmultimap;
    if (failure === "malformedMap") result.identity.contentmultimap = null;
    if (failure === "wrongIdentity") result.identity.identityaddress = DELEGATE;
    if (failure === "unconfirmedRevision") result.blockheight = READ_HEIGHT + 1;
    if (failure === "partialRange") result.fromheight = SIGNED_HEIGHT;
    (f.client.interface.getIdentityContent as jest.Mock).mockResolvedValue({
      result,
      error:
        failure === "rpcError"
          ? { code: -1, message: "content unavailable" }
          : null,
    });

    expect(await f.client.verifyGenericRequest(envelope)).toBe(false);
  });

  test.each([
    "wrongSystem",
    "unsynchronized",
    "unconfirmedBlock",
    "cancelledRead",
  ])(
    "rejects %s chain context before accepting profile absence",
    async (failure) => {
      const f = fixture();
      const envelope = await request(f.client, f.signed);

      if (failure === "wrongSystem" || failure === "unsynchronized") {
        (f.client.interface.getInfo as jest.Mock).mockResolvedValue({
          result: {
            blocks: READ_HEIGHT,
            longestchain:
              failure === "unsynchronized" ? READ_HEIGHT + 1 : READ_HEIGHT,
            chainid: failure === "wrongSystem" ? USER.systemID : SYSTEM,
          },
          error: null,
        });
      }
      if (failure === "unconfirmedBlock") {
        (f.client.interface.getBlock as jest.Mock).mockResolvedValue({
          result: {
            time: NOW,
            height: READ_HEIGHT,
            hash: READ_BLOCK_HASH,
            confirmations: 0,
          },
          error: null,
        });
      }
      if (failure === "cancelledRead") {
        (f.client.interface.getIdentityContent as jest.Mock).mockRejectedValue(
          new Error("Cancelled")
        );
      }

      expect(await f.client.verifyGenericRequest(envelope)).toBe(false);
    }
  );

  test("rejects content tied to an older app outpoint", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed);
    (f.client.interface.getIdentityContent as jest.Mock).mockResolvedValue({
      result: {
        ...f.app,
        fromheight: 0,
        toheight: READ_HEIGHT,
        txid: "bb".repeat(32),
        identity: { ...f.app.identity, contentmultimap: {} },
      },
      error: null,
    });

    expect(await f.client.verifyGenericRequest(envelope)).toBe(false);
  });

  test("rejects a reorganized content read instead of trusting its stale absence", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed);
    let tipReads = 0;
    (f.client.interface.getBlock as jest.Mock).mockImplementation(
      async (height: string) => {
        if (height === READ_HEIGHT.toString()) tipReads += 1;

        return {
          result: {
            time: NOW,
            height: Number(height),
            confirmations: 1,
            hash: tipReads > 1 ? "cc".repeat(32) : READ_BLOCK_HASH,
          },
          error: null,
        };
      }
    );

    expect(await f.client.verifyGenericRequest(envelope)).toBe(false);
  });
});

describe("signed completion correlation", () => {
  const RESPONSE_USER = { ...USER, systemID: SYSTEM };
  const channelResponse = (request: GenericRequest) =>
    new DataResponseOrdinalVDXFObject({
      data: new DataResponseDetails({
        requestID: request.requestID,
        data: new DataDescriptor({
          flags: DataDescriptor.FLAG_ENCRYPTED_DATA,
          epk: Buffer.alloc(32, 1),
          objectdata: Buffer.from("opaque encrypted channel fixture"),
        }),
      }),
    });
  async function encryptedCompletion(
    detailsBytes = (response: GenericResponse) => response.getDetailsBuffer(),
    encodePlaintext = (wrapper: VDXFDataDescriptor) => wrapper.toBuffer(),
    options: Pick<CreateAppAuthorizationRequestParams, "delegatorSystemID" | "appEncryption"> = {}
  ) {
    const delegate = fixture();
    const envelope = await request(delegate.client, delegate.signed, true, [
      new RecipientConstraint({
        type: RecipientConstraint.REQUIRED_PARENT,
        identity: CompactIAddressObject.fromAddress(SYSTEM),
      }),
    ], SYSTEM, options);
    envelope.encryptResponseToAddress =
      SaplingPaymentAddress.fromAddressString(TEST_SAPLING_ADDR);
    envelope.setHasEncryptResponseToAddress();
    await delegate.client.signGenericRequest(
      envelope,
      KEY.toWIF(),
      delegate.signed,
      SIGNED_HEIGHT
    );
    const user = fixture(RESPONSE_USER.systemID, RESPONSE_USER.identityID);
    const response = createAppAuthorizationResponse(envelope, {
      user: { ...RESPONSE_USER, parentID: SYSTEM },
      outcome: AppAuthorizationOutcome.SUCCESS,
      appEncryptionResponse: options.appEncryption === false ? undefined : channelResponse(envelope),
      createdAt: new BN(NOW),
    });

    return {
      ...user,
      delegateClient: delegate.client,
      request: envelope,
      selectedUser: { ...RESPONSE_USER },
      ...await encryptReply(response, user, detailsBytes, encodePlaintext),
    };
  }

  async function encryptReply(
    response: GenericResponse,
    user: ReturnType<typeof fixture>,
    detailsBytes = (reply: GenericResponse) => reply.getDetailsBuffer(),
    encodePlaintext = (wrapper: VDXFDataDescriptor) => wrapper.toBuffer()
  ) {
    // Match Mobile's tagged plaintext wrapper. AES-GCM exercises authenticated
    // callback decryption here; this fixture does not assert Sapling interoperability.
    const plaintext = encodePlaintext(
      new VDXFDataDescriptor(
        new DataDescriptor({ objectdata: detailsBytes(response) }),
        DataDescriptorKey.vdxfid
      )
    );
    const keyBytes = 32;
    const nonceBytes = 12;
    const tagBytes = 16;
    const encryptionKey = randomBytes(keyBytes);
    const nonce = randomBytes(nonceBytes);
    const cipher = createCipheriv("aes-256-gcm", encryptionKey, nonce);
    const ciphertext = Buffer.concat([
      cipher.update(plaintext),
      cipher.final(),
    ]);
    const descriptor = new DataDescriptor({
      flags: DataDescriptor.FLAG_ENCRYPTED_DATA,
      objectdata: Buffer.concat([nonce, cipher.getAuthTag(), ciphertext]),
    });
    response.details = [
      new DataDescriptorOrdinalVDXFObject({ data: descriptor }),
    ];
    response.setDetailsAreEncrypted();
    await user.client.signGenericResponse(
      response,
      KEY.toWIF(),
      user.signed,
      SIGNED_HEIGHT
    );

    const received = new GenericResponse();
    const wire = response.toBuffer();
    expect(received.fromBuffer(wire)).toBe(wire.length);

    const decrypt = jest.fn((encrypted: DataDescriptor) => {
      const bytes = encrypted.objectdata;
      const decipher = createDecipheriv(
        "aes-256-gcm",
        encryptionKey,
        bytes.subarray(0, nonceBytes)
      );
      decipher.setAuthTag(bytes.subarray(nonceBytes, nonceBytes + tagBytes));
      return Buffer.concat([
        decipher.update(bytes.subarray(nonceBytes + tagBytes)),
        decipher.final(),
      ]);
    });

    return { response: received, decrypt };
  }

  async function storageLoginReply(
    storageIdentities?: AppAuthorizationIdentity[],
    alter?: (request: GenericRequest, response: GenericResponse) => void
  ) {
    const delegate = fixture();
    const login = await request(delegate.client, delegate.signed, false, [
      RecipientConstraint.requiredParentFromAddress(SYSTEM),
    ], SYSTEM, { returnStorageIdentities: true });

    // The chosen user can sign on another system while the app stays on the delegate's system.
    const user = fixture(USER.systemID, USER.identityID);
    const response = new GenericResponse({
      signature: new VerifiableSignatureData({
        version: VerifiableSignatureData.DEFAULT_VERSION,
        systemID: CompactIAddressObject.fromAddress(USER.systemID),
        identityID: CompactIAddressObject.fromAddress(USER.identityID),
      }),
      appOrDelegatorID: login.appOrDelegatorID,
      requestID: login.requestID,
      requestHash: login.getRawDataSha256(),
      createdAt: new BN(NOW),
      details: [new AuthenticationResponseOrdinalVDXFObject({
        data: new AuthenticationResponseDetails({ requestID: login.requestID, storageIdentities }),
      })],
    });

    alter?.(login, response);
    return { ...user, login, ...await encryptReply(response, user) };
  }

  test.each([
    { entries: [] },
    { entries: [{ identityID: identityAddress(8), systemID: identityAddress(9) }] },
  ])(
    "reads the encrypted storage list from the wallet-selected signer",
    async ({ entries }) => {
      const f = await storageLoginReply(entries);
      expect(await f.client.verifyAuthenticationStorageResponse(
        f.response, f.login, f.decrypt
      )).toEqual(entries);
      expect(await f.client.verifyAuthenticationStorageResponse(
        f.response, f.login, f.decrypt, { ...USER, identityID: APP }, NOW
      )).toBeUndefined();
      expect(f.decrypt).toHaveBeenCalledTimes(1);
    }
  );

  test.each(["ivk", "ssk"] as const)("rejects an encrypted reply exposing its %s", async key => {
    const f = await storageLoginReply([]);
    const descriptor = (f.response.details[0] as DataDescriptorOrdinalVDXFObject).data;
    descriptor[key] = Buffer.alloc(32, 1);
    descriptor.flags = descriptor.calcFlags();
    await f.client.signGenericResponse(f.response, KEY.toWIF(), f.signed, SIGNED_HEIGHT);

    expect(await f.client.verifyAuthenticationStorageResponse(f.response, f.login, f.decrypt)).toBeUndefined();
    expect(f.decrypt).not.toHaveBeenCalled();
  });

  test("rechecks the login deadline after decryption", async () => {
    const f = await storageLoginReply([]);
    const result = await f.client.verifyAuthenticationStorageResponse(f.response, f.login, descriptor => {
      (Date.now as jest.Mock).mockReturnValue((NOW + 3600) * 1000);
      return f.decrypt(descriptor);
    });

    expect(result).toBeUndefined();
    expect(f.decrypt).toHaveBeenCalledTimes(1);
  });

  test.each(["missingList", "unrequested", "hash", "scope", "outerID", "innerID", "version", "expired", "tooEarly", "tooLate"])(
    "rejects a storage reply with %s", async failure => {
      const f = await storageLoginReply(failure === "missingList" ? undefined : [], (login, reply) => {
        if (failure === "unrequested") {
          const auth = (login.details[0] as AuthenticationRequestOrdinalVDXFObject).data;
          auth.flags = auth.flags!.xor(AuthenticationRequestDetails.FLAG_RETURN_STORAGE_IDENTITIES);
          reply.requestHash = login.getRawDataSha256();
        }
        if (failure === "hash") reply.requestHash = login.getRawDataSha256(true);
        if (failure === "scope") reply.appOrDelegatorID = CompactIAddressObject.fromAddress(DELEGATE);
        if (failure === "outerID") reply.requestID = CompactIAddressObject.fromAddress(APP);
        if (failure === "innerID") {
          (reply.details[0] as AuthenticationResponseOrdinalVDXFObject).data.requestID =
            CompactIAddressObject.fromAddress(APP);
        }
        if (failure === "version") reply.details[0].version = new BN(99);
        if (failure === "tooEarly") reply.createdAt = login.createdAt!.subn(1);
        if (failure === "tooLate") reply.createdAt = new BN(NOW + 3600);
      });
      if (failure === "expired") (Date.now as jest.Mock).mockReturnValue((NOW + 3600) * 1000);

      expect(await f.client.verifyAuthenticationStorageResponse(
        f.response, f.login, f.decrypt, USER, NOW
      )).toBeUndefined();
    }
  );

  test.each([undefined, false] as const)("rejects a plaintext completion before RPC or decryption (appEncryption=%s)", async appEncryption => {
    const f = await encryptedCompletion(undefined, undefined, { appEncryption });
    const response = createAppAuthorizationResponse(f.request, {
      user: { ...RESPONSE_USER, parentID: SYSTEM },
      outcome: AppAuthorizationOutcome.SUCCESS,
      appEncryptionResponse: appEncryption === false ? undefined : channelResponse(f.request),
      createdAt: new BN(NOW),
    });
    await f.client.signGenericResponse(
      response,
      KEY.toWIF(),
      f.signed,
      SIGNED_HEIGHT
    );
    jest.clearAllMocks();
    expect(
      await f.client.verifyAppAuthorizationResponse(
        response,
        f.request,
        f.selectedUser,
        NOW,
        f.decrypt
      )
    ).toBe(false);
    expect(f.client.interface.getIdentity).not.toHaveBeenCalled();
    expect(f.client.interface.getInfo).not.toHaveBeenCalled();
    expect(f.decrypt).not.toHaveBeenCalled();
  });

  test("accepts confirmed completion after timely submission while rejecting another user or system", async () => {
    const f = await encryptedCompletion();
    (Date.now as jest.Mock).mockReturnValue((NOW + 7200) * 1000);
    expect(
      await f.client.verifyAppAuthorizationResponse(
        f.response,
        f.request,
        f.selectedUser,
        NOW,
        f.decrypt
      )
    ).toBe(true);
    expect(
      await f.client.verifyAppAuthorizationResponse(
        f.response,
        f.request,
        { ...f.selectedUser, identityID: APP },
        NOW,
        f.decrypt
      )
    ).toBe(false);
    expect(() =>
      createAppAuthorizationResponse(f.request, {
        user: USER,
        outcome: AppAuthorizationOutcome.SUCCESS,
        appEncryptionResponse: channelResponse(f.request),
      })
    ).toThrow(/request-signing system/);
  });

  test("resolves response parent constraints from RPC instead of requiring a caller hint", async () => {
    const f = await encryptedCompletion();
    expect(
      await f.client.verifyAppAuthorizationResponse(
        f.response,
        f.request,
        f.selectedUser,
        NOW,
        f.decrypt
      )
    ).toBe(true);
    f.current.identity.parent = APP;
    expect(
      await f.client.verifyAppAuthorizationResponse(
        f.response,
        f.request,
        f.selectedUser,
        NOW,
        f.decrypt
      )
    ).toBe(false);
  });

  test.each([undefined, identityAddress(9)])("verifies signed encrypted completion after a wire roundtrip (delegator system %s)", async systemID => {
    const f = await encryptedCompletion(undefined, undefined, { delegatorSystemID: systemID });
    const responseBytes = f.response.toBuffer();
    const requestBytes = f.request.toBuffer();

    expect(
      await f.client.verifyAppAuthorizationResponse(
        f.response,
        f.request,
        f.selectedUser,
        NOW,
        f.decrypt
      )
    ).toBe(true);
    expect(f.decrypt).toHaveBeenCalledTimes(1);
    expect(f.response.detailsAreEncrypted()).toBe(true);
    expect(f.response.toBuffer()).toEqual(responseBytes);
    expect(f.request.toBuffer()).toEqual(requestBytes);
  });

  test("admits a signed two-detail request and verifies its encrypted authorization-only success", async () => {
    const f = await encryptedCompletion(response => {
      expect(response.details).toHaveLength(1);
      expect(response.details[0]).toBeInstanceOf(AppAuthorizationResponseOrdinalVDXFObject);
      return response.getDetailsBuffer();
    }, undefined, { appEncryption: false });

    const received = new GenericRequest();
    const wire = f.request.toBuffer();
    expect(received.fromBuffer(wire)).toBe(wire.length);
    expect(received.details).toHaveLength(2);
    expect(await f.delegateClient.verifyGenericRequest(received)).toBe(true);
    expect(f.response.detailsAreEncrypted()).toBe(true);
    expect(await f.client.verifyAppAuthorizationResponse(
      f.response, received, f.selectedUser, NOW, f.decrypt
    )).toBe(true);
    expect(f.decrypt).toHaveBeenCalledTimes(1);
  });

  test.each(["ciphertext", "signature", "currentUser"])(
    "rejects changed %s before decrypting a completion",
    async (change) => {
      const f = await encryptedCompletion();
      if (change === "ciphertext") {
        const ciphertext = (
          f.response.details[0] as DataDescriptorOrdinalVDXFObject
        ).data.objectdata;
        ciphertext[ciphertext.length - 1] ^= 1;
      }
      if (change === "signature") f.response.signature!.signatureAsVch[10] ^= 1;
      if (change === "currentUser")
        f.current.identity.primaryaddresses = [NEW_KEY.getAddress()];

      expect(
        await f.client.verifyAppAuthorizationResponse(
          f.response,
          f.request,
          f.selectedUser,
          NOW,
          f.decrypt
        )
      ).toBe(false);
      expect(f.decrypt).not.toHaveBeenCalled();
    }
  );

  test("rejects a signed ciphertext whose authentication fails", async () => {
    const f = await encryptedCompletion();
    const ciphertext = (
      f.response.details[0] as DataDescriptorOrdinalVDXFObject
    ).data.objectdata;
    ciphertext[ciphertext.length - 1] ^= 1;
    await f.client.signGenericResponse(
      f.response,
      KEY.toWIF(),
      f.signed,
      SIGNED_HEIGHT
    );

    expect(
      await f.client.verifyAppAuthorizationResponse(
        f.response,
        f.request,
        f.selectedUser,
        NOW,
        f.decrypt
      )
    ).toBe(false);
    expect(f.decrypt).toHaveBeenCalledTimes(1);
  });

  test.each(["missing", "throws", "nonBuffer"])(
    "rejects a %s completion decryptor",
    async (failure) => {
      const f = await encryptedCompletion();
      const decrypt =
        failure === "missing"
          ? undefined
          : jest.fn(() => {
              if (failure === "throws")
                throw new Error("Decryption unavailable");
              return "not bytes" as unknown as Buffer;
            });

      expect(
        await f.client.verifyAppAuthorizationResponse(
          f.response,
          f.request,
          f.selectedUser,
          NOW,
          decrypt
        )
      ).toBe(false);
    }
  );

  test.each(["rejectedWithChannel", "wrongType", "trailingBytes"])(
    "rejects authenticated completion details with %s",
    async (failure) => {
      const f = await encryptedCompletion((response) => {
        if (failure === "rejectedWithChannel") {
          (
            response.details[0] as AppAuthorizationResponseOrdinalVDXFObject
          ).data.outcome = AppAuthorizationOutcome.REJECTED;
        }
        if (failure === "wrongType") {
          return new DataDescriptorOrdinalVDXFObject({
            data: new DataDescriptor(),
          }).toBuffer();
        }
        const bytes = response.getDetailsBuffer();
        return failure === "trailingBytes"
          ? Buffer.concat([bytes, Buffer.from([0])])
          : bytes;
      });

      expect(
        await f.client.verifyAppAuthorizationResponse(
          f.response,
          f.request,
          f.selectedUser,
          NOW,
          f.decrypt
        )
      ).toBe(false);
      expect(f.decrypt).toHaveBeenCalledTimes(1);
    }
  );

  test.each(["request", "response", "user"])(
    "rejects caller %s mutation while decrypting a completion",
    async (changed) => {
      const f = await encryptedCompletion();
      const decrypt = async (descriptor: DataDescriptor) => {
        const plaintext = f.decrypt(descriptor);
        if (changed === "request") f.request.salt![0] ^= 1;
        if (changed === "response") f.response.requestHash![0] ^= 1;
        if (changed === "user") f.selectedUser.identityID = APP;
        return plaintext;
      };

      expect(
        await f.client.verifyAppAuthorizationResponse(
          f.response,
          f.request,
          f.selectedUser,
          NOW,
          decrypt
        )
      ).toBe(false);
    }
  );

  test.each([
    "bareDetails",
    "trailingWrapperBytes",
    "unsupportedVersion",
    "nestedEncryption",
  ])("rejects authenticated plaintext with %s framing", async (failure) => {
    const f = await encryptedCompletion(undefined, (wrapper) => {
      if (failure === "bareDetails") return wrapper.dataDescriptor.objectdata;
      if (failure === "unsupportedVersion")
        wrapper.version = wrapper.version.addn(1);
      if (failure === "nestedEncryption")
        wrapper.dataDescriptor.flags = DataDescriptor.FLAG_ENCRYPTED_DATA;

      const bytes = wrapper.toBuffer();
      return failure === "trailingWrapperBytes"
        ? Buffer.concat([bytes, Buffer.from([0])])
        : bytes;
    });

    expect(
      await f.client.verifyAppAuthorizationResponse(
        f.response,
        f.request,
        f.selectedUser,
        NOW,
        f.decrypt
      )
    ).toBe(false);
    expect(f.decrypt).toHaveBeenCalledTimes(1);
  });

  test("isolates the decryptor's descriptor from the signed response", async () => {
    const f = await encryptedCompletion();
    const originalBytes = f.response.toBuffer();
    const decrypt = async (descriptor: DataDescriptor) => {
      const plaintext = f.decrypt(descriptor);
      descriptor.objectdata.fill(0);
      descriptor.flags = new BN(0);
      return plaintext;
    };

    expect(
      await f.client.verifyAppAuthorizationResponse(
        f.response,
        f.request,
        f.selectedUser,
        NOW,
        decrypt
      )
    ).toBe(true);
    expect(f.response.toBuffer()).toEqual(originalBytes);
  });

  test.each(["authority", "parent"])(
    "rechecks current user %s after asynchronous decryption",
    async (changed) => {
      const f = await encryptedCompletion();
      const updated = identity(RESPONSE_USER.identityID, READ_HEIGHT);
      if (changed === "authority")
        updated.identity.primaryaddresses = [NEW_KEY.getAddress()];
      if (changed === "parent") updated.identity.parent = APP;
      const getIdentity = f.client.interface.getIdentity as jest.Mock;
      const originalLookup = getIdentity.getMockImplementation()!;
      let decrypted = false;

      // Return a new RPC object so an old retained revision cannot observe the
      // update accidentally through a shared fixture reference.
      getIdentity.mockImplementation(async (id: string, height?: number) => {
        if (decrypted && id === RESPONSE_USER.identityID && height == null) {
          return { result: updated, error: null };
        }
        return originalLookup(id, height);
      });
      const decrypt = async (descriptor: DataDescriptor) => {
        const plaintext = f.decrypt(descriptor);
        decrypted = true;
        return plaintext;
      };

      expect(
        await f.client.verifyAppAuthorizationResponse(
          f.response,
          f.request,
          f.selectedUser,
          NOW,
          decrypt
        )
      ).toBe(false);
      expect(f.decrypt).toHaveBeenCalledTimes(1);
    }
  );

  test("detaches callback plaintext before refreshing the current user", async () => {
    const f = await encryptedCompletion();
    const getIdentity = f.client.interface.getIdentity as jest.Mock;
    const originalLookup = getIdentity.getMockImplementation()!;
    let returnedPlaintext: Buffer | undefined;
    let currentReads = 0;

    getIdentity.mockImplementation(async (id: string, height?: number) => {
      if (
        id === RESPONSE_USER.identityID &&
        height == null &&
        ++currentReads === 2
      ) {
        returnedPlaintext!.fill(0);
      }
      return originalLookup(id, height);
    });
    const decrypt = (descriptor: DataDescriptor) => {
      returnedPlaintext = f.decrypt(descriptor);
      return returnedPlaintext;
    };

    expect(
      await f.client.verifyAppAuthorizationResponse(
        f.response,
        f.request,
        f.selectedUser,
        NOW,
        decrypt
      )
    ).toBe(true);
    expect(currentReads).toBe(2);
    expect(
      returnedPlaintext!.equals(Buffer.alloc(returnedPlaintext!.length))
    ).toBe(true);
  });
});


describe("authorization transport budgets", () => {
  test.each([
    { bootstrap: true, changedApp: false, commands: 12, batches: 5 },
    { bootstrap: false, changedApp: false, commands: 20, batches: 6 },
    { bootstrap: false, changedApp: true, commands: 20, batches: 6 },
  ])(
    "batches admission with cached definitions and downloads each profile once (bootstrap=$bootstrap, changedApp=$changedApp)",
    async (budget) => {
      const f = fixture();
      const envelope = await request(f.client, f.signed, budget.bootstrap);
      const commands: string[] = [];
      const batches: string[][] = [];
      (f.client.interface as any).requestMany = async (requests: any[]) => {
        batches.push(requests.map((request) => request.cmd));
        return Promise.all(
          requests.map((request) => {
            commands.push(request.cmd);
            const method = [
              "getIdentity",
              "getInfo",
              "getBlock",
              "getIdentityContent",
              "getRawTransaction",
            ].find((name) => name.toLowerCase() === request.cmd)!;
            return (f.client.interface as any)[method](...request.getParams());
          })
        );
      };
      const options = approval(f.original);
      if (!budget.changedApp) {
        (
          options.records[0].record as AuthorizationCredential
        ).data.delegatorRevision = {
          txid: f.app.txid,
          vout: f.app.vout,
        };
      }
      // Definition bytes are immutable and shared across requests; measure the
      // ordinary warm path separately from resolver cold-cache coverage.
      if (!budget.bootstrap) {
        await resolveAppAuthorizationIdentities(
          { rpc: f.client.interface, systemID: SYSTEM },
          options.records[0].record as AuthorizationCredential
        );
        commands.length = 0;
        batches.length = 0;
      }
      const valid = budget.bootstrap
        ? await f.client.verifyGenericRequest(envelope)
        : await f.client.verifyDelegatedGenericRequest(envelope, options);
      expect(valid).toBe(true);
      expect(commands).toHaveLength(budget.commands);
      expect(batches).toHaveLength(budget.batches);
      expect(
        commands.filter((method) => method === "getidentitycontent")
      ).toHaveLength(1);
      expect(batches[batches.length - 1]).toContain("getinfo");
      expect(batches[batches.length - 1]).toContain("getidentity");
      expect(batches[batches.length - 1]).toContain("getblock");
    }
  );

  test("bootstrap expiry is checked again after the final network batch", async () => {
    const f = fixture();
    const envelope = await request(f.client, f.signed);
    let contentRead = false;
    const loadContent = f.client.interface.getIdentityContent;
    f.client.interface.getIdentityContent = (async (...args: any[]) => {
      contentRead = true;
      return (loadContent as any)(...args);
    }) as any;
    const getInfo = f.client.interface.getInfo;
    f.client.interface.getInfo = (async () => {
      if (contentRead)
        (Date.now as jest.Mock).mockReturnValue((NOW + 3601) * 1000);
      return getInfo();
    }) as any;
    expect(await f.client.verifyGenericRequest(envelope)).toBe(false);
  });
});
