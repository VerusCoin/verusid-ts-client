import { BN } from "bn.js";
import {
  AuthorizationCredential,
  AuthorizationStorageBindingCredential,
  ContentMultiMapRemove,
  Credential,
  DEFAULT_VERUS_CHAINID,
  TESTNET_VERUS_CHAINID,
  IDENTITY_FLAG_REVOKED,
  Identity,
  I_ADDR_VERSION,
  R_ADDR_VERSION,
  UnsupportedDelegatorProfileError,
  deriveAppAuthorizationStorageManifest,
  toBase58Check,
} from "verus-typescript-primitives";
import {
  DelegatedAppAuthorizationOptions,
  decodeAppAuthorizationRecords,
  verifyAppAuthorizationStorageState,
  verifyDelegatedAppAuthorization,
} from "../authorization/grants";
import { IdentityRevision } from "../identity/identityAuthority";

const address = (value: number) => toBase58Check(Buffer.alloc(20, value), I_ADDR_VERSION);
const USER = { identityID: address(1), systemID: address(2) };
const DELEGATE = { identityID: address(3), systemID: address(4) };
const APP_ID = address(5);
const GRANT_ID = "ab".repeat(32);
const OUTER_KEY = address(6);
const USER_KEY_ID = "11".repeat(20);

function fixture(storage = false, grantID = GRANT_ID) {
  const binding = new AuthorizationStorageBindingCredential({
    version: AuthorizationStorageBindingCredential.VERSION_CURRENT,
    grantID,
    relationshipIndex: 0,
    storageSystemID: DELEGATE.systemID,
    storageID: address(7),
  });
  const key = "22".repeat(20);
  const management = storage ? [binding] : [];
  const grant = new AuthorizationCredential({
    version: AuthorizationCredential.VERSION_CURRENT,
    flags: storage
      ? AuthorizationCredential.FLAG_CONTAINS_STORAGE_BINDINGS
      : AuthorizationCredential.FLAGS_NONE,
    grantID,
    delegateSystemID: DELEGATE.systemID,
    delegateRevision: { txid: "33".repeat(32), vout: 1 },
    delegatorRevision: { txid: "44".repeat(32), vout: 0 },
    storageManifestHash: storage
      ? deriveAppAuthorizationStorageManifest(management)
      : undefined,
  });
  const entries = [grant, ...management].map((record, i) => ({
    credential: record.toCredential(),
    source: { ...USER, outerKey: OUTER_KEY, storedValue: Buffer.from([90, i]) },
  }));
  const records = decodeAppAuthorizationRecords(entries);
  const authority = (identityID: string, txid: string, vout: number): IdentityRevision => ({
    systemID: DELEGATE.systemID,
    status: "active", blockheight: 10, txid, vout,
    cansignfor: false, canspendfor: false,
    identity: {
      version: Identity.VERSION_CURRENT.toNumber(), flags: 0,
      identityaddress: identityID, name: "authority", parent: DELEGATE.systemID,
      minimumsignatures: 1,
      primaryaddresses: [toBase58Check(Buffer.from(key, "hex"), R_ADDR_VERSION)],
      revocationauthority: identityID, recoveryauthority: identityID,
    },
  });
  const identities = {
    appID: APP_ID, delegateID: DELEGATE.identityID,
    delegate: authority(DELEGATE.identityID, grant.data.delegateRevision.txid, 1),
    delegator: authority(APP_ID, grant.data.delegatorRevision.txid, 0),
  };
  const options: DelegatedAppAuthorizationOptions = {
    records,
    user: { ...USER },
    delegate: { ...DELEGATE },
    appID: APP_ID,
    verifyDelegatorProfile: jest.fn(async () => {}),
    verifyUserControl: jest.fn(async () => true),
    verifyAuthority: jest.fn(async () => identities),
    verifyStorageControl: jest.fn(async () => true),
  };

  return { grant, binding, key, entries, records, options, identities };
}

describe("authorization credential decoding", () => {
  test("retains immutable provenance for exact encrypted-value removal", () => {
    const f = fixture(true);
    const stored = Buffer.from(f.entries[0].source.storedValue);
    const encoded = f.entries[0].credential.toBuffer();
    const [decoded] = decodeAppAuthorizationRecords([
      { ...f.entries[0], credential: encoded },
    ]);

    f.entries[0].source.storedValue.fill(0);
    (f.entries[0].credential.credential as any).de[0] = "55".repeat(32);

    expect(decoded.source.storedValue).toEqual(stored);
    expect(decoded.record.toPayload()).toMatchObject({
      de: ["33".repeat(32), 1],
      dr: ["44".repeat(32), 0],
    });
    expect((decoded.record as AuthorizationCredential).data.delegateRevision)
      .toEqual(f.grant.data.delegateRevision);
    expect((decoded.record as AuthorizationCredential).data.delegatorRevision)
      .toEqual(f.grant.data.delegatorRevision);
    expect(ContentMultiMapRemove.removeStoredValue(
      decoded.source.outerKey, decoded.source.storedValue
    ).toBuffer()).toEqual(ContentMultiMapRemove.removeStoredValue(OUTER_KEY, stored).toBuffer());
  });

  test("skips unrelated credentials and rejects malformed authorization records", () => {
    const f = fixture();
    const unrelated = new Credential({
      version: Credential.VERSION_CURRENT,
      credentialKey: address(21),
      credential: { note: "Unrelated user data" },
    });
    expect(decodeAppAuthorizationRecords([
      { ...f.entries[0], credential: unrelated }, ...f.entries,
    ])).toHaveLength(1);

    (f.entries[0].credential.credential as any).f =
      AuthorizationCredential.FLAG_CONTAINS_PERMISSIONS.toNumber();
    expect(() => decodeAppAuthorizationRecords(f.entries)).toThrow(/flags/);
  });

  test("rejects trailing plaintext bytes, missing provenance, and inconsistent wrapper flags", () => {
    const f = fixture();
    const entry = f.entries[0];

    expect(() => decodeAppAuthorizationRecords([{
      ...entry, credential: Buffer.concat([entry.credential.toBuffer(), Buffer.from([0])]),
    }])).toThrow(/Trailing/);
    expect(() => decodeAppAuthorizationRecords([{
      ...entry, source: { ...entry.source, storedValue: Buffer.alloc(0) },
    }])).toThrow(/original stored/);
    entry.credential.flags = new BN(8);
    expect(() => decodeAppAuthorizationRecords([entry])).toThrow(/envelope/);
  });
});

describe("independent delegated grant checks", () => {
  test("requires current user and authority checks without requiring storage for a simple grant", async () => {
    const f = fixture();
    expect((await verifyDelegatedAppAuthorization(f.options))!.record.data.grantID).toBe(GRANT_ID);
    expect(f.options.verifyUserControl).toHaveBeenCalledWith(USER);
    expect(f.options.verifyAuthority).toHaveBeenCalledTimes(1);
    expect(f.options.verifyStorageControl).not.toHaveBeenCalled();
    expect(f.options.verifyDelegatorProfile).toHaveBeenCalledTimes(1);
    expect(f.options.verifyDelegatorProfile).toHaveBeenCalledWith({
      identityID: APP_ID, systemID: DELEGATE.systemID,
    });
  });

  test("requires a current profile check before evaluating an existing grant", async () => {
    const f = fixture();
    f.options.verifyDelegatorProfile = undefined as any;

    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
    expect(f.options.verifyUserControl).not.toHaveBeenCalled();
    expect(f.options.verifyAuthority).not.toHaveBeenCalled();
  });

  test("surfaces unsupported profile presence at the final authorization check", async () => {
    const f = fixture();
    f.options.verifyDelegatorProfile = async () => { throw new UnsupportedDelegatorProfileError(); };

    await expect(verifyDelegatedAppAuthorization(f.options)).rejects.toMatchObject({
      code: "UNSUPPORTED_DELEGATOR_PROFILE",
    });
    expect(f.options.verifyUserControl).toHaveBeenCalledTimes(1);
    expect(f.options.verifyAuthority).toHaveBeenCalledTimes(1);
    expect(f.options.verifyStorageControl).not.toHaveBeenCalled();
  });

  test("does not swallow a profile added while checking a candidate grant", async () => {
    const f = fixture();
    f.options.records.push(...fixture(false, "cd".repeat(32)).records);
    let profileAdded = false;
    f.options.verifyAuthority = jest.fn(async () => { profileAdded = true; return f.identities; });
    f.options.verifyDelegatorProfile = jest.fn(async () => {
      if (profileAdded) throw new UnsupportedDelegatorProfileError();
    });

    await expect(verifyDelegatedAppAuthorization(f.options)).rejects.toBeInstanceOf(UnsupportedDelegatorProfileError);
    expect(f.options.verifyAuthority).toHaveBeenCalledTimes(1);
  });

  test("does not interpret an unavailable profile read as an empty profile", async () => {
    const f = fixture();
    f.options.verifyDelegatorProfile = async () => { throw new Error("RPC unavailable"); };

    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
    expect(f.options.verifyUserControl).toHaveBeenCalledTimes(1);
    expect(f.options.verifyAuthority).toHaveBeenCalledTimes(1);
  });

  test("a failed final profile read rejects all grants for the same app", async () => {
    const f = fixture();
    f.options.records.push(...fixture(false, "cd".repeat(32)).records);
    f.options.verifyDelegatorProfile = jest.fn()
      .mockRejectedValueOnce(new Error("RPC unavailable"))
      .mockResolvedValue(undefined);

    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
    expect(f.options.verifyAuthority).toHaveBeenCalledTimes(1);
  });

  test.each(["user", "userSystem", "delegate", "system", "app"])(
    "rejects a wrong %s binding", async mismatch => {
      const f = fixture();
      if (mismatch === "user") f.options.user.identityID = address(30);
      if (mismatch === "userSystem") f.options.user.systemID = address(30);
      if (mismatch === "delegate") f.options.delegate.identityID = address(30);
      if (mismatch === "system") f.options.delegate.systemID = address(30);
      if (mismatch === "app") f.options.appID = address(30);

      expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
      if (["delegate", "app"].includes(mismatch))
        expect(f.options.verifyAuthority).toHaveBeenCalledTimes(1);
      else expect(f.options.verifyAuthority).not.toHaveBeenCalled();
    }
  );

  test("does not authorize a missing/deleted grant or broaden failed control", async () => {
    const f = fixture();
    f.options.records = [];
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
    f.options.records = f.records;
    f.options.verifyUserControl = async () => false;
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
    expect(f.options.verifyAuthority).not.toHaveBeenCalled();
  });

  test("requires explicit callbacks and treats RPC exceptions as rejection", async () => {
    const f = fixture();
    f.options.verifyStorageControl = undefined as any;
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
    f.options.verifyStorageControl = async () => true;
    f.options.verifyAuthority = async () => { throw new Error("RPC unavailable"); };
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
  });

  test("validates a complete manifest, collapses identical copies for current storage checks", async () => {
    const f = fixture(true);
    f.options.records = decodeAppAuthorizationRecords([...f.entries, ...f.entries]);

    const grant = await verifyDelegatedAppAuthorization(f.options);
    expect(grant?.storageIdentities).toEqual([
      { identityID: f.binding.data.storageID, systemID: DELEGATE.systemID },
    ]);
    expect(f.options.verifyStorageControl).toHaveBeenCalledTimes(1);
    const [binding, keys] = (f.options.verifyStorageControl as jest.Mock).mock.calls[0];
    expect(binding.data.storageSystemID).toBe(DELEGATE.systemID);
    expect(keys).toHaveLength(1);
    expect(keys).toEqual([f.key]);
    expect(f.options.records).toHaveLength(4); // Copies remain available for deletion.
  });

  test.each(["missing", "substituted", "foreignSource", "foreignSystem", "conflict"])(
    "rejects %s management evidence before authority or storage callbacks", async change => {
      const f = fixture(true);
      if (change === "missing") f.options.records.pop();
      if (change === "substituted") {
        (f.records[1].record as AuthorizationStorageBindingCredential).data.storageID = address(44);
      }
      if (change === "foreignSource") f.records[1].source.identityID = address(31);
      if (change === "foreignSystem") f.records[1].source.systemID = address(31);
      if (change === "conflict") {
        const conflict = fixture(true);
        (conflict.records[1].record as AuthorizationStorageBindingCredential).data.storageID = address(44);
        f.options.records.push(conflict.records[1]);
      }

      expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
      expect(f.options.verifyAuthority).not.toHaveBeenCalled();
      expect(f.options.verifyStorageControl).not.toHaveBeenCalled();
    }
  );

  test("requires each remote storage identity to pass its own control check", async () => {
    const f = fixture(true);
    f.binding.data.storageSystemID = address(22);
    f.grant.data.storageManifestHash = deriveAppAuthorizationStorageManifest([f.binding]);
    f.options.records = decodeAppAuthorizationRecords([f.grant, f.binding].map((record, i) => ({
      ...f.entries[i], credential: record.toCredential(),
    })));
    const grant = await verifyDelegatedAppAuthorization(f.options);
    expect(grant?.storageIdentities).toEqual([
      { identityID: f.binding.data.storageID, systemID: address(22) },
    ]);
    expect(f.options.verifyStorageControl).toHaveBeenCalledWith(f.binding, [f.key]);
    (f.options.verifyStorageControl as jest.Mock).mockResolvedValue(false);
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
  });

  test("rejects the user's identity as storage even with a matching manifest", async () => {
    const f = fixture(true);
    f.binding.data.storageID = USER.identityID;
    f.grant.data.storageManifestHash = deriveAppAuthorizationStorageManifest([f.binding]);
    f.options.records = decodeAppAuthorizationRecords([f.grant, f.binding].map((record, i) => ({
      ...f.entries[i], credential: record.toCredential(),
    })));
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
    expect(f.options.verifyAuthority).not.toHaveBeenCalled();
  });

  test("binds both the grant and the delegator evidence to the requested system", async () => {
    const f = fixture();
    const remote = address(26);
    const stored = f.records[0].record as AuthorizationCredential;
    stored.data.delegatorSystemID = remote;

    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
    expect(f.options.verifyAuthority).not.toHaveBeenCalled();
    f.options.delegatorSystemID = remote;
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
    expect(f.options.verifyDelegatorProfile).not.toHaveBeenCalled();

    f.identities.delegator.systemID = remote;
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeDefined();
    expect(f.options.verifyDelegatorProfile).toHaveBeenCalledWith({ identityID: APP_ID, systemID: remote });

    const conflicting = fixture();
    f.options.records.push(...conflicting.records);
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
  });

  test.each([
    { systemID: DEFAULT_VERUS_CHAINID, omitGrantSystem: true },
    { systemID: TESTNET_VERUS_CHAINID, omitGrantSystem: true },
    { systemID: DELEGATE.systemID, omitGrantSystem: false },
  ])(
    "resolves omitted systems and equivalent copies on $systemID without rewriting records",
    async ({ systemID, omitGrantSystem }) => {
      const f = fixture(true);
      f.options.rootSystemID =
        systemID === DEFAULT_VERUS_CHAINID
          ? DEFAULT_VERUS_CHAINID
          : TESTNET_VERUS_CHAINID;
      f.options.delegate.systemID = systemID;
      f.identities.delegate.systemID = systemID;
      f.identities.delegator.systemID = systemID;
      f.grant.data.delegateSystemID = omitGrantSystem ? undefined : systemID;
      f.binding.data.storageSystemID = undefined;
      f.grant.data.storageManifestHash = deriveAppAuthorizationStorageManifest(
        [f.binding],
        systemID
      );
      const explicitGrant = new AuthorizationCredential({
        ...f.grant.data,
        delegateSystemID: systemID,
      });
      const explicitBinding = new AuthorizationStorageBindingCredential({
        ...f.binding.data,
        storageSystemID: systemID,
      });
      f.options.records = decodeAppAuthorizationRecords(
        [f.grant, f.binding, explicitGrant, explicitBinding].map(
          (record, index) => ({
            ...f.entries[index % f.entries.length],
            credential: record.toCredential(),
          })
        )
      );

      const approved = await verifyDelegatedAppAuthorization(f.options);
      expect(approved).toBeDefined();
      expect(approved!.record.data.delegateSystemID).toBe(
        omitGrantSystem ? undefined : systemID
      );
      expect(f.options.verifyStorageControl).toHaveBeenCalledTimes(1);
      expect(
        (f.options.verifyStorageControl as jest.Mock).mock.calls[0][0].data
          .storageSystemID
      ).toBe(systemID);
      expect(
        (f.options.records[1].record as AuthorizationStorageBindingCredential)
          .data.storageSystemID
      ).toBeUndefined();
    }
  );

  test.each([undefined, TESTNET_VERUS_CHAINID])(
    "does not default an omitted grant system to a nonroot delegate chain (root=%s)",
    async (rootSystemID) => {
      const f = fixture();
      f.options.rootSystemID = rootSystemID;
      (f.records[0].record as AuthorizationCredential).data.delegateSystemID =
        undefined;
      expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
      expect(f.options.verifyAuthority).not.toHaveBeenCalled();
    }
  );

  test("does not verify a defaulted storage commitment on a different network", async () => {
    const f = fixture(true);
    f.options.rootSystemID = DEFAULT_VERUS_CHAINID;
    f.options.delegate.systemID = DEFAULT_VERUS_CHAINID;
    f.grant.data.delegateSystemID = undefined;
    f.binding.data.storageSystemID = undefined;
    f.grant.data.storageManifestHash = deriveAppAuthorizationStorageManifest(
      [f.binding],
      TESTNET_VERUS_CHAINID
    );
    f.options.records = decodeAppAuthorizationRecords(
      [f.grant, f.binding].map((record, index) => ({
        ...f.entries[index],
        credential: record.toCredential(),
      }))
    );
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
    expect(f.options.verifyAuthority).not.toHaveBeenCalled();
  });

  test("rejects invalid current storage independently of the committed arrangement", async () => {
    const f = fixture(true);
    f.options.verifyStorageControl = async () => false;
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
  });

  test("does not pool partial success between grants, but accepts an independently complete grant", async () => {
    const first = fixture(true);
    const second = fixture(true, "cd".repeat(32));
    first.options.records.push(...second.records);
    first.options.verifyAuthority = async grant => grant.data.grantID === GRANT_ID ? first.identities : undefined;
    first.options.verifyStorageControl = async binding => binding.data.grantID !== GRANT_ID;
    expect(await verifyDelegatedAppAuthorization(first.options)).toBeUndefined();

    first.options.verifyAuthority = async grant => grant.data.grantID !== GRANT_ID ? second.identities : undefined;
    expect((await verifyDelegatedAppAuthorization(first.options))!.record.data.grantID)
      .toBe(second.grant.data.grantID);
  });

  test("conflicting stored copies cannot change a grant baseline", async () => {
    const f = fixture();
    const conflict = fixture();
    (conflict.records[0].record as AuthorizationCredential).data.delegateRevision.vout++;
    f.options.records.push(...conflict.records);
    expect(await verifyDelegatedAppAuthorization(f.options)).toBeUndefined();
    expect(f.options.verifyAuthority).not.toHaveBeenCalled();
  });

  test("caller and callback mutations across awaits do not replace reviewed records", async () => {
    const f = fixture(true);
    const expectedTxid = f.grant.data.delegateRevision.txid;
    f.options.verifyUserControl = async user => {
      user.identityID = address(40);
      (f.options.records[0].record as AuthorizationCredential).data.delegateRevision.txid = "55".repeat(32);
      await Promise.resolve();
      return true;
    };
    f.options.verifyAuthority = async grant => {
      expect(grant.data.delegateRevision.txid).toBe(expectedTxid);
      grant.data.delegateRevision.txid = "66".repeat(32);
      return f.identities;
    };
    f.options.verifyStorageControl = async (binding, keys) => {
      binding.data.storageID = USER.identityID;
      keys[0] = "77".repeat(20);
      return true;
    };
    const result = await verifyDelegatedAppAuthorization(f.options);
    expect(result!.record.data.delegateRevision.txid).toBe(expectedTxid);
    expect(result!.source.identityID).toBe(USER.identityID);
  });
});

describe("current public storage policy", () => {
  function storageFixture() {
    const f = fixture(true);
    const current: IdentityRevision = {
      systemID: DELEGATE.systemID,
      status: "active",
      blockheight: 12,
      txid: "99".repeat(32),
      vout: 0,
      friendlyname: "storage@",
      fullyqualifiedname: "storage@",
      cansignfor: false,
      canspendfor: false,
      identity: {
        version: Identity.VERSION_CURRENT.toNumber(),
        flags: 0,
        name: "storage",
        parent: DELEGATE.systemID,
        identityaddress: f.binding.data.storageID,
        minimumsignatures: 1,
        primaryaddresses: [USER_KEY_ID, f.key].map((keyID) =>
          toBase58Check(Buffer.from(keyID, "hex"), R_ADDR_VERSION)
        ),
        revocationauthority: USER.identityID,
        recoveryauthority: USER.identityID,
      },
    } as IdentityRevision;

    return {
      ...f,
      current,
      verify: () =>
        verifyAppAuthorizationStorageState(f.binding, [f.key], current),
    };
  }

  test("accepts the approved delegate keys while preserving other instances' keys", () => {
    const f = storageFixture();
    f.current.identity.primaryaddresses.push(
      toBase58Check(Buffer.alloc(20, 88), R_ADDR_VERSION)
    );
    expect(f.verify()).toBe(true);
  });

  test.each([
    "revoked",
    "unconfirmed",
    "threshold",
    "appKey",
    "system",
    "identity",
  ])("rejects a changed current %s", (change) => {
    const f = storageFixture();
    if (change === "revoked") {
      f.current.status = "revoked";
      f.current.identity.flags = IDENTITY_FLAG_REVOKED.toNumber();
    }
    if (change === "unconfirmed") f.current.blockheight = 0;
    if (change === "threshold") f.current.identity.minimumsignatures = 2;
    if (change === "appKey") f.current.identity.primaryaddresses.pop();
    if (change === "system") f.current.systemID = USER.systemID;
    if (change === "identity")
      f.current.identity.identityaddress = USER.identityID;
    expect(f.verify()).toBe(false);
  });

  test.each(["user key", "revocation", "recovery", "self authorities"])(
    "leaves current %s control to the required wallet check",
    (change) => {
      const f = storageFixture();
      if (change === "user key") {
        f.current.identity.primaryaddresses[0] = toBase58Check(
          Buffer.alloc(20, 50),
          R_ADDR_VERSION
        );
      }
      if (change === "revocation")
        f.current.identity.revocationauthority = address(50);
      if (change === "recovery")
        f.current.identity.recoveryauthority = address(50);
      if (change === "self authorities") {
        f.current.identity.revocationauthority = f.binding.data.storageID;
        f.current.identity.recoveryauthority = f.binding.data.storageID;
      }
      expect(f.verify()).toBe(true);
    }
  );

  test("requires every approved delegate key to remain present", () => {
    const f = storageFixture();
    const additionalKey = "aa".repeat(20);
    expect(
      verifyAppAuthorizationStorageState(
        f.binding,
        [f.key, additionalKey],
        f.current
      )
    ).toBe(false);
    f.current.identity.primaryaddresses.push(
      toBase58Check(Buffer.from(additionalKey, "hex"), R_ADDR_VERSION)
    );
    expect(
      verifyAppAuthorizationStorageState(
        f.binding,
        [f.key, additionalKey],
        f.current
      )
    ).toBe(true);
  });

  test("uses an explicit default system without guessing from the current storage revision", () => {
    const f = storageFixture();
    f.binding.data.storageSystemID = undefined;
    expect(f.verify()).toBe(false);
    expect(
      verifyAppAuthorizationStorageState(
        f.binding,
        [f.key],
        f.current,
        DELEGATE.systemID
      )
    ).toBe(true);
    expect(
      verifyAppAuthorizationStorageState(
        f.binding,
        [f.key],
        f.current,
        TESTNET_VERUS_CHAINID
      )
    ).toBe(false);
  });

  test("requires nonempty, distinct, valid approved delegate keys", () => {
    const f = storageFixture();
    expect(verifyAppAuthorizationStorageState(f.binding, [], f.current)).toBe(
      false
    );
    expect(
      verifyAppAuthorizationStorageState(f.binding, [f.key, f.key], f.current)
    ).toBe(false);
    expect(
      verifyAppAuthorizationStorageState(f.binding, ["invalid"], f.current)
    ).toBe(false);
  });
});
