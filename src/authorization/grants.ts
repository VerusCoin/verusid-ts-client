import {
  AppAuthorizationIdentity,
  AuthorizationCredential,
  AuthorizationStorageBindingCredential,
  Credential,
  I_ADDR_VERSION,
  UnsupportedDelegatorProfileError,
  decodeDestination,
  normalizeFixedLengthHex,
  verifyAppAuthorizationStorageManifest,
} from "verus-typescript-primitives";
import { HASH160_BYTE_LENGTH } from "verus-typescript-primitives/dist/constants/vdxf";
import { snapshotRequestValue } from "../utils/requestSnapshot";
import { ResolvedAppAuthorizationIdentities } from "./identities";
import {
  IdentityRevision,
  validateIdentityRevision,
} from "../identity/identityAuthority";

export type AppAuthorizationRecord =
  | AuthorizationCredential
  | AuthorizationStorageBindingCredential;

/** Retain the exact encrypted CMM value; reserializing plaintext cannot identify a removal. */
export interface AppAuthorizationCredentialSource
  extends AppAuthorizationIdentity {
  outerKey: string;
  storedValue: Buffer;
}

export interface AppAuthorizationCredentialEntry {
  credential: Credential | Buffer;
  source: AppAuthorizationCredentialSource;
}

export interface SourcedAppAuthorizationRecord<
  T extends AppAuthorizationRecord = AppAuthorizationRecord
> {
  record: T;
  source: AppAuthorizationCredentialSource;
}

export interface VerifiedAppAuthorizationGrant
  extends SourcedAppAuthorizationRecord<AuthorizationCredential> {
  /** Current storage bindings from this grant, in signed manifest order. */
  storageIdentities: AppAuthorizationIdentity[];
}

function validateSource(source: AppAuthorizationCredentialSource): void {
  for (const address of [source.systemID, source.identityID, source.outerKey]) {
    decodeDestination(address, I_ADDR_VERSION);
  }

  if (!Buffer.isBuffer(source.storedValue) || source.storedValue.length === 0) {
    throw new Error(
      "Authorization credentials require their original stored CMM bytes."
    );
  }
}

/**
 * Decode locally decrypted generic credentials while preserving their origin.
 * Unknown credential types are unrelated user content. Malformed authorization
 * records throw rather than silently creating a partially usable grant index.
 *
 * The wallet must supply a complete, effective bucket from the selected user's
 * confirmed content view, and retain that view's outpoint and chain context.
 * Neither decrypted records nor this decoder prove current on-chain membership.
 */
export function decodeAppAuthorizationRecords(
  entries: AppAuthorizationCredentialEntry[]
): SourcedAppAuthorizationRecord[] {
  const decoded: SourcedAppAuthorizationRecord[] = [];

  for (const entry of entries) {
    validateSource(entry.source);
    let credential: Credential;

    if (Buffer.isBuffer(entry.credential)) {
      credential = new Credential();

      if (credential.fromBuffer(entry.credential) !== entry.credential.length) {
        throw new Error("Trailing authorization credential bytes.");
      }
    } else {
      // Preserve the original flags for validation; reconstruction from JSON can
      // recalculate them and hide an inconsistent envelope.
      credential = snapshotRequestValue(entry.credential);
    }

    if (!credential.isValid() || !credential.flags.eq(credential.calcFlags())) {
      throw new Error("Invalid credential envelope in authorization content.");
    }

    let record: AppAuthorizationRecord;

    switch (credential.credentialKey) {
      case AuthorizationCredential.CREDENTIAL_KEY:
        record = AuthorizationCredential.fromCredential(credential);
        break;
      case AuthorizationStorageBindingCredential.CREDENTIAL_KEY:
        record =
          AuthorizationStorageBindingCredential.fromCredential(credential);
        break;
      default:
        continue;
    }

    decoded.push({ record, source: snapshotRequestValue(entry.source) });
  }

  return decoded;
}

export interface DelegatedAppAuthorizationOptions {
  /** Complete effective records; never merge independently aggregated height windows. */
  records: SourcedAppAuthorizationRecord[];
  /** Trusted network root used when a grant omits its signing system. */
  rootSystemID?: string;
  user: AppAuthorizationIdentity;
  /** These bindings must come from the verified envelope, not request display data. */
  delegate: AppAuthorizationIdentity;
  appID: string;
  /** The signed delegator system override. Omission selects the delegate's system. */
  delegatorSystemID?: string;
  /** Assert current effective delegator CMM has no unsupported profile marker. */
  verifyDelegatorProfile: (
    delegator: AppAuthorizationIdentity
  ) => Promise<void>;
  /** Check current independent user control, dependencies, profile and content freshness. */
  verifyUserControl: (user: AppAuthorizationIdentity) => Promise<boolean>;
  /** Verify D's signature and A's current state against this grant's approved revisions. */
  verifyAuthority: (
    grant: AuthorizationCredential
  ) => Promise<ResolvedAppAuthorizationIdentities | undefined>;
  /**
   * Check current S is confirmed, active and 1-of-N, retains applicable app
   * keys, and has a usable user key independent of every approved app key.
   * Check current R/C control and dependencies on binding.data.storageSystemID,
   * even if U is on another system.
   */
  verifyStorageControl: (
    binding: AuthorizationStorageBindingCredential,
    appKeyIDs: string[]
  ) => Promise<boolean>;
}

/**
 * Check the public half of a stored relationship against fresh RPC state.
 * User keys and R/C are current wallet policy, not pinned credential fields.
 * Their independent usability and control (including authority dependencies)
 * remain a separate required wallet check. For an omitted storage system, pass
 * the resolved grant system, or the trusted network root if no grant exists.
 */
export function verifyAppAuthorizationStorageState(
  binding: AuthorizationStorageBindingCredential,
  appKeyIDs: string[],
  current: IdentityRevision,
  defaultSystemID?: string
): boolean {
  try {
    binding.toPayload();
    const data = binding.data;

    const primaryKeys = validateIdentityRevision(current, {
      identityID: data.storageID,
      systemID: binding.getSystemID(defaultSystemID),
    });

    if (
      current.status !== "active" ||
      current.blockheight === 0 ||
      current.identity.minimumsignatures !== 1 ||
      !Array.isArray(appKeyIDs) ||
      !appKeyIDs.length
    ) {
      return false;
    }

    const unique = new Set<string>();

    for (const key of appKeyIDs) {
      const keyID = normalizeFixedLengthHex(key, HASH160_BYTE_LENGTH);
      if (unique.has(keyID) || !primaryKeys.has(keyID)) {
        return false;
      }
      unique.add(keyID);
    }

    return true;
  } catch {
    return false;
  }
}

/**
 * Find one complete grant whose authority and current control checks all pass.
 * This is deliberately separate from cryptographic envelope verification and
 * handler approval: delegation does not authorize unattended wallet operations.
 * Call again immediately before execution or key release after asynchronous UI.
 *
 * Missing records, failed callbacks and RPC errors fail closed. Each candidate
 * uses its own baseline and management set; no signers or records are pooled
 * between grants. There is no implicit unscoped or self-controlled fallback.
 * UnsupportedDelegatorProfileError propagates so callers can explain why a
 * future profile cannot be handled by this version.
 */
export async function verifyDelegatedAppAuthorization(
  options: DelegatedAppAuthorizationOptions
): Promise<VerifiedAppAuthorizationGrant | undefined> {
  // Snapshot before any callback can await or mutate caller-owned records.
  const { records, user, delegate, appID, rootSystemID, delegatorSystemID } =
    snapshotRequestValue(options);
  const {
    verifyDelegatorProfile,
    verifyUserControl,
    verifyAuthority,
    verifyStorageControl,
  } = options;

  try {
    const grantRoot = rootSystemID ?? delegate.systemID;
    const delegator = {
      identityID: appID,
      systemID: delegatorSystemID ?? delegate.systemID,
    };
    for (const address of [
      user.systemID,
      user.identityID,
      delegate.systemID,
      delegate.identityID,
      appID,
      delegator.systemID,
    ]) {
      decodeDestination(address, I_ADDR_VERSION);
    }

    if (
      typeof verifyDelegatorProfile !== "function" ||
      typeof verifyUserControl !== "function" ||
      typeof verifyAuthority !== "function" ||
      typeof verifyStorageControl !== "function"
    ) {
      return undefined;
    }

    // Profile policy is checked once at the final boundary below, after wallet
    // callbacks. An earlier complete content read would immediately be repeated.
    if ((await verifyUserControl(snapshotRequestValue(user))) !== true)
      return undefined;

    // Never let a management record from another U or system complete a grant.
    const sourcedRecords = records.filter(
      ({ source }) =>
        source.identityID === user.identityID &&
        source.systemID === user.systemID
    );

    for (const { record, source } of sourcedRecords) {
      validateSource(source);
      record.toPayload();
    }

    // Explicit and omitted systems describe the same approval when they resolve
    // to the same chain. Compare canonical copies without changing stored data.
    const grantPayload = (record: AuthorizationCredential) =>
      JSON.stringify(
        new AuthorizationCredential({
          ...record.data,
          delegateSystemID: record.getDelegateSystemID(grantRoot),
          delegatorSystemID: record.getDelegatorSystemID(grantRoot),
        }).toPayload()
      );

    const grants = sourcedRecords.filter(
      (
        entry
      ): entry is SourcedAppAuthorizationRecord<AuthorizationCredential> =>
        entry.record instanceof AuthorizationCredential &&
        entry.record.getDelegateSystemID(grantRoot) === delegate.systemID &&
        entry.record.getDelegatorSystemID(grantRoot) === delegator.systemID
    );

    for (const grant of grants) {
      const grantID = grant.record.data.grantID.toLowerCase();
      const payload = grantPayload(grant.record);
      const sameGrant = sourcedRecords.filter(
        ({ record }) => record.data.grantID.toLowerCase() === grantID
      );

      // Multiple stored copies are allowed, but one ID cannot describe competing
      // approvals. Preserve all copies in the decoded index for later deletion.
      if (
        sameGrant.some(
          ({ record }) =>
            record instanceof AuthorizationCredential &&
            grantPayload(record) !== payload
        )
      ) {
        continue;
      }

      const storageRecords = sameGrant
        .map(({ record }) => record)
        .filter(
          (record): record is AuthorizationStorageBindingCredential =>
            record instanceof AuthorizationStorageBindingCredential
        );

      if (
        !verifyAppAuthorizationStorageManifest(
          grant.record,
          storageRecords,
          grantRoot
        )
      ) {
        continue;
      }

      // Wallet callbacks receive an explicit chain, while decoded records retain
      // their original omission for serialization and exact encrypted removal.
      const bindings = new Map(
        storageRecords.map((record) => [
          record.data.relationshipIndex,
          new AuthorizationStorageBindingCredential({
            ...record.data,
            storageSystemID: record.getSystemID(delegate.systemID),
          }),
        ])
      );

      // The manifest proves record completeness, not relationship suitability.
      if (
        [...bindings.values()].some(
          ({ data }) => data.storageID === user.identityID
        )
      ) {
        continue;
      }

      const storageIdentities: AppAuthorizationIdentity[] = [];
      let storageValid = true;

      try {
        const evidence = await verifyAuthority(
          snapshotRequestValue(grant.record)
        );
        if (
          !evidence ||
          evidence.appID !== appID ||
          evidence.delegateID !== delegate.identityID
        )
          continue;

        const approved = grant.record.data;
        const matches = (
          revision: IdentityRevision,
          reference: typeof approved.delegateRevision
        ) =>
          revision.txid.toLowerCase() === reference.txid.toLowerCase() &&
          revision.vout === reference.vout;
        if (
          !matches(evidence.delegate, approved.delegateRevision) ||
          !matches(evidence.delegator, approved.delegatorRevision) ||
          evidence.delegate.status !== "active" ||
          evidence.delegator.status !== "active"
        )
          continue;

        // IDs and keys come from the verified defining outputs, never from
        // caller-provided display metadata or separately supplied key records.
        const appKeyIDs = [
          ...validateIdentityRevision(evidence.delegate, delegate),
        ];
        validateIdentityRevision(evidence.delegator, delegator);

        for (const binding of bindings.values()) {
          if (
            (await verifyStorageControl(snapshotRequestValue(binding), [
              ...appKeyIDs,
            ])) !== true
          ) {
            storageValid = false;
            break;
          }

          // Manifest verification guarantees contiguous indices, independent of RPC order.
          storageIdentities[binding.data.relationshipIndex] = {
            identityID: binding.data.storageID,
            systemID: binding.getSystemID(delegate.systemID),
          };
        }
      } catch (error) {
        if (error instanceof UnsupportedDelegatorProfileError) throw error;
        // Another independently approved grant may still satisfy every check.
        continue;
      }

      if (storageValid) {
        // Wallet/control callbacks may await user interaction or RPC work.
        // Failure here rejects the entire operation, not just this candidate.
        await verifyDelegatorProfile(delegator);
        return { ...grant, storageIdentities };
      }
    }
  } catch (error) {
    if (error instanceof UnsupportedDelegatorProfileError) throw error;
    // An incomplete/malformed view or unavailable user state cannot authorize.
  }

  return undefined;
}
