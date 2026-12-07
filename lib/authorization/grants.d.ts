import { AppAuthorizationIdentity, AuthorizationCredential, AuthorizationStorageBindingCredential, Credential } from "verus-typescript-primitives";
import { ResolvedAppAuthorizationIdentities } from "./identities";
import { IdentityRevision } from "../identity/identityAuthority";
export type AppAuthorizationRecord = AuthorizationCredential | AuthorizationStorageBindingCredential;
/** Retain the exact encrypted CMM value; reserializing plaintext cannot identify a removal. */
export interface AppAuthorizationCredentialSource extends AppAuthorizationIdentity {
    outerKey: string;
    storedValue: Buffer;
}
export interface AppAuthorizationCredentialEntry {
    credential: Credential | Buffer;
    source: AppAuthorizationCredentialSource;
}
export interface SourcedAppAuthorizationRecord<T extends AppAuthorizationRecord = AppAuthorizationRecord> {
    record: T;
    source: AppAuthorizationCredentialSource;
}
export interface VerifiedAppAuthorizationGrant extends SourcedAppAuthorizationRecord<AuthorizationCredential> {
    /** Current storage bindings from this grant, in signed manifest order. */
    storageIdentities: AppAuthorizationIdentity[];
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
export declare function decodeAppAuthorizationRecords(entries: AppAuthorizationCredentialEntry[]): SourcedAppAuthorizationRecord[];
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
    verifyDelegatorProfile: (delegator: AppAuthorizationIdentity) => Promise<void>;
    /** Check current independent user control, dependencies, profile and content freshness. */
    verifyUserControl: (user: AppAuthorizationIdentity) => Promise<boolean>;
    /** Verify D's signature and A's current state against this grant's approved revisions. */
    verifyAuthority: (grant: AuthorizationCredential) => Promise<ResolvedAppAuthorizationIdentities | undefined>;
    /**
     * Check current S is confirmed, active and 1-of-N, retains applicable app
     * keys, and has a usable user key independent of every approved app key.
     * Check current R/C control and dependencies on binding.data.storageSystemID,
     * even if U is on another system.
     */
    verifyStorageControl: (binding: AuthorizationStorageBindingCredential, appKeyIDs: string[]) => Promise<boolean>;
}
/**
 * Check the public half of a stored relationship against fresh RPC state.
 * User keys and R/C are current wallet policy, not pinned credential fields.
 * Their independent usability and control (including authority dependencies)
 * remain a separate required wallet check. For an omitted storage system, pass
 * the resolved grant system, or the trusted network root if no grant exists.
 */
export declare function verifyAppAuthorizationStorageState(binding: AuthorizationStorageBindingCredential, appKeyIDs: string[], current: IdentityRevision, defaultSystemID?: string): boolean;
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
export declare function verifyDelegatedAppAuthorization(options: DelegatedAppAuthorizationOptions): Promise<VerifiedAppAuthorizationGrant | undefined>;
