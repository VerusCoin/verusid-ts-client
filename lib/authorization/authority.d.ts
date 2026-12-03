import { GenericEnvelope } from "verus-typescript-primitives/dist/vdxf/classes/envelope/GenericEnvelope";
import { IdentityRevision } from "../identity/identityAuthority";
export interface AuthorizationSignerEvidence {
    signedHeight: number;
    /** Verified key-ID encodings; one recovered public key counts only once. */
    signedKeyIDs: string[];
    eligibleKeyIDs: string[];
    requiredSignatures: number;
    valid: boolean;
}
/**
 * Verify the original/current intersection on the very same signed digest used
 * by ordinary identity verification. Omit original only for bootstrap admission.
 * This proves signer policy, not user control, effective grant membership, or
 * storage eligibility; callers must still establish those independently.
 */
export declare function inspectAuthorizationSigners(envelope: GenericEnvelope, signedIdentity: IdentityRevision, currentIdentity: IdentityRevision, originalIdentity?: IdentityRevision): AuthorizationSignerEvidence;
/**
 * Preserve every signing possibility approved for the delegator. There is no
 * delegator signature in a handshake, so no actual signer subset can be known:
 * retaining all approved keys and not raising the approved threshold is the
 * conservative equivalent of checking any initially valid signature today.
 * Unrelated identity fields and the current outpoint do not pin the approval.
 */
export declare function verifyAppDelegatorState(original: IdentityRevision, current: IdentityRevision): boolean;
