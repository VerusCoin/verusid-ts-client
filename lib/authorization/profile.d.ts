import { AppAuthorizationIdentity } from "verus-typescript-primitives";
import { IdentityContentSource } from "../identity/identityContent";
import { IdentityRevision } from "../identity/identityAuthority";
/**
 * Reject future profiles without interpreting their values or caching absence.
 * Call again on continuation and immediately before sensitive execution. The
 * unsupported error propagates so the wallet can explain this policy rejection.
 * Return the same confirmed revision for approval capture without another read.
 */
export declare function assertAppDelegatorProfileSupportedV1(source: IdentityContentSource, binding: AppAuthorizationIdentity): Promise<IdentityRevision>;
