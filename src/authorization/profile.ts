import {
  AppAuthorizationIdentity,
  DELEGATOR_PROFILE_VDXF_KEY,
  assertDelegatorProfileSupportedV1,
} from "verus-typescript-primitives";
import {
  IdentityContentSource,
  loadCurrentIdentityContent,
} from "../identity/identityContent";
import { IdentityRevision } from "../identity/identityAuthority";

/**
 * Reject future profiles without interpreting their values or caching absence.
 * Call again on continuation and immediately before sensitive execution. The
 * unsupported error propagates so the wallet can explain this policy rejection.
 * Return the same confirmed revision for approval capture without another read.
 */
export async function assertAppDelegatorProfileSupportedV1(
  source: IdentityContentSource,
  binding: AppAuthorizationIdentity
): Promise<IdentityRevision> {
  const { revision } = await loadCurrentIdentityContent(
    source,
    binding,
    DELEGATOR_PROFILE_VDXF_KEY.vdxfid
  );

  if (revision.status !== "active") {
    throw new Error("The app identity is revoked. Its authorization cannot be used.");
  }

  // Filtered reads may include siblings; only this reserved outer key matters.
  assertDelegatorProfileSupportedV1(
    revision.identity.contentmultimap as Record<string, unknown>
  );

  return revision;
}
