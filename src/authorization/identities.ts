import {
  AuthorizationCredential,
  IdentityScript,
  assertUint32,
  normalizeFixedLengthHex,
} from "verus-typescript-primitives";
import {
  HASH160_BYTE_LENGTH,
  HASH256_BYTE_LENGTH,
} from "verus-typescript-primitives/dist/constants/vdxf";
import {
  IdentityRevision,
  IdentityRevisionReference,
  IdentitySource,
  loadIdentityRevision,
  loadIdentityRevisionAtOutpoint,
  validateIdentityRevision,
} from "../identity/identityAuthority";
import {
  parseScript,
  transaction,
  validAddress,
} from "../identity/fundingPrimitives";
import { RegistrationRpc } from "../identity/registrationRpc";
import { snapshotRequestValue } from "../utils/requestSnapshot";
import { createAuthorizationReadScope } from "./readScope";

export interface AppAuthorizationIdentitySource extends IdentitySource {
  rpc: RegistrationRpc;
  /** Trusted VRSC/VRSCTEST root, required for omitted systems on nonroot RPCs. */
  rootSystemID?: string;
  /** Required only when the defining output cannot supply its root context. */
  rootSystemName?: string;
}

export interface ResolvedAppAuthorizationIdentities {
  appID: string;
  delegateID: string;
  delegate: IdentityRevision;
  delegator: IdentityRevision;
}

type Definition = {
  hex: string;
  identityID: string;
  identity: IdentityRevision["identity"];
};

const RAW_TRANSACTION_VERBOSITY = 1;
const MAX_CACHED_DEFINITIONS = 128;

// Only txid-authenticated public definition bytes are reusable. Membership in
// the active chain and current signing authority are checked on every read.
const definitions = new Map<string, Definition>();

async function approvedIdentity(
  source: AppAuthorizationIdentitySource,
  reference: IdentityRevisionReference
): Promise<IdentityRevision> {
  const vout = assertUint32(reference.vout);
  const txid = normalizeFixedLengthHex(reference.txid, HASH256_BYTE_LENGTH);

  const cacheKey = JSON.stringify([
    source.systemID,
    txid,
    vout,
    source.rootSystemName,
  ]);
  let definition = definitions.get(cacheKey);

  // Confirmation metadata is mutable even when the transaction bytes are not.
  // Share this verbose read with the historical lookup and recheck it on final.
  const response = await source.rpc.getRawTransaction(
    txid,
    RAW_TRANSACTION_VERBOSITY
  );
  const confirmed = response.result;
  if (
    response.error ||
    !confirmed ||
    typeof confirmed === "string" ||
    typeof confirmed.hex !== "string"
  ) {
    throw new Error(
      response.error?.message ||
        "The approved identity transaction is unavailable."
    );
  }
  if (definition && confirmed.hex !== definition.hex) {
    throw new Error("The approved identity transaction bytes changed.");
  }

  if (!definition) {
    const tx = transaction(confirmed.hex);
    const output = tx.outs[vout];
    if (tx.getId() !== txid || !output) {
      throw new Error(
        "The approved identity outpoint does not match its transaction."
      );
    }

    const script = parseScript(IdentityScript, output.script);
    const identity = script.getIdentity();
    if (!identity.toBuffer().equals(script.paramsOptCC.vData[0])) {
      throw new Error("The approved identity definition is not canonical.");
    }

    let rootSystemName = source.rootSystemName;
    let identityID: string;
    try {
      identityID = identity.getIdentityAddress(rootSystemName);
    } catch (error) {
      // Ordinary identities contain their parent. A null-parent definition can
      // need the configured chain's root name; never assume a mainnet root.
      if (
        !identity.parent.hash.equals(Buffer.alloc(HASH160_BYTE_LENGTH)) ||
        rootSystemName !== undefined
      )
        throw error;
      const root = await loadIdentityRevision(source, {
        identityID: source.systemID,
        systemID: source.systemID,
      });
      rootSystemName = root.identity.name;
      identityID = identity.getIdentityAddress(rootSystemName);
    }
    validAddress(identityID, true);
    const destinations = script.paramsOptCC.destinations;
    if (
      destinations.length !== 1 ||
      destinations[0].toAddress() !== identityID
    ) {
      throw new Error(
        "The approved identity definition disagrees with its script destination."
      );
    }

    definition = {
      hex: confirmed.hex,
      identityID,
      identity: {
        ...identity.toJson(rootSystemName),
        identityaddress: identityID,
      } as IdentityRevision["identity"],
    };
    if (definitions.size >= MAX_CACHED_DEFINITIONS) {
      definitions.delete(definitions.keys().next().value!);
    }
    definitions.set(cacheKey, snapshotRequestValue(definition));
  }

  // Spent historical outputs remain valid approval baselines. Identity history,
  // not gettxout, proves the exact defining output still belongs to this chain.
  const binding = {
    identityID: definition.identityID,
    systemID: source.systemID,
  };
  const historical = await loadIdentityRevisionAtOutpoint(
    source,
    binding,
    reference
  );

  // Use the decoded transaction's authority, rather than trusting a separate
  // RPC JSON rendering to describe the keys committed by this outpoint.
  const revision = {
    ...historical,
    identity: snapshotRequestValue(definition.identity),
  };
  const definedKeys = validateIdentityRevision(revision, binding);
  const reportedKeys = validateIdentityRevision(historical, binding);
  if (
    definedKeys.size !== reportedKeys.size ||
    [...definedKeys].some((key) => !reportedKeys.has(key)) ||
    revision.identity.minimumsignatures !==
      historical.identity.minimumsignatures ||
    revision.identity.version !== historical.identity.version ||
    revision.identity.flags !== historical.identity.flags
  ) {
    throw new Error(
      "Identity history disagrees with the approved defining transaction."
    );
  }
  return revision;
}

/** Recover both grant identities from their exact, confirmed defining outputs. */
export async function resolveAppAuthorizationIdentities(
  source: AppAuthorizationIdentitySource,
  credential: AuthorizationCredential
): Promise<ResolvedAppAuthorizationIdentities> {
  const grant = snapshotRequestValue(credential);
  grant.toPayload();
  // A known root RPC may supply the default itself. The primitive rejects a
  // nonroot fallback; the identity's host chain never defines network context.
  if (
    grant.getSystemID(source.rootSystemID ?? source.systemID) !==
    source.systemID
  ) {
    throw new Error("The authorization belongs to a different signing system.");
  }
  validAddress(source.systemID, true);

  const reads = createAuthorizationReadScope(source.rpc);
  const ownsReads = reads.rpc !== source.rpc;
  try {
    const scoped = { ...source, rpc: reads.rpc };
    const [delegate, delegator, info] = await Promise.all([
      approvedIdentity(scoped, grant.data.delegateRevision),
      approvedIdentity(scoped, grant.data.delegatorRevision),
      reads.rpc.getInfo(),
    ]);
    if (
      info.error ||
      info.result?.chainid !== source.systemID ||
      !Number.isSafeInteger(info.result.blocks) ||
      info.result.blocks < Math.max(delegate.blockheight, delegator.blockheight)
    ) {
      throw new Error(
        "The approved revisions are not confirmed on the configured signing system."
      );
    }
    if (ownsReads) await reads.assertCurrent();
    return {
      appID: delegator.identity.identityaddress!,
      delegateID: delegate.identity.identityaddress!,
      delegate,
      delegator,
    };
  } finally {
    if (ownsReads) reads.close();
  }
}
