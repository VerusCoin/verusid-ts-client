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

async function confirmedApprovedIdentity(
  source: AppAuthorizationIdentitySource,
  reference: IdentityRevisionReference
): Promise<IdentityRevision> {
  const [revision, info] = await Promise.all([
    approvedIdentity(source, reference),
    source.rpc.getInfo(),
  ]);
  if (
    info.error ||
    info.result?.chainid !== source.systemID ||
    !Number.isSafeInteger(info.result.blocks) ||
    info.result.blocks < revision.blockheight
  ) {
    throw new Error(
      "The approved revision is not confirmed on the configured system."
    );
  }
  return revision;
}

/** Recover each grant identity from its confirmed defining output on its own system. */
export async function resolveAppAuthorizationIdentities(
  source: AppAuthorizationIdentitySource,
  credential: AuthorizationCredential,
  delegatorSource: AppAuthorizationIdentitySource = source
): Promise<ResolvedAppAuthorizationIdentities> {
  const grant = snapshotRequestValue(credential);
  grant.toPayload();
  // A known root RPC may supply the default itself. The primitive rejects a
  // nonroot fallback; the identity's host chain never defines network context.
  const rootSystemID = source.rootSystemID ?? source.systemID;
  if (grant.getDelegateSystemID(rootSystemID) !== source.systemID) {
    throw new Error(
      "The authorization requires the delegate's signing system."
    );
  }
  if (grant.getDelegatorSystemID(rootSystemID) !== delegatorSource.systemID) {
    throw new Error("The authorization requires the delegator's system.");
  }

  const delegateReads = createAuthorizationReadScope(source.rpc);
  const delegatorReads =
    source.rpc === delegatorSource.rpc
      ? delegateReads
      : createAuthorizationReadScope(delegatorSource.rpc);
  const ownedScopes = [];
  if (delegateReads.rpc !== source.rpc) ownedScopes.push(delegateReads);
  if (
    delegatorReads !== delegateReads &&
    delegatorReads.rpc !== delegatorSource.rpc
  ) {
    ownedScopes.push(delegatorReads);
  }

  try {
    const [delegate, delegator] = await Promise.all([
      confirmedApprovedIdentity(
        { ...source, rpc: delegateReads.rpc },
        grant.data.delegateRevision
      ),
      confirmedApprovedIdentity(
        { ...delegatorSource, rpc: delegatorReads.rpc },
        grant.data.delegatorRevision
      ),
    ]);
    await Promise.all(ownedScopes.map((scope) => scope.assertCurrent()));
    return {
      appID: delegator.identity.identityaddress!,
      delegateID: delegate.identity.identityaddress!,
      delegate,
      delegator,
    };
  } finally {
    for (const scope of ownedScopes) scope.close();
  }
}
