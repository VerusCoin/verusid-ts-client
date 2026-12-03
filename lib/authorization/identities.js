"use strict";
var __awaiter = (this && this.__awaiter) || function (thisArg, _arguments, P, generator) {
    function adopt(value) { return value instanceof P ? value : new P(function (resolve) { resolve(value); }); }
    return new (P || (P = Promise))(function (resolve, reject) {
        function fulfilled(value) { try { step(generator.next(value)); } catch (e) { reject(e); } }
        function rejected(value) { try { step(generator["throw"](value)); } catch (e) { reject(e); } }
        function step(result) { result.done ? resolve(result.value) : adopt(result.value).then(fulfilled, rejected); }
        step((generator = generator.apply(thisArg, _arguments || [])).next());
    });
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.resolveAppAuthorizationIdentities = resolveAppAuthorizationIdentities;
const verus_typescript_primitives_1 = require("verus-typescript-primitives");
const vdxf_1 = require("verus-typescript-primitives/dist/constants/vdxf");
const identityAuthority_1 = require("../identity/identityAuthority");
const fundingPrimitives_1 = require("../identity/fundingPrimitives");
const requestSnapshot_1 = require("../utils/requestSnapshot");
const readScope_1 = require("./readScope");
const RAW_TRANSACTION_VERBOSITY = 1;
const MAX_CACHED_DEFINITIONS = 128;
// Only txid-authenticated public definition bytes are reusable. Membership in
// the active chain and current signing authority are checked on every read.
const definitions = new Map();
function approvedIdentity(source, reference) {
    return __awaiter(this, void 0, void 0, function* () {
        var _a;
        const vout = (0, verus_typescript_primitives_1.assertUint32)(reference.vout);
        const txid = (0, verus_typescript_primitives_1.normalizeFixedLengthHex)(reference.txid, vdxf_1.HASH256_BYTE_LENGTH);
        const cacheKey = JSON.stringify([
            source.systemID,
            txid,
            vout,
            source.rootSystemName,
        ]);
        let definition = definitions.get(cacheKey);
        // Confirmation metadata is mutable even when the transaction bytes are not.
        // Share this verbose read with the historical lookup and recheck it on final.
        const response = yield source.rpc.getRawTransaction(txid, RAW_TRANSACTION_VERBOSITY);
        const confirmed = response.result;
        if (response.error ||
            !confirmed ||
            typeof confirmed === "string" ||
            typeof confirmed.hex !== "string") {
            throw new Error(((_a = response.error) === null || _a === void 0 ? void 0 : _a.message) ||
                "The approved identity transaction is unavailable.");
        }
        if (definition && confirmed.hex !== definition.hex) {
            throw new Error("The approved identity transaction bytes changed.");
        }
        if (!definition) {
            const tx = (0, fundingPrimitives_1.transaction)(confirmed.hex);
            const output = tx.outs[vout];
            if (tx.getId() !== txid || !output) {
                throw new Error("The approved identity outpoint does not match its transaction.");
            }
            const script = (0, fundingPrimitives_1.parseScript)(verus_typescript_primitives_1.IdentityScript, output.script);
            const identity = script.getIdentity();
            if (!identity.toBuffer().equals(script.paramsOptCC.vData[0])) {
                throw new Error("The approved identity definition is not canonical.");
            }
            let rootSystemName = source.rootSystemName;
            let identityID;
            try {
                identityID = identity.getIdentityAddress(rootSystemName);
            }
            catch (error) {
                // Ordinary identities contain their parent. A null-parent definition can
                // need the configured chain's root name; never assume a mainnet root.
                if (!identity.parent.hash.equals(Buffer.alloc(vdxf_1.HASH160_BYTE_LENGTH)) ||
                    rootSystemName !== undefined)
                    throw error;
                const root = yield (0, identityAuthority_1.loadIdentityRevision)(source, {
                    identityID: source.systemID,
                    systemID: source.systemID,
                });
                rootSystemName = root.identity.name;
                identityID = identity.getIdentityAddress(rootSystemName);
            }
            (0, fundingPrimitives_1.validAddress)(identityID, true);
            const destinations = script.paramsOptCC.destinations;
            if (destinations.length !== 1 ||
                destinations[0].toAddress() !== identityID) {
                throw new Error("The approved identity definition disagrees with its script destination.");
            }
            definition = {
                hex: confirmed.hex,
                identityID,
                identity: Object.assign(Object.assign({}, identity.toJson(rootSystemName)), { identityaddress: identityID }),
            };
            if (definitions.size >= MAX_CACHED_DEFINITIONS) {
                definitions.delete(definitions.keys().next().value);
            }
            definitions.set(cacheKey, (0, requestSnapshot_1.snapshotRequestValue)(definition));
        }
        // Spent historical outputs remain valid approval baselines. Identity history,
        // not gettxout, proves the exact defining output still belongs to this chain.
        const binding = {
            identityID: definition.identityID,
            systemID: source.systemID,
        };
        const historical = yield (0, identityAuthority_1.loadIdentityRevisionAtOutpoint)(source, binding, reference);
        // Use the decoded transaction's authority, rather than trusting a separate
        // RPC JSON rendering to describe the keys committed by this outpoint.
        const revision = Object.assign(Object.assign({}, historical), { identity: (0, requestSnapshot_1.snapshotRequestValue)(definition.identity) });
        const definedKeys = (0, identityAuthority_1.validateIdentityRevision)(revision, binding);
        const reportedKeys = (0, identityAuthority_1.validateIdentityRevision)(historical, binding);
        if (definedKeys.size !== reportedKeys.size ||
            [...definedKeys].some((key) => !reportedKeys.has(key)) ||
            revision.identity.minimumsignatures !==
                historical.identity.minimumsignatures ||
            revision.identity.version !== historical.identity.version ||
            revision.identity.flags !== historical.identity.flags) {
            throw new Error("Identity history disagrees with the approved defining transaction.");
        }
        return revision;
    });
}
function confirmedApprovedIdentity(source, reference) {
    return __awaiter(this, void 0, void 0, function* () {
        var _a;
        const [revision, info] = yield Promise.all([
            approvedIdentity(source, reference),
            source.rpc.getInfo(),
        ]);
        if (info.error ||
            ((_a = info.result) === null || _a === void 0 ? void 0 : _a.chainid) !== source.systemID ||
            !Number.isSafeInteger(info.result.blocks) ||
            info.result.blocks < revision.blockheight) {
            throw new Error("The approved revision is not confirmed on the configured system.");
        }
        return revision;
    });
}
/** Recover each grant identity from its confirmed defining output on its own system. */
function resolveAppAuthorizationIdentities(source_1, credential_1) {
    return __awaiter(this, arguments, void 0, function* (source, credential, delegatorSource = source) {
        var _a;
        const grant = (0, requestSnapshot_1.snapshotRequestValue)(credential);
        grant.toPayload();
        // A known root RPC may supply the default itself. The primitive rejects a
        // nonroot fallback; the identity's host chain never defines network context.
        const rootSystemID = (_a = source.rootSystemID) !== null && _a !== void 0 ? _a : source.systemID;
        if (grant.getDelegateSystemID(rootSystemID) !== source.systemID) {
            throw new Error("The authorization requires the delegate's signing system.");
        }
        if (grant.getDelegatorSystemID(rootSystemID) !== delegatorSource.systemID) {
            throw new Error("The authorization requires the delegator's system.");
        }
        const delegateReads = (0, readScope_1.createAuthorizationReadScope)(source.rpc);
        const delegatorReads = source.rpc === delegatorSource.rpc
            ? delegateReads
            : (0, readScope_1.createAuthorizationReadScope)(delegatorSource.rpc);
        const ownedScopes = [];
        if (delegateReads.rpc !== source.rpc)
            ownedScopes.push(delegateReads);
        if (delegatorReads !== delegateReads &&
            delegatorReads.rpc !== delegatorSource.rpc) {
            ownedScopes.push(delegatorReads);
        }
        try {
            const [delegate, delegator] = yield Promise.all([
                confirmedApprovedIdentity(Object.assign(Object.assign({}, source), { rpc: delegateReads.rpc }), grant.data.delegateRevision),
                confirmedApprovedIdentity(Object.assign(Object.assign({}, delegatorSource), { rpc: delegatorReads.rpc }), grant.data.delegatorRevision),
            ]);
            yield Promise.all(ownedScopes.map((scope) => scope.assertCurrent()));
            return {
                appID: delegator.identity.identityaddress,
                delegateID: delegate.identity.identityaddress,
                delegate,
                delegator,
            };
        }
        finally {
            for (const scope of ownedScopes)
                scope.close();
        }
    });
}
