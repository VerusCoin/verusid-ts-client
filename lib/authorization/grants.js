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
exports.decodeAppAuthorizationRecords = decodeAppAuthorizationRecords;
exports.verifyAppAuthorizationStorageState = verifyAppAuthorizationStorageState;
exports.verifyDelegatedAppAuthorization = verifyDelegatedAppAuthorization;
const verus_typescript_primitives_1 = require("verus-typescript-primitives");
const vdxf_1 = require("verus-typescript-primitives/dist/constants/vdxf");
const requestSnapshot_1 = require("../utils/requestSnapshot");
const identityAuthority_1 = require("../identity/identityAuthority");
function validateSource(source) {
    for (const address of [source.systemID, source.identityID, source.outerKey]) {
        (0, verus_typescript_primitives_1.decodeDestination)(address, verus_typescript_primitives_1.I_ADDR_VERSION);
    }
    if (!Buffer.isBuffer(source.storedValue) || source.storedValue.length === 0) {
        throw new Error("Authorization credentials require their original stored CMM bytes.");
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
function decodeAppAuthorizationRecords(entries) {
    const decoded = [];
    for (const entry of entries) {
        validateSource(entry.source);
        let credential;
        if (Buffer.isBuffer(entry.credential)) {
            credential = new verus_typescript_primitives_1.Credential();
            if (credential.fromBuffer(entry.credential) !== entry.credential.length) {
                throw new Error("Trailing authorization credential bytes.");
            }
        }
        else {
            // Preserve the original flags for validation; reconstruction from JSON can
            // recalculate them and hide an inconsistent envelope.
            credential = (0, requestSnapshot_1.snapshotRequestValue)(entry.credential);
        }
        if (!credential.isValid() || !credential.flags.eq(credential.calcFlags())) {
            throw new Error("Invalid credential envelope in authorization content.");
        }
        let record;
        switch (credential.credentialKey) {
            case verus_typescript_primitives_1.AuthorizationCredential.CREDENTIAL_KEY:
                record = verus_typescript_primitives_1.AuthorizationCredential.fromCredential(credential);
                break;
            case verus_typescript_primitives_1.AuthorizationStorageBindingCredential.CREDENTIAL_KEY:
                record =
                    verus_typescript_primitives_1.AuthorizationStorageBindingCredential.fromCredential(credential);
                break;
            default:
                continue;
        }
        decoded.push({ record, source: (0, requestSnapshot_1.snapshotRequestValue)(entry.source) });
    }
    return decoded;
}
/**
 * Check the public half of a stored relationship against fresh RPC state.
 * User keys and R/C are current wallet policy, not pinned credential fields.
 * Their independent usability and control (including authority dependencies)
 * remain a separate required wallet check. For an omitted storage system, pass
 * the resolved grant system, or the trusted network root if no grant exists.
 */
function verifyAppAuthorizationStorageState(binding, appKeyIDs, current, defaultSystemID) {
    try {
        binding.toPayload();
        const data = binding.data;
        const primaryKeys = (0, identityAuthority_1.validateIdentityRevision)(current, {
            identityID: data.storageID,
            systemID: binding.getSystemID(defaultSystemID),
        });
        if (current.status !== "active" ||
            current.blockheight === 0 ||
            current.identity.minimumsignatures !== 1 ||
            !Array.isArray(appKeyIDs) ||
            !appKeyIDs.length) {
            return false;
        }
        const unique = new Set();
        for (const key of appKeyIDs) {
            const keyID = (0, verus_typescript_primitives_1.normalizeFixedLengthHex)(key, vdxf_1.HASH160_BYTE_LENGTH);
            if (unique.has(keyID) || !primaryKeys.has(keyID)) {
                return false;
            }
            unique.add(keyID);
        }
        return true;
    }
    catch (_a) {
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
function verifyDelegatedAppAuthorization(options) {
    return __awaiter(this, void 0, void 0, function* () {
        // Snapshot before any callback can await or mutate caller-owned records.
        const { records, user, delegate, appID, rootSystemID, delegatorSystemID } = (0, requestSnapshot_1.snapshotRequestValue)(options);
        const { verifyDelegatorProfile, verifyUserControl, verifyAuthority, verifyStorageControl, } = options;
        try {
            const grantRoot = rootSystemID !== null && rootSystemID !== void 0 ? rootSystemID : delegate.systemID;
            const delegator = {
                identityID: appID,
                systemID: delegatorSystemID !== null && delegatorSystemID !== void 0 ? delegatorSystemID : delegate.systemID,
            };
            for (const address of [
                user.systemID,
                user.identityID,
                delegate.systemID,
                delegate.identityID,
                appID,
                delegator.systemID,
            ]) {
                (0, verus_typescript_primitives_1.decodeDestination)(address, verus_typescript_primitives_1.I_ADDR_VERSION);
            }
            if (typeof verifyDelegatorProfile !== "function" ||
                typeof verifyUserControl !== "function" ||
                typeof verifyAuthority !== "function" ||
                typeof verifyStorageControl !== "function") {
                return undefined;
            }
            // Profile policy is checked once at the final boundary below, after wallet
            // callbacks. An earlier complete content read would immediately be repeated.
            if ((yield verifyUserControl((0, requestSnapshot_1.snapshotRequestValue)(user))) !== true)
                return undefined;
            // Never let a management record from another U or system complete a grant.
            const sourcedRecords = records.filter(({ source }) => source.identityID === user.identityID &&
                source.systemID === user.systemID);
            for (const { record, source } of sourcedRecords) {
                validateSource(source);
                record.toPayload();
            }
            // Explicit and omitted systems describe the same approval when they resolve
            // to the same chain. Compare canonical copies without changing stored data.
            const grantPayload = (record) => JSON.stringify(new verus_typescript_primitives_1.AuthorizationCredential(Object.assign(Object.assign({}, record.data), { delegateSystemID: record.getDelegateSystemID(grantRoot), delegatorSystemID: record.getDelegatorSystemID(grantRoot) })).toPayload());
            const grants = sourcedRecords.filter((entry) => entry.record instanceof verus_typescript_primitives_1.AuthorizationCredential &&
                entry.record.getDelegateSystemID(grantRoot) === delegate.systemID &&
                entry.record.getDelegatorSystemID(grantRoot) === delegator.systemID);
            for (const grant of grants) {
                const grantID = grant.record.data.grantID.toLowerCase();
                const payload = grantPayload(grant.record);
                const sameGrant = sourcedRecords.filter(({ record }) => record.data.grantID.toLowerCase() === grantID);
                // Multiple stored copies are allowed, but one ID cannot describe competing
                // approvals. Preserve all copies in the decoded index for later deletion.
                if (sameGrant.some(({ record }) => record instanceof verus_typescript_primitives_1.AuthorizationCredential &&
                    grantPayload(record) !== payload)) {
                    continue;
                }
                const storageRecords = sameGrant
                    .map(({ record }) => record)
                    .filter((record) => record instanceof verus_typescript_primitives_1.AuthorizationStorageBindingCredential);
                if (!(0, verus_typescript_primitives_1.verifyAppAuthorizationStorageManifest)(grant.record, storageRecords, grantRoot)) {
                    continue;
                }
                // Wallet callbacks receive an explicit chain, while decoded records retain
                // their original omission for serialization and exact encrypted removal.
                const bindings = new Map(storageRecords.map((record) => [
                    record.data.relationshipIndex,
                    new verus_typescript_primitives_1.AuthorizationStorageBindingCredential(Object.assign(Object.assign({}, record.data), { storageSystemID: record.getSystemID(delegate.systemID) })),
                ]));
                // The manifest proves record completeness, not relationship suitability.
                if ([...bindings.values()].some(({ data }) => data.storageID === user.identityID)) {
                    continue;
                }
                const storageIdentities = [];
                let storageValid = true;
                try {
                    const evidence = yield verifyAuthority((0, requestSnapshot_1.snapshotRequestValue)(grant.record));
                    if (!evidence ||
                        evidence.appID !== appID ||
                        evidence.delegateID !== delegate.identityID)
                        continue;
                    const approved = grant.record.data;
                    const matches = (revision, reference) => revision.txid.toLowerCase() === reference.txid.toLowerCase() &&
                        revision.vout === reference.vout;
                    if (!matches(evidence.delegate, approved.delegateRevision) ||
                        !matches(evidence.delegator, approved.delegatorRevision) ||
                        evidence.delegate.status !== "active" ||
                        evidence.delegator.status !== "active")
                        continue;
                    // IDs and keys come from the verified defining outputs, never from
                    // caller-provided display metadata or separately supplied key records.
                    const appKeyIDs = [
                        ...(0, identityAuthority_1.validateIdentityRevision)(evidence.delegate, delegate),
                    ];
                    (0, identityAuthority_1.validateIdentityRevision)(evidence.delegator, delegator);
                    for (const binding of bindings.values()) {
                        if ((yield verifyStorageControl((0, requestSnapshot_1.snapshotRequestValue)(binding), [
                            ...appKeyIDs,
                        ])) !== true) {
                            storageValid = false;
                            break;
                        }
                        // Manifest verification guarantees contiguous indices, independent of RPC order.
                        storageIdentities[binding.data.relationshipIndex] = {
                            identityID: binding.data.storageID,
                            systemID: binding.getSystemID(delegate.systemID),
                        };
                    }
                }
                catch (error) {
                    if (error instanceof verus_typescript_primitives_1.UnsupportedDelegatorProfileError)
                        throw error;
                    // Another independently approved grant may still satisfy every check.
                    continue;
                }
                if (storageValid) {
                    // Wallet/control callbacks may await user interaction or RPC work.
                    // Failure here rejects the entire operation, not just this candidate.
                    yield verifyDelegatorProfile(delegator);
                    return Object.assign(Object.assign({}, grant), { storageIdentities });
                }
            }
        }
        catch (error) {
            if (error instanceof verus_typescript_primitives_1.UnsupportedDelegatorProfileError)
                throw error;
            // An incomplete/malformed view or unavailable user state cannot authorize.
        }
        return undefined;
    });
}
