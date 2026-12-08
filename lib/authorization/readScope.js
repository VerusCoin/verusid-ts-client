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
exports.deferAuthorizationContentCheck = deferAuthorizationContentCheck;
exports.createAuthorizationReadScope = createAuthorizationReadScope;
const registrationRpc_1 = require("../identity/registrationRpc");
const requestSnapshot_1 = require("../utils/requestSnapshot");
// Register proxies, not original clients: nested helpers share their owner's
// phase, while each operation started with the original client gets a new one.
const scopes = new WeakMap();
// Effective content reads register their identity revision separately because
// their aggregated CMM differs from the ordinary getidentity response.
const contentObservers = new WeakMap();
/** Internal: let a scoped content read join the owner's mandatory final check. */
function deferAuthorizationContentCheck(rpc, identityID, revision) {
    const observe = contentObservers.get(rpc);
    if (!observe)
        return false;
    observe(identityID, revision);
    return true;
}
// These named methods share pending and completed responses within the phase.
const READ_METHODS = new Set([
    "getInfo",
    "getBlock",
    "getIdentity",
    "getIdentityContent",
    "getRawTransaction",
]);
// Track mutable responses for the final reread. Effective content uses the
// separate revision observer above; nonverbose transaction bytes are immutable.
const CURRENT_READ_METHODS = new Set([
    "getInfo",
    "getBlock",
    "getIdentity",
    "getRawTransaction",
]);
const IDENTITY_HISTORY_METHOD = "getidentityhistory";
const RAW_TRANSACTION_VERBOSITY = 0;
/** Compare identity revisions without comparing their different CMM projections. */
function sameIdentity(left, right) {
    var _a, _b;
    // Outpoints bind every identity field, while the explicit identity comparison
    // also rejects inconsistent RPC revisions returned under an unchanged outpoint.
    const identity = (value) => {
        if (!(value === null || value === void 0 ? void 0 : value.identity))
            return undefined;
        const fields = Object.assign({}, value.identity);
        delete fields.contentmultimap;
        return Object.keys(fields)
            .sort()
            .map((key) => [key, fields[key]]);
    };
    return (((_a = left === null || left === void 0 ? void 0 : left.txid) === null || _a === void 0 ? void 0 : _a.toLowerCase()) === ((_b = right === null || right === void 0 ? void 0 : right.txid) === null || _b === void 0 ? void 0 : _b.toLowerCase()) &&
        (left === null || left === void 0 ? void 0 : left.vout) === (right === null || right === void 0 ? void 0 : right.vout) &&
        (left === null || left === void 0 ? void 0 : left.blockheight) === (right === null || right === void 0 ? void 0 : right.blockheight) &&
        (left === null || left === void 0 ? void 0 : left.status) === (right === null || right === void 0 ? void 0 : right.status) &&
        JSON.stringify(identity(left)) === JSON.stringify(identity(right)));
}
/** Compare a fresh RPC response with the evidence retained during this phase. */
function evidenceUnchanged(observation, response) {
    if (response.error || response.result == null)
        return false;
    const previous = observation.response.result;
    const current = response.result;
    switch (observation.read[0]) {
        case "getIdentity":
            return sameIdentity(previous, current);
        case "getInfo":
            // Advancing the tip is normal. Every observed block is checked below, so
            // a reorganization cannot hide behind an equal or greater current height.
            return (typeof current.chainid === "string" &&
                (previous.chainid == null || current.chainid === previous.chainid) &&
                Number.isSafeInteger(current.blocks) &&
                current.blocks > 0 &&
                current.blocks >= previous.blocks &&
                Number.isSafeInteger(current.longestchain) &&
                current.longestchain >= 0 &&
                current.longestchain <= current.blocks);
        case "getRawTransaction":
            return (current.txid === previous.txid &&
                current.hex === previous.hex &&
                current.blockhash === previous.blockhash &&
                current.height === previous.height &&
                Number.isSafeInteger(current.confirmations) &&
                current.confirmations > 0);
        case "getBlock":
            if (typeof previous === "string")
                return current === previous;
            return (current.hash === previous.hash &&
                current.height === previous.height &&
                Number.isSafeInteger(current.confirmations) &&
                current.confirmations > 0);
        default:
            return false;
    }
}
/**
 * Share and batch RPC reads within one authorization phase.
 *
 * Nested helpers can receive the proxy unchanged. Its owner MUST await
 * assertCurrent before releasing a result, signing or broadcasting; that final
 * batch bypasses the scope and validates identity revisions and chain anchors.
 * Start a new scope after a dialog, key unlock or other execution boundary.
 *
 * Registered historical identity and history responses are rechecked too.
 * A lookup height alone does not make a result immutable across reorganizations.
 *
 * Options apply only when this call creates the scope. Passing an existing
 * scope's proxy returns that scope with its owner's options unchanged.
 */
function createAuthorizationReadScope(rpc, options = {}) {
    var _a, _b;
    const existing = scopes.get(rpc);
    if (existing)
        return existing;
    const displayOnly = options.displayOnly === true;
    const chain = rpc.chain;
    const endpoint = (_b = (_a = rpc.instance) === null || _a === void 0 ? void 0 : _a.defaults) === null || _b === void 0 ? void 0 : _b.baseURL;
    // Cached promises share work; observations retain the evidence to verify at
    // completion. History uses custom ApiRequests rather than RegistrationReads.
    const cache = new Map();
    const observations = new Map();
    const histories = new Map();
    let pending = [];
    let state = "open";
    // A read phase belongs to the chain and endpoint selected at creation.
    const assertSource = () => {
        var _a, _b;
        if (rpc.chain !== chain || ((_b = (_a = rpc.instance) === null || _a === void 0 ? void 0 : _a.defaults) === null || _b === void 0 ? void 0 : _b.baseURL) !== endpoint)
            throw new Error("The authorization RPC source changed during this operation.");
    };
    // Reads already in flight may finish while assertCurrent drains the cache,
    // but must not return results after cancellation or completed finalization.
    const assertNotClosed = () => {
        assertSource();
        if (state === "closed")
            throw new Error("The authorization read scope was closed.");
    };
    // Once finalization starts, no new reads may extend the evidence being checked.
    const assertOpen = () => {
        assertSource();
        if (state !== "open")
            throw new Error("The authorization read scope is closed. Start a fresh operation.");
    };
    const close = () => {
        state = "closed";
        cache.clear();
        observations.clear();
        histories.clear();
        // Reject reads that have not reached the transport. In-flight reads reject
        // when they return through assertNotClosed instead.
        const queued = pending;
        pending = [];
        for (const read of queued)
            read.reject(new Error("The authorization read scope was closed."));
    };
    // Dispatch reads queued before the next microtask together. Detach this batch so
    // reads arriving during the network await can form their own batch.
    const flush = () => __awaiter(this, void 0, void 0, function* () {
        const batch = pending;
        pending = [];
        if (!batch.length)
            return;
        try {
            assertNotClosed();
            const responses = yield (0, registrationRpc_1.registrationReadMany)(rpc, batch.map((item) => item.read), true);
            assertNotClosed();
            batch.forEach((item, index) => {
                var _a;
                const response = (0, requestSnapshot_1.snapshotRequestValue)(responses[index]);
                if (response.error || response.result == null)
                    cache.delete(item.key);
                else if (CURRENT_READ_METHODS.has(item.read[0]) &&
                    // Rejected unconfirmed transactions are not authorization evidence.
                    // They must not prevent another grant or an unavailable grant's removal.
                    (item.read[0] !== "getRawTransaction" ||
                        (((_a = item.read[2]) !== null && _a !== void 0 ? _a : RAW_TRANSACTION_VERBOSITY) !==
                            RAW_TRANSACTION_VERBOSITY &&
                            Number.isSafeInteger(response.result.confirmations) &&
                            response.result.confirmations > 0))) {
                    const previous = observations.get(item.key);
                    if (previous && !evidenceUnchanged(previous, response))
                        throw new Error("Authorization state changed during this operation. Review it again.");
                    observations.set(item.key, { read: item.read, response });
                }
                item.resolve(response);
            });
        }
        catch (error) {
            // Failed reads must be retryable rather than retained as cached failures.
            for (const item of batch) {
                cache.delete(item.key);
                item.reject(error);
            }
        }
    });
    const read = (query) => {
        assertOpen();
        const read = (0, requestSnapshot_1.snapshotRequestValue)(query);
        // Optional trailing undefined parameters have the same RPC representation.
        while (read.length > 1 && read[read.length - 1] === undefined)
            read.pop();
        const key = JSON.stringify(read);
        let response = cache.get(key);
        if (!response) {
            response = new Promise((resolve, reject) => {
                pending.push({ read, key, resolve, reject });
            });
            // Publish the promise before scheduling transport work so simultaneous
            // callers share both pending reads and successful responses.
            cache.set(key, response);
            if (pending.length === 1)
                void Promise.resolve().then(flush);
        }
        // One consumer must not change the evidence later consumed by another.
        return response.then((value) => {
            assertNotClosed();
            return (0, requestSnapshot_1.snapshotRequestValue)(value);
        });
    };
    const scoped = new Proxy(rpc, {
        get(target, property) {
            // Named read methods enter the shared queue; other methods retain the
            // original client as `this` so transport state stays on that client.
            if (typeof property === "string" && READ_METHODS.has(property)) {
                return (...args) => {
                    return read([property, ...args]);
                };
            }
            // Reuse tracked named reads in explicit batches. Preserve each response's
            // original position when combining them with requests sent through as-is.
            if (property === "requestMany" && target.requestMany) {
                return (requests) => {
                    assertOpen();
                    const unshared = [];
                    const positions = [];
                    const responses = requests.map((request, index) => {
                        const method = [...READ_METHODS].find((name) => name.toLowerCase() === request.cmd);
                        if (method)
                            return scoped[method](...request.getParams());
                        positions.push(index);
                        unshared.push(request);
                        return undefined;
                    });
                    if (unshared.length) {
                        const remaining = target.requestMany(unshared);
                        positions.forEach((index, position) => {
                            responses[index] = remaining.then((values) => values[position]);
                        });
                    }
                    return Promise.all(responses);
                };
            }
            // Exact original-revision lookup sends history through request(). Retain
            // both its parameters and result for a fresh comparison during finalization.
            if (property === "request") {
                return (request) => {
                    assertOpen();
                    if (request.cmd !== IDENTITY_HISTORY_METHOD)
                        return target.request(request);
                    const key = JSON.stringify([request.cmd, request.getParams()]);
                    let response = cache.get(key);
                    if (!response) {
                        const retained = (0, requestSnapshot_1.snapshotRequestValue)(request);
                        response = target.request(retained).then((value) => {
                            assertNotClosed();
                            const captured = (0, requestSnapshot_1.snapshotRequestValue)(value);
                            if (captured.error || captured.result == null)
                                cache.delete(key);
                            else
                                histories.set(key, { request: retained, response: captured });
                            return captured;
                        }, (error) => {
                            cache.delete(key);
                            throw error;
                        });
                        cache.set(key, response);
                    }
                    return response.then(requestSnapshot_1.snapshotRequestValue);
                };
            }
            const value = Reflect.get(target, property, target);
            return typeof value === "function" ? value.bind(target) : value;
        },
    });
    const scope = {
        rpc: scoped,
        close,
        assertCurrent() {
            return __awaiter(this, void 0, void 0, function* () {
                try {
                    assertOpen();
                    // Display-only results are never acted on, so skip the final reread.
                    if (displayOnly)
                        return;
                    // Freeze the read set, then wait for pending responses to register their
                    // observations before assembling the final verification batch.
                    state = "validating";
                    yield Promise.all([...cache.values()]);
                    assertSource();
                    const observed = [...observations.values()];
                    if (!observed.some((item) => item.read[0] === "getInfo")) {
                        // Some signing phases only need identities. Their final boundary must
                        // still reject an unsynchronized node even without an earlier tip read.
                        observed.push({
                            read: ["getInfo"],
                            response: { id: null, result: { blocks: 0 }, error: null },
                        });
                    }
                    // Use the original client here: comparing against cached responses would
                    // prove nothing about changes made since the initial reads.
                    const recordedHistory = [...histories.values()];
                    const [current, currentHistory] = yield Promise.all([
                        (0, registrationRpc_1.registrationReadMany)(rpc, observed.map((item) => item.read), true),
                        Promise.all(recordedHistory.map((item) => rpc.request(item.request))),
                    ]);
                    assertSource();
                    if (state !== "validating" ||
                        observed.some((item, index) => !evidenceUnchanged(item, current[index])) ||
                        recordedHistory.some((item, index) => currentHistory[index].error ||
                            JSON.stringify(currentHistory[index].result) !==
                                JSON.stringify(item.response.result))) {
                        throw new Error("Authorization state changed during this operation. Review it again.");
                    }
                }
                finally {
                    // A phase is single-use, including when validation or transport fails.
                    close();
                }
            });
        },
    };
    scopes.set(scoped, scope);
    // loadCurrentIdentityContent has validated the content response and read its
    // block anchor. Register its revision for the final ordinary identity lookup.
    contentObservers.set(scoped, (identityID, revision) => {
        assertOpen();
        const query = ["getIdentity", identityID];
        const key = JSON.stringify(query);
        const response = {
            id: null,
            result: (0, requestSnapshot_1.snapshotRequestValue)(revision),
            error: null,
        };
        const previous = observations.get(key);
        if (previous && !evidenceUnchanged(previous, response))
            throw new Error("Authorization state changed while reading identity content.");
        // Effective CMM and ordinary getidentity have the same revision/outpoint,
        // but different CMM projections. Keep the content response as evidence only;
        // do not substitute it for an ordinary identity response consumed elsewhere.
        observations.set(key, { read: query, response });
    });
    return scope;
}
