import { RegistrationRpc } from "../identity/registrationRpc";
/** Options chosen by the owner that creates a read phase. */
export interface AuthorizationReadScopeOptions {
    /**
     * Display-only phase: assertCurrent closes the scope without the final
     * reread, so it makes no network requests. Reads are still shared and
     * batched. Results MUST NOT be used to sign, broadcast or release secrets;
     * such actions need a fresh default scope. Defaults to false.
     */
    displayOnly?: boolean;
}
/** A short-lived read phase; finalize it before using its authorization result. */
export interface AuthorizationReadScope<T extends RegistrationRpc = RegistrationRpc> {
    /** Pass this proxy to helpers that participate in the same read phase. */
    rpc: T;
    /**
     * Recheck registered RPC evidence once, then close this phase. A displayOnly
     * scope skips the recheck and only closes.
     */
    assertCurrent: () => Promise<void>;
    /** Discard a failed/cancelled phase without making more network requests. */
    close: () => void;
}
/** Internal: let a scoped content read join the owner's mandatory final check. */
export declare function deferAuthorizationContentCheck(rpc: object, identityID: string, revision: any): boolean;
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
export declare function createAuthorizationReadScope<T extends RegistrationRpc>(rpc: T, options?: AuthorizationReadScopeOptions): AuthorizationReadScope<T>;
