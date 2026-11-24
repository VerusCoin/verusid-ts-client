import { AuthorizationCredential } from "verus-typescript-primitives";
import { IdentityRevision, IdentitySource } from "../identity/identityAuthority";
import { RegistrationRpc } from "../identity/registrationRpc";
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
/** Recover both grant identities from their exact, confirmed defining outputs. */
export declare function resolveAppAuthorizationIdentities(source: AppAuthorizationIdentitySource, credential: AuthorizationCredential): Promise<ResolvedAppAuthorizationIdentities>;
