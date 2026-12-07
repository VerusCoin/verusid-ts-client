import BN from "bn.js";
import { GenericEnvelope } from "verus-typescript-primitives/dist/vdxf/classes/envelope/GenericEnvelope";
import { AppEncryptionRequestDetails, DataResponseOrdinalVDXFObject, AppAuthorizationOffer, AppAuthorizationOfferRole, AppAuthorizationRequestDetails, AppAuthorizationResponseDetails, AppAuthorizationResponseDetailsInterface, AuthenticationRequestDetails, AuthenticationRequestDetailsInterface, CompactIAddressObject, GenericRequest, GenericRequestInterface, GenericResponse, SpendableKeyDetails } from "verus-typescript-primitives";
import { AuthenticationRecipient } from "../requests/validation";
import type { AppAuthorizationIdentity } from "verus-typescript-primitives";
export declare const APP_AUTHORIZATION_SALT_BYTES = 32;
export declare const DEFAULT_APP_AUTHORIZATION_GIFT_EXPIRY_SECONDS: number;
export interface AppAuthorizationRequestOptions {
    /** Unix seconds; injectable for deterministic admission tests. */
    now?: number;
    /** Disable only when correlating an already admitted operation's final response. */
    checkExpiry?: boolean;
    maxRequestBytes?: number;
    maxGiftBytes?: number;
}
export interface CreateAppAuthorizationRequestParams extends Pick<GenericRequestInterface, "responseURIs" | "encryptResponseToAddress" | "preferredHandler"> {
    appID: string;
    /** Defaults to the delegate's signing system. */
    delegatorSystemID?: string;
    delegate: AppAuthorizationIdentity;
    requestID: string;
    recipientConstraints?: AuthenticationRequestDetailsInterface["recipientConstraints"];
    expiryTime?: BN;
    createdAt?: BN;
    salt?: Buffer;
    gift?: SpendableKeyDetails;
    offeredIdentities?: Array<{
        role: AppAuthorizationOfferRole;
        identity: string | CompactIAddressObject;
        systemID?: string | CompactIAddressObject;
    }>;
    /** Omit for the default app-scoped viewing channel, or pass false to request authorization alone. */
    appEncryption?: AppEncryptionRequestDetails | false;
    requiresSharedStorage?: boolean;
    isTestnet?: boolean;
}
export type AppAuthorizationResponseUser = AuthenticationRecipient;
export interface CreateAppAuthorizationResponseParams extends Pick<AppAuthorizationResponseDetailsInterface, "outcome" | "storageIDs"> {
    user: AppAuthorizationResponseUser;
    createdAt?: BN;
    /**
     * Encrypted channel bytes, correlated to the bundled app-encryption request.
     * Include only for a successful response to a request that bundled app encryption.
     */
    appEncryptionResponse?: DataResponseOrdinalVDXFObject;
}
/** Normalize addresses and let the codec apply the delegate-system default to storage offers. */
export declare function normalizeAppAuthorizationOffers(offers: CreateAppAuthorizationRequestParams["offeredIdentities"], delegateSystemID?: string): AppAuthorizationOffer[] | undefined;
/** Detect the wire ordinal as well as its class so malformed payloads cannot bypass admission. */
export declare function hasAppAuthorizationRequest(request: GenericRequest): boolean;
/** Validate signed envelope fields shared by bootstrap, delegated requests and completions. */
export declare function validateAppAuthorizationEnvelope(envelope: GenericEnvelope, requireSignature?: boolean, allowEncryptedDetails?: boolean): void;
/** Structural admission only; callers must also verify the actual signature and current authority. */
export declare function validateAppAuthorizationRequest(request: GenericRequest, options?: AppAuthorizationRequestOptions): {
    authentication: AuthenticationRequestDetails;
    authorization: AppAuthorizationRequestDetails;
    appEncryption?: AppEncryptionRequestDetails;
};
/** Construct a signing template; use the existing signGenericRequest method to sign it. */
export declare function createAppAuthorizationRequest(params: CreateAppAuthorizationRequestParams): GenericRequest;
/**
 * Stable across signature encoding changes and re-signing identical request data.
 * A wallet must durably reserve this ID before side effects; this helper is not a
 * replay cache and does not promise exactly-once execution across devices.
 */
export declare function getAppAuthorizationOperationID(request: GenericRequest): string;
/** Bind a signed reply to the outstanding request, its app scope and its selected signer. */
export declare function validateAuthorizationResponseCorrelation(response: GenericResponse, request: GenericRequest, user: AppAuthorizationResponseUser): void;
/**
 * Correlate against the retained request and selected/resolved user; verify the
 * envelope signature separately. An acknowledgment never authorizes later work.
 */
export declare function validateAppAuthorizationResponse(response: GenericResponse, request: GenericRequest, user: AppAuthorizationResponseUser, maxResponseBytes?: number): AppAuthorizationResponseDetails;
/**
 * Build a signing template for the resolved outcome and selected user.
 * A successful bundled channel request requires encrypted data from its requested derivation.
 */
export declare function createAppAuthorizationResponse(request: GenericRequest, params: CreateAppAuthorizationResponseParams): GenericResponse;
