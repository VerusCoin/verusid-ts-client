import { AxiosRequestConfig } from "axios";
import { GetIdentityResponse, LoginConsentRequest, LoginConsentChallenge, LoginConsentProvisioningRequest, LoginConsentProvisioningChallenge, LoginConsentResponse, LoginConsentDecision, LoginConsentProvisioningDecision, LoginConsentProvisioningResponse, SignedSessionObject, SignedSessionObjectData, VerusPayInvoice, VerusPayInvoiceDetails, Identity, GetAddressUtxosResponse, FundRawTransactionResponse, IdentityUpdateRequestDetails, GenericRequest, GenericRequestInterface, GenericResponse, GenericResponseInterface, DataDescriptor, AppAuthorizationIdentity, TransferDestination } from "verus-typescript-primitives";
import { VerusdRpcInterface } from "verusd-rpc-ts-client";
import { RegistrationRpc } from "./identity/registrationRpc";
import BigNumber from "bignumber.js";
import { APIAuthData, RPCRequestOverride } from "verusd-rpc-ts-client/lib/VerusdRpcInterface";
import { CreateIdentityRegistrationTransactionRequest, CreateNameReservationTransactionRequest, PreparedIdentityRegistrationTransaction, SignIdentityRegistrationTransactionArgs, MergeIdentityRegistrationTransactionsArgs, ResolveIdentityRegistrationRequest } from "./identity/registration";
import { InspectIdentityRegistrationSignaturesArgs } from "./identity/registrationSigning";
import { IdentityLockContext } from "./identity/identityLocks";
import { AnyIdentityUpdateFundingApproval, IdentityUpdateFundingApproval, IdentityUpdatesFundingApproval } from "./identity/updateFundingVerification";
import { IdentityUpdateDataDecryptor } from "./identity/updateDataVerification";
import { LocalIdentityUploadCrypto } from "./identity/localUpdateData";
import { AppAuthorizationResponseUser } from "./authorization/handshake";
import { DelegatedAppAuthorizationOptions } from "./authorization/grants";
/** Select a trusted client for delegator or recipient evidence on another system. */
export type AuthorizationSystemResolver = (systemID: string) => VerusIdInterface | Promise<VerusIdInterface>;
export interface VerifyGenericRequestOptions {
    /**
     * Disable only when answering an app authorization request that was already
     * admitted and whose grant has since confirmed: the deadline is waived, while
     * the signature, signers and app policy are still verified. Default true.
     */
    checkExpiry?: boolean;
}
export interface VerifyDelegatedGenericRequestOptions extends Omit<DelegatedAppAuthorizationOptions, "delegate" | "appID" | "delegatorSystemID" | "verifyAuthority" | "verifyDelegatorProfile"> {
    resolveSystem?: AuthorizationSystemResolver;
    /** Required for request types without a signed authentication expiry. */
    verifyFreshness?: (request: GenericRequest) => Promise<boolean>;
    /** Trusted signing-block time, if already fetched from this RPC endpoint. */
    sigBlockTime?: number;
}
export type CurrencyTransferOutput = {
    currencies: {
        [currency: string]: string | number;
    };
    convertto?: string;
    exportto?: string;
    feecurrency?: string;
    via?: string;
    feesatoshis?: string;
    address: TransferDestination;
    refundto?: TransferDestination;
    preconvert?: boolean;
    burn?: boolean;
    burnweight?: boolean;
    mintnew?: boolean;
    importtosource?: boolean;
    destsystem?: string;
    /** Resolved X-address from a VerusPay invoice tag. */
    vdxftag?: string;
};
export type IdentityUpdateCurrencyTransferOptions = {
    chainIAddr?: string;
    maxFee?: number;
    /** Required for data uploads; authenticates and decrypts the returned descriptors. */
    decryptData?: IdentityUpdateDataDecryptor;
    /** Wallet encryption, randomness, and authenticated decryption for local uploads. */
    localUploadCrypto?: LocalIdentityUploadCrypto;
    fundRawTransactionResult?: FundRawTransactionResponse["result"];
    currentHeight?: number;
    updateIdentityTransactionHex?: string;
    parseVdxfObjects?: boolean;
    isTestnet?: boolean;
    expectedIdentityPrimaryAddress?: string;
    /** Exact ordered signing policy. Supply both fields instead of expectedIdentityPrimaryAddress. */
    expectedIdentityPrimaryAddresses?: string[];
    expectedIdentityMinimumSignatures?: number;
    /** Static fixtures only; enabling this requires NODE_ENV=test. */
    allowUnverifiedPrevouts?: boolean;
};
export type AddressUtxo = Extract<GetAddressUtxosResponse["result"], unknown[]>[number] & {
    rawTransaction?: string;
};
export type AddressUtxos = AddressUtxo[];
export type IdentityUpdateTransactionResult = {
    hex: string;
    utxos: AddressUtxos;
    identity: Identity;
    deltas: Map<string, BigNumber>;
    fundingApproval?: IdentityUpdateFundingApproval;
};
export type IdentityUpdateBatchEntry = {
    /** Build final state from the identity decoded from rawIdentityTransaction. */
    identity: Identity | IdentityUpdateRequestDetails;
    rawIdentityTransaction: string;
    identityTransactionHeight: number;
};
export type IdentityUpdatesTransactionOptions = Pick<IdentityUpdateCurrencyTransferOptions, "chainIAddr" | "maxFee" | "fundRawTransactionResult" | "currentHeight" | "parseVdxfObjects" | "isTestnet"> & {
    currencyTransferOutputs?: CurrencyTransferOutput[];
    /**
     * Spend every ordinary native input, paying native transfers and returning
     * the remainder as change.
     */
    useAllFundingInputs?: boolean;
    /**
     * Exact atomic fee for local all-input funding. If omitted, the existing
     * size-aware default allowance is deliberately selected as the fee. This is
     * local fee policy, not an RPC quote; maxFee remains only an upper bound.
     */
    nativeFee?: string;
};
export type IdentityUpdatesTransactionResult = {
    hex: string;
    utxos: AddressUtxos;
    /** Actual output indexes in the funded transaction, including any change. */
    identities: Array<{
        identity: Identity;
        vout: number;
    }>;
    deltas: Map<string, BigNumber>;
    fundingApproval: IdentityUpdatesFundingApproval;
};
declare class VerusIdInterface {
    interface: RegistrationRpc;
    constructor(chain: string, baseURL: string, config?: AxiosRequestConfig, rpcRequestOverride?: RPCRequestOverride, APIAuth?: APIAuthData);
    getCurrentHeight(): Promise<number>;
    /** Resolve and quote a modern commit/reveal registration without broadcasting. */
    resolveIdentityRegistration(request: ResolveIdentityRegistrationRequest): Promise<import("./identity/registration").ResolvedIdentityRegistration>;
    /** Builds the commitment transaction and returns private reservation recovery data. */
    createNameReservationTransaction(request: CreateNameReservationTransactionRequest): Promise<import("./identity/registration").NameReservationTransactionResult>;
    /** Spends an explicitly identified, confirmed commitment to create an identity. */
    createIdentityRegistrationTransaction(request: CreateIdentityRegistrationTransactionRequest): Promise<PreparedIdentityRegistrationTransaction>;
    signIdentityRegistrationTransaction(request: SignIdentityRegistrationTransactionArgs): import("./identity/registrationSigning").IdentityRegistrationSigningResult;
    mergeIdentityRegistrationTransactions(request: MergeIdentityRegistrationTransactionsArgs): import("./identity/registrationSigning").IdentityRegistrationSigningResult;
    inspectIdentityRegistrationSignatures(request: InspectIdentityRegistrationSignaturesArgs): import("./identity/registrationSigning").IdentityRegistrationSigningResult;
    /** Verify the approved economic intent and every supplied signature; inspect signingStatus before broadcast. */
    validateIdentityRegistrationTransaction(prepared: PreparedIdentityRegistrationTransaction, candidateHex?: string, expectedChangeAddress?: string): {
        hex: string;
        txHex: string;
        txid: string;
        signingStatus: "unsigned" | "partial" | "complete";
        inputs: import("./identity/registrationSigning").RegistrationInputSignatureStatus[];
        valid: true;
    };
    /** Independently account for raw input/output currencies against retained approval. No RPC or signature cache. */
    verifyIdentityRegistrationFunding(prepared: PreparedIdentityRegistrationTransaction, candidateHex?: string, expectedChangeAddress?: string): true;
    /** Validate funding, approved intent, and complete signatures on every send, including retries. */
    sendIdentityRegistrationTransaction(prepared: PreparedIdentityRegistrationTransaction, signedHex: string, expectedChangeAddress?: string): ReturnType<VerusdRpcInterface["sendRawTransaction"]>;
    getChainId(): Promise<string>;
    signMessage(iAddrOrIdentity: string, message: string, primaryAddrWif: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number, chainIAddr?: string): Promise<string>;
    signHash(iAddrOrIdentity: string, hash: Buffer, primaryAddrWif: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number, chainIAddr?: string): Promise<string>;
    private signHashOrMessage;
    verifyMessage(iAddrOrIdentity: string, base64Sig: string, message: string, getIdentityResult?: GetIdentityResponse["result"], chainIAddr?: string): Promise<boolean>;
    verifyHash(iAddrOrIdentity: string, base64Sig: string, hash: Buffer, getIdentityResult?: GetIdentityResponse["result"], chainIAddr?: string): Promise<boolean>;
    /** Resolve names once and parse the same compact signature for every verifier. */
    private readIdentitySignature;
    private verifyHashOrMessage;
    getSignatureInfo(iAddrOrIdentity: string, base64Sig: string, chainIAddr?: string): Promise<{
        version: number;
        hashtype: number;
        height: number;
    }>;
    /**
     * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
     */
    signLoginConsentRequest(request: LoginConsentRequest, primaryAddrWif: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number): Promise<LoginConsentRequest>;
    /**
     * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
     */
    createLoginConsentRequest(signingId: string, challenge: LoginConsentChallenge, primaryAddrWif?: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number, chainIAddr?: string): Promise<LoginConsentRequest>;
    /**
     * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
     */
    verifyLoginConsentRequest(request: LoginConsentRequest, getIdentityResult?: GetIdentityResponse["result"], chainIAddr?: string, sigBlockTime?: number): Promise<boolean>;
    /**
     * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
     */
    private signLoginResponse;
    /**
     * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
     */
    private createLoginResponse;
    /**
     * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
     */
    private verifyResponse;
    /**
     * @deprecated SignedSessionObject construction is disabled in primitives.
     * No compatible replacement HTTP session API is available.
     */
    verifySignedSessionObject(object: SignedSessionObject, getIdentityResult?: GetIdentityResponse["result"], chainIAddr?: string): Promise<boolean>;
    /**
     * @deprecated SignedSessionObject construction is disabled in primitives.
     * No compatible replacement HTTP session API is available.
     */
    signSessionObject(object: SignedSessionObject, primaryAddrWif: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number): Promise<SignedSessionObject>;
    /**
     * @deprecated Disabled because SignedSessionObject construction is unsupported in primitives.
     * Always rejects; no compatible replacement HTTP session API is available.
     */
    createSignedSessionObject(signingId: string, data: SignedSessionObjectData, primaryAddrWif?: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number, chainIAddr?: string): Promise<SignedSessionObject>;
    /**
     * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
     */
    signLoginConsentResponse(response: LoginConsentResponse, primaryAddrWif: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number): Promise<LoginConsentResponse>;
    /**
     * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
     */
    createLoginConsentResponse(signingId: string, decision: LoginConsentDecision, primaryAddrWif?: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number, chainIAddr?: string): Promise<LoginConsentResponse>;
    /**
     * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
     */
    verifyLoginConsentResponse(response: LoginConsentResponse, getIdentityResult?: GetIdentityResponse["result"], chainIAddr?: string): Promise<boolean>;
    /**
     * @deprecated Legacy VerusPay implementation, use GenericRequest class with invoice objects in details array
     */
    createVerusPayInvoice(details: VerusPayInvoiceDetails, signingIdIAddr?: string, primaryAddrWif?: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number, chainIAddr?: string): Promise<VerusPayInvoice>;
    /**
     * @deprecated Legacy VerusPay implementation, use GenericRequest class with invoice objects in details array
     */
    signVerusPayInvoice(invoice: VerusPayInvoice, signingIdIAddr: string, systemIdIAddr: string, primaryAddrWif: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number): Promise<VerusPayInvoice>;
    /**
     * @deprecated Legacy VerusPay implementation, use GenericRequest class with invoice objects in details array
     */
    verifySignedVerusPayInvoice(invoice: VerusPayInvoice, getIdentityResult?: GetIdentityResponse["result"], chainIAddr?: string): Promise<boolean>;
    signVerusIdProvisioningResponse(response: LoginConsentProvisioningResponse, primaryAddrWif: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number): Promise<LoginConsentProvisioningResponse>;
    createVerusIdProvisioningResponse(signingId: string, decision: LoginConsentProvisioningDecision, primaryAddrWif?: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number, chainIAddr?: string): Promise<LoginConsentProvisioningResponse>;
    verifyVerusIdProvisioningResponse(response: LoginConsentProvisioningResponse, getIdentityResult?: GetIdentityResponse["result"], chainIAddr?: string): Promise<boolean>;
    static signHashWithAddress(hash: Buffer, wif: string): string;
    static signVerusIdProvisioningRequest(request: LoginConsentProvisioningRequest, addrWif: string): Promise<LoginConsentProvisioningRequest>;
    static createVerusIdProvisioningRequest(signingAddress: string, challenge: LoginConsentProvisioningChallenge, addrWif?: string): Promise<LoginConsentProvisioningRequest>;
    static verifyVerusIdProvisioningRequest(request: LoginConsentProvisioningRequest, address: string): Promise<LoginConsentProvisioningRequest>;
    private static getIdentityFromIdTx;
    private static addNegativeDelta;
    private static addValidationFeesToDeltas;
    private static addValidationSentToDeltas;
    private static validateNoUnexpectedCurrencySent;
    private static getSatoshis;
    private static getCurrencyValueMap;
    private static isReserveTransferOutput;
    private static getTxDestination;
    private static getTokenOutputVersion;
    private static createSmartTransactionOutputScript;
    private static usesRefundDestination;
    private static getReserveTransferDestination;
    private static validateCurrencyTransferOutput;
    private static getReserveTransferDestinationCurrency;
    private static getReserveTransferFlags;
    private static calculateReserveTransferFee;
    private static getReserveTransferFeeSatoshis;
    private static getReserveTransferFeeCurrency;
    private static hasGatewayLeg;
    private static getGatewayLegFees;
    static createUnfundedCurrencyTransferTransaction(chainId: string, currencyTransferOutputs: CurrencyTransferOutput[], expiryHeight: number): string;
    private static getExpectedSentFromCurrencyTransferOutputs;
    private static getDestinationFees;
    private static getExpectedFeesFromCurrencyTransferOutputs;
    private static validateCurrencyTransferSent;
    private static validateFees;
    private static getFundingUtxosFromTransaction;
    private getVerifiedFundingUtxosFromTransaction;
    private static combineUnfundedTransactions;
    private static validateCompletedIdentityUpdateTransaction;
    private static completeIdentityUpdateTransaction;
    private static getIdentityDefinitionUtxo;
    private static validateIdentityPrimaryAddress;
    /** Validate definitions returned for required revocation/recovery authorities. */
    private validateIdentityUpdateAuthorities;
    /**
     * Build or verify an unfunded update against the raw identity being spent.
     * Use one height/expiry context for identity edits, evidence, and verification.
     */
    private prepareIdentityUpdateTransaction;
    createUpdateIdentityTransaction(identity: Identity | IdentityUpdateRequestDetails, changeAddress: string, rawIdentityTransaction: string, identityTransactionHeight: number, utxoList?: GetAddressUtxosResponse["result"], chainIAddr?: string, maxFee?: number, fundRawTransactionResult?: FundRawTransactionResponse["result"], currentHeight?: number, updateIdentityTransactionHex?: string, parseVdxfObjects?: boolean, isTestnet?: boolean, // This parameter is only necessary if you pass in an IdentityUpdateRequestDetails
    allowUnverifiedPrevouts?: boolean, decryptData?: IdentityUpdateDataDecryptor, localUploadCrypto?: LocalIdentityUploadCrypto): Promise<IdentityUpdateTransactionResult>;
    /**
     * Update existing identities atomically, with one verified funding plan.
     * Inline content is supported; uploads need separately rebased evidence links.
     * Signing and live authority/UTXO checks remain the caller's responsibility.
     */
    createUpdateIdentitiesTransaction(updates: IdentityUpdateBatchEntry[], changeAddress: string, utxoList: GetAddressUtxosResponse["result"], options?: IdentityUpdatesTransactionOptions): Promise<IdentityUpdatesTransactionResult>;
    createUpdateIdentityWithCurrencyTransferTransaction(identity: Identity | IdentityUpdateRequestDetails, changeAddress: string, rawIdentityTransaction: string, identityTransactionHeight: number, currencyTransferOutputs: CurrencyTransferOutput[], utxoList: GetAddressUtxosResponse["result"], options?: IdentityUpdateCurrencyTransferOptions): Promise<IdentityUpdateTransactionResult>;
    createRevokeIdentityTransaction(_identity: Identity, changeAddress: string, rawIdentityTransaction: string, identityTransactionHeight: number, utxoList?: GetAddressUtxosResponse["result"], chainIAddr?: string, fee?: number, fundRawTransactionResult?: FundRawTransactionResponse["result"], currentHeight?: number, allowUnverifiedPrevouts?: boolean): Promise<IdentityUpdateTransactionResult>;
    createRecoverIdentityTransaction(_identity: Identity, changeAddress: string, rawIdentityTransaction: string, identityTransactionHeight: number, utxoList?: GetAddressUtxosResponse["result"], chainIAddr?: string, fee?: number, fundRawTransactionResult?: FundRawTransactionResponse["result"], currentHeight?: number, allowUnverifiedPrevouts?: boolean): Promise<IdentityUpdateTransactionResult>;
    /**
     *
     * @param unsignedTxHex The unsigned transaction hex
     * @param inputs A list of UTXOs that are being used as inputs for the transaction, in the order they appear in the unsigned tx
     * @param keys A list of WIF keys that correspond to the UTXOs in the inputs list, each utxo will be signed with each key in the list at the position of the utxo in the inputs list
     */
    signUpdateIdentityTransaction(unsignedTxHex: string, inputs: GetAddressUtxosResponse["result"], keys: string[][], fundingApproval?: AnyIdentityUpdateFundingApproval, lockContext?: IdentityLockContext): string;
    private createGenericEnvelope;
    private signGenericEnvelope;
    private verifyGenericEnvelope;
    /** A shared signed-block time check; current request expiry is a separate policy. */
    private verifySignatureCreationTime;
    /** Fresh RPC authority evidence, scoped to this connection's signing system. */
    private loadAuthorizationSignatureContext;
    createGenericRequest: (params: GenericRequestInterface, primaryAddrWif?: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number) => Promise<GenericRequest>;
    createGenericResponse: (params: GenericResponseInterface, primaryAddrWif?: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number) => Promise<GenericResponse>;
    signGenericRequest: (request: GenericRequest, primaryAddrWif: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number) => Promise<GenericRequest>;
    signGenericResponse: (request: GenericResponse, primaryAddrWif: string, getIdentityResult?: GetIdentityResponse["result"], currentHeight?: number) => Promise<GenericResponse>;
    static validateUnsignedGenericRequest(request: GenericRequest, options?: VerifyGenericRequestOptions): boolean;
    /**
     * Verify request admission; authorization bootstrap also checks current app
     * policy and throws UnsupportedDelegatorProfileError for a reserved profile.
     */
    verifyGenericRequest: (envelope: GenericRequest, getIdentityResult?: GetIdentityResponse["result"], chainIAddr?: string, sigBlockTime?: number, acceptUnsigned?: boolean, resolveSystem?: AuthorizationSystemResolver, options?: VerifyGenericRequestOptions) => Promise<boolean>;
    /**
     * Shared admission for any delegated handler. Supply a complete effective
     * credential view and current wallet-control checks, then retain the handler's
     * own approval and response-encryption requirements. No failed grant falls
     * back to self-controlled or unscoped processing. A present delegator profile
     * throws UnsupportedDelegatorProfileError so the wallet can explain rejection.
     */
    verifyDelegatedGenericRequest(envelope: GenericRequest, options: VerifyDelegatedGenericRequestOptions): Promise<boolean>;
    /**
     * Resolve the requested storage for a signed, encrypted login reply.
     * An empty array identifies a verified grant with no storage bindings.
     */
    getDelegatedStorageIdentities(envelope: GenericRequest, options: VerifyDelegatedGenericRequestOptions): Promise<AppAuthorizationIdentity[] | undefined>;
    private verifyDelegatedRequestGrant;
    /**
     * Verify a completion against the retained request and the resolved final user.
     * For encrypted details, decryptDetails authenticates a detached descriptor and
     * returns raw plaintext: the single VDXF-tagged DataDescriptor used by the
     * wallet's response encryption. Its objectdata contains the original details
     * bytes. Private keys stay in the callback; the SDK unwraps and validates data.
     */
    verifyAppAuthorizationResponse(response: GenericResponse, request: GenericRequest, user: AppAuthorizationResponseUser, sigBlockTime?: number, decryptDetails?: (descriptor: DataDescriptor) => Buffer | Promise<Buffer>): Promise<boolean>;
    /**
     * Read a storage list from the wallet's signed, encrypted basic-login reply.
     * Pass the retained request and its decryptor. If the wallet selects the user,
     * omit the expected user and the verified signer must meet the login constraints.
     * An empty list is a valid answer. An invalid or missing answer yields undefined.
     */
    verifyAuthenticationStorageResponse(response: GenericResponse, request: GenericRequest, decryptDetails: (descriptor: DataDescriptor) => Buffer | Promise<Buffer>, user?: AppAuthorizationResponseUser, sigBlockTime?: number): Promise<AppAuthorizationIdentity[] | undefined>;
    /** Verify the signed ciphertext and read its detached details under the signer's current authority. */
    private readVerifiedAuthorizationResponse;
    verifyGenericResponse: (envelope: GenericResponse, getIdentityResult?: GetIdentityResponse["result"], chainIAddr?: string, sigBlockTime?: number) => Promise<boolean>;
}
export default VerusIdInterface;
