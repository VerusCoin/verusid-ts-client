import { AxiosRequestConfig } from "axios";
import {
  GetIdentityResponse,
  LoginConsentRequest,
  VerusIDSignature,
  IDENTITY_AUTH_SIG_VDXF_KEY,
  LoginConsentChallenge,
  LoginConsentProvisioningRequest,
  LoginConsentProvisioningChallenge,
  LoginConsentResponse,
  LoginConsentDecision,
  LoginConsentProvisioningDecision,
  LoginConsentProvisioningResponse,
  LOGIN_CONSENT_RESPONSE_SIG_VDXF_KEY,
  SignedSessionObject,
  SignedSessionObjectData,
  VerusPayInvoice,
  VerusPayInvoiceDetails,
  Identity,
  GetAddressUtxosResponse,
  FundRawTransactionResponse,
  decompile,
  OptCCParams,
  OPS,
  EVALS,
  IdentityUpdateRequestDetails,
  PartialIdentity,
  GenericRequest,
  GenericRequestInterface,
  GenericResponse,
  GenericResponseInterface,
  DataDescriptor,
  DataDescriptorKey,
  DataDescriptorOrdinalVDXFObject,
  VDXFDataDescriptor,
  VERUSPAY_VERSION_3,
  VERUSPAY_VERSION_4,
  OrdinalVDXFObject,
  AuthenticationRequestOrdinalVDXFObject,
  AUTHENTICATION_RESPONSE_VDXF_ORDINAL,
  AuthenticationResponseDetails,
  CompactIAddressObject,
  AuthenticationResponseOrdinalVDXFObject,
  RecipientConstraint,
  AppAuthorizationIdentity,
  UnsupportedDelegatorProfileError,
  IdentityUpdateRequestOrdinalVDXFObject,
  VerusPayInvoiceDetailsOrdinalVDXFObject,
  ProvisionIdentityDetailsOrdinalVDXFObject,
  AppEncryptionRequestOrdinalVDXFObject,
  CreateWalletBackupDetailsOrdinalVDXFObject,
  TransferDestination,
  CurrencyValueMap,
  ReserveTransfer,
  RESERVE_TRANSFER_BURN_CHANGE_PRICE,
  RESERVE_TRANSFER_BURN_CHANGE_WEIGHT,
  RESERVE_TRANSFER_CONVERT,
  RESERVE_TRANSFER_CROSS_SYSTEM,
  RESERVE_TRANSFER_FEE_OUTPUT,
  RESERVE_TRANSFER_IMPORT_TO_SOURCE,
  RESERVE_TRANSFER_MINT_CURRENCY,
  RESERVE_TRANSFER_PRECONVERT,
  RESERVE_TRANSFER_RESERVE_TO_RESERVE,
  RESERVE_TRANSFER_DESTINATION,
  TokenOutput,
  TOKEN_OUTPUT_VERSION_MULTIVALUE,
  TxDestination,
  UnknownID,
  decodeDestination,
  DEFAULT_VERUS_CHAINID,
  DEFAULT_VERUS_CHAINNAME,
  EHashTypes,
  KeyID,
  IdentityID,
  DEST_ID,
  DEST_PKH,
  FLAG_DEST_AUX,
  SmartTransactionScript
} from "verus-typescript-primitives";
import { VerusdRpcInterface } from "verusd-rpc-ts-client";
import { RegistrationRpc } from "./identity/registrationRpc";
import {
  IdentitySignature,
  ECPair,
  networks,
  address,
  smarttxs,
  Transaction,
  TransactionBuilder
} from "@bitgo/utxo-lib";
import { BlockInfo } from "verus-typescript-primitives/dist/block/BlockInfo";
import { VDXF_OBJECT_DEFAULT_VERSION, X_ADDR_VERSION } from "verus-typescript-primitives/dist/constants/vdxf";
import BigNumber from "bignumber.js"
import BN from "bn.js";
import { GenericEnvelope } from "verus-typescript-primitives/dist/vdxf/classes/envelope/GenericEnvelope";
import { APIAuthData, RPCRequestOverride } from "verusd-rpc-ts-client/lib/VerusdRpcInterface";
import {
  CreateIdentityRegistrationTransactionRequest,
  CreateNameReservationTransactionRequest,
  PreparedIdentityRegistrationTransaction,
  SignIdentityRegistrationTransactionArgs,
  MergeIdentityRegistrationTransactionsArgs,
  ResolveIdentityRegistrationRequest,
  createIdentityRegistrationTransaction,
  createNameReservationTransaction,
  resolveIdentityRegistration,
  validatePreparedIdentityRegistrationTransaction
} from "./identity/registration";
import {
  InspectIdentityRegistrationSignaturesArgs,
  inspectIdentityRegistrationSignatures,
  signIdentityRegistrationTransaction
} from "./identity/registrationSigning";
import { verifyIdentityRegistrationFunding } from "./identity/registrationFundingVerification";
import { RegistrationError } from "./identity/registrationPolicy";
import { paymentOutput } from "./identity/registrationTransaction";
import { IdentityLockContext } from "./identity/identityLocks";
import { AnyIdentityUpdateFundingApproval, IdentityUpdateFundingApproval, IdentityUpdatesFundingApproval, createIdentityUpdateFundingApproval, defaultIdentityUpdateFeeCap, identityUpdateFeeCap, verifyIdentityUpdateFunding, verifyIdentityDefinitionOutput } from "./identity/updateFundingVerification";
import { amount as fundingAmount, nativeAmount, transaction as fundingTransaction, validAddress } from "./identity/fundingPrimitives";
import { assertUnverifiedPrevoutsAllowed, verifyTransparentTransaction } from "./identity/fundingVerification";
import { IdentityUpdateDataDecryptor, verifyIdentityUpdateData } from "./identity/updateDataVerification";
import { LocalIdentityUploadCrypto, buildLocalIdentityUpdateData, captureLocalIdentityUploadCrypto, validateLocalIdentityUploadRequest } from "./identity/localUpdateData";
import { applyLocalIdentityUpdate, LocalIdentityUpdateResult, validateSupportedIdentityUpdateState } from "./identity/localIdentityUpdate";
import { validateFullIdentityUpdate } from "./identity/fullIdentityUpdateValidation";
import { MAX_IDENTITY_UPDATE_EXPIRY_DELTA, MIN_IDENTITY_UPDATE_COUNT, MIN_IDENTITY_UPDATE_EXPIRY_DELTA, validateIdentityUpdateTransactionSize } from "./identity/updateLimits";
import { snapshotRequestValue } from "./utils/requestSnapshot";
import { AuthorizationReadScope, createAuthorizationReadScope } from "./authorization/readScope";
import {
  dropEmptyIdentityContent,
  validateIdentityDefinition,
  validateIdentityPrimaryAddresses,
  validateIdentityVersion,
  validatePartialIdentityDefinition
} from "./identity/identityValidation";
import {
  AppAuthorizationResponseUser,
  hasAppAuthorizationRequest,
  validateAppAuthorizationEnvelope,
  validateAppAuthorizationRequest,
  validateAppAuthorizationResponse,
  validateAuthorizationResponseCorrelation,
} from "./authorization/handshake";
import { resolveAppAuthorizationIdentities } from "./authorization/identities";
import {
  inspectAuthorizationSigners,
  verifyAppDelegatorState,
} from "./authorization/authority";
import {
  getIdentityPrimaryKeyIDs,
  loadIdentityRevision,
} from "./identity/identityAuthority";
import { recoverIdentitySignatureSigners } from "./identity/signatures";
import {
  DelegatedAppAuthorizationOptions,
  verifyDelegatedAppAuthorization,
} from "./authorization/grants";
import { assertAppDelegatorProfileSupportedV1 } from "./authorization/profile";
import {
  MAX_REQUEST_INVOICES,
  requestsStorageIdentities,
  validateAuthenticationExpiry,
  validateAuthenticationRecipient,
  validateStorageIdentityRequest,
} from "./requests/validation";
import { SECONDS_PER_HOUR } from "./constants/time";

const { createUnfundedIdentityUpdate, validateFundedCurrencyTransfer, completeFundedIdentityUpdate } = smarttxs;

const ID_SIG_VERSION = 2
const IDENTITY_SIGNATURE_TIME_TOLERANCE_SECONDS = SECONDS_PER_HOUR;
const RESERVE_TRANSFER_DEFAULT_PER_STEP_FEE = new BN(10000, 10);
const RESERVE_TRANSFER_DESTINATION_BYTE_DIVISOR = 128;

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

const authorizationExpiryOptions = (options: VerifyGenericRequestOptions) =>
  options.checkExpiry === false ? { checkExpiry: false } : {};

export interface VerifyDelegatedGenericRequestOptions
  extends Omit<DelegatedAppAuthorizationOptions, "delegate" | "appID" | "delegatorSystemID" | "verifyAuthority" | "verifyDelegatorProfile"> {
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
}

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
  // Only use this for trusted callers or static fixtures that cannot provide previous raw transactions.
  /** Static fixtures only; enabling this requires NODE_ENV=test. */
  allowUnverifiedPrevouts?: boolean;
}

export type AddressUtxo = Extract<GetAddressUtxosResponse["result"], unknown[]>[number] & { rawTransaction?: string };
export type AddressUtxos = AddressUtxo[];

function getUtxos(result: GetAddressUtxosResponse["result"]): AddressUtxos {
  return Array.isArray(result) ? result : result.utxos;
}

export type IdentityUpdateTransactionResult = {
  hex: string;
  utxos: AddressUtxos;
  identity: Identity;
  deltas: Map<string, BigNumber>;
  fundingApproval?: IdentityUpdateFundingApproval;
}

export type IdentityUpdateBatchEntry = {
  /** Build final state from the identity decoded from rawIdentityTransaction. */
  identity: Identity | IdentityUpdateRequestDetails;
  rawIdentityTransaction: string;
  identityTransactionHeight: number;
};

export type IdentityUpdatesTransactionOptions = Pick<
  IdentityUpdateCurrencyTransferOptions,
  | "chainIAddr"
  | "maxFee"
  | "fundRawTransactionResult"
  | "currentHeight"
  | "parseVdxfObjects"
  | "isTestnet"
> & {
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
  identities: Array<{ identity: Identity; vout: number }>;
  deltas: Map<string, BigNumber>;
  fundingApproval: IdentityUpdatesFundingApproval;
};

type PreparedIdentityUpdateTransaction = {
  height: number;
  expiryHeight: number;
  chainId: string;
  identityTransaction: typeof Transaction;
  identityAddress: string;
  identityOnOutput: Identity;
  unfundedTxHex: string;
  vout: number;
}

type FundedCurrencyValidation = {
  valid: boolean;
  message?: string;
  fees?: { [currency: string]: string };
  sent?: { [currency: string]: string };
}

class VerusIdInterface {
  interface: RegistrationRpc;

  constructor(
    chain: string, 
    baseURL: string, 
    config?: AxiosRequestConfig, 
    rpcRequestOverride?: RPCRequestOverride, 
    APIAuth?: APIAuthData
  ) {
    this.interface = new VerusdRpcInterface(chain, baseURL, config, rpcRequestOverride, APIAuth);
  }

  async getCurrentHeight() {
    const _infores = await this.interface.getInfo();
    if (_infores.error) throw new Error(_infores.error.message);
    const info = _infores.result!;
    return info.longestchain;
  }

  /** Resolve and quote a modern commit/reveal registration without broadcasting. */
  resolveIdentityRegistration(request: ResolveIdentityRegistrationRequest) {
    return resolveIdentityRegistration(this.interface, request);
  }

  /** Builds the commitment transaction and returns private reservation recovery data. */
  createNameReservationTransaction(request: CreateNameReservationTransactionRequest) {
    return createNameReservationTransaction(this.interface, request);
  }

  /** Spends an explicitly identified, confirmed commitment to create an identity. */
  createIdentityRegistrationTransaction(request: CreateIdentityRegistrationTransactionRequest) {
    return createIdentityRegistrationTransaction(this.interface, request);
  }

  signIdentityRegistrationTransaction(request: SignIdentityRegistrationTransactionArgs) {
    const prepared = request.transaction;
    validatePreparedIdentityRegistrationTransaction(prepared, request.txHex);
    for (const partial of request.partialTransactions || []) validatePreparedIdentityRegistrationTransaction(prepared, partial);
    return signIdentityRegistrationTransaction({
      txHex: request.txHex == null ? prepared.txHex : request.txHex,
      prevouts: prepared.prevouts,
      identityAuthorities: prepared.identityAuthorities,
      keys: request.keys,
      partialTransactions: request.partialTransactions
    });
  }

  mergeIdentityRegistrationTransactions(request: MergeIdentityRegistrationTransactionsArgs) {
    return this.signIdentityRegistrationTransaction(request);
  }

  inspectIdentityRegistrationSignatures(request: InspectIdentityRegistrationSignaturesArgs) {
    return inspectIdentityRegistrationSignatures(request);
  }

  /** Verify the approved economic intent and every supplied signature; inspect signingStatus before broadcast. */
  validateIdentityRegistrationTransaction(prepared: PreparedIdentityRegistrationTransaction, candidateHex = prepared.txHex, expectedChangeAddress = prepared.changeAddress) {
    validatePreparedIdentityRegistrationTransaction(prepared, candidateHex, expectedChangeAddress);
    return {
      valid: true as const,
      ...inspectIdentityRegistrationSignatures({
        txHex: candidateHex,
        prevouts: prepared.prevouts,
        identityAuthorities: prepared.identityAuthorities
      })
    };
  }

  /** Independently account for raw input/output currencies against retained approval. No RPC or signature cache. */
  verifyIdentityRegistrationFunding(prepared: PreparedIdentityRegistrationTransaction, candidateHex = prepared.txHex, expectedChangeAddress = prepared.changeAddress) {
    return verifyIdentityRegistrationFunding(prepared, candidateHex, expectedChangeAddress);
  }

  /** Validate funding, approved intent, and complete signatures on every send, including retries. */
  async sendIdentityRegistrationTransaction(prepared: PreparedIdentityRegistrationTransaction, signedHex: string, expectedChangeAddress = prepared.changeAddress): ReturnType<VerusdRpcInterface["sendRawTransaction"]> {
    validatePreparedIdentityRegistrationTransaction(prepared, signedHex, expectedChangeAddress);
    const checked = inspectIdentityRegistrationSignatures({
      txHex: signedHex,
      prevouts: prepared.prevouts,
      identityAuthorities: prepared.identityAuthorities
    });
    if (checked.signingStatus !== "complete") {
      throw new RegistrationError("INCOMPLETE_SIGNATURES", "Registration must be fully signed before broadcast.");
    }
    // Once submission starts, an RPC error or lost response cannot prove that
    // the transaction was not accepted. Retain the ID of the exact bytes sent.
    const txid = fundingTransaction(signedHex).getId();
    let response;
    try {
      response = await this.interface.sendRawTransaction(signedHex);
    } catch (cause) {
      throw new RegistrationError("BROADCAST_UNKNOWN",
        `Registration broadcast outcome is unknown; transaction ${txid} may have been submitted. Check its status before retrying.`,
        { txid, cause });
    }
    if (response == null || response.error != null || response.result !== txid) {
      throw new RegistrationError("BROADCAST_UNKNOWN",
        `Registration broadcast outcome is unknown; transaction ${txid} may have been submitted. Check its status before retrying.`,
        { txid, response });
    }
    return response;
  }

  async getChainId() {
    if (this.interface.chain === DEFAULT_VERUS_CHAINNAME || this.interface.chain === DEFAULT_VERUS_CHAINID) {
      return DEFAULT_VERUS_CHAINID;
    } else {
      // An explicitly configured i-address must not be replaced by an RPC response.
      try {
        if (IdentityID.fromAddress(this.interface.chain).toAddress() === this.interface.chain) {
          return this.interface.chain;
        }
      } catch (_) {
        // Chain names still require RPC resolution.
      }

      const _currres = await this.interface.getCurrency(this.interface.chain);
      if (_currres.error) throw new Error(_currres.error.message);

      return _currres.result!.currencyid;
    }
  }

  async signMessage(
    iAddrOrIdentity: string,
    message: string,
    primaryAddrWif: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number,
    chainIAddr?: string
  ): Promise<string> {
    return this.signHashOrMessage(
      iAddrOrIdentity,
      message,
      primaryAddrWif,
      getIdentityResult,
      currentHeight,
      chainIAddr
    );
  }

  async signHash(
    iAddrOrIdentity: string,
    hash: Buffer,
    primaryAddrWif: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number,
    chainIAddr?: string
  ): Promise<string> {
    return this.signHashOrMessage(
      iAddrOrIdentity,
      hash,
      primaryAddrWif,
      getIdentityResult,
      currentHeight,
      chainIAddr
    );
  }

  private async signHashOrMessage(
    iAddrOrIdentity: string,
    hashOrMessage: Buffer | string,
    primaryAddrWif: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number,
    chainIAddr?: string
  ): Promise<string> {
    let identity;
    let height;
    let chainId;

    if (getIdentityResult != null) {
      identity = getIdentityResult;
    } else {
      const _idres = await this.interface.getIdentity(iAddrOrIdentity);
      if (_idres.error) throw new Error(_idres.error.message);
      identity = _idres.result!;
    }

    if (identity.status !== "active") {
      throw new Error("Cannot create a valid signature for a revoked identity");
    }

    if (currentHeight != null) {
      height = currentHeight;
    } else {
      height = await this.getCurrentHeight();
    }

    if (chainIAddr != null) {
      chainId = chainIAddr;
    } else {
      chainId = await this.getChainId();
    }

    const keyPair = ECPair.fromWIF(primaryAddrWif, networks.verus);

    const sig = new IdentitySignature(
      networks.verus,
      ID_SIG_VERSION,
      EHashTypes.HASH_SHA256,
      height,
      null,
      chainId,
      identity.identity.identityaddress!
    );

    if (Buffer.isBuffer(hashOrMessage)) {
      sig.signHashOffline(hashOrMessage, keyPair);
    } else {
      sig.signMessageOffline(hashOrMessage, keyPair);
    }

    return sig.toBuffer().toString("base64");
  }

  async verifyMessage(
    iAddrOrIdentity: string,
    base64Sig: string,
    message: string,
    getIdentityResult?: GetIdentityResponse["result"],
    chainIAddr?: string
  ) {
    return this.verifyHashOrMessage(
      iAddrOrIdentity,
      await this.readIdentitySignature(iAddrOrIdentity, base64Sig, chainIAddr),
      message,
      getIdentityResult
    );
  }

  async verifyHash(
    iAddrOrIdentity: string,
    base64Sig: string,
    hash: Buffer,
    getIdentityResult?: GetIdentityResponse["result"],
    chainIAddr?: string
  ) {
    return this.verifyHashOrMessage(
      iAddrOrIdentity,
      await this.readIdentitySignature(iAddrOrIdentity, base64Sig, chainIAddr),
      hash,
      getIdentityResult
    );
  }

  /** Resolve names once and parse the same compact signature for every verifier. */
  private async readIdentitySignature(iAddrOrIdentity: string, base64Sig: string, chainIAddr?: string) {
    let identityAddress = iAddrOrIdentity;

    try {
      address.fromBase58Check(identityAddress);
    } catch {
      const response = await this.interface.getIdentity(iAddrOrIdentity);
      if (response.error) throw new Error(response.error.message);

      identityAddress = response.result!.identity.identityaddress!;
    }

    const chainID = chainIAddr ?? await this.getChainId();
    const signature = new IdentitySignature(networks.verus);
    signature.fromBuffer(Buffer.from(base64Sig, "base64"), 0, chainID, identityAddress);

    return signature;
  }

  private async verifyHashOrMessage(
    iAddrOrIdentity: string,
    sig: typeof IdentitySignature,
    hashOrMessage: Buffer | string,
    getIdentityResult?: GetIdentityResponse["result"]
  ) {
    let identityAtHeight;

    if (getIdentityResult != null) {
      identityAtHeight = getIdentityResult;
    } else {
      const _idresatheight = await this.interface.getIdentity(
        iAddrOrIdentity,
        sig.blockHeight
      );
      if (_idresatheight.error) throw new Error(_idresatheight.error.message);
      identityAtHeight = _idresatheight.result!;
    }

    if (identityAtHeight.status !== "active") {
      return false;
    }

    try {
      const minimumSignatures = identityAtHeight.identity.minimumsignatures;
      const primaryKeys = getIdentityPrimaryKeyIDs(
        identityAtHeight.identity.primaryaddresses, minimumSignatures
      );
      const digest = Buffer.isBuffer(hashOrMessage) ? hashOrMessage : sig.hashMessage(hashOrMessage);
      const signers = recoverIdentitySignatureSigners(digest, sig.signatures);

      // Preserve Core's ordinary key-ID counting, including distinct compressed
      // and uncompressed addresses. Repeated signatures still count only once.
      const signedKeys = new Set<string>();
      for (const signer of signers) {
        for (const keyID of signer.keyIDs) {
          if (primaryKeys.has(keyID)) signedKeys.add(keyID);
        }
      }

      return signedKeys.size >= minimumSignatures;
    } catch {
      return false;
    }
  }

  async getSignatureInfo(
    iAddrOrIdentity: string,
    base64Sig: string,
    chainIAddr?: string
  ): Promise<{
    version: number;
    hashtype: number;
    height: number;
  }> {
    const sig = await this.readIdentitySignature(iAddrOrIdentity, base64Sig, chainIAddr);

    return {
      version: sig.version,
      hashtype: sig.hashType,
      height: sig.blockHeight,
    };
  }

  /**
   * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
   */
  async signLoginConsentRequest(
    request: LoginConsentRequest,
    primaryAddrWif: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number
  ): Promise<LoginConsentRequest> {
    let height = currentHeight;

    if (height == null) {
      height = await this.getCurrentHeight();
    }

    const sig = await this.signHash(
      request.signing_id,
      request.getChallengeHash(height),
      primaryAddrWif,
      getIdentityResult,
      height,
      request.system_id
    );

    request.signature = new VerusIDSignature(
      { signature: sig },
      IDENTITY_AUTH_SIG_VDXF_KEY
    );

    return request;
  }

  /**
   * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
   */
  async createLoginConsentRequest(
    signingId: string,
    challenge: LoginConsentChallenge,
    primaryAddrWif?: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number,
    chainIAddr?: string
  ): Promise<LoginConsentRequest> {
    let chainId: string;

    if (chainIAddr != null) chainId = chainIAddr;
    else chainId = await this.getChainId();

    const req = new LoginConsentRequest({
      system_id: chainId,
      signing_id: signingId,
      challenge,
    });

    if (primaryAddrWif) {
      return this.signLoginConsentRequest(
        req,
        primaryAddrWif,
        getIdentityResult,
        currentHeight
      );
    } else return req;
  }

  /**
   * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
   */
  async verifyLoginConsentRequest(
    request: LoginConsentRequest,
    getIdentityResult?: GetIdentityResponse["result"],
    chainIAddr?: string,
    sigBlockTime?: number
  ): Promise<boolean> {
    const signature = await this.readIdentitySignature(
      request.signing_id,
      request.signature!.signature,
      chainIAddr
    );

    if (!await this.verifySignatureCreationTime(request.challenge.created_at, signature.blockHeight, sigBlockTime)) return false;

    return this.verifyHashOrMessage(
      request.signing_id,
      signature,
      request.getChallengeHash(signature.blockHeight),
      getIdentityResult
    );
  }

  /**
   * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
   */
  private async signLoginResponse(
    response: LoginConsentResponse | LoginConsentProvisioningResponse,
    primaryAddrWif: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number
  ): Promise<LoginConsentResponse | LoginConsentProvisioningResponse> {
    let height = currentHeight;

    if (height == null) {
      height = await this.getCurrentHeight();
    }

    const sig = await this.signHash(
      response.signing_id,
      response.getDecisionHash(height),
      primaryAddrWif,
      getIdentityResult,
      height,
      response.system_id
    );

    response.signature = new VerusIDSignature(
      { signature: sig },
      LOGIN_CONSENT_RESPONSE_SIG_VDXF_KEY
    );

    return response;
  }

  /**
   * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
   */
  private async createLoginResponse(
    signingId: string,
    decision: LoginConsentDecision | LoginConsentProvisioningDecision,
    primaryAddrWif?: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number,
    chainIAddr?: string
  ): Promise<LoginConsentResponse | LoginConsentProvisioningResponse> {
    let chainId: string;

    if (chainIAddr != null) chainId = chainIAddr;
    else chainId = await this.getChainId();

    const req =
      decision instanceof LoginConsentProvisioningDecision
        ? new LoginConsentProvisioningResponse({
            system_id: chainId,
            signing_id: signingId,
            decision: decision as LoginConsentProvisioningDecision,
          })
        : new LoginConsentResponse({
            system_id: chainId,
            signing_id: signingId,
            decision: decision as LoginConsentDecision,
          });

    if (primaryAddrWif) {
      return this.signLoginConsentResponse(
        req,
        primaryAddrWif,
        getIdentityResult,
        currentHeight
      );
    } else return req;
  }

  /**
   * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
   */
  private async verifyResponse(
    response: LoginConsentResponse | LoginConsentProvisioningResponse,
    getIdentityResult?: GetIdentityResponse["result"],
    chainIAddr?: string
  ): Promise<boolean> {
    const sigInfo = await this.getSignatureInfo(
      response.signing_id,
      response.signature!.signature,
      chainIAddr
    );

    return this.verifyHash(
      response.signing_id,
      response.signature!.signature,
      response.getDecisionHash(sigInfo.height),
      getIdentityResult,
      chainIAddr
    );
  }

  /**
   * @deprecated SignedSessionObject construction is disabled in primitives.
   * No compatible replacement HTTP session API is available.
   */
  async verifySignedSessionObject(
    object: SignedSessionObject,
    getIdentityResult?: GetIdentityResponse["result"],
    chainIAddr?: string
  ): Promise<boolean> {
    const sigInfo = await this.getSignatureInfo(
      object.signing_id,
      object.signature!.signature,
      chainIAddr
    );

    return this.verifyHash(
      object.signing_id,
      object.signature!.signature,
      object.getDataHash(sigInfo.height),
      getIdentityResult,
      chainIAddr
    );
  }

  /**
   * @deprecated SignedSessionObject construction is disabled in primitives.
   * No compatible replacement HTTP session API is available.
   */
  async signSessionObject(
    object: SignedSessionObject,
    primaryAddrWif: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number
  ): Promise<SignedSessionObject> {
    let height = currentHeight;

    if (height == null) {
      height = await this.getCurrentHeight();
    }

    const sig = await this.signHash(
      object.signing_id,
      object.getDataHash(height),
      primaryAddrWif,
      getIdentityResult,
      height,
      object.system_id
    );

    object.signature = new VerusIDSignature(
      { signature: sig },
      LOGIN_CONSENT_RESPONSE_SIG_VDXF_KEY
    );

    return object;
  }

  /**
   * @deprecated Disabled because SignedSessionObject construction is unsupported in primitives.
   * Always rejects; no compatible replacement HTTP session API is available.
   */
  async createSignedSessionObject(
    signingId: string,
    data: SignedSessionObjectData,
    primaryAddrWif?: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number,
    chainIAddr?: string
  ): Promise<SignedSessionObject> {
    throw new Error("SignedSessionObject is deprecated and disabled; no compatible replacement HTTP session API is available.");
  }

  /**
   * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
   */
  async signLoginConsentResponse(
    response: LoginConsentResponse,
    primaryAddrWif: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number
  ): Promise<LoginConsentResponse> {
    return this.signLoginResponse(
      response,
      primaryAddrWif,
      getIdentityResult,
      currentHeight
    );
  }

  /**
   * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
   */
  async createLoginConsentResponse(
    signingId: string,
    decision: LoginConsentDecision,
    primaryAddrWif?: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number,
    chainIAddr?: string
  ): Promise<LoginConsentResponse> {
    return this.createLoginResponse(
      signingId,
      decision,
      primaryAddrWif,
      getIdentityResult,
      currentHeight,
      chainIAddr
    );
  }

  /**
   * @deprecated Legacy VerusID login, use GenericRequest class with login objects in details array
   */
  async verifyLoginConsentResponse(
    response: LoginConsentResponse,
    getIdentityResult?: GetIdentityResponse["result"],
    chainIAddr?: string
  ): Promise<boolean> {
    return this.verifyResponse(response, getIdentityResult, chainIAddr);
  }

  /**
   * @deprecated Legacy VerusPay implementation, use GenericRequest class with invoice objects in details array
   */
  async createVerusPayInvoice(
    details: VerusPayInvoiceDetails,
    signingIdIAddr?: string,
    primaryAddrWif?: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number,
    chainIAddr?: string
  ): Promise<VerusPayInvoice> {
    let chainId: string;

    if (chainIAddr != null) chainId = chainIAddr;
    else chainId = await this.getChainId();

    const inv = new VerusPayInvoice({
      details: details,
      version: details.isTagged() ? VERUSPAY_VERSION_4 : VERUSPAY_VERSION_3
    });

    if (signingIdIAddr && primaryAddrWif) {
      return this.signVerusPayInvoice(
        inv,
        signingIdIAddr!,
        chainId,
        primaryAddrWif,
        getIdentityResult,
        currentHeight
      );
    } else return inv;
  }

  /**
   * @deprecated Legacy VerusPay implementation, use GenericRequest class with invoice objects in details array
   */
  async signVerusPayInvoice(
    invoice: VerusPayInvoice,
    signingIdIAddr: string,
    systemIdIAddr: string,
    primaryAddrWif: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number
  ): Promise<VerusPayInvoice> {
    let height = currentHeight;

    if (height == null) {
      height = await this.getCurrentHeight();
    }

    invoice.setSigned();
    invoice.signing_id = signingIdIAddr;
    invoice.system_id = systemIdIAddr;

    const sig = await this.signHash(
      signingIdIAddr,
      invoice.getDetailsHash(height),
      primaryAddrWif,
      getIdentityResult,
      height,
      systemIdIAddr
    );

    invoice.signature = new VerusIDSignature(
      { signature: sig },
      IDENTITY_AUTH_SIG_VDXF_KEY,
      false
    );

    return invoice;
  }

  /**
   * @deprecated Legacy VerusPay implementation, use GenericRequest class with invoice objects in details array
   */
  async verifySignedVerusPayInvoice(
    invoice: VerusPayInvoice,
    getIdentityResult?: GetIdentityResponse["result"],
    chainIAddr?: string
  ): Promise<boolean> {
    const sigInfo = await this.getSignatureInfo(
      invoice.signing_id,
      invoice.signature!.signature,
      chainIAddr
    );

    return this.verifyHash(
      invoice.signing_id,
      invoice.signature!.signature,
      invoice.getDetailsHash(sigInfo.height, sigInfo.version),
      getIdentityResult,
      chainIAddr
    );
  }

  async signVerusIdProvisioningResponse(
    response: LoginConsentProvisioningResponse,
    primaryAddrWif: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number
  ): Promise<LoginConsentProvisioningResponse> {
    return this.signLoginResponse(
      response,
      primaryAddrWif,
      getIdentityResult,
      currentHeight
    );
  }

  async createVerusIdProvisioningResponse(
    signingId: string,
    decision: LoginConsentProvisioningDecision,
    primaryAddrWif?: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number,
    chainIAddr?: string
  ): Promise<LoginConsentProvisioningResponse> {
    return this.createLoginResponse(
      signingId,
      decision,
      primaryAddrWif,
      getIdentityResult,
      currentHeight,
      chainIAddr
    );
  }

  async verifyVerusIdProvisioningResponse(
    response: LoginConsentProvisioningResponse,
    getIdentityResult?: GetIdentityResponse["result"],
    chainIAddr?: string
  ): Promise<boolean> {
    return this.verifyResponse(response, getIdentityResult, chainIAddr);
  }

  static signHashWithAddress(hash: Buffer, wif: string): string {
    const keyPair = ECPair.fromWIF(wif, networks.verus);

    const sig = new IdentitySignature(networks.verus);
    return sig.signHashOffline(hash, keyPair).toString("base64");
  }

  static async signVerusIdProvisioningRequest(
    request: LoginConsentProvisioningRequest,
    addrWif: string
  ): Promise<LoginConsentProvisioningRequest> {
    const sig = VerusIdInterface.signHashWithAddress(
      request.getChallengeHash(),
      addrWif
    );

    request.signature = new VerusIDSignature(
      { signature: sig },
      IDENTITY_AUTH_SIG_VDXF_KEY
    );

    return request;
  }

  static async createVerusIdProvisioningRequest(
    signingAddress: string,
    challenge: LoginConsentProvisioningChallenge,
    addrWif?: string
  ): Promise<LoginConsentProvisioningRequest> {
    const req = new LoginConsentProvisioningRequest({
      signing_address: signingAddress,
      challenge,
    });

    if (addrWif) {
      return VerusIdInterface.signVerusIdProvisioningRequest(req, addrWif);
    } else return req;
  }

  static async verifyVerusIdProvisioningRequest(
    request: LoginConsentProvisioningRequest,
    address: string
  ): Promise<LoginConsentProvisioningRequest> {
    const sig = new IdentitySignature(
      networks.verus,
      ID_SIG_VERSION,
      EHashTypes.HASH_SHA256,
      null,
      [Buffer.from(request.signature!.signature, "base64")]
    );

    return sig.verifyHashOffline(request.getChallengeHash(), address)[0];
  }

  private static getIdentityFromIdTx(
    transaction: typeof Transaction,
    idAddr: string,
    parseVdxfObjects: boolean,
    strict: boolean = false
  ): { vout: number, identity: Identity } {
    let index = -1;
    let id: Identity | null = null;

    for (let i = 0; i < transaction.outs.length; i++) {
      const decomp = decompile(transaction.outs[i].script);

      if (decomp.length !== 4 || decomp[1] !== OPS.OP_CHECKCRYPTOCONDITION || decomp[3] !== OPS.OP_DROP) {
        if (strict) throw new Error("Unknown script format output found in transaction");
        continue;
      }

      const outMaster = OptCCParams.fromChunk(decomp[0] as Buffer);
      const outParams = OptCCParams.fromChunk(decomp[2] as Buffer);

      if (!outMaster.evalCode.eq(new BN(EVALS.EVAL_NONE))) {
        if (strict) throw new Error("Unsupported master eval code " + outMaster.evalCode.toNumber() + " found in transaction output");
        continue;
      }

      // Data uploads also contain notary evidence outputs. This helper extracts
      // the identity; update builders verify the upload evidence separately.
      if (!outParams.evalCode.eq(new BN(EVALS.EVAL_IDENTITY_PRIMARY))) {
        if (strict && !outParams.evalCode.eq(new BN(EVALS.EVAL_NOTARY_EVIDENCE))) {
          throw new Error("Unsupported params eval code " + outParams.evalCode.toNumber() + " found in transaction output");
        }

        continue;
      }

      if (strict && id != null) throw new Error("Multiple identity outputs found in transaction");

      id = new Identity();
      id.fromBuffer(outParams.getParamObject()!, 0, parseVdxfObjects);

      if (id.getIdentityAddress() === idAddr) {
        index = i;
        if (!strict) break;
      } else if (strict) {
        throw new Error("Identity output does not match identity address");
      }
    }

    if (index < 0) {
      throw new Error("Identity output not found");
    } else {
      return { vout: index, identity: id! }
    }
  }

  private static addNegativeDelta(deltas: Map<string, BigNumber>, key: string, value: BigNumber) {
    if (deltas.has(key)) deltas.set(key, deltas.get(key)!.minus(value))
    else deltas.set(key, value.multipliedBy(BigNumber(-1)))
  }

  private static addValidationFeesToDeltas(validation: FundedCurrencyValidation, deltas: Map<string, BigNumber>) {
    for (const key in validation.fees) {
      VerusIdInterface.addNegativeDelta(deltas, key, BigNumber(validation.fees[key]))
    }
  }

  private static addValidationSentToDeltas(validation: FundedCurrencyValidation, deltas: Map<string, BigNumber>) {
    for (const key in validation.sent) {
      VerusIdInterface.addNegativeDelta(deltas, key, BigNumber(validation.sent[key]))
    }
  }

  private static validateNoUnexpectedCurrencySent(validation: FundedCurrencyValidation) {
    for (const key in validation.sent) {
      if (BigNumber(validation.sent[key]).isGreaterThan(BigNumber(0))) {
        throw new Error("Cannot send currency and update ID.")
      }
    }
  }

  private static getSatoshis(value: string | number, label: string): BN {
    const satoshis = BigNumber(value);

    if (!satoshis.isFinite() || satoshis.isNegative() || !satoshis.isInteger()) {
      throw new Error(label + " must be a non-negative integer satoshi value.")
    }

    return new BN(satoshis.toFixed(0), 10);
  }

  private static getCurrencyValueMap(output: CurrencyTransferOutput): Map<string, BN> {
    const valueMap = new Map<string, BN>();

    for (const currency of Object.keys(output.currencies || {})) {
      valueMap.set(currency, VerusIdInterface.getSatoshis(output.currencies[currency], "Currency transfer output currency value for " + currency));
    }

    if (valueMap.size === 0) throw new Error("Currency transfer output must include at least one currency value.");

    return valueMap;
  }

  private static isReserveTransferOutput(output: CurrencyTransferOutput): boolean {
    return output.convertto != null ||
           output.exportto != null ||
           output.via != null ||
           output.preconvert === true ||
           output.burn === true ||
           output.burnweight === true ||
           output.mintnew === true ||
           output.importtosource === true;
  }

  private static getTxDestination(destination: TransferDestination): TxDestination {
    const destinationType = destination.typeNoFlags();

    if (destinationType.eq(DEST_PKH)) {
      return new TxDestination(new KeyID(destination.destinationBytes));
    } else if (destinationType.eq(DEST_ID)) {
      return new TxDestination(new IdentityID(destination.destinationBytes));
    } else throw new Error("Unsupported transfer destination type.");
  }

  private static getTokenOutputVersion(valueMap: Map<string, BN>): BN {
    const version = new BN(1, 10);

    return valueMap.size > 1 ? version.xor(TOKEN_OUTPUT_VERSION_MULTIVALUE) : version;
  }

  private static createSmartTransactionOutputScript(master: OptCCParams, params: OptCCParams): Buffer {
    return new SmartTransactionScript(master, params).toBuffer();
  }

  private static usesRefundDestination(output: CurrencyTransferOutput): boolean {
    return output.exportto != null ||
           output.preconvert === true ||
           (
             output.convertto != null &&
             output.mintnew !== true &&
             output.burn !== true &&
             output.burnweight !== true
           );
  }

  private static getReserveTransferDestination(output: CurrencyTransferOutput): TransferDestination {
    const destination = snapshotRequestValue(output.address);

    if (output.refundto != null && VerusIdInterface.usesRefundDestination(output)) {
      destination.type = destination.type.or(FLAG_DEST_AUX);
      destination.auxDests = [
        ...(destination.auxDests || []),
        snapshotRequestValue(output.refundto)
      ];
    }

    return destination;
  }

  private static validateCurrencyTransferOutput(
    output: CurrencyTransferOutput,
    chainId: string,
    isReserveTransfer: boolean
  ) {
    if (!isReserveTransfer) {
      if (output.feecurrency != null) throw new Error("Fee currency is only valid for reserve transfer outputs.");
      if (output.feesatoshis != null) throw new Error("Reserve transfer fee is only valid for reserve transfer outputs.");
      if (output.refundto != null) throw new Error("Refund destination is only valid for reserve transfer outputs.");
      if (output.destsystem != null) throw new Error("Destination system is only valid for reserve transfer outputs.");
      return;
    }

    if (output.refundto != null && !VerusIdInterface.usesRefundDestination(output)) {
      throw new Error("Refund destination is only valid for export, preconvert, or conversion reserve transfer outputs.");
    }

    if (output.via != null && output.convertto == null) {
      throw new Error("Reserve-to-reserve currency transfers with via must also specify convertto.");
    }

    if (output.exportto != null && output.feesatoshis == null) {
      throw new Error("Cross-system currency transfers require explicit reserve transfer feesatoshis.");
    }

    if (output.feecurrency != null && output.feecurrency !== chainId && output.feesatoshis == null) {
      throw new Error("Non-native reserve transfer fee currency requires explicit feesatoshis.");
    }

    if ((output.preconvert || output.mintnew || output.burn || output.burnweight) &&
        output.feecurrency != null &&
        output.feecurrency !== chainId) {
      throw new Error("Preconvert, mint, and burn reserve transfer fees must use the native chain currency.");
    }

    if (output.preconvert && output.convertto == null) {
      throw new Error("Preconvert currency transfers require convertto.");
    }

    if (output.mintnew && output.convertto == null) {
      throw new Error("Mint currency transfers require convertto.");
    }
  }

  private static getReserveTransferDestinationCurrency(
    output: CurrencyTransferOutput,
    currencies: string[]
  ): { destCurrencyID: string, secondReserveID?: string, destSystemID?: string } {
    const primaryCurrency = currencies[0];
    const convertTo = output.convertto ? output.convertto : (output.exportto ? output.exportto : primaryCurrency);
    const destCurrencyID = output.via ? output.via : convertTo;
    const secondReserveID = output.via ? output.convertto : undefined;

    return {
      destCurrencyID,
      secondReserveID,
      destSystemID: output.destsystem ? output.destsystem : output.exportto
    }
  }

  private static getReserveTransferFlags(output: CurrencyTransferOutput, currencies: string[]): BN {
    let flags = new BN(1, 10);
    const isConversion = output.convertto != null && (currencies.length !== 1 || output.convertto !== currencies[0]);

    if (output.importtosource) flags = flags.or(RESERVE_TRANSFER_IMPORT_TO_SOURCE);
    if (output.via != null && output.convertto != null) flags = flags.or(RESERVE_TRANSFER_RESERVE_TO_RESERVE);
    if (output.exportto != null) flags = flags.or(RESERVE_TRANSFER_CROSS_SYSTEM);
    if (isConversion) flags = flags.or(RESERVE_TRANSFER_CONVERT);
    if (output.preconvert) flags = flags.or(RESERVE_TRANSFER_PRECONVERT);
    if (output.mintnew) flags = flags.or(RESERVE_TRANSFER_MINT_CURRENCY);
    if (output.burn) flags = flags.or(RESERVE_TRANSFER_BURN_CHANGE_PRICE);
    if (output.burnweight) flags = flags.or(RESERVE_TRANSFER_BURN_CHANGE_WEIGHT);

    return flags;
  }

  private static calculateReserveTransferFee(destination: TransferDestination, flags: BN): BN {
    if (flags.and(RESERVE_TRANSFER_FEE_OUTPUT).gt(new BN(0, 10))) return new BN(0, 10);

    const baseFee = RESERVE_TRANSFER_DEFAULT_PER_STEP_FEE.shln(1);
    const destinationSizeSteps = Math.floor(destination.destinationBytes.length / RESERVE_TRANSFER_DESTINATION_BYTE_DIVISOR);

    return baseFee.add(baseFee.mul(new BN(destinationSizeSteps, 10)));
  }

  private static getReserveTransferFeeSatoshis(output: CurrencyTransferOutput, flags: BN): BN {
    return output.feesatoshis != null ?
      VerusIdInterface.getSatoshis(output.feesatoshis, "Reserve transfer fee") :
      VerusIdInterface.calculateReserveTransferFee(output.address, flags);
  }

  private static getReserveTransferFeeCurrency(output: CurrencyTransferOutput, chainId: string): string {
    if (output.preconvert || output.mintnew || output.burn || output.burnweight) return chainId;

    return output.feecurrency ? output.feecurrency : chainId;
  }

  private static hasGatewayLeg(destination: TransferDestination): boolean {
    return destination.isGateway() && destination.gatewayID != null;
  }

  private static getGatewayLegFees(destination: TransferDestination): BN {
    return VerusIdInterface.hasGatewayLeg(destination) ?
      VerusIdInterface.getSatoshis(destination.fees ? destination.fees.toString() : 0, "Reserve transfer gateway fee") :
      new BN(0, 10);
  }

  static createUnfundedCurrencyTransferTransaction(
    chainId: string,
    currencyTransferOutputs: CurrencyTransferOutput[],
    expiryHeight: number
  ): string {
    const txb = new TransactionBuilder(networks.verus);

    txb.setVersion(4);
    txb.setExpiryHeight(expiryHeight);
    txb.setVersionGroupId(0x892f2085);

    for (const output of currencyTransferOutputs) {
      const tagDestination = output.vdxftag == null ? undefined : new TxDestination(
        new UnknownID(decodeDestination(output.vdxftag, X_ADDR_VERSION)),
        TxDestination.TYPE_INDEX
      );
      if (output.address == null) throw new Error("Must specify address for all outputs");

      const valueMap = VerusIdInterface.getCurrencyValueMap(output);
      const valueCurrencies = Array.from(valueMap.keys());
      const isReserveTransfer = VerusIdInterface.isReserveTransferOutput(output);
      VerusIdInterface.validateCurrencyTransferOutput(output, chainId, isReserveTransfer);
      const nativeValue = valueMap.get(chainId) || new BN(0, 10);
      const feeCurrency = isReserveTransfer ?
        VerusIdInterface.getReserveTransferFeeCurrency(output, chainId) :
        chainId;
      const flags = isReserveTransfer ?
        VerusIdInterface.getReserveTransferFlags(output, valueCurrencies) :
        new BN(1, 10);
      const feeSatoshis = isReserveTransfer ?
        VerusIdInterface.getReserveTransferFeeSatoshis(output, flags) :
        new BN(0, 10);
      const reserveTransferDestination = isReserveTransfer ?
        VerusIdInterface.getReserveTransferDestination(output) :
        output.address;
      const gatewayLegFees = isReserveTransfer ?
        VerusIdInterface.getGatewayLegFees(reserveTransferDestination) :
        new BN(0, 10);
      const nativeFeeValue = isReserveTransfer && feeCurrency === chainId ? feeSatoshis.add(gatewayLegFees) : new BN(0, 10);
      const outputNativeValue = nativeValue.add(nativeFeeValue);

      if (isReserveTransfer) {
        if (valueMap.size !== 1) throw new Error("Reserve transfers require exactly one currency in their value map.");
        const reserveDestination = VerusIdInterface.getTxDestination(RESERVE_TRANSFER_DESTINATION);
        const { destCurrencyID, secondReserveID, destSystemID } = VerusIdInterface.getReserveTransferDestinationCurrency(output, valueCurrencies);
        const values = new CurrencyValueMap({
          valueMap,
          multivalue: valueMap.size > 1
        });

        const reserveTransfer = new ReserveTransfer({
          values,
          version: VerusIdInterface.getTokenOutputVersion(valueMap),
          flags,
          feeCurrencyID: feeCurrency,
          feeAmount: feeSatoshis,
          transferDestination: reserveTransferDestination,
          destCurrencyID,
          secondReserveID,
          destSystemID
        });
        const outMaster = new OptCCParams({
          version: new BN(3, 10),
          evalCode: new BN(EVALS.EVAL_NONE),
          m: new BN(1, 10),
          n: new BN(1, 10),
          destinations: [tagDestination || reserveDestination]
        });
        const outParams = new OptCCParams({
          version: new BN(3, 10),
          evalCode: new BN(EVALS.EVAL_RESERVE_TRANSFER),
          m: new BN(1, 10),
          n: new BN(1, 10),
          destinations: [reserveDestination],
          vData: [reserveTransfer.toBuffer()]
        });

        txb.addOutput(
          VerusIdInterface.createSmartTransactionOutputScript(outMaster, outParams),
          outputNativeValue.toNumber()
        );
      } else {
        const tokenValueMap = new Map(valueMap);

        tokenValueMap.delete(chainId);

        if (!tagDestination && tokenValueMap.size === 0 && output.address.typeNoFlags().eq(DEST_PKH)) {
          txb.addOutput(output.address.getAddressString(), outputNativeValue.toNumber());
        } else {
          const destination = VerusIdInterface.getTxDestination(output.address);
          const masterDestinations = tagDestination ? [tagDestination] : tokenValueMap.size === 0 ? [] : [destination];
          const outMaster = new OptCCParams({
            version: new BN(3, 10),
            evalCode: new BN(EVALS.EVAL_NONE),
            m: new BN(masterDestinations.length),
            n: new BN(masterDestinations.length),
            destinations: masterDestinations
          });
          const outParams = tokenValueMap.size === 0 ?
            new OptCCParams({
              version: new BN(3, 10),
              evalCode: new BN(EVALS.EVAL_NONE),
              m: new BN(1, 10),
              n: new BN(1, 10),
              destinations: [destination]
            }) :
            new OptCCParams({
              version: new BN(3, 10),
              evalCode: new BN(EVALS.EVAL_RESERVE_OUTPUT),
              m: new BN(1, 10),
              n: new BN(1, 10),
              destinations: [destination],
              vData: [new TokenOutput({
                values: new CurrencyValueMap({
                  valueMap: tokenValueMap,
                  multivalue: tokenValueMap.size > 1
                }),
                version: VerusIdInterface.getTokenOutputVersion(tokenValueMap)
              }).toBuffer()]
            });

          txb.addOutput(
            VerusIdInterface.createSmartTransactionOutputScript(outMaster, outParams),
            outputNativeValue.toNumber()
          );
        }
      }
    }

    return txb.buildIncomplete().toHex();
  }

  private static getExpectedSentFromCurrencyTransferOutputs(currencyTransferOutputs: CurrencyTransferOutput[]): Map<string, BigNumber> {
    const expectedSent = new Map<string, BigNumber>();

    for (const output of currencyTransferOutputs) {
      const valueMap = VerusIdInterface.getCurrencyValueMap(output);

      valueMap.forEach((value, currency) => {
        const satoshis = BigNumber(value.toString());

        if (expectedSent.has(currency)) expectedSent.set(currency, expectedSent.get(currency)!.plus(satoshis))
        else expectedSent.set(currency, satoshis)
      })
    }

    return expectedSent;
  }

  private static getDestinationFees(destination: TransferDestination): BigNumber {
    return BigNumber(VerusIdInterface.getGatewayLegFees(destination).toString());
  }

  private static getExpectedFeesFromCurrencyTransferOutputs(currencyTransferOutputs: CurrencyTransferOutput[], chainId: string): Map<string, BigNumber> {
    const expectedFees = new Map<string, BigNumber>();

    for (const output of currencyTransferOutputs) {
      const isReserveTransfer = VerusIdInterface.isReserveTransferOutput(output);

      if (!isReserveTransfer) continue;

      const valueCurrencies = Array.from(VerusIdInterface.getCurrencyValueMap(output).keys());
      VerusIdInterface.validateCurrencyTransferOutput(output, chainId, isReserveTransfer);
      const flags = VerusIdInterface.getReserveTransferFlags(output, valueCurrencies);
      const feeCurrency = VerusIdInterface.getReserveTransferFeeCurrency(output, chainId);
      const reserveTransferDestination = VerusIdInterface.getReserveTransferDestination(output);
      const outputFees = BigNumber(VerusIdInterface.getReserveTransferFeeSatoshis(output, flags).toString())
        .plus(VerusIdInterface.getDestinationFees(reserveTransferDestination));

      if (expectedFees.has(feeCurrency)) expectedFees.set(feeCurrency, expectedFees.get(feeCurrency)!.plus(outputFees))
      else expectedFees.set(feeCurrency, outputFees)
    }

    return expectedFees;
  }

  private static validateCurrencyTransferSent(validation: FundedCurrencyValidation, expectedSent: Map<string, BigNumber>) {
    const keys = new Set<string>([
      ...Object.keys(validation.sent ? validation.sent : {}),
      ...Array.from(expectedSent.keys())
    ]);

    keys.forEach(key => {
      const actual = BigNumber(validation.sent && validation.sent[key] != null ? validation.sent[key] : 0);
      const expected = expectedSent.get(key) || BigNumber(0);

      if (!actual.isEqualTo(expected)) {
        throw new Error("Sent currency delta does not match explicit currency transfer output for " + key + ".")
      }
    })
  }

  private static validateFees(
    validation: FundedCurrencyValidation,
    expectedExplicitFees: Map<string, BigNumber>,
    chainId: string,
    maxFee: number
  ) {
    const maxNativeFeeSatoshis = BigNumber(identityUpdateFeeCap(maxFee));

    if (!maxNativeFeeSatoshis.isFinite() || maxNativeFeeSatoshis.isNegative()) {
      throw new Error("Maximum fee must be a non-negative finite number.")
    }

    const keys = new Set<string>([
      chainId,
      ...Object.keys(validation.fees ? validation.fees : {}),
      ...Array.from(expectedExplicitFees.keys())
    ]);

    keys.forEach(key => {
      const actual = BigNumber(validation.fees && validation.fees[key] != null ? validation.fees[key] : 0);
      const expectedExplicitFee = expectedExplicitFees.get(key) || BigNumber(0);

      if (actual.isLessThan(expectedExplicitFee)) {
        throw new Error("Fee is lower than explicit fee output for " + key + ".")
      }

      if (key === chainId) {
        if (actual.isGreaterThan(maxNativeFeeSatoshis)) {
          throw new Error("Fee exceeds maximum permissable fee value.")
        }
      } else if (!actual.isEqualTo(expectedExplicitFee)) {
        throw new Error("Unexpected fee currency delta for " + key + ".")
      }
    })
  }

  private static getFundingUtxosFromTransaction(
    fundedTxHex: string,
    utxoList: AddressUtxos
  ): AddressUtxos {
    const fundedTx = Transaction.fromHex(fundedTxHex, networks.verus);
    const utxosUsed: AddressUtxos = [];

    fundedTx.ins.forEach((input: {
      hash: Buffer,
      index: number,
      script: Buffer,
      sequence: BigNumber,
      witness: Array<any>
    }) => {
      const inputFromList = utxoList.find(utxo => {
        const inputHash = Buffer.from(input.hash).reverse().toString('hex');

        return utxo.txid === inputHash && utxo.outputIndex === input.index;
      });

      if (inputFromList) {
        utxosUsed.push(inputFromList);
      } else throw new Error("Input not found in UTXO list");
    })

    return utxosUsed;
  }

  private async getVerifiedFundingUtxosFromTransaction(
    fundedTxHex: string,
    utxoList: AddressUtxos,
    allowUnverifiedPrevouts: boolean = false
  ): Promise<AddressUtxos> {
    assertUnverifiedPrevoutsAllowed(allowUnverifiedPrevouts);
    if (allowUnverifiedPrevouts) return VerusIdInterface.getFundingUtxosFromTransaction(fundedTxHex, utxoList);

    const fundedTx = fundingTransaction(fundedTxHex);
    const seen = new Set<string>();
    const txCache: Map<string, typeof Transaction> = new Map();
    const utxosUsed: AddressUtxos = [];

    for (const input of fundedTx.ins as Array<{
      hash: Buffer,
      index: number,
      script: Buffer,
      sequence: BigNumber,
      witness: Array<any>
    }>) {
      const inputHash = Buffer.from(input.hash).reverse().toString('hex');
      const outpoint = `${inputHash}:${input.index}`;
      if (seen.has(outpoint)) throw new Error("Duplicate funding outpoint.");
      seen.add(outpoint);
      const inputFromList = utxoList.find(utxo => utxo.txid === inputHash && utxo.outputIndex === input.index);

      if (!inputFromList) throw new Error("Input not found in UTXO list");

      let prevTx = txCache.get(inputHash);

      if (prevTx == null) {
        const rawTxRes = await this.interface.getRawTransaction(inputHash, 0);

        if (rawTxRes.error) throw new Error("Couldn't verify prevout " + inputHash + ": " + rawTxRes.error.message);

        const rawTx = rawTxRes.result;
        const rawTxHex = typeof rawTx === "string" ? rawTx : rawTx.hex;

        if (typeof rawTxHex !== "string") throw new Error("Couldn't verify prevout " + inputHash + ": missing raw transaction hex.");

        prevTx = fundingTransaction(rawTxHex);

        if (prevTx.getId() !== inputHash) {
          throw new Error("Prevout transaction hash mismatch for " + inputHash + ".");
        }

        txCache.set(inputHash, prevTx);
      }

      const prevOut = prevTx.outs[input.index];

      if (prevOut == null) throw new Error("Prevout " + inputHash + " index " + input.index + " not found.");

      utxosUsed.push({
        ...inputFromList,
        script: prevOut.script.toString('hex'),
        satoshis: prevOut.value,
        rawTransaction: prevTx.toHex()
      });
    }

    return utxosUsed;
  }

  private static combineUnfundedTransactions(baseTxHex: string, outputsTxHex: string): string {
    const baseTx = Transaction.fromHex(baseTxHex, networks.verus);
    const outputsTx = Transaction.fromHex(outputsTxHex, networks.verus);

    if (baseTx.ins.length !== 0) throw new Error("Identity update transaction must be unfunded before combining currency transfer outputs.");
    if (outputsTx.ins.length !== 0) throw new Error("Currency transfer transaction must be unfunded before combining.");

    outputsTx.outs.forEach((output: { value: number, script: Buffer }) => {
      baseTx.outs.push(output)
    })

    return baseTx.toHex();
  }

  private static validateCompletedIdentityUpdateTransaction(
    fundedTxHex: string,
    completedTxHex: string,
    identityTransaction: typeof Transaction,
    identityVout: number
  ) {
    const fundedTx = Transaction.fromHex(fundedTxHex, networks.verus);
    const completedTx = Transaction.fromHex(completedTxHex, networks.verus);

    if (completedTx.outs.length !== fundedTx.outs.length) {
      throw new Error("Completed identity update output count does not match funded transaction.")
    }

    for (let i = 0; i < fundedTx.outs.length; i++) {
      if (completedTx.outs[i].value !== fundedTx.outs[i].value ||
          Buffer.from(completedTx.outs[i].script).toString('hex') !== Buffer.from(fundedTx.outs[i].script).toString('hex')) {
        throw new Error("Completed identity update outputs do not match funded transaction.")
      }
    }

    if (completedTx.ins.length !== fundedTx.ins.length + 1) {
      throw new Error("Completed identity update input count does not match funded transaction plus identity input.")
    }

    for (let i = 0; i < fundedTx.ins.length; i++) {
      if (Buffer.from(completedTx.ins[i].hash).toString('hex') !== Buffer.from(fundedTx.ins[i].hash).toString('hex') ||
          completedTx.ins[i].index !== fundedTx.ins[i].index ||
          completedTx.ins[i].sequence !== fundedTx.ins[i].sequence) {
        throw new Error("Completed identity update funding inputs do not match funded transaction.")
      }
    }

    const identityInput = completedTx.ins[fundedTx.ins.length];
    const expectedIdentityInputHash = Buffer.from(identityTransaction.getId(), 'hex').reverse();

    if (Buffer.from(identityInput.hash).toString('hex') !== expectedIdentityInputHash.toString('hex') || identityInput.index !== identityVout) {
      throw new Error("Completed identity update does not spend the expected identity output.")
    }
  }

  private static completeIdentityUpdateTransaction(
    fundedTxHex: string,
    utxoList: AddressUtxos,
    identityTransaction: typeof Transaction,
    identityVout: number
  ): string {
    const completeIdentityUpdate: string = completeFundedIdentityUpdate(
      fundedTxHex,
      networks.verus,
      utxoList.map(x => Buffer.from(x.script, 'hex')),
      {
        hash: Buffer.from(identityTransaction.getId(), 'hex').reverse(),
        index: identityVout,
        script: identityTransaction.outs[identityVout].script,
        sequence: 4294967295
      }
    )

    VerusIdInterface.validateCompletedIdentityUpdateTransaction(
      fundedTxHex,
      completeIdentityUpdate,
      identityTransaction,
      identityVout
    );

    return completeIdentityUpdate;
  }

  private static getIdentityDefinitionUtxo(
    identityAddress: string,
    identityTransaction: typeof Transaction,
    identityVout: number,
    identityTransactionHeight: number
  ): AddressUtxo {
    return {
      address: identityAddress,
      txid: identityTransaction.getId(),
      outputIndex: identityVout,
      script: identityTransaction.outs[identityVout].script.toString('hex'),
      satoshis: identityTransaction.outs[identityVout].value,
      rawTransaction: identityTransaction.toHex(),
      height: identityTransactionHeight,
      isspendable: false,
      blocktime: 0 // Filled in to avoid getblock call because blocktime is not currently checked for the ID definition utxo
    }
  }

  private static validateIdentityPrimaryAddress(identity: Identity, expectedPrimaryAddress?: string) {
    if (expectedPrimaryAddress == null) return;

    // Binary content need not have a lossless daemon JSON representation.
    const primaryAddresses = (identity.primaryAddresses || []).map(address => address.toAddress());

    if (primaryAddresses.length !== 1 || primaryAddresses[0] !== expectedPrimaryAddress) {
      throw new Error("Identity primary address must be exactly " + expectedPrimaryAddress + ".")
    }
  }

  /** Validate definitions returned for required revocation/recovery authorities. */
  private async validateIdentityUpdateAuthorities(
    authorities: LocalIdentityUpdateResult["requiredAuthorities"]
  ): Promise<void> {
    for (const authority of authorities) {
      const response = await this.interface.getIdentity(authority.address);

      try {
        if (response.error || !response.result) {
          throw new Error("Missing authority");
        }

        // Check the RPC value before parsing can normalize a malformed version.
        const rawVersion = response.result.identity.version;
        if (
          !Number.isInteger(rawVersion) ||
          rawVersion! < 1 ||
          rawVersion! > 3
        ) {
          throw new Error("Invalid authority version");
        }

        const definition = Identity.fromJson(response.result.identity as any);
        validateIdentityVersion(definition.version);

        // Validate the signing threshold and version-specific authority fields.
        if (!BN.isBN(definition.minSigs)) {
          throw new Error("Missing authority threshold");
        }

        validateIdentityPrimaryAddresses(
          definition.primaryAddresses,
          definition.minSigs
        );

        if (definition.version.gten(2)) {
          validAddress(definition.revocationAuthority.toAddress()!, true);
          validAddress(definition.recoveryAuthority.toAddress()!, true);
        }

        // Bind the returned definition to the requested authority address.
        if (definition.getIdentityAddress() !== authority.address) {
          throw new Error("Wrong authority");
        }
      } catch (_) {
        throw new Error(
          `Identity ${authority.role} authority does not exist on the configured chain.`
        );
      }
    }
  }

  /**
   * Build or verify an unfunded update against the raw identity being spent.
   * Use one height/expiry context for identity edits, evidence, and verification.
   */
  private async prepareIdentityUpdateTransaction(
    identity: Identity | IdentityUpdateRequestDetails,
    rawIdentityTransaction: string,
    currentHeight?: number,
    updateIdentityTransactionHex?: string,
    parseVdxfObjects: boolean = true,
    isTestnet = false,
    decryptData?: IdentityUpdateDataDecryptor,
    localUploadCrypto?: LocalIdentityUploadCrypto,
    chainIAddr?: string
  ): Promise<PreparedIdentityUpdateTransaction> {
    // Detach caller-owned state before invoking RPC or wallet callbacks.
    identity = snapshotRequestValue(identity);
    localUploadCrypto = captureLocalIdentityUploadCrypto(localUploadCrypto);
    decryptData = decryptData || localUploadCrypto?.decryptData;

    // Reject unsupported request fields and uploads before any external work.
    if (identity instanceof IdentityUpdateRequestDetails) {
      if (
        !BN.isBN(identity.flags) ||
        identity.flags.isNeg() ||
        identity.flags.gtn(31)
      ) {
        throw new Error("Unsupported identity update request flags.");
      }

      if (identity.expires() || identity.expiryHeight !== undefined) {
        if (
          !BN.isBN(identity.expiryHeight) ||
          identity.expiryHeight.isNeg() ||
          identity.expiryHeight.bitLength() > 32
        ) {
          throw new Error("Invalid identity update request expiry height.");
        }
      }

      if (identity.containsSystem() || identity.systemID !== undefined) {
        if (!(identity.systemID instanceof IdentityID)) {
          throw new Error("Invalid identity update request system.");
        }

        validAddress(identity.systemID.toAddress()!, true);
      }

      if (
        (identity.containsTxid() || identity.txid !== undefined) &&
        (!Buffer.isBuffer(identity.txid) || identity.txid.length !== 32)
      ) {
        throw new Error("Invalid identity update request txid.");
      }

      const partial = identity.identity;

      if (!(partial instanceof PartialIdentity)) {
        throw new Error("Identity update request requires a partial identity.");
      }

      dropEmptyIdentityContent(partial);
      validatePartialIdentityDefinition(partial);
      validateLocalIdentityUploadRequest(identity, isTestnet);

      // Uploads need decryption; local construction also needs encryption.
      if (
        identity.containsSignData() &&
        !updateIdentityTransactionHex &&
        !localUploadCrypto
      ) {
        throw new Error(
          "Local identity data uploads require wallet crypto callbacks."
        );
      }

      if (identity.containsSignData() && typeof decryptData !== "function") {
        throw new Error("Identity data uploads require a decryption callback.");
      }
    }

    // Select the chain context once so lock normalization and tx expiry agree.
    let height = currentHeight;

    if (height == null) {
      // Lock consensus uses the active chain's next block. A peer-reported
      // longest chain can be ahead while this endpoint is still synchronizing.
      const response = await this.interface.getInfo();

      if (response.error) {
        throw new Error(response.error.message);
      }

      height = response.result?.blocks;
    }

    if (
      !Number.isSafeInteger(height) ||
      height! < 0 ||
      height! + 20 >= 500000000
    ) {
      throw new Error("Invalid identity update preparation height.");
    }

    let expiryHeight = height + 20;

    if (
      identity instanceof IdentityUpdateRequestDetails &&
      identity.expiryHeight !== undefined
    ) {
      if (identity.expiryHeight.lte(new BN(height))) {
        throw new Error("Identity update request has expired.");
      }

      expiryHeight = Math.min(expiryHeight, identity.expiryHeight.toNumber());
    }

    // A supplied template fixes the expiry used for every subsequent lock check.
    if (
      identity instanceof IdentityUpdateRequestDetails &&
      updateIdentityTransactionHex
    ) {
      validateIdentityUpdateTransactionSize(updateIdentityTransactionHex);
      const supplied = fundingTransaction(updateIdentityTransactionHex);
      verifyTransparentTransaction(supplied);

      if (
        !Number.isInteger(supplied.expiryHeight) ||
        supplied.expiryHeight < height + MIN_IDENTITY_UPDATE_EXPIRY_DELTA ||
        supplied.expiryHeight >= 500000000 ||
        supplied.expiryHeight > height + MAX_IDENTITY_UPDATE_EXPIRY_DELTA ||
        (identity.expiryHeight !== undefined &&
          identity.expiryHeight.lt(new BN(supplied.expiryHeight)))
      ) {
        throw new Error(
          "Supplied identity update expiry must be 4 to 40 blocks ahead and within the request expiry."
        );
      }

      expiryHeight = supplied.expiryHeight;
    }

    if (expiryHeight < height + MIN_IDENTITY_UPDATE_EXPIRY_DELTA) {
      throw new Error(
        "Identity update expiry must be at least 4 blocks ahead to satisfy daemon relay policy."
      );
    }

    const chainId = chainIAddr || (await this.getChainId());
    validAddress(chainId, true);

    if (
      identity instanceof IdentityUpdateRequestDetails &&
      identity.systemID !== undefined &&
      identity.systemID.toAddress() !== chainId
    ) {
      throw new Error(
        "Identity update request system does not match the configured chain."
      );
    }

    const identityTransaction = fundingTransaction(rawIdentityTransaction);
    let unfundedTxHex: string;
    let identityAddress: string;
    let vout = -1;
    let identityOnOutput: Identity;

    if (identity instanceof Identity) {
      // Full identities describe final state: validate the transition without
      // applying the partial-request normalization rules.
      validateSupportedIdentityUpdateState(identity);
      identityAddress = identity.getIdentityAddress();

      const identityFromIdTx = VerusIdInterface.getIdentityFromIdTx(
        identityTransaction,
        identityAddress,
        false
      );
      validateSupportedIdentityUpdateState(identityFromIdTx.identity);
      dropEmptyIdentityContent(identity);

      const requiredAuthorities = validateFullIdentityUpdate(
        identityFromIdTx.identity,
        identity,
        {
          chainId,
          nextBlockHeight: height + 1,
          expiryHeight,
        }
      );
      await this.validateIdentityUpdateAuthorities(requiredAuthorities);

      unfundedTxHex = createUnfundedIdentityUpdate(
        identity.toBuffer().toString("hex"),
        networks.verus,
        expiryHeight
      );
      vout = identityFromIdTx.vout;
      identityOnOutput = identity;
    } else if (identity instanceof IdentityUpdateRequestDetails) {
      if (
        (identity.containsTxid() || identity.txid !== undefined) &&
        identity.getTxidString() !== identityTransaction.getId()
      ) {
        throw new Error(
          "Identity update request txid does not match the txid of the identity transaction"
        );
      }

      identityAddress = identity.getIdentityAddress(isTestnet);

      // Raw source bytes, rather than aggregated RPC JSON, are the merge base.
      const source = VerusIdInterface.getIdentityFromIdTx(
        identityTransaction,
        identityAddress,
        false
      );
      vout = source.vout;
      verifyIdentityDefinitionOutput(
        identityTransaction.outs[vout],
        identityAddress
      );

      const merged = applyLocalIdentityUpdate(
        source.identity,
        identity.identity!,
        {
          chainId,
          nextBlockHeight: height + 1,
          expiryHeight,
          hasDataUploads: identity.containsSignData(),
        }
      );
      await this.validateIdentityUpdateAuthorities(merged.requiredAuthorities);
      const expectedIdentity = merged.identity;

      // Keep the expected ordinary edit separate from generated upload references.
      // Both supplied and local templates are checked against it below.
      if (updateIdentityTransactionHex) {
        unfundedTxHex = updateIdentityTransactionHex;
      } else {
        const constructedIdentity =
          snapshotRequestValue(expectedIdentity);
        const evidence = identity.containsSignData()
          ? await buildLocalIdentityUpdateData({
              request: identity,
              chainId,
              crypto: localUploadCrypto!,
            })
          : { outputs: [], contentMultiMap: new Map() };

        for (const [key, values] of evidence.contentMultiMap) {
          constructedIdentity.contentMultiMap.kvContent.set(key, values);
        }

        validateIdentityDefinition(constructedIdentity);
        const local = fundingTransaction(
          createUnfundedIdentityUpdate(
            constructedIdentity.toBuffer().toString("hex"),
            networks.verus,
            expiryHeight
          )
        );

        // References were built for evidence starting at output zero.
        local.outs = [...evidence.outputs, ...local.outs];
        unfundedTxHex = local.toHex();
      }

      validateIdentityUpdateTransactionSize(unfundedTxHex);
      const template = fundingTransaction(unfundedTxHex);
      verifyTransparentTransaction(template);

      // Supplied daemon templates can include the old identity input. Funding
      // adds that verified input itself after validating the output plan.
      template.ins = [];
      unfundedTxHex = template.toHex();

      const output = VerusIdInterface.getIdentityFromIdTx(
        template,
        identityAddress,
        false,
        true
      );
      identityOnOutput = output.identity;

      // Remove upload entries from this comparison copy so ordinary fields can
      // be checked separately. Verify uploads against the original request below.
      const ordinary = snapshotRequestValue(identityOnOutput);

      if (identity.containsSignData()) {
        for (const [key] of identity.signDataMap!.entries()) {
          ordinary.contentMultiMap.kvContent.deleteByAddress(key.toAddress());
        }
      }

      const actualPrivate = ordinary.privateAddresses || [];
      const expectedPrivate = expectedIdentity.privateAddresses || [];

      if (
        actualPrivate.length !== expectedPrivate.length ||
        actualPrivate.some(
          (value, index) =>
            !value.toBuffer().equals(expectedPrivate[index].toBuffer())
        )
      ) {
        throw new Error(
          "Private addresses in identity transaction do not match the requested update."
        );
      }

      if (
        !ordinary.contentMultiMap
          .toBuffer()
          .equals(expectedIdentity.contentMultiMap.toBuffer())
      ) {
        throw new Error(
          "Unexpected contentmultimap entries in identity transaction"
        );
      }

      if (!ordinary.toBuffer().equals(expectedIdentity.toBuffer())) {
        throw new Error(
          "Identity update request changes or unchanged identity properties do not match the identity transaction."
        );
      }

      if (!identity.containsSignData() && template.outs.length !== 1) {
        throw new Error("Expected only one output in identity update request");
      }

      // Authenticate and decrypt every requested upload before funding.
      if (identity.containsSignData()) {
        await verifyIdentityUpdateData(
          identity,
          unfundedTxHex,
          decryptData!,
          chainId
        );
      }
    } else {
      throw new Error("Invalid identity type");
    }

    // Even unfunded results must contain a canonical, zero-value definition.
    // Return the decoded output so later policy checks use the actual bytes.
    validateIdentityUpdateTransactionSize(unfundedTxHex);
    const outputTransaction = fundingTransaction(unfundedTxHex);
    verifyTransparentTransaction(outputTransaction);
    const outputDefinition = VerusIdInterface.getIdentityFromIdTx(
      outputTransaction,
      identityAddress,
      parseVdxfObjects,
      true
    );
    verifyIdentityDefinitionOutput(
      outputTransaction.outs[outputDefinition.vout],
      identityAddress,
      true
    );
    identityOnOutput = outputDefinition.identity;

    verifyIdentityDefinitionOutput(
      identityTransaction.outs[vout],
      identityAddress
    );

    return {
      height,
      expiryHeight,
      chainId,
      identityTransaction,
      identityAddress,
      identityOnOutput,
      unfundedTxHex,
      vout,
    };
  }

  // When using this function with a remote RPC server, PLEASE USE THE VERUSID DECODED FROM rawIdentityTransaction
  // AS YOUR BASE FOR PASSING IN THE IDENTITY PARAMETER (what you want to update). Otherwise if you're using an
  // untrusted server to get your identity base and then editing, you could be updating an ID with data you don't
  // want to update.
  async createUpdateIdentityTransaction(
    identity: Identity | IdentityUpdateRequestDetails,
    changeAddress: string,
    rawIdentityTransaction: string,
    identityTransactionHeight: number,
    utxoList?: GetAddressUtxosResponse["result"],
    chainIAddr?: string,
    maxFee?: number,
    fundRawTransactionResult?: FundRawTransactionResponse["result"],
    currentHeight?: number,
    updateIdentityTransactionHex?: string,
    parseVdxfObjects: boolean = true,
    isTestnet = false, // This parameter is only necessary if you pass in an IdentityUpdateRequestDetails
    allowUnverifiedPrevouts: boolean = false,
    decryptData?: IdentityUpdateDataDecryptor,
    localUploadCrypto?: LocalIdentityUploadCrypto
  ): Promise<IdentityUpdateTransactionResult> {
    assertUnverifiedPrevoutsAllowed(allowUnverifiedPrevouts);
    if (maxFee !== undefined) identityUpdateFeeCap(maxFee);
    const utxos = utxoList == null ? undefined : snapshotRequestValue(getUtxos(utxoList));
    fundRawTransactionResult = snapshotRequestValue(fundRawTransactionResult);
    const preparedIdentityUpdate = await this.prepareIdentityUpdateTransaction(
      identity,
      rawIdentityTransaction,
      currentHeight,
      updateIdentityTransactionHex,
      parseVdxfObjects,
      isTestnet,
      decryptData,
      localUploadCrypto,
      chainIAddr
    );

    const feeLimit = maxFee === undefined ? defaultIdentityUpdateFeeCap(preparedIdentityUpdate.unfundedTxHex) : maxFee;
    let fundedTxHex;

    if (utxos == null) {
      fundedTxHex = preparedIdentityUpdate.unfundedTxHex;
    } else if (fundRawTransactionResult == null) {
      const _fundRawTxRes = await this.interface.fundRawTransaction(
        preparedIdentityUpdate.unfundedTxHex,
        utxos.map(utxo => {
          return {
            voutnum: utxo.outputIndex,
            txid: utxo.txid,
          };
        }),
        changeAddress
      );

      if (_fundRawTxRes.error) throw new Error("Couldn't fund raw transaction")
      else fundedTxHex = _fundRawTxRes.result.hex;
    } else fundedTxHex = fundRawTransactionResult.hex;

    validateIdentityUpdateTransactionSize(fundedTxHex);
    const chainId = preparedIdentityUpdate.chainId;
    const deltas: Map<string, BigNumber> = new Map();

    if (utxos) {
      const verifiedFundingUtxos = await this.getVerifiedFundingUtxosFromTransaction(
        fundedTxHex,
        utxos,
        allowUnverifiedPrevouts
      );
      const validation: FundedCurrencyValidation = validateFundedCurrencyTransfer(
        chainId,
        fundedTxHex,
        preparedIdentityUpdate.unfundedTxHex,
        changeAddress,
        networks.verus,
        verifiedFundingUtxos
      );

      if (!validation.valid) throw new Error(validation.message);

      VerusIdInterface.validateNoUnexpectedCurrencySent(validation);
      VerusIdInterface.validateFees(validation, new Map(), chainId, feeLimit);
      VerusIdInterface.addValidationFeesToDeltas(validation, deltas);

      const completeIdentityUpdate = VerusIdInterface.completeIdentityUpdateTransaction(
        fundedTxHex,
        verifiedFundingUtxos,
        preparedIdentityUpdate.identityTransaction,
        preparedIdentityUpdate.vout
      );

      verifiedFundingUtxos.push(VerusIdInterface.getIdentityDefinitionUtxo(
        preparedIdentityUpdate.identityAddress,
        preparedIdentityUpdate.identityTransaction,
        preparedIdentityUpdate.vout,
        identityTransactionHeight
      ))

      const fundingApproval = createIdentityUpdateFundingApproval({
        txHex: completeIdentityUpdate, unfundedTxHex: preparedIdentityUpdate.unfundedTxHex,
        systemId: chainId, changeAddress, nativeFee: validation.fees?.[chainId] || "0",
        fees: {...validation.fees}, explicitFees: {}, maxFee: identityUpdateFeeCap(feeLimit),
        identity: {txid: preparedIdentityUpdate.identityTransaction.getId(), outputIndex: preparedIdentityUpdate.vout,
          identityAddress: preparedIdentityUpdate.identityAddress},
      }, verifiedFundingUtxos, allowUnverifiedPrevouts, {
        chainId, nextBlockHeight: preparedIdentityUpdate.height + 1,
      });

      return {
        hex: completeIdentityUpdate,
        utxos: verifiedFundingUtxos,
        identity: preparedIdentityUpdate.identityOnOutput,
        deltas,
        fundingApproval
      };
    } else {
      return {
        hex: fundedTxHex,
        utxos: [],
        identity: preparedIdentityUpdate.identityOnOutput,
        deltas
      };
    }
  }

  /**
   * Update existing identities atomically, with one verified funding plan.
   * Inline content is supported; uploads need separately rebased evidence links.
   * Signing and live authority/UTXO checks remain the caller's responsibility.
   */
  async createUpdateIdentitiesTransaction(
    updates: IdentityUpdateBatchEntry[],
    changeAddress: string,
    utxoList: GetAddressUtxosResponse["result"],
    options: IdentityUpdatesTransactionOptions = {}
  ): Promise<IdentityUpdatesTransactionResult> {
    // Capture every requested edit before any RPC or funding callback can run.
    updates = snapshotRequestValue(updates);
    options = snapshotRequestValue(options);
    const utxos = snapshotRequestValue(getUtxos(utxoList));
    if (!Array.isArray(updates) || updates.length < MIN_IDENTITY_UPDATE_COUNT) {
      throw new Error(
        "An atomic identity update requires at least one existing identity."
      );
    }
    validAddress(changeAddress);
    if (options.maxFee !== undefined) identityUpdateFeeCap(options.maxFee);
    const supportedOptions = new Set([
      "chainIAddr",
      "maxFee",
      "fundRawTransactionResult",
      "currentHeight",
      "parseVdxfObjects",
      "isTestnet",
      "currencyTransferOutputs",
      "useAllFundingInputs",
      "nativeFee",
    ]);
    if (Object.keys(options).some((key) => !supportedOptions.has(key))) {
      throw new Error(
        "Unsupported atomic identity update option; uploads and external templates are not supported."
      );
    }
    if (
      options.useAllFundingInputs !== undefined &&
      typeof options.useAllFundingInputs !== "boolean"
    ) {
      throw new Error("Invalid all-input funding option.");
    }
    if (options.nativeFee !== undefined && !options.useAllFundingInputs) {
      throw new Error("An exact native fee requires local all-input funding.");
    }
    if (options.useAllFundingInputs && options.fundRawTransactionResult != null) {
      throw new Error(
        "Local all-input funding cannot use an external funding result."
      );
    }
    for (const update of updates) {
      if (
        !update ||
        !Number.isSafeInteger(update.identityTransactionHeight) ||
        update.identityTransactionHeight < 1
      ) {
        throw new Error(
          "Atomic updates require confirmed existing identity definitions."
        );
      }
      if (
        update.identity instanceof IdentityUpdateRequestDetails &&
        (update.identity.containsSignData() ||
          update.identity.signDataMap?.size)
      ) {
        throw new Error(
          "Atomic identity updates currently support inline content only."
        );
      }
    }

    const prepared: PreparedIdentityUpdateTransaction[] = [];
    const identityAddresses = new Set<string>();
    const identityOutpoints = new Set<string>();
    for (const update of updates) {
      const first = prepared[0];
      const next = await this.prepareIdentityUpdateTransaction(
        update.identity,
        update.rawIdentityTransaction,
        first?.height ?? options.currentHeight,
        undefined,
        options.parseVdxfObjects ?? true,
        options.isTestnet ?? false,
        undefined,
        undefined,
        first?.chainId ?? options.chainIAddr
      );
      if (
        (first && next.expiryHeight !== first.expiryHeight) ||
        update.identityTransactionHeight > next.height
      ) {
        throw new Error(
          "Atomic identity updates require one current height and expiry."
        );
      }
      if (next.identityOnOutput.systemId.toAddress() !== next.chainId) {
        throw new Error(
          "Atomic identity updates must belong to the configured system."
        );
      }
      const outpoint = `${next.identityTransaction.getId()}:${next.vout}`;
      if (
        identityAddresses.has(next.identityAddress) ||
        identityOutpoints.has(outpoint)
      ) {
        throw new Error(
          "Duplicate identity or definition outpoint in atomic update."
        );
      }
      identityAddresses.add(next.identityAddress);
      identityOutpoints.add(outpoint);
      prepared.push(next);
    }

    const { chainId, height, expiryHeight } = prepared[0];
    let unfundedTxHex = prepared[0].unfundedTxHex;
    for (const next of prepared.slice(1)) {
      unfundedTxHex = VerusIdInterface.combineUnfundedTransactions(
        unfundedTxHex,
        next.unfundedTxHex
      );
    }
    const transfers = options.currencyTransferOutputs ?? [];
    if (options.useAllFundingInputs) {
      for (const output of transfers) {
        const values = VerusIdInterface.getCurrencyValueMap(output);
        if (
          VerusIdInterface.isReserveTransferOutput(output) ||
          values.size !== 1 ||
          !values.has(chainId) ||
          !(output.address?.type.eq(DEST_PKH) || output.address?.type.eq(DEST_ID))
        ) {
          throw new Error(
            "Local all-input funding supports ordinary native transfers only."
          );
        }
      }
    }
    if (transfers.length) {
      unfundedTxHex = VerusIdInterface.combineUnfundedTransactions(
        unfundedTxHex,
        VerusIdInterface.createUnfundedCurrencyTransferTransaction(
          chainId,
          transfers,
          expiryHeight
        )
      );
    }
    validateIdentityUpdateTransactionSize(unfundedTxHex);
    const explicitFees =
      VerusIdInterface.getExpectedFeesFromCurrencyTransferOutputs(
        transfers,
        chainId
      );
    const defaultFee = defaultIdentityUpdateFeeCap(
      unfundedTxHex,
      (explicitFees.get(chainId) || new BigNumber(0)).toFixed(0)
    );
    const feeLimit = options.maxFee ?? defaultFee;

    // Identities authorize their own transitions and never contribute a balance.
    // Only the ordinary funding inputs are passed to the funding provider.
    if (
      utxos.some((input) =>
        identityOutpoints.has(`${input.txid}:${input.outputIndex}`)
      )
    ) {
      throw new Error(
        "Identity definition inputs cannot also be funding candidates."
      );
    }
    let fundedTxHex = options.fundRawTransactionResult?.hex;
    let localFundingInputs: AddressUtxos | undefined;
    if (options.useAllFundingInputs) {
      if (!utxos.length)
        throw new Error(
          "Local all-input funding requires native funding inputs."
        );
      const local = fundingTransaction(unfundedTxHex);
      for (const input of utxos) {
        local.addInput(
          Buffer.from(input.txid, "hex").reverse(),
          input.outputIndex
        );
      }
      // Resolve every amount and script from its real previous transaction.
      // Never sweep a reported balance or use the caller's cap as the fee.
      localFundingInputs = await this.getVerifiedFundingUtxosFromTransaction(
        local.toHex(),
        utxos,
        false
      );
      let total = new BigNumber(0);
      for (const input of localFundingInputs) {
        const keyAddress = KeyID.fromAddress(input.address).toAddress();
        if (
          !Buffer.from(input.script, "hex").equals(
            address.toOutputScript(keyAddress, networks.verus)
          )
        ) {
          throw new Error(
            "Local all-input funding requires ordinary native address outputs; reserve inputs are unsupported."
          );
        }
        total = total.plus(nativeAmount(input.satoshis));
      }
      nativeAmount(total.toNumber());
      const selectedFee =
        options.nativeFee === undefined
          ? fundingAmount(identityUpdateFeeCap(defaultFee))
          : fundingAmount(options.nativeFee);
      if (selectedFee.gt(fundingAmount(identityUpdateFeeCap(feeLimit)))) {
        throw new Error(
          "Locally selected native fee exceeds the approved cap."
        );
      }
      // Planned identity outputs carry no balance. Native payments, including
      // an owner's future fee reserve, are paid before sweeping the remainder.
      const payments = local.outs.reduce(
        (sum: BigNumber, output: { value: number }) =>
          sum.plus(nativeAmount(output.value)),
        new BigNumber(0)
      );
      const change = total.minus(payments).minus(selectedFee);
      if (change.isNegative())
        throw new Error(
          "Insufficient native balance for payments and the selected fee."
        );
      if (change.gt(0)) {
        // Reuse the canonical payment builder so change can belong to an
        // identity as well as a transparent key, without changing its policy.
        const output = paymentOutput(
          changeAddress,
          { [chainId]: change.toFixed(0) },
          chainId,
          "change"
        );
        local.outs.push({
          value: nativeAmount(Number(output.value)).toNumber(),
          script: Buffer.from(output.scriptHex, "hex"),
        });
      }
      fundedTxHex = local.toHex();
    } else if (fundedTxHex === undefined) {
      const funded = await this.interface.fundRawTransaction(
        unfundedTxHex,
        utxos.map((input) => ({
          txid: input.txid,
          voutnum: input.outputIndex,
        })),
        changeAddress
      );
      if (funded.error) throw new Error("Couldn't fund raw transaction");
      fundedTxHex = funded.result.hex;
    }
    if (typeof fundedTxHex !== "string")
      throw new Error("Missing funded transaction bytes.");
    validateIdentityUpdateTransactionSize(fundedTxHex);
    const verifiedInputs =
      localFundingInputs ??
      (await this.getVerifiedFundingUtxosFromTransaction(
        fundedTxHex,
        utxos,
        false
      ));
    const validation: FundedCurrencyValidation = validateFundedCurrencyTransfer(
      chainId,
      fundedTxHex,
      unfundedTxHex,
      changeAddress,
      networks.verus,
      verifiedInputs
    );
    if (!validation.valid) throw new Error(validation.message);
    VerusIdInterface.validateCurrencyTransferSent(
      validation,
      VerusIdInterface.getExpectedSentFromCurrencyTransferOutputs(transfers)
    );
    VerusIdInterface.validateFees(validation, explicitFees, chainId, feeLimit);
    const deltas: Map<string, BigNumber> = new Map();
    VerusIdInterface.addValidationFeesToDeltas(validation, deltas);
    VerusIdInterface.addValidationSentToDeltas(validation, deltas);

    let completedTxHex = fundedTxHex;
    for (const [index, next] of prepared.entries()) {
      // Reuse the checked single-input append operation for every definition.
      completedTxHex = VerusIdInterface.completeIdentityUpdateTransaction(
        completedTxHex,
        verifiedInputs,
        next.identityTransaction,
        next.vout
      );
      verifiedInputs.push(
        VerusIdInterface.getIdentityDefinitionUtxo(
          next.identityAddress,
          next.identityTransaction,
          next.vout,
          updates[index].identityTransactionHeight
        )
      );
    }
    const fundingApproval = createIdentityUpdateFundingApproval(
      {
        txHex: completedTxHex,
        unfundedTxHex,
        systemId: chainId,
        changeAddress,
        nativeFee: validation.fees?.[chainId] || "0",
        fees: { ...validation.fees },
        explicitFees: Object.fromEntries(
          [...explicitFees].map(([id, value]) => [id, value.toFixed(0)])
        ),
        maxFee: identityUpdateFeeCap(feeLimit),
        identities: prepared.map((next) => ({
          txid: next.identityTransaction.getId(),
          outputIndex: next.vout,
          identityAddress: next.identityAddress,
        })),
      },
      verifiedInputs,
      false,
      { chainId, nextBlockHeight: height + 1 }
    );

    const completed = fundingTransaction(completedTxHex);
    return {
      hex: completedTxHex,
      utxos: verifiedInputs,
      deltas,
      fundingApproval,
      identities: prepared.map((next) =>
        VerusIdInterface.getIdentityFromIdTx(
          completed,
          next.identityAddress,
          options.parseVdxfObjects ?? true
        )
      ),
    };
  }

  async createUpdateIdentityWithCurrencyTransferTransaction(
    identity: Identity | IdentityUpdateRequestDetails,
    changeAddress: string,
    rawIdentityTransaction: string,
    identityTransactionHeight: number,
    currencyTransferOutputs: CurrencyTransferOutput[],
    utxoList: GetAddressUtxosResponse["result"],
    options: IdentityUpdateCurrencyTransferOptions = {}
  ): Promise<IdentityUpdateTransactionResult> {
    const localUploadCrypto = captureLocalIdentityUploadCrypto(options.localUploadCrypto);
    options = { ...snapshotRequestValue({ ...options, localUploadCrypto: undefined }), localUploadCrypto };
    currencyTransferOutputs = snapshotRequestValue(currencyTransferOutputs);
    assertUnverifiedPrevoutsAllowed(options.allowUnverifiedPrevouts ?? false);
    if (options.maxFee !== undefined) identityUpdateFeeCap(options.maxFee);
    const utxos = snapshotRequestValue(getUtxos(utxoList));
    if (!currencyTransferOutputs.length) throw new Error("Must provide at least one explicit currency transfer output.");

    // Retain the caller's approved ownership policy before any RPC await. A
    // copied address list prevents later form changes from relaxing this check.
    const expectedPrimaryAddress = options.expectedIdentityPrimaryAddress == null ? changeAddress : options.expectedIdentityPrimaryAddress;
    const suppliedPrimaryAddresses = options.expectedIdentityPrimaryAddresses;
    const expectedMinimumSignatures = options.expectedIdentityMinimumSignatures;
    const hasExpectedPolicy = suppliedPrimaryAddresses !== undefined || expectedMinimumSignatures !== undefined;
    let expectedPrimaryAddresses: string[] | undefined;
    if (hasExpectedPolicy) {
      if (options.expectedIdentityPrimaryAddress !== undefined) {
        throw new Error("Choose either an expected primary address or a complete expected identity signing policy.");
      }
      if (!Array.isArray(suppliedPrimaryAddresses) || suppliedPrimaryAddresses.length === 0 || suppliedPrimaryAddresses.length > 25 ||
          !Number.isInteger(expectedMinimumSignatures) || expectedMinimumSignatures! < 1 ||
          expectedMinimumSignatures! > suppliedPrimaryAddresses.length || expectedMinimumSignatures! > 13) {
        throw new Error("Expected identity signing policy requires primary addresses and a valid minimum signature count.");
      }
      expectedPrimaryAddresses = [...suppliedPrimaryAddresses];
      try {
        if (new Set(expectedPrimaryAddresses).size !== expectedPrimaryAddresses.length ||
            expectedPrimaryAddresses.some(primary => typeof primary !== "string" || KeyID.fromAddress(primary).toAddress() !== primary)) {
          throw new Error("Invalid primary address.");
        }
      } catch (_) {
        throw new Error("Expected identity primary addresses must be distinct transparent R-addresses.");
      }
    }

    const preparedIdentityUpdate = await this.prepareIdentityUpdateTransaction(
      identity,
      rawIdentityTransaction,
      options.currentHeight,
      options.updateIdentityTransactionHex,
      options.parseVdxfObjects == null ? true : options.parseVdxfObjects,
      options.isTestnet == null ? false : options.isTestnet,
      options.decryptData,
      options.localUploadCrypto,
      options.chainIAddr
    );

    if (expectedPrimaryAddresses) {
      const outputIdentity = preparedIdentityUpdate.identityOnOutput;
      const outputPrimaryAddresses = (outputIdentity.primaryAddresses || []).map(address => address.toAddress());
      if (outputPrimaryAddresses.length !== expectedPrimaryAddresses.length ||
          outputPrimaryAddresses.some((primary, index) => primary !== expectedPrimaryAddresses![index]) ||
          !outputIdentity.minSigs?.eqn(expectedMinimumSignatures!)) {
        throw new Error("Identity signing policy does not match the expected primary addresses and minimum signatures.");
      }
    } else {
      VerusIdInterface.validateIdentityPrimaryAddress(preparedIdentityUpdate.identityOnOutput, expectedPrimaryAddress);
    }

    const chainId = preparedIdentityUpdate.chainId;
    const currencyTransferTxHex = VerusIdInterface.createUnfundedCurrencyTransferTransaction(
      chainId,
      currencyTransferOutputs,
      preparedIdentityUpdate.expiryHeight
    );
    const combinedUnfundedTxHex = VerusIdInterface.combineUnfundedTransactions(
      preparedIdentityUpdate.unfundedTxHex,
      currencyTransferTxHex
    );

    validateIdentityUpdateTransactionSize(combinedUnfundedTxHex);
    const expectedExplicitFees = VerusIdInterface.getExpectedFeesFromCurrencyTransferOutputs(currencyTransferOutputs, chainId);
    const feeLimit = options.maxFee === undefined ? defaultIdentityUpdateFeeCap(combinedUnfundedTxHex,
      (expectedExplicitFees.get(chainId) || new BigNumber(0)).toFixed(0)) : options.maxFee;
    let fundedTxHex;

    if (options.fundRawTransactionResult == null) {
      const _fundRawTxRes = await this.interface.fundRawTransaction(
        combinedUnfundedTxHex,
        utxos.map(utxo => {
          return {
            voutnum: utxo.outputIndex,
            txid: utxo.txid,
          };
        }),
        changeAddress
      );

      if (_fundRawTxRes.error) throw new Error("Couldn't fund raw transaction")
      else fundedTxHex = _fundRawTxRes.result.hex;
    } else fundedTxHex = options.fundRawTransactionResult.hex;

    validateIdentityUpdateTransactionSize(fundedTxHex);
    const verifiedFundingUtxos = await this.getVerifiedFundingUtxosFromTransaction(
      fundedTxHex,
      utxos,
      options.allowUnverifiedPrevouts == null ? false : options.allowUnverifiedPrevouts
    );
    const validation: FundedCurrencyValidation = validateFundedCurrencyTransfer(
      chainId,
      fundedTxHex,
      combinedUnfundedTxHex,
      changeAddress,
      networks.verus,
      verifiedFundingUtxos
    );

    if (!validation.valid) throw new Error(validation.message);

    const expectedSent = VerusIdInterface.getExpectedSentFromCurrencyTransferOutputs(currencyTransferOutputs);
    const deltas: Map<string, BigNumber> = new Map();

    VerusIdInterface.validateCurrencyTransferSent(validation, expectedSent);
    VerusIdInterface.validateFees(validation, expectedExplicitFees, chainId, feeLimit);
    VerusIdInterface.addValidationFeesToDeltas(validation, deltas);
    VerusIdInterface.addValidationSentToDeltas(validation, deltas);

    const completeIdentityUpdate = VerusIdInterface.completeIdentityUpdateTransaction(
      fundedTxHex,
      verifiedFundingUtxos,
      preparedIdentityUpdate.identityTransaction,
      preparedIdentityUpdate.vout
    );

    verifiedFundingUtxos.push(VerusIdInterface.getIdentityDefinitionUtxo(
      preparedIdentityUpdate.identityAddress,
      preparedIdentityUpdate.identityTransaction,
      preparedIdentityUpdate.vout,
      identityTransactionHeight
    ))

    const fundingApproval = createIdentityUpdateFundingApproval({
      txHex: completeIdentityUpdate, unfundedTxHex: combinedUnfundedTxHex,
      systemId: chainId, changeAddress, nativeFee: validation.fees?.[chainId] || "0",
      fees: {...validation.fees}, explicitFees: Object.fromEntries([...expectedExplicitFees].map(([id, value]) => [id, value.toFixed(0)])),
      maxFee: identityUpdateFeeCap(feeLimit),
      identity: {txid: preparedIdentityUpdate.identityTransaction.getId(), outputIndex: preparedIdentityUpdate.vout,
        identityAddress: preparedIdentityUpdate.identityAddress},
    }, verifiedFundingUtxos, options.allowUnverifiedPrevouts === true, {
      chainId, nextBlockHeight: preparedIdentityUpdate.height + 1,
    });

    return {
      hex: completeIdentityUpdate,
      utxos: verifiedFundingUtxos,
      identity: preparedIdentityUpdate.identityOnOutput,
      deltas,
      fundingApproval
    };
  }

  async createRevokeIdentityTransaction(
    _identity: Identity,
    changeAddress: string,
    rawIdentityTransaction: string,
    identityTransactionHeight: number,
    utxoList?: GetAddressUtxosResponse["result"],
    chainIAddr?: string,
    fee: number = 0.0001,
    fundRawTransactionResult?: FundRawTransactionResponse["result"],
    currentHeight?: number,
    allowUnverifiedPrevouts: boolean = false
  ): Promise<IdentityUpdateTransactionResult> {
    assertUnverifiedPrevoutsAllowed(allowUnverifiedPrevouts);
    const identity = snapshotRequestValue(_identity);

    identity.clearContentMultiMap();
    identity.revoke();

    return this.createUpdateIdentityTransaction(
      identity,
      changeAddress,
      rawIdentityTransaction,
      identityTransactionHeight,
      utxoList,
      chainIAddr,
      fee,
      fundRawTransactionResult,
      currentHeight,
      undefined,
      true,
      false,
      allowUnverifiedPrevouts
    );
  }

  async createRecoverIdentityTransaction(
    _identity: Identity,
    changeAddress: string,
    rawIdentityTransaction: string,
    identityTransactionHeight: number,
    utxoList?: GetAddressUtxosResponse["result"],
    chainIAddr?: string,
    fee: number = 0.0001,
    fundRawTransactionResult?: FundRawTransactionResponse["result"],
    currentHeight?: number,
    allowUnverifiedPrevouts: boolean = false
  ): Promise<IdentityUpdateTransactionResult> {
    assertUnverifiedPrevoutsAllowed(allowUnverifiedPrevouts);
    const identity = snapshotRequestValue(_identity);

    identity.clearContentMultiMap();
    identity.unrevoke();

    return this.createUpdateIdentityTransaction(
      identity,
      changeAddress,
      rawIdentityTransaction,
      identityTransactionHeight,
      utxoList,
      chainIAddr,
      fee,
      fundRawTransactionResult,
      currentHeight,
      undefined,
      true,
      false,
      allowUnverifiedPrevouts
    );
  }

  /**
   * 
   * @param unsignedTxHex The unsigned transaction hex
   * @param inputs A list of UTXOs that are being used as inputs for the transaction, in the order they appear in the unsigned tx
   * @param keys A list of WIF keys that correspond to the UTXOs in the inputs list, each utxo will be signed with each key in the list at the position of the utxo in the inputs list
   */
  signUpdateIdentityTransaction(
    unsignedTxHex: string,
    inputs: GetAddressUtxosResponse["result"],
    keys: string[][],
    fundingApproval?: AnyIdentityUpdateFundingApproval,
    lockContext?: IdentityLockContext
  ): string {
    validateIdentityUpdateTransactionSize(unsignedTxHex);
    const utxos = getUtxos(inputs);
    if (fundingApproval) verifyIdentityUpdateFunding(fundingApproval, unsignedTxHex, utxos, lockContext);
    const txb = smarttxs.getFundedTxBuilder(unsignedTxHex, networks.verus, utxos.map(x => Buffer.from(x.script, 'hex')));

    for (let i = 0; i < keys.length; i++) {
      if (utxos[i] && keys[i] && Array.isArray(keys[i]) && keys[i].length > 0) {
        const keysForInput = keys[i];

        for (let j = 0; j < keysForInput.length; j++) {
          if (keysForInput[j]) {
            const keyPair = ECPair.fromWIF(keysForInput[j], networks.verus);

            txb.sign(i, keyPair, null, Transaction.SIGHASH_ALL, utxos[i].satoshis);
          }
        }
      }
    }

    const signedHex = txb.build().toHex();
    validateIdentityUpdateTransactionSize(signedHex);
    if (fundingApproval) verifyIdentityUpdateFunding(fundingApproval, signedHex, utxos, lockContext);
    return signedHex;
  }

  private async createGenericEnvelope<T extends GenericEnvelope, I>(
    EnvelopeClass: new (params: I) => T,
    params: I,
    primaryAddrWif?: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number
  ): Promise<T> {
    // Signing uses the system carried in the envelope.
    const req = new EnvelopeClass(params)

    if (primaryAddrWif) {
      return this.signGenericEnvelope<T>(
        req,
        primaryAddrWif,
        getIdentityResult,
        currentHeight
      );
    } else return req;
  }

  private async signGenericEnvelope<T extends GenericEnvelope>(
    request: T,
    primaryAddrWif: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number
  ): Promise<T> {
    request.setSigned();

    let height = currentHeight;

    if (height == null) {
      height = await this.getCurrentHeight();
    }

    if (request.signature == null) {
      throw new Error("Require VerifiableSignatureData to be filled in, without signatureAsVch to sign.");
    }

    if (request.signature?.hasBoundHashes() || request.signature?.hasStatements() || request.signature?.hasVdxfKeys() || request.signature?.hasVdxfKeyNames()) {
      throw new Error("Bound hashes, statements, and vdxfkeys in signature not yet supported.");
    }

    const sig = await this.signHash(
      request.signature?.identityID.toIAddress()!,
      request.getDetailsIdentitySignatureHash(height),
      primaryAddrWif,
      getIdentityResult,
      height,
      request.signature?.systemID.toIAddress()!,
    );

    request.signature.signatureAsVch = Buffer.from(sig, 'base64')

    return request;
  }

  private async verifyGenericEnvelope<T extends GenericEnvelope>(
    envelope: T,
    getIdentityResult?: GetIdentityResponse["result"],
    chainIAddr?: string,
    sigBlockTime?: number
  ): Promise<boolean> {
    if (!envelope.isSigned()) return false;

    const verifiableSig = envelope.signature!;

    const signature = await this.readIdentitySignature(
      verifiableSig.identityID.toIAddress()!,
      verifiableSig.signatureAsVch!.toString('base64'),
      chainIAddr
    );

    if (!await this.verifySignatureCreationTime(
      envelope.hasCreatedAt() ? envelope.createdAt : undefined, signature.blockHeight, sigBlockTime
    )) {
      return false;
    }

    return this.verifyHashOrMessage(
      verifiableSig.identityID.toIAddress(),
      signature,
      envelope.getDetailsIdentitySignatureHash(signature.blockHeight),
      getIdentityResult
    );
  }

  /** A shared signed-block time check; current request expiry is a separate policy. */
  private async verifySignatureCreationTime(
    createdAt: number | BN | undefined,
    signedHeight: number,
    sigBlockTime?: number,
    rpc = this.interface
  ): Promise<boolean> {
    const timestamp = new BigNumber(createdAt?.toString() ?? NaN);

    if (!timestamp.isInteger() || timestamp.isNegative() || timestamp.gt(Number.MAX_SAFE_INTEGER)) return false;

    let blocktime = sigBlockTime;

    if (blocktime == null) {
      const response = await rpc.getBlock(signedHeight.toString());
      if (response.error) throw new Error(response.error.message);

      blocktime = (response.result as BlockInfo).time;
    }

    return Number.isSafeInteger(blocktime) && blocktime >= 0 &&
      timestamp.minus(blocktime).abs().lte(IDENTITY_SIGNATURE_TIME_TOLERANCE_SECONDS);
  }

  /** Fresh RPC authority evidence, scoped to this connection's signing system. */
  private async loadAuthorizationSignatureContext(
    envelope: GenericEnvelope,
    sigBlockTime?: number,
    allowEncryptedDetails = false,
    rpc = this.interface
  ) {
    validateAppAuthorizationEnvelope(envelope, true, allowEncryptedDetails);

    const metadata = envelope.signature!;
    const source = { rpc, systemID: await this.getChainId() };
    const delegate: AppAuthorizationIdentity = {
      identityID: metadata.identityID.toIAddress(),
      systemID: metadata.systemID.toIAddress(),
    };

    if (delegate.systemID !== source.systemID) return undefined;

    const signature = await this.getSignatureInfo(
      delegate.identityID,
      metadata.signatureAsVch.toString("base64"),
      delegate.systemID
    );
    const [signedIdentity, currentIdentity, validTime] = await Promise.all([
      loadIdentityRevision(source, delegate, signature.height),
      loadIdentityRevision(source, delegate),
      this.verifySignatureCreationTime(envelope.createdAt, signature.height, sigBlockTime, rpc),
    ]);

    if (!validTime ||
        !inspectAuthorizationSigners(envelope, signedIdentity, currentIdentity).valid) {
      return undefined;
    }

    return { source, delegate, signedIdentity, currentIdentity };
  }

  createGenericRequest = (
    params: GenericRequestInterface,
    primaryAddrWif?: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number
  ) => this.createGenericEnvelope<GenericRequest, GenericRequestInterface>(GenericRequest, params, primaryAddrWif, getIdentityResult, currentHeight);

  createGenericResponse = (
    params: GenericResponseInterface,
    primaryAddrWif?: string,
    getIdentityResult?: GetIdentityResponse["result"],
    currentHeight?: number
  ) => this.createGenericEnvelope<GenericResponse, GenericResponseInterface>(GenericResponse, params, primaryAddrWif, getIdentityResult, currentHeight);

  signGenericRequest = this.signGenericEnvelope<GenericRequest>;
  signGenericResponse = this.signGenericEnvelope<GenericResponse>;

  static validateUnsignedGenericRequest(
    request: GenericRequest,
    options: VerifyGenericRequestOptions = {}
  ) {
    const details = request.details;

    if (!Array.isArray(details)) return false;

    // Both bootstrap and storage discovery require a signed request.
    const storageDiscovery = requestsStorageIdentities(request);
    if (storageDiscovery || hasAppAuthorizationRequest(request)) {
      try {
        if (storageDiscovery) validateStorageIdentityRequest(request);
        else validateAppAuthorizationRequest(request, authorizationExpiryOptions(options));
        return true;
      } catch {
        return false;
      }
    }

    let authIndex = -1;
    let invoiceIndex = -1;
    let invoiceCount = 0;
    let identityUpdateIndex = -1;
    let provisioningIndex = -1;
    let appEncryptIndex = -1;
    let walletBackupIndex = -1;

    for (let i = 0; i < details.length; i++) {
      const detail = details[i];

      if (detail instanceof AuthenticationRequestOrdinalVDXFObject) {
        if (authIndex !== -1) return false;
        authIndex = i;
      }

      if (detail instanceof ProvisionIdentityDetailsOrdinalVDXFObject) {
        if (provisioningIndex !== -1) return false;
        provisioningIndex = i;
      }

      if (detail instanceof AppEncryptionRequestOrdinalVDXFObject) {
        if (appEncryptIndex !== -1) return false;
        appEncryptIndex = i;
      }

      if (detail instanceof CreateWalletBackupDetailsOrdinalVDXFObject) {
        if (walletBackupIndex !== -1) return false;
        walletBackupIndex = i;
      }

      if (detail instanceof VerusPayInvoiceDetailsOrdinalVDXFObject) {
        if (invoiceIndex === -1) invoiceIndex = i;
        invoiceCount++;
      }

      if (detail instanceof IdentityUpdateRequestOrdinalVDXFObject) {
        if (identityUpdateIndex !== -1) return false;
        identityUpdateIndex = i;
      }
    }

    if (walletBackupIndex !== -1 && walletBackupIndex !== 0) return false;
    if (authIndex !== -1 && authIndex !== (walletBackupIndex === 0 ? 1 : 0)) return false;
    if (invoiceCount > MAX_REQUEST_INVOICES) return false;
    // Invoices or an identity update end the request, so the two cannot be combined.
    if (invoiceIndex !== -1 && invoiceIndex !== details.length - invoiceCount) return false;
    if (identityUpdateIndex !== -1 && identityUpdateIndex !== details.length - 1) return false;
    if (provisioningIndex !== -1 && (authIndex === -1 || provisioningIndex < authIndex)) return false;
    if (appEncryptIndex !== -1 && (authIndex === -1 || appEncryptIndex < authIndex)) return false;

    return true;
  }

  /**
   * Verify request admission; authorization bootstrap also checks current app
   * policy and throws UnsupportedDelegatorProfileError for a reserved profile.
   */
  verifyGenericRequest = async (
    envelope: GenericRequest,
    getIdentityResult?: GetIdentityResponse["result"],
    chainIAddr?: string,
    sigBlockTime?: number,
    acceptUnsigned = false,
    resolveSystem?: AuthorizationSystemResolver,
    options: VerifyGenericRequestOptions = {}
  ): Promise<boolean> => {
    if (!VerusIdInterface.validateUnsignedGenericRequest(envelope, options)) return false;
    const expiryOptions = authorizationExpiryOptions(options);

    if (hasAppAuthorizationRequest(envelope)) {
      const request = snapshotRequestValue(envelope);
      const reads = openAuthorizationReads(this, resolveSystem);

      try {
        const context = await this.loadAuthorizationSignatureContext(request, sigBlockTime, false, reads.rpc);

        if (!context || (chainIAddr != null && chainIAddr !== context.delegate.systemID)) return false;

        // A future profile must not be bypassed by an older authorization flow.
        // Inspect effective current content, not the request's signing-height CMM.
        const source = await reads.sourceForSystem(request.getDelegatorSystemID(), context.source);
        await assertAppDelegatorProfileSupportedV1(source, {
          systemID: source.systemID,
          identityID: request.appOrDelegatorID!.toIAddress(),
        });
        validateAppAuthorizationRequest(request, expiryOptions);
        if (!envelope.toBuffer().equals(request.toBuffer())) return false;
        await reads.assertCurrent();
        validateAppAuthorizationRequest(request, expiryOptions);

        return reads.connectionsCurrent() && envelope.toBuffer().equals(request.toBuffer());
      } catch (error) {
        if (error instanceof UnsupportedDelegatorProfileError) throw error;
        return false;
      } finally {
        reads.close();
      }
    }

    if (acceptUnsigned && !envelope.isSigned()) {
      return true;
    }

    return this.verifyGenericEnvelope<GenericRequest>(
      envelope,
      getIdentityResult,
      chainIAddr,
      sigBlockTime
    );
  };

  /**
   * Shared admission for any delegated handler. Supply a complete effective
   * credential view and current wallet-control checks, then retain the handler's
   * own approval and response-encryption requirements. No failed grant falls
   * back to self-controlled or unscoped processing. A present delegator profile
   * throws UnsupportedDelegatorProfileError so the wallet can explain rejection.
   */
  async verifyDelegatedGenericRequest(
    envelope: GenericRequest,
    options: VerifyDelegatedGenericRequestOptions
  ): Promise<boolean> {
    return (await this.verifyDelegatedRequestGrant(envelope, options)) !== undefined;
  }

  /**
   * Resolve the requested storage for a signed, encrypted login reply.
   * An empty array identifies a verified grant with no storage bindings.
   */
  async getDelegatedStorageIdentities(
    envelope: GenericRequest,
    options: VerifyDelegatedGenericRequestOptions
  ): Promise<AppAuthorizationIdentity[] | undefined> {
    if (!requestsStorageIdentities(envelope)) return undefined;
    return (await this.verifyDelegatedRequestGrant(envelope, options))?.storageIdentities;
  }

  private async verifyDelegatedRequestGrant(
    envelope: GenericRequest,
    options: VerifyDelegatedGenericRequestOptions
  ) {
    const request = snapshotRequestValue(envelope);
    const retained = snapshotRequestValue(options);
    const reads = openAuthorizationReads(this, retained.resolveSystem);

    try {
      if (hasAppAuthorizationRequest(request) || !request.hasAppOrDelegatorID() ||
          !VerusIdInterface.validateUnsignedGenericRequest(request)) return undefined;

      const authentication = request.details.find(
        detail => detail instanceof AuthenticationRequestOrdinalVDXFObject
      ) as AuthenticationRequestOrdinalVDXFObject | undefined;

      // A historical signing block alone says nothing about freshness today.
      // Other request types must supply their own signed freshness contract.
      const isUnexpired = () => {
        if (!authentication) return typeof retained.verifyFreshness === "function";

        validateAuthenticationExpiry(authentication.data);
        return true;
      };

      if (!isUnexpired()) return undefined;

      const context = await this.loadAuthorizationSignatureContext(request, retained.sigBlockTime, false, reads.rpc);
      if (!context) return undefined;

      const delegatorSource = await reads.sourceForSystem(request.getDelegatorSystemID(), context.source);
      if (authentication?.data.returnStorageIdentities()) {
        // Only a signed parent constraint requires reading the selected user's revision.
        let parentID: string | undefined;
        const requiresParent = authentication.data.recipientConstraints?.some(
          constraint => constraint.type === RecipientConstraint.REQUIRED_PARENT
        );
        if (requiresParent) {
          const userSource = retained.user.systemID === delegatorSource.systemID
            ? delegatorSource
            : await reads.sourceForSystem(retained.user.systemID, context.source);
          parentID = (await loadIdentityRevision(userSource, retained.user)).identity.parent;
        }

        validateAuthenticationRecipient(authentication.data, { ...retained.user, parentID });
      }

      const appID = request.appOrDelegatorID!.toIAddress();
      const grant = await verifyDelegatedAppAuthorization({
        ...retained,
        delegate: context.delegate,
        appID,
        delegatorSystemID: delegatorSource.systemID,
        verifyDelegatorProfile: async delegator => {
          // Reuse this phase's effective profile. The final read-scope check
          // rejects any identity update made during asynchronous wallet work.
          if (retained.verifyFreshness &&
              await retained.verifyFreshness(snapshotRequestValue(request)) !== true) {
            throw new Error("Delegated request freshness check failed.");
          }

          await assertAppDelegatorProfileSupportedV1(delegatorSource, delegator);
        },
        verifyAuthority: async credential => {
          // Resolve immutable approval evidence alongside the current profile.
          // The scope shares reads across candidates and checks freshness once.
          const [identities, currentDelegator] = await Promise.all([
            resolveAppAuthorizationIdentities(
              { ...context.source, rootSystemID: retained.rootSystemID },
              credential,
              delegatorSource
            ),
            assertAppDelegatorProfileSupportedV1(delegatorSource, {
              identityID: appID, systemID: delegatorSource.systemID,
            }),
          ]);
          if (identities.delegateID !== context.delegate.identityID ||
              identities.appID !== appID) return undefined;
          return verifyAppDelegatorState(identities.delegator, currentDelegator) &&
            inspectAuthorizationSigners(
              request, context.signedIdentity, context.currentIdentity, identities.delegate
            ).valid ? identities : undefined;
        },
      });

      if (grant == null || !envelope.toBuffer().equals(request.toBuffer())) return undefined;
      await reads.assertCurrent();

      const current = isUnexpired() && reads.connectionsCurrent() && envelope.toBuffer().equals(request.toBuffer()) &&
        options.user.identityID === retained.user.identityID &&
        options.user.systemID === retained.user.systemID &&
        options.rootSystemID === retained.rootSystemID;
      return current ? grant : undefined;
    } catch (error) {
      if (error instanceof UnsupportedDelegatorProfileError) throw error;
      return undefined;
    } finally {
      reads.close();
    }
  }

  /**
   * Verify a completion against the retained request and the resolved final user.
   * For encrypted details, decryptDetails authenticates a detached descriptor and
   * returns raw plaintext: the single VDXF-tagged DataDescriptor used by the
   * wallet's response encryption. Its objectdata contains the original details
   * bytes. Private keys stay in the callback; the SDK unwraps and validates data.
   */
  async verifyAppAuthorizationResponse(
    response: GenericResponse,
    request: GenericRequest,
    user: AppAuthorizationResponseUser,
    sigBlockTime?: number,
    decryptDetails?: (descriptor: DataDescriptor) => Buffer | Promise<Buffer>
  ): Promise<boolean> {
    return (await this.readVerifiedAuthorizationResponse(
      response, request, user, sigBlockTime, decryptDetails, validateAppAuthorizationResponse
    )) !== undefined;
  }

  /**
   * Read a storage list from the wallet's signed, encrypted basic-login reply.
   * Pass the retained request and its decryptor. If the wallet selects the user,
   * omit the expected user and the verified signer must meet the login constraints.
   * An empty list is a valid answer. An invalid or missing answer yields undefined.
   */
  async verifyAuthenticationStorageResponse(
    response: GenericResponse,
    request: GenericRequest,
    decryptDetails: (descriptor: DataDescriptor) => Buffer | Promise<Buffer>,
    user?: AppAuthorizationResponseUser,
    sigBlockTime?: number
  ): Promise<AppAuthorizationIdentity[] | undefined> {
    try {
      const authentication = validateStorageIdentityRequest(request);
      validateAppAuthorizationEnvelope(response, true, true);

      if (!response.detailsAreEncrypted() || !response.hasRequestID() ||
          response.createdAt!.lt(request.createdAt!) ||
          response.createdAt!.gte(authentication.expiryTime!)) return undefined;

      const expectedUser = user ?? {
        identityID: response.signature!.identityID.address,
        systemID: response.signature!.systemID.address,
      };

      // A descriptor carrying its own decryption keys exposes the storage list.
      const descriptor = (response.details[0] as DataDescriptorOrdinalVDXFObject).data;
      if (descriptor.ivk?.length || descriptor.ssk?.length) return undefined;

      validateAuthorizationResponseCorrelation(response, request, expectedUser);

      return await this.readVerifiedAuthorizationResponse(
        response, request, expectedUser, sigBlockTime, decryptDetails,
        (reply, original, signer) => {
          const login = validateStorageIdentityRequest(original);
          validateAuthenticationRecipient(login, signer);
          validateAppAuthorizationEnvelope(reply);

          // The authenticated plaintext must be the one correlated storage list.
          const detail = reply.details[0];
          if (reply.details.length !== 1 || !(detail instanceof AuthenticationResponseOrdinalVDXFObject) ||
              !detail.type.eq(AUTHENTICATION_RESPONSE_VDXF_ORDINAL)) return undefined;

          const data = detail.data;
          const flags = AuthenticationResponseDetails.FLAG_HAS_REQUEST_ID.or(
            AuthenticationResponseDetails.FLAG_HAS_STORAGE_IDENTITIES
          );
          if (!data.flags?.eq(flags)) return undefined;

          CompactIAddressObject.validateCompactIdentityAddress(data.requestID!);
          return data.requestID!.address === original.requestID!.address ? data.storageIdentities : undefined;
        }
      );
    } catch {
      return undefined;
    }
  }

  /** Verify the signed ciphertext and read its detached details under the signer's current authority. */
  private async readVerifiedAuthorizationResponse<T>(
    response: GenericResponse,
    request: GenericRequest,
    user: AppAuthorizationResponseUser,
    sigBlockTime: number | undefined,
    decryptDetails: ((descriptor: DataDescriptor) => Buffer | Promise<Buffer>) | undefined,
    read: (response: GenericResponse, request: GenericRequest, user: AppAuthorizationResponseUser) => T
  ): Promise<T | undefined> {
    const retainedResponse = snapshotRequestValue(response);
    const retainedRequest = snapshotRequestValue(request);
    const retainedUser = snapshotRequestValue(user);
    const rpc = this.interface;
    const configuredChain = rpc.chain;

    try {
      const encrypted = retainedResponse.detailsAreEncrypted();
      // A signed recipient is a confidentiality requirement, not a suggestion.
      if (retainedRequest.hasEncryptResponseToAddress() && !encrypted) return undefined;
      if (encrypted && typeof decryptDetails !== "function") return undefined;

      const context = await this.loadAuthorizationSignatureContext(
        retainedResponse, sigBlockTime, encrypted
      );
      if (!context) return undefined;

      // Do not invoke private decryption for a response from an unexpected user.
      if (context.delegate.identityID !== retainedUser.identityID ||
          context.delegate.systemID !== retainedUser.systemID) return undefined;

      let readableResponse = retainedResponse;
      let currentIdentity = context.currentIdentity;

      if (encrypted) {
        const descriptor = (
          retainedResponse.details[0] as DataDescriptorOrdinalVDXFObject
        ).data;
        const decryptedBytes = await decryptDetails!(snapshotRequestValue(descriptor));

        // Authenticated encryption adds overhead. Bound parsing by the original
        // ciphertext rather than trusting an arbitrarily large callback result.
        if (!Buffer.isBuffer(decryptedBytes) || !decryptedBytes.length ||
            decryptedBytes.length > descriptor.objectdata.length) return undefined;

        // Parsed buffers may share slices; detach before the later authority RPC.
        const plaintext = Buffer.from(decryptedBytes);

        // Reuse the wallet's existing single-descriptor VDXF framing. Consume
        // all bytes and reject flags/encodings that serialization would repair.
        const decoded = new VDXFDataDescriptor();
        if (decoded.fromBuffer(plaintext) !== plaintext.length ||
            decoded.vdxfkey !== DataDescriptorKey.vdxfid ||
            !decoded.version.eq(VDXF_OBJECT_DEFAULT_VERSION) ||
            !decoded.dataDescriptor.isValid() ||
            !decoded.dataDescriptor.flags.eq(decoded.dataDescriptor.calcFlags()) ||
            decoded.dataDescriptor.hasEncryptedData() ||
            !decoded.toBuffer().equals(plaintext)) return undefined;

        const details = decoded.dataDescriptor.objectdata;
        readableResponse = snapshotRequestValue(retainedResponse);
        readableResponse.flags = readableResponse.flags.xor(
          GenericResponse.FLAG_DETAILS_ARE_ENCRYPTED
        );

        // Keep the authenticated metadata and MULTI_DETAILS flag. The signature
        // belongs to retainedResponse; never verify it against this plaintext view.
        if (readableResponse.setDetailsFromBuffer(details) !== details.length ||
            !readableResponse.getDetailsBuffer().equals(details)) return undefined;

        // Decryption may await wallet work. Refresh U's authority and parent
        // before accepting, still checking signers against the signed ciphertext.
        currentIdentity = await loadIdentityRevision(context.source, context.delegate);
        if (!inspectAuthorizationSigners(
          retainedResponse, context.signedIdentity, currentIdentity
        ).valid) return undefined;
      }

      // Parent constraints use RPC state rather than a caller-supplied label.
      const result = read(readableResponse, retainedRequest, {
        ...retainedUser,
        parentID: currentIdentity.identity.parent,
      });

      // Revalidate before serialization so callback-time descriptor mutations
      // cannot disappear through the descriptor codec's flag normalization.
      validateAppAuthorizationEnvelope(response, true, encrypted);

      if (this.interface !== rpc || rpc.chain !== configuredChain ||
          !response.toBuffer().equals(retainedResponse.toBuffer()) ||
          !request.toBuffer().equals(retainedRequest.toBuffer()) ||
          user.identityID !== retainedUser.identityID || user.systemID !== retainedUser.systemID) {
        return undefined;
      }

      return result;
    } catch {
      return undefined;
    }
  }

  verifyGenericResponse = this.verifyGenericEnvelope<GenericResponse>;
}

/** Share reads on a single chain and recheck every participating chain before admission. */
function openAuthorizationReads(client: VerusIdInterface, resolveSystem?: AuthorizationSystemResolver) {
  const connections: {
    client: VerusIdInterface;
    rpc: RegistrationRpc;
    chain: string;
    endpoint: string | undefined;
    reads: AuthorizationReadScope<RegistrationRpc>;
  }[] = [];

  function open(connection: VerusIdInterface) {
    const rpc = connection.interface;
    const reads = createAuthorizationReadScope(rpc);
    connections.push({
      client: connection, rpc, reads,
      chain: rpc.chain,
      endpoint: rpc.instance?.defaults?.baseURL,
    });
    return reads.rpc;
  }

  return {
    rpc: open(client),
    async sourceForSystem(systemID: string, delegate: { rpc: RegistrationRpc; systemID: string }) {
      if (systemID === delegate.systemID) return delegate;
      if (!resolveSystem) throw new Error("A client for the requested identity system is required.");

      // Check both actual chains. Profile checks share the same scoped tip reads.
      const [remote, tip] = await Promise.all([resolveSystem(systemID), delegate.rpc.getInfo()]);
      if (tip.error || tip.result?.chainid !== delegate.systemID) {
        throw new Error("The signing RPC does not match the delegate system.");
      }
      const rpc = open(remote);
      const [configuredSystem, remoteTip] = await Promise.all([remote.getChainId(), rpc.getInfo()]);
      if (configuredSystem !== systemID || remoteTip.error || remoteTip.result?.chainid !== systemID) {
        throw new Error("The selected RPC does not match the requested identity system.");
      }
      return { rpc, systemID };
    },
    assertCurrent() {
      return Promise.all(connections.map(({ rpc, reads }) => rpc === reads.rpc ? undefined : reads.assertCurrent()));
    },
    connectionsCurrent() {
      return connections.every(({ client, rpc, chain, endpoint }) =>
        client.interface === rpc && rpc.chain === chain && rpc.instance?.defaults?.baseURL === endpoint
      );
    },
    close() {
      for (const { rpc, reads } of connections) {
        if (rpc !== reads.rpc) reads.close();
      }
    },
  };
}

export default VerusIdInterface
