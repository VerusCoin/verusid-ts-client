import BN from "bn.js";
import { GenericEnvelope } from "verus-typescript-primitives/dist/vdxf/classes/envelope/GenericEnvelope";
import { randomBytes } from "crypto";
import {
  APP_AUTHORIZATION_REQUEST_VDXF_ORDINAL,
  APP_AUTHORIZATION_RESPONSE_VDXF_ORDINAL,
  AUTHENTICATION_REQUEST_VDXF_ORDINAL,
  APP_ENCRYPTION_REQUEST_VDXF_ORDINAL,
  DATA_RESPONSE_VDXF_ORDINAL,
  AppEncryptionRequestDetails,
  AppEncryptionRequestOrdinalVDXFObject,
  DataDescriptor,
  DataResponseDetails,
  DataResponseOrdinalVDXFObject,
  SaplingPaymentAddress,
  AppAuthorizationOffer,
  AppAuthorizationOfferRole,
  AppAuthorizationOutcome,
  AppAuthorizationRequestDetails,
  AppAuthorizationRequestOrdinalVDXFObject,
  AppAuthorizationResponseDetails,
  AppAuthorizationResponseDetailsInterface,
  AppAuthorizationResponseOrdinalVDXFObject,
  AuthenticationRequestDetails,
  AuthenticationRequestDetailsInterface,
  AuthenticationRequestOrdinalVDXFObject,
  CompactIAddressObject,
  EHashTypes,
  GenericRequest,
  GenericRequestInterface,
  GenericResponse,
  I_ADDR_VERSION,
  SpendableKeyDetails,
  VerifiableSignatureData,
  decodeDestination,
  hashData,
  rejectUnknownFields,
} from "verus-typescript-primitives";
import {
  AuthenticationRecipient,
  isResponseRecipient,
  validateAuthenticationExpiry,
  validateAuthenticationRecipient,
  validateAuthenticationRequestDetails,
  validateSignedGenericEnvelope,
} from "../requests/validation";
import type { AppAuthorizationIdentity } from "verus-typescript-primitives";
import { SECONDS_PER_DAY } from "../constants/time";
import { getUnixTime } from "../utils/time";

export const APP_AUTHORIZATION_SALT_BYTES = 32;
export const DEFAULT_APP_AUTHORIZATION_GIFT_EXPIRY_SECONDS = SECONDS_PER_DAY;

// Channel derivation uses nonnegative 31-bit indices.
const MAX_DERIVATION_INDEX = new BN(2147483647);

const OPERATION_ID_DOMAIN = "VerusAppAuthorizationOperation/v1\0";

export interface AppAuthorizationRequestOptions {
  /** Unix seconds; injectable for deterministic admission tests. */
  now?: number;

  /** Disable only when correlating an already admitted operation's final response. */
  checkExpiry?: boolean;

  maxRequestBytes?: number;
  maxGiftBytes?: number;
}

export interface CreateAppAuthorizationRequestParams
  extends Pick<
    GenericRequestInterface,
    "responseURIs" | "encryptResponseToAddress" | "preferredHandler"
  > {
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

export interface CreateAppAuthorizationResponseParams
  extends Pick<
    AppAuthorizationResponseDetailsInterface,
    "outcome" | "storageIDs"
  > {
  user: AppAuthorizationResponseUser;
  createdAt?: BN;

  /**
   * Encrypted channel bytes, correlated to the bundled app-encryption request.
   * Include only for a successful response to a request that bundled app encryption.
   */
  appEncryptionResponse?: DataResponseOrdinalVDXFObject;
}

/** Normalize addresses and let the codec apply the delegate-system default to storage offers. */
export function normalizeAppAuthorizationOffers(
  offers: CreateAppAuthorizationRequestParams["offeredIdentities"],
  delegateSystemID?: string
): AppAuthorizationOffer[] | undefined {
  if (offers === undefined) return undefined;

  const normalized = offers.map((offer) => {
    rejectUnknownFields(offer, ["role", "identity", "systemID"]);
    const identity =
      typeof offer.identity === "string"
        ? CompactIAddressObject.fromAddress(offer.identity)
        : offer.identity;

    const systemID =
      typeof offer.systemID === "string"
        ? CompactIAddressObject.fromAddress(offer.systemID)
        : offer.systemID;

    return { role: offer.role, identity, systemID };
  });

  return new AppAuthorizationRequestDetails(
    { offeredIdentities: normalized },
    delegateSystemID
  ).offeredIdentities;
}

/** Detect the wire ordinal as well as its class so malformed payloads cannot bypass admission. */
export function hasAppAuthorizationRequest(request: GenericRequest): boolean {
  return (
    Array.isArray(request.details) &&
    request.details.some(
      (detail) =>
        detail instanceof AppAuthorizationRequestOrdinalVDXFObject ||
        (BN.isBN(detail?.type) &&
          detail.type.eq(APP_AUTHORIZATION_REQUEST_VDXF_ORDINAL))
    )
  );
}

function validateSize(
  size: number,
  limit: number | undefined,
  description: string
): void {
  if (
    limit !== undefined &&
    (!Number.isSafeInteger(limit) || limit < 1 || size > limit)
  ) {
    throw new Error(`${description} exceeds its configured admission limit.`);
  }
}

/** Validate signed envelope fields shared by bootstrap, delegated requests and completions. */
export function validateAppAuthorizationEnvelope(
  envelope: GenericEnvelope,
  requireSignature = true,
  allowEncryptedDetails = false
): void {
  validateSignedGenericEnvelope(
    envelope,
    requireSignature,
    allowEncryptedDetails
  );

  if (!envelope.hasCreatedAt() || !envelope.hasAppOrDelegatorID()) {
    throw new Error("Authorization requires a creation time and app identity.");
  }
}

/**
 * Validate the app-encryption detail carried by the authorization request.
 * Its correlation ID and encrypted reply destination must match the envelope.
 */
function validateBundledEncryption(
  request: GenericRequest,
  responseRecipient: SaplingPaymentAddress
): AppEncryptionRequestDetails {
  const ordinal = request.details[2];

  if (
    !(ordinal instanceof AppEncryptionRequestOrdinalVDXFObject) ||
    !ordinal.type.eq(APP_ENCRYPTION_REQUEST_VDXF_ORDINAL) ||
    !(ordinal.data instanceof AppEncryptionRequestDetails)
  ) {
    throw new Error(
      "The third authorization detail must be an app-encryption request."
    );
  }

  const details = ordinal.data;

  rejectUnknownFields(details, [
    "version",
    "flags",
    "encryptResponseToAddress",
    "derivationNumber",
    "secondaryDerivationID",
    "secondaryDerivationNumber",
    "requestID",
  ]);

  // Check presence flags before serialization can rebuild them from the fields.
  const supportedFlags = AppEncryptionRequestDetails.FLAG_HAS_REQUEST_ID.or(
    AppEncryptionRequestDetails.FLAG_HAS_ENCRYPT_RESPONSE_TO_ADDRESS
  )
    .or(AppEncryptionRequestDetails.FLAG_HAS_SECONDARY_DERIVATION_ID)
    .or(AppEncryptionRequestDetails.FLAG_RETURN_ESK);

  if (
    !BN.isBN(details.version) ||
    !details.version.eq(AppEncryptionRequestDetails.DEFAULT_VERSION) ||
    !BN.isBN(details.flags) ||
    details.flags.isNeg() ||
    !details.flags.and(supportedFlags).eq(details.flags) ||
    !details.flags.eq(details.calcFlags()) ||
    !details.hasRequestID() ||
    !details.requestID ||
    details.requestID.address !== request.requestID!.address ||
    details.hasSecondaryDerivationID() !== (details.secondaryDerivationID != null)
  ) {
    throw new Error("Invalid bundled encryption flags or request correlation.");
  }

  CompactIAddressObject.validateCompactIdentityAddress(details.requestID);

  if (details.secondaryDerivationID)
    CompactIAddressObject.validateCompactIdentityAddress(details.secondaryDerivationID);

  // A secondary index is meaningful only when an additional identity scope is
  // present. Both indices must fit the supported derivation range.
  for (const index of [
    details.derivationNumber,
    details.secondaryDerivationNumber,
  ]) {
    if (!BN.isBN(index) || index.isNeg() || index.gt(MAX_DERIVATION_INDEX))
      throw new Error(
        "Bundled encryption requires supported derivation indices."
      );
  }

  if (!details.secondaryDerivationID && !details.secondaryDerivationNumber.isZero())
    throw new Error(
      "A secondary derivation index requires a derivation identity."
    );

  // Channel keys must never be returned through an unencrypted or separately
  // addressed response. The outer signature covers this shared destination.
  const recipient = details.encryptResponseToAddress;

  if (
    !details.hasEncryptResponseToAddress() ||
    !isResponseRecipient(recipient) ||
    !recipient.toBuffer().equals(responseRecipient.toBuffer())
  ) {
    throw new Error(
      "Bundled encryption requires the same encrypted response recipient."
    );
  }

  return details;
}

/**
 * Validate the correlated ciphertext container returned with a successful grant.
 * The recipient must still authenticate decryption and validate the channel bytes.
 */
function validateBundledEncryptionResponse(
  ordinal: unknown,
  requested: AppEncryptionRequestDetails
): void {
  if (
    !(ordinal instanceof DataResponseOrdinalVDXFObject) ||
    !ordinal.type.eq(DATA_RESPONSE_VDXF_ORDINAL) ||
    !(ordinal.data instanceof DataResponseDetails)
  ) {
    throw new Error("Expected a correlated encrypted channel response.");
  }

  const details = ordinal.data;

  rejectUnknownFields(details, ["flags", "requestID", "data"]);

  if (
    !BN.isBN(details.flags) ||
    !details.flags.eq(DataResponseDetails.FLAG_HAS_REQUEST_ID) ||
    !details.requestID ||
    details.requestID.address !== requested.requestID!.address
  ) {
    throw new Error("Encrypted channel response request ID does not match.");
  }

  CompactIAddressObject.validateCompactIdentityAddress(details.requestID);

  // A viewing or symmetric key published beside the ciphertext would expose
  // the channel. Validate flags before the descriptor codec normalizes them.
  const descriptor = details.data;

  if (
    !(descriptor instanceof DataDescriptor) ||
    !BN.isBN(descriptor.version) ||
    !BN.isBN(descriptor.flags) ||
    !descriptor.isValid() ||
    !descriptor.flags.eq(descriptor.calcFlags()) ||
    !descriptor.hasEncryptedData() ||
    !Buffer.isBuffer(descriptor.objectdata) ||
    !descriptor.objectdata.length ||
    descriptor.ivk?.length ||
    descriptor.ssk?.length
  ) {
    throw new Error(
      "Channel response must contain private encrypted data without exposed decryption keys."
    );
  }
}

/** Shared structural checks for signed requests and unsigned signing templates. */
function validateRequest(
  request: GenericRequest,
  options: AppAuthorizationRequestOptions,
  requireSignature: boolean
) {
  if (
    !Array.isArray(request.details) ||
    (request.details.length !== 2 && request.details.length !== 3) ||
    !(request.details[0] instanceof AuthenticationRequestOrdinalVDXFObject) ||
    !(request.details[1] instanceof AppAuthorizationRequestOrdinalVDXFObject) ||
    !request.details[0].type.eq(AUTHENTICATION_REQUEST_VDXF_ORDINAL) ||
    !request.details[1].type.eq(APP_AUTHORIZATION_REQUEST_VDXF_ORDINAL)
  ) {
    throw new Error(
      "Authorization requires exactly authentication and authorization, optionally followed by app encryption."
    );
  }

  validateAppAuthorizationEnvelope(request, requireSignature);

  const recipient = request.encryptResponseToAddress;
  if (
    !request.hasEncryptResponseToAddress() ||
    !isResponseRecipient(recipient)
  ) {
    throw new Error("Authorization requires an encrypted response recipient.");
  }

  const authentication = request.details[0].data;
  const authorization = request.details[1].data;

  if (options.checkExpiry === false) {
    if (
      options.now != null &&
      (!Number.isSafeInteger(options.now) || options.now < 0)
    ) {
      throw new Error("Invalid admission time.");
    }

    validateAuthenticationRequestDetails(authentication);
  } else {
    validateAuthenticationExpiry(authentication, options.now);
  }

  if (!authentication.hasRequestID() || !authentication.hasExpiryTime()) {
    throw new Error(
      "Authorization requires valid authentication, request correlation, and expiry."
    );
  }

  // Storage discovery uses an existing grant. Bootstrap installs a new one.
  if (authentication.returnStorageIdentities()) {
    throw new Error("Request storage identities in a basic login after authorization.");
  }

  if (
    !request.hasRequestID() ||
    request.requestID!.address !== authentication.requestID!.address
  ) {
    throw new Error("Authorization request IDs do not match.");
  }

  if (authentication.expiryTime!.lte(request.createdAt!)) {
    throw new Error("Authorization expiry must follow its creation time.");
  }

  if (
    !request.hasSalt() ||
    request.salt!.length !== APP_AUTHORIZATION_SALT_BYTES
  ) {
    throw new Error(
      `Authorization requires a ${APP_AUTHORIZATION_SALT_BYTES}-byte request salt.`
    );
  }

  if (!(authorization instanceof AppAuthorizationRequestDetails)) {
    throw new Error("Invalid authorization details.");
  }

  rejectUnknownFields(authorization, [
    "version",
    "flags",
    "gift",
    "offeredIdentities",
  ]);
  authorization.validate(request.signature!.systemID.address);

  const appEncryption =
    request.details.length === 3
      ? validateBundledEncryption(request, recipient)
      : undefined;

  if (authorization.gift)
    validateSize(
      authorization.gift.toBuffer().length,
      options.maxGiftBytes,
      "Authorization gift"
    );

  validateSize(
    request.toBuffer().length,
    options.maxRequestBytes,
    "Authorization request"
  );

  return { authentication, authorization, appEncryption };
}

/** Structural admission only; callers must also verify the actual signature and current authority. */
export function validateAppAuthorizationRequest(
  request: GenericRequest,
  options: AppAuthorizationRequestOptions = {}
): {
  authentication: AuthenticationRequestDetails;
  authorization: AppAuthorizationRequestDetails;
  appEncryption?: AppEncryptionRequestDetails;
} {
  return validateRequest(request, options, true);
}

/** Construct a signing template; use the existing signGenericRequest method to sign it. */
export function createAppAuthorizationRequest(
  params: CreateAppAuthorizationRequestParams
): GenericRequest {
  rejectUnknownFields(params, [
    "appID",
    "delegatorSystemID",
    "delegate",
    "requestID",
    "recipientConstraints",
    "expiryTime",
    "createdAt",
    "salt",
    "gift",
    "offeredIdentities",
    "requiresSharedStorage",
    "appEncryption",
    "isTestnet",
    "responseURIs",
    "encryptResponseToAddress",
    "preferredHandler",
  ]);

  let appEncryption =
    params.appEncryption === false ? undefined : params.appEncryption;
  if (
    appEncryption !== undefined &&
    !(appEncryption instanceof AppEncryptionRequestDetails)
  ) {
    throw new Error("Expected bundled encryption request details.");
  }

  const createdAt = params.createdAt ?? new BN(getUnixTime());
  const expiryTime =
    params.expiryTime ??
    (params.gift
      ? createdAt.addn(DEFAULT_APP_AUTHORIZATION_GIFT_EXPIRY_SECONDS)
      : undefined);

  if (expiryTime === undefined)
    throw new Error(
      "An authorization request without a gift requires an explicit expiry."
    );

  const authorization = new AppAuthorizationRequestDetails({
    gift: params.gift,
    offeredIdentities: normalizeAppAuthorizationOffers(
      params.offeredIdentities,
      params.delegate.systemID
    ),
  });

  if (params.requiresSharedStorage) {
    authorization.flags = authorization.flags.or(
      AppAuthorizationRequestDetails.FLAG_REQUIRES_SHARED_STORAGE
    );
  }

  const requestID = CompactIAddressObject.fromAddress(params.requestID);
  const recipient =
    params.encryptResponseToAddress ?? appEncryption?.encryptResponseToAddress;

  if (!isResponseRecipient(recipient)) {
    throw new Error("Authorization requires an encrypted response recipient.");
  }

  // Reuse the ordinary encryption request's default derivation. A caller may
  // supply custom settings; validate them as supplied rather than filling in
  // missing fields or silently repairing their flags.
  if (params.appEncryption === undefined) {
    appEncryption = new AppEncryptionRequestDetails();
    appEncryption.requestID = requestID;
    appEncryption.encryptResponseToAddress = recipient;
    appEncryption.setFlags();
  }

  const request = new GenericRequest({
    flags: params.isTestnet
      ? GenericRequest.FLAG_IS_TESTNET
      : GenericRequest.BASE_FLAGS,
    signature: new VerifiableSignatureData({
      version: VerifiableSignatureData.DEFAULT_VERSION,
      systemID: CompactIAddressObject.fromAddress(params.delegate.systemID),
      identityID: CompactIAddressObject.fromAddress(params.delegate.identityID),
      isTestnet: params.isTestnet,
    }),
    appOrDelegatorID: CompactIAddressObject.fromAddress(params.appID),
    delegatorSystemID: params.delegatorSystemID,
    requestID,
    createdAt,
    salt: params.salt ?? randomBytes(APP_AUTHORIZATION_SALT_BYTES),
    responseURIs: params.responseURIs,
    encryptResponseToAddress: recipient,
    preferredHandler: params.preferredHandler,
    details: [
      new AuthenticationRequestOrdinalVDXFObject({
        data: new AuthenticationRequestDetails({
          requestID,
          expiryTime,
          recipientConstraints: params.recipientConstraints,
        }),
      }),
      new AppAuthorizationRequestOrdinalVDXFObject({ data: authorization }),
      ...(appEncryption
        ? [new AppEncryptionRequestOrdinalVDXFObject({ data: appEncryption })]
        : []),
    ],
  });

  validateRequest(request, { checkExpiry: false }, false);

  return request;
}

/**
 * Stable across signature encoding changes and re-signing identical request data.
 * A wallet must durably reserve this ID before side effects; this helper is not a
 * replay cache and does not promise exactly-once execution across devices.
 */
export function getAppAuthorizationOperationID(
  request: GenericRequest
): string {
  validateAppAuthorizationRequest(request, { checkExpiry: false });

  return hashData(
    Buffer.concat([
      Buffer.from(OPERATION_ID_DOMAIN, "utf8"),
      decodeDestination(request.signature!.systemID.address, I_ADDR_VERSION),
      decodeDestination(request.signature!.identityID.address, I_ADDR_VERSION),
      request.getRawDataSha256(),
    ]),
    EHashTypes.HASH_SHA256
  ).toString("hex");
}

/** Bind a signed reply to the outstanding request, its app scope and its selected signer. */
export function validateAuthorizationResponseCorrelation(
  response: GenericResponse,
  request: GenericRequest,
  user: AppAuthorizationResponseUser
): void {
  // Bootstrap commits to the delegate signature. Basic login uses the ordinary envelope hash.
  const requestHash = request.getRawDataSha256(hasAppAuthorizationRequest(request));
  const delegateSystemID = request.signature!.systemID.address;
  // Each reply acknowledges the exact signed request and identifies its selected user.
  if (
    !response.hasRequestHash() ||
    !response.requestHashType?.eqn(EHashTypes.HASH_SHA256) ||
    !response.requestHash?.equals(requestHash) ||
    response.appOrDelegatorID!.address !== request.appOrDelegatorID!.address ||
    response.getDelegatorSystemID(delegateSystemID) !==
      request.getDelegatorSystemID() ||
    response.signature!.identityID.address !== user.identityID ||
    response.signature!.systemID.address !== user.systemID ||
    response.isTestnet() !== request.isTestnet()
  ) {
    throw new Error(
      "Authorization response does not match the outstanding request and selected user."
    );
  }

  if (
    response.hasRequestID() &&
    response.requestID?.address !== request.requestID!.address
  ) {
    throw new Error("Authorization response request ID does not match.");
  }
}

/** Check the outcome, bundled channel and bindings to the retained request. */
function validateResponse(
  response: GenericResponse,
  request: GenericRequest,
  user: AppAuthorizationResponseUser,
  requireSignature: boolean,
  maxResponseBytes?: number
): AppAuthorizationResponseDetails {
  // Timely submission may confirm after expiry; correlation must remain possible.
  const { authentication, authorization, appEncryption } =
    validateAppAuthorizationRequest(request, { checkExpiry: false });

  // The user holding the grant must be on the same system as the delegate.
  const delegateSystemID = request.signature!.systemID.address;
  if (user.systemID !== delegateSystemID) {
    throw new Error(
      "Authorization requires the user on the request-signing system."
    );
  }

  validateAuthenticationRecipient(authentication, user);

  if (
    !Array.isArray(response.details) ||
    response.details.length < 1 ||
    !(
      response.details[0] instanceof AppAuthorizationResponseOrdinalVDXFObject
    ) ||
    !response.details[0].type.eq(APP_AUTHORIZATION_RESPONSE_VDXF_ORDINAL)
  ) {
    throw new Error("Expected exactly one authorization response detail.");
  }

  validateAppAuthorizationEnvelope(response, requireSignature);
  const details = response.details[0].data;

  if (!(details instanceof AppAuthorizationResponseDetails)) {
    throw new Error("Invalid authorization response details.");
  }

  rejectUnknownFields(details, ["version", "flags", "outcome", "storageIDs"]);
  details.validate(
    !authorization.flags
      .and(AppAuthorizationRequestDetails.FLAG_REQUIRES_SHARED_STORAGE)
      .isZero(),
    delegateSystemID
  );

  const channelRequired =
    details.outcome === AppAuthorizationOutcome.SUCCESS &&
    appEncryption !== undefined;

  if (response.details.length !== (channelRequired ? 2 : 1)) {
    throw new Error(
      "Expected the authorization outcome, with an encrypted channel response only when requested and successful."
    );
  }

  if (channelRequired)
    validateBundledEncryptionResponse(response.details[1], appEncryption);

  validateAuthorizationResponseCorrelation(response, request, user);

  validateSize(
    response.toBuffer().length,
    maxResponseBytes,
    "Authorization response"
  );

  return details;
}

/**
 * Correlate against the retained request and selected/resolved user; verify the
 * envelope signature separately. An acknowledgment never authorizes later work.
 */
export function validateAppAuthorizationResponse(
  response: GenericResponse,
  request: GenericRequest,
  user: AppAuthorizationResponseUser,
  maxResponseBytes?: number
): AppAuthorizationResponseDetails {
  return validateResponse(response, request, user, true, maxResponseBytes);
}

/**
 * Build a signing template for the resolved outcome and selected user.
 * A successful bundled channel request requires encrypted data from its requested derivation.
 */
export function createAppAuthorizationResponse(
  request: GenericRequest,
  params: CreateAppAuthorizationResponseParams
): GenericResponse {
  rejectUnknownFields(params, [
    "user",
    "createdAt",
    "outcome",
    "storageIDs",
    "appEncryptionResponse",
  ]);

  if (
    params.appEncryptionResponse !== undefined &&
    !(params.appEncryptionResponse instanceof DataResponseOrdinalVDXFObject)
  ) {
    throw new Error("Expected a bundled encryption response ordinal.");
  }

  // validateResponse below admits both the original request and this template.
  const requestDelegateSystemID = request.signature!.systemID.address;
  const response = new GenericResponse({
    flags: request.isTestnet()
      ? GenericResponse.FLAG_IS_TESTNET
      : GenericResponse.BASE_FLAGS,
    signature: new VerifiableSignatureData({
      version: VerifiableSignatureData.DEFAULT_VERSION,
      systemID: CompactIAddressObject.fromAddress(params.user.systemID),
      identityID: CompactIAddressObject.fromAddress(params.user.identityID),
      isTestnet: request.isTestnet(),
    }),
    appOrDelegatorID: request.appOrDelegatorID,
    delegatorSystemID: request.delegatorSystemID,
    requestDelegateSystemID,
    requestID: request.requestID,
    requestHash: request.getRawDataSha256(true),
    createdAt: params.createdAt ?? new BN(getUnixTime()),
    details: [
      new AppAuthorizationResponseOrdinalVDXFObject({
        data: new AppAuthorizationResponseDetails(
          { outcome: params.outcome, storageIDs: params.storageIDs },
          requestDelegateSystemID
        ),
      }),
      ...(params.appEncryptionResponse ? [params.appEncryptionResponse] : []),
    ],
  });

  validateResponse(response, request, params.user, false);

  return response;
}
