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
  deriveAppAuthorizationGrantID,
  hashData,
  rejectUnknownFields,
} from "verus-typescript-primitives";
import {
  AuthenticationRecipient,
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

// Channel derivation uses nonnegative 31-bit indices and Sapling address fields.
const MAX_DERIVATION_INDEX = new BN(2147483647);
const SAPLING_DIVERSIFIER_BYTES = 11;
const SAPLING_PUBLIC_KEY_BYTES = 32;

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
  }>;

  /**
   * Optional settings for the required app-encryption detail. Omission selects
   * the ordinary app-scoped viewing channel and binds it to this request.
   */
  appEncryption?: AppEncryptionRequestDetails;

  requiresSharedStorage?: boolean;
  isTestnet?: boolean;
}

export type AppAuthorizationResponseUser = AuthenticationRecipient;

export interface CreateAppAuthorizationResponseParams
  extends Omit<
    AppAuthorizationResponseDetailsInterface,
    "version" | "flags" | "requestSigningSystemID" | "delegateID" | "grantID"
  > {
  user: AppAuthorizationResponseUser;
  createdAt?: BN;

  /**
   * Encrypted channel bytes, correlated to the bundled app-encryption request.
   * Required for success and forbidden for every other outcome.
   */
  appEncryptionResponse?: DataResponseOrdinalVDXFObject;
}

/** Normalize only the address representation; role validation and deduplication belong to the codec. */
export function normalizeAppAuthorizationOffers(
  offers: CreateAppAuthorizationRequestParams["offeredIdentities"]
): AppAuthorizationOffer[] | undefined {
  if (offers === undefined) return undefined;

  const normalized = offers.map((offer) => {
    // In particular, do not silently discard per-offer system selectors.
    rejectUnknownFields(offer, ["role", "identity"]);
    const identity =
      typeof offer.identity === "string"
        ? CompactIAddressObject.fromAddress(offer.identity)
        : offer.identity;

    return { role: offer.role, identity };
  });

  new AppAuthorizationRequestDetails({ offeredIdentities: normalized });

  return normalized;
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
  request: GenericRequest
): AppEncryptionRequestDetails {
  const ordinal = request.details[2];

  if (
    !(ordinal instanceof AppEncryptionRequestOrdinalVDXFObject) ||
    !ordinal.type.eq(APP_ENCRYPTION_REQUEST_VDXF_ORDINAL) ||
    !(ordinal.data instanceof AppEncryptionRequestDetails)
  ) {
    throw new Error("Authorization requires encryption as its third detail.");
  }

  const details = ordinal.data;

  rejectUnknownFields(details, [
    "version",
    "flags",
    "encryptResponseToAddress",
    "derivationNumber",
    "derivationID",
    "secondaryDerivationNumber",
    "requestID",
  ]);

  // Check presence flags before serialization can rebuild them from the fields.
  const supportedFlags = AppEncryptionRequestDetails.FLAG_HAS_REQUEST_ID.or(
    AppEncryptionRequestDetails.FLAG_HAS_ENCRYPT_RESPONSE_TO_ADDRESS
  )
    .or(AppEncryptionRequestDetails.FLAG_HAS_DERIVATION_ID)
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
    details.hasDerivationID() !== (details.derivationID != null)
  ) {
    throw new Error("Invalid bundled encryption flags or request correlation.");
  }

  CompactIAddressObject.validateCompactIdentityAddress(details.requestID);

  if (details.derivationID)
    CompactIAddressObject.validateCompactIdentityAddress(details.derivationID);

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

  if (!details.derivationID && !details.secondaryDerivationNumber.isZero())
    throw new Error(
      "A secondary derivation index requires a derivation identity."
    );

  // Channel keys must never be returned through an unencrypted or separately
  // addressed response. The outer signature covers this shared destination.
  const recipient = details.encryptResponseToAddress;

  if (
    !details.hasEncryptResponseToAddress() ||
    !(recipient instanceof SaplingPaymentAddress) ||
    !request.hasEncryptResponseToAddress() ||
    !(request.encryptResponseToAddress instanceof SaplingPaymentAddress) ||
    !Buffer.isBuffer(recipient.d) ||
    recipient.d.length !== SAPLING_DIVERSIFIER_BYTES ||
    !Buffer.isBuffer(recipient.pkD) ||
    recipient.pkD.length !== SAPLING_PUBLIC_KEY_BYTES ||
    !recipient.toBuffer().equals(request.encryptResponseToAddress.toBuffer())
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
): {
  authentication: AuthenticationRequestDetails;
  authorization: AppAuthorizationRequestDetails;
  appEncryption: AppEncryptionRequestDetails;
} {
  if (
    !Array.isArray(request.details) ||
    request.details.length !== 3 ||
    !(request.details[0] instanceof AuthenticationRequestOrdinalVDXFObject) ||
    !(request.details[1] instanceof AppAuthorizationRequestOrdinalVDXFObject) ||
    !request.details[0].type.eq(AUTHENTICATION_REQUEST_VDXF_ORDINAL) ||
    !request.details[1].type.eq(APP_AUTHORIZATION_REQUEST_VDXF_ORDINAL)
  ) {
    throw new Error(
      "Authorization requires exactly authentication, authorization, then app encryption details."
    );
  }

  validateAppAuthorizationEnvelope(request, requireSignature);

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
  authorization.validate();

  const appEncryption = validateBundledEncryption(request);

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
  appEncryption: AppEncryptionRequestDetails;
} {
  return validateRequest(request, options, true);
}

/** Construct a signing template; use the existing signGenericRequest method to sign it. */
export function createAppAuthorizationRequest(
  params: CreateAppAuthorizationRequestParams
): GenericRequest {
  rejectUnknownFields(params, [
    "appID",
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

  if (
    params.appEncryption !== undefined &&
    !(params.appEncryption instanceof AppEncryptionRequestDetails)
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
      params.offeredIdentities
    ),
  });

  if (params.requiresSharedStorage) {
    authorization.flags = authorization.flags.or(
      AppAuthorizationRequestDetails.FLAG_REQUIRES_SHARED_STORAGE
    );
  }

  const requestID = CompactIAddressObject.fromAddress(params.requestID);
  const recipient =
    params.encryptResponseToAddress ??
    params.appEncryption?.encryptResponseToAddress;

  if (!(recipient instanceof SaplingPaymentAddress)) {
    throw new Error("Authorization requires an encrypted response recipient.");
  }

  // Reuse the ordinary encryption request's default derivation. A caller may
  // supply custom settings; validate them as supplied rather than filling in
  // missing fields or silently repairing their flags.
  const appEncryption =
    params.appEncryption ?? new AppEncryptionRequestDetails();

  if (params.appEncryption === undefined) {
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
      new AppEncryptionRequestOrdinalVDXFObject({ data: appEncryption }),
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
  if (user.systemID !== request.signature!.systemID.address) {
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

  rejectUnknownFields(details, [
    "version",
    "flags",
    "outcome",
    "requestSigningSystemID",
    "delegateID",
    "grantID",
    "storageBindings",
    "grantTransaction",
  ]);
  details.validate(
    !authorization.flags
      .and(AppAuthorizationRequestDetails.FLAG_REQUIRES_SHARED_STORAGE)
      .isZero()
  );

  // Only success returns channel material, immediately after the authorization
  // acknowledgment. Other outcomes must contain the acknowledgment alone.
  const channelRequired = details.outcome === AppAuthorizationOutcome.SUCCESS;

  if (response.details.length !== (channelRequired ? 2 : 1)) {
    throw new Error(
      "Expected the authorization outcome and, only on success, one encrypted channel response."
    );
  }

  if (channelRequired)
    validateBundledEncryptionResponse(response.details[1], appEncryption);

  const requestHash = request.getRawDataSha256();

  // The request hash covers its data. Explicit identity and system comparisons
  // also bind the response to the request signer and the selected user.
  if (
    !response.hasRequestHash() ||
    !response.requestHashType?.eqn(EHashTypes.HASH_SHA256) ||
    !response.requestHash?.equals(requestHash) ||
    response.appOrDelegatorID!.address !== request.appOrDelegatorID!.address ||
    response.signature!.identityID.address !== user.identityID ||
    response.signature!.systemID.address !== user.systemID ||
    response.isTestnet() !== request.isTestnet() ||
    details.delegateID !== request.signature!.identityID.address ||
    details.requestSigningSystemID !== request.signature!.systemID.address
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

  if (details.outcome === AppAuthorizationOutcome.SUCCESS) {
    const expectedGrantID = deriveAppAuthorizationGrantID(
      user,
      {
        systemID: details.requestSigningSystemID,
        identityID: details.delegateID,
      },
      request.appOrDelegatorID!.address,
      requestHash.toString("hex")
    );

    if (details.grantID !== expectedGrantID)
      throw new Error("Authorization response grant ID does not match.");
  }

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
 * Success requires caller-supplied encrypted channel data from the requested derivation.
 */
export function createAppAuthorizationResponse(
  request: GenericRequest,
  params: CreateAppAuthorizationResponseParams
): GenericResponse {
  rejectUnknownFields(params, [
    "user",
    "createdAt",
    "outcome",
    "storageBindings",
    "grantTransaction",
    "appEncryptionResponse",
  ]);

  if (
    params.appEncryptionResponse !== undefined &&
    !(params.appEncryptionResponse instanceof DataResponseOrdinalVDXFObject)
  ) {
    throw new Error("Expected a bundled encryption response ordinal.");
  }

  // validateResponse below admits both the original request and this template.
  const requestHash = request.getRawDataSha256();
  const delegate = {
    systemID: request.signature!.systemID.address,
    identityID: request.signature!.identityID.address,
  };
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
    requestID: request.requestID,
    requestHash,
    createdAt: params.createdAt ?? new BN(getUnixTime()),
    details: [
      new AppAuthorizationResponseOrdinalVDXFObject({
        data: new AppAuthorizationResponseDetails({
          outcome: params.outcome,
          requestSigningSystemID: delegate.systemID,
          delegateID: delegate.identityID,
          grantID:
            params.outcome === AppAuthorizationOutcome.SUCCESS
              ? deriveAppAuthorizationGrantID(
                  params.user,
                  delegate,
                  request.appOrDelegatorID!.address,
                  requestHash.toString("hex")
                )
              : undefined,
          storageBindings: params.storageBindings,
          grantTransaction: params.grantTransaction,
        }),
      }),
      ...(params.appEncryptionResponse ? [params.appEncryptionResponse] : []),
    ],
  });

  validateResponse(response, request, params.user, false);

  return response;
}
