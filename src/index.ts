import VerusIdInterface from "./VerusIdInterface";
import * as primitives from "verus-typescript-primitives";

export type {
  AddressUtxo,
  AddressUtxos,
  CurrencyTransferOutput,
  IdentityUpdateCurrencyTransferOptions,
  IdentityUpdateBatchEntry,
  IdentityUpdatesTransactionOptions,
  IdentityUpdatesTransactionResult,
  IdentityUpdateTransactionResult
} from "./VerusIdInterface";
export type {
  AuthorizationSystemResolver,
  VerifyDelegatedGenericRequestOptions,
  VerifyGenericRequestOptions,
} from "./VerusIdInterface";
export * from "./authorization/handshake";
export * from "./authorization/authority";
export * from "./authorization/grants";
export * from "./authorization/identities";
export * from "./authorization/profile";
export { UnsupportedDelegatorProfileError } from "verus-typescript-primitives";
export * from "./requests/validation";
export * from "./constants/time";
export * from "./constants/numbers";
export { getUnixTime } from "./utils/time";
export { snapshotRequestValue } from "./utils/requestSnapshot";
export * from "./identity/identityAuthority";
export * from "./identity/identityContent";
export * from "./identity/signatures";

export type {
  ResolveIdentityRegistrationRequest,
  ResolvedIdentityRegistration,
  IdentityReservationRecord,
  CreateNameReservationTransactionRequest,
  CreateIdentityRegistrationTransactionRequest,
  PreparedIdentityRegistrationTransaction,
  SignIdentityRegistrationTransactionArgs,
  MergeIdentityRegistrationTransactionsArgs,
  NameReservationTransactionResult
} from "./identity/registration";
export { RegistrationError } from "./identity/registrationPolicy";
export type {
  RegistrationRpc,
  RegistrationRequestMany
} from "./identity/registrationRpc";
export {
  verifyRegistrationFunding,
  verifyIdentityRegistrationFunding
} from "./identity/registrationFundingVerification";
export type { RegistrationFundingApproval } from "./identity/registrationFundingVerification";
export type {
  IdentityRegistrationPolicy,
  IdentityRegistrationQuote,
  RegistrationPayment,
  RegistrationPaymentBranch,
  RegistrationReferralEvidence
} from "./identity/registrationPolicy";
export type {
  RegistrationAmounts,
  RegistrationChainSnapshot,
  RegistrationFundingInput,
  RegistrationPrevout,
  RegistrationPlannedOutput
} from "./identity/registrationTransaction";
export type {
  RegistrationSigningPrevout,
  RegistrationIdentityAuthority,
  InspectIdentityRegistrationSignaturesArgs,
  RegistrationDestinationSignatureStatus,
  RegistrationInputSignatureStatus,
  IdentityRegistrationSigningResult
} from "./identity/registrationSigning";

export {
  VerusIdInterface,
  primitives
}

export { verifyIdentityUpdateFunding } from "./identity/updateFundingVerification";
export type { AnyIdentityUpdateFundingApproval, IdentityUpdateFundingApproval, IdentityUpdatesFundingApproval, IdentityUpdateOutpoint, IdentityUpdateSigningInput } from "./identity/updateFundingVerification";
export { verifyIdentityUpdateData } from "./identity/updateDataVerification";
export type { IdentityUpdateDataDecryptor, IdentityUpdateDataDecryptionContext } from "./identity/updateDataVerification";
export type { LocalIdentityUploadCrypto } from "./identity/localUpdateData";
export {
  MAX_LOCAL_IDENTITY_UPLOAD_BYTES,
  MAX_LOCAL_IDENTITY_UPLOAD_OUTPUT_BYTES,
  MAX_LOCAL_IDENTITY_UPLOAD_ITEMS,
} from "./identity/localUpdateData";
export {
  MAX_IDENTITY_UPDATE_TRANSACTION_BYTES,
  MAX_IDENTITY_UPDATE_EXPIRY_DELTA,
  MIN_IDENTITY_UPDATE_EXPIRY_DELTA,
} from "./identity/updateLimits";

export type { IdentityLockContext } from "./identity/identityLocks";

export { createAuthorizationReadScope } from "./authorization/readScope";
export type {
  AuthorizationReadScope,
  AuthorizationReadScopeOptions,
} from "./authorization/readScope";
