import { IdentityLockContext } from "./identityLocks";
import { Amounts, Output } from "./fundingPrimitives";
export interface IdentityUpdateSigningInput {
    txid: string;
    outputIndex: number;
    script: string;
    satoshis: number;
    address?: string;
    rawTransaction?: string;
}
/** Construction request; the verified source transactions are supplied separately. */
interface IdentityUpdateFundingValues {
    txHex: string;
    unfundedTxHex: string;
    systemId: string;
    changeAddress: string;
    /** Total native fees, including fees embedded in explicit transfers. */
    nativeFee: string;
    fees: {
        [currency: string]: string;
    };
    explicitFees: {
        [currency: string]: string;
    };
    maxFee: string;
}
export interface IdentityUpdateOutpoint {
    txid: string;
    outputIndex: number;
    identityAddress: string;
}
export interface IdentityUpdateFundingRequest extends IdentityUpdateFundingValues {
    identity: IdentityUpdateOutpoint;
}
/** Every existing definition spent by one atomic update. */
export interface IdentityUpdatesFundingRequest extends IdentityUpdateFundingValues {
    identities: IdentityUpdateOutpoint[];
}
/**
 * Public receipt retained independently from externally supplied bytes.
 * Its existing field names are preserved for stored approvals and SDK callers.
 * All fee amounts are decimal strings in atomic units.
 */
export interface IdentityUpdateFundingApproval extends IdentityUpdateFundingRequest {
    prevouts: Array<{
        txid: string;
        outputIndex: number;
        rawTransaction: string;
        address?: string;
    }>;
}
export interface IdentityUpdatesFundingApproval extends IdentityUpdatesFundingRequest {
    prevouts: IdentityUpdateFundingApproval["prevouts"];
}
export type AnyIdentityUpdateFundingApproval = IdentityUpdateFundingApproval | IdentityUpdatesFundingApproval;
/**
 * Convert a public coin-denominated cap to atomic units without accepting NaN,
 * infinity, fractions of a satoshi, or unsupported amounts.
 */
export declare function identityUpdateFeeCap(value: number): string;
/**
 * A bounded default allowance, not a fee quote. Explicit caller caps override it.
 *
 * Ten ordinary fees minimum; larger definitions scale by their daemon fee
 * factors, extra planned outputs and large scripts. Explicit native transfer
 * fees are additional approved costs. Change is still verified independently.
 */
export declare function defaultIdentityUpdateFeeCap(unfundedTxHex: string, explicitNativeFee?: string): number;
export declare function verifyIdentityDefinitionOutput(output: Output, expectedAddress: string, requireCanonicalAuthorization?: boolean): Amounts;
/**
 * Verify local economic intent and currency conservation against retained
 * approval. This does not fetch signatures or current chain/UTXO state.
 * Supply independently trusted active-chain context for height-dependent locks;
 * without it, the transition must be valid at every nonexpired inclusion height.
 * Never obtain this context from the untrusted receipt or transaction expiry.
 */
export declare function verifyIdentityUpdateFunding(approval: AnyIdentityUpdateFundingApproval, candidateHex?: string, signingInputs?: IdentityUpdateSigningInput[], lockContext?: IdentityLockContext): true;
/**
 * Internal construction boundary: verify before freezing the approval.
 * The NODE_ENV=test fixture opt-out never produces a portable approval.
 */
export declare function createIdentityUpdateFundingApproval(request: IdentityUpdateFundingRequest, inputs: IdentityUpdateSigningInput[], allowUnverifiedPrevouts: boolean, lockContext?: IdentityLockContext): IdentityUpdateFundingApproval | undefined;
export declare function createIdentityUpdateFundingApproval(request: IdentityUpdatesFundingRequest, inputs: IdentityUpdateSigningInput[], allowUnverifiedPrevouts: false, lockContext?: IdentityLockContext): IdentityUpdatesFundingApproval;
export {};
