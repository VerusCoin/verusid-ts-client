import {
  AuthenticationRequestDetails,
  AuthenticationRequestOrdinalVDXFObject,
  CreateWalletBackupDetails,
  CreateWalletBackupDetailsOrdinalVDXFObject,
  GenericRequest,
  IdentityUpdateRequestDetails,
  IdentityUpdateRequestOrdinalVDXFObject,
  OrdinalVDXFObject,
  VerusPayInvoiceDetails,
  VerusPayInvoiceDetailsOrdinalVDXFObject,
} from "verus-typescript-primitives";
import { VerusIdInterface } from "../index";
import { MAX_REQUEST_INVOICES } from "../requests/validation";
import { VERUSTEST_I_ADDR } from "./fixtures/verusid";

const authentication = () =>
  new AuthenticationRequestOrdinalVDXFObject({
    data: new AuthenticationRequestDetails(),
  });
const identityUpdate = () =>
  new IdentityUpdateRequestOrdinalVDXFObject({
    data: new IdentityUpdateRequestDetails(),
  });
const invoice = () => {
  const details = new VerusPayInvoiceDetails({
    requestedcurrencyid: VERUSTEST_I_ADDR,
  });
  details.setFlags({ acceptsAnyAmount: true, acceptsAnyDestination: true });
  return new VerusPayInvoiceDetailsOrdinalVDXFObject({ data: details });
};
const invoices = (count: number) => Array.from({ length: count }, invoice);
const validate = (details: OrdinalVDXFObject[]) =>
  VerusIdInterface.validateUnsignedGenericRequest(
    new GenericRequest({ details })
  );

describe("requests with several VerusPay invoices", () => {
  test.each([1, 2, MAX_REQUEST_INVOICES])("accepts %i invoice(s)", (count) => {
    expect(validate(invoices(count))).toBe(true);
    expect(validate([authentication(), ...invoices(count)])).toBe(true);
  });

  test("rejects more invoices than the limit", () => {
    expect(validate(invoices(MAX_REQUEST_INVOICES + 1))).toBe(false);
  });

  test("accepts invoices after a wallet backup and authentication", () => {
    const backup = new CreateWalletBackupDetailsOrdinalVDXFObject({
      data: new CreateWalletBackupDetails(),
    });
    expect(validate([backup, authentication(), ...invoices(2)])).toBe(true);
  });

  test("requires every invoice to follow the other details", () => {
    expect(validate([invoice(), authentication(), invoice()])).toBe(false);
    expect(validate([invoice(), invoice(), authentication()])).toBe(false);
  });

  test("keeps identity updates single, last and separate from invoices", () => {
    expect(validate([identityUpdate()])).toBe(true);
    expect(validate([authentication(), identityUpdate()])).toBe(true);
    expect(validate([identityUpdate(), identityUpdate()])).toBe(false);
    expect(validate([identityUpdate(), authentication()])).toBe(false);
    expect(validate([identityUpdate(), invoice()])).toBe(false);
    expect(validate([invoice(), identityUpdate()])).toBe(false);
  });

  test("preserves the order of the invoices after binary decoding", () => {
    const details = invoices(3);
    const request = new GenericRequest({ details });
    const decoded = new GenericRequest();
    decoded.fromBuffer(request.toBuffer());

    expect(decoded.details.map((detail) => detail.toBuffer())).toEqual(
      details.map((detail) => detail.toBuffer())
    );
    expect(VerusIdInterface.validateUnsignedGenericRequest(decoded)).toBe(true);
  });
});
