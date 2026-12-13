import BN from "bn.js";
import {
  APP_AUTHORIZATION_REQUEST_VDXF_ORDINAL,
  AppAuthorizationOutcome,
  AppEncryptionRequestDetails,
  AppEncryptionRequestOrdinalVDXFObject,
  DataDescriptor,
  DataResponseDetails,
  DataResponseOrdinalVDXFObject,
  AppAuthorizationOfferRole,
  AppAuthorizationRequestDetails,
  AppAuthorizationRequestOrdinalVDXFObject,
  AuthenticationRequestOrdinalVDXFObject,
  CompactIAddressObject,
  GenericRequest,
  GenericResponse,
  I_ADDR_VERSION,
  OrdinalVDXFObject,
  RecipientConstraint,
  ResponseURI,
  SaplingPaymentAddress,
  SpendableKeyDetails,
  toBase58Check,
} from "verus-typescript-primitives";
import {
  APP_AUTHORIZATION_SALT_BYTES,
  DEFAULT_APP_AUTHORIZATION_GIFT_EXPIRY_SECONDS,
  CreateAppAuthorizationRequestParams,
  createAppAuthorizationRequest,
  createAppAuthorizationResponse,
  getAppAuthorizationOperationID,
  hasAppAuthorizationRequest,
  normalizeAppAuthorizationOffers,
  validateAppAuthorizationRequest,
  validateAppAuthorizationResponse,
} from "../authorization/handshake";

const CREATED_AT = 1_700_000_000;
const EXPIRY_TIME = CREATED_AT + 60 * 60;
const address = (value: number) =>
  toBase58Check(Buffer.alloc(20, value), I_ADDR_VERSION);
const delegate = { systemID: address(1), identityID: address(2) };
const user = {
  systemID: delegate.systemID,
  identityID: address(4),
  parentID: address(5),
};

function makeRequest(
  overrides: Partial<CreateAppAuthorizationRequestParams> = {}
): GenericRequest {
  const request = createAppAuthorizationRequest({
    appID: address(6),
    delegate,
    requestID: address(7),
    createdAt: new BN(CREATED_AT),
    expiryTime: new BN(EXPIRY_TIME),
    encryptResponseToAddress: new SaplingPaymentAddress({
      d: Buffer.alloc(11, 1),
      pkD: Buffer.alloc(32, 2),
    }),
    ...overrides,
  });

  // These tests exercise structural admission, never cryptographic verification.
  request.signature!.signatureAsVch = Buffer.from("structural-test-signature");

  return request;
}

function makeResponse(request = makeRequest()) {
  const response = createAppAuthorizationResponse(request, {
    user,
    outcome: AppAuthorizationOutcome.SUCCESS,
    appEncryptionResponse: encryptedChannel(request),
    createdAt: new BN(EXPIRY_TIME + 1),
  });
  response.signature!.signatureAsVch = Buffer.from(
    "structural-test-response-signature"
  );

  return { request, response };
}

function admit(request: GenericRequest) {
  return validateAppAuthorizationRequest(request, { now: CREATED_AT + 1 });
}

test("gift templates default to 24 hours and fresh cryptographic salts, preserving explicit deadlines", () => {
  const gift = new SpendableKeyDetails({ data: Buffer.from("fixture seed") });
  const first = makeRequest({ gift, expiryTime: undefined });
  const second = makeRequest({ gift, expiryTime: undefined });
  const { authentication } = admit(first);

  expect(authentication.expiryTime!.toNumber()).toBe(
    CREATED_AT + DEFAULT_APP_AUTHORIZATION_GIFT_EXPIRY_SECONDS
  );
  expect(first.salt).toHaveLength(APP_AUTHORIZATION_SALT_BYTES);
  expect(first.salt).not.toEqual(second.salt);
  expect(
    admit(makeRequest({ gift })).authentication.expiryTime!.toNumber()
  ).toBe(EXPIRY_TIME);
  expect(() => makeRequest({ expiryTime: undefined })).toThrow(
    /explicit expiry/
  );
});

test("offers retain order and distinguish storage identities by their resolved system", () => {
  const offers = normalizeAppAuthorizationOffers(
    [
      {
        role: AppAuthorizationOfferRole.STORAGE,
        identity: address(8),
        systemID: delegate.systemID,
      },
      {
        role: AppAuthorizationOfferRole.STORAGE,
        identity: address(8),
        systemID: address(3),
      },
      { role: AppAuthorizationOfferRole.AUTHORITY, identity: address(9) },
      { role: AppAuthorizationOfferRole.REVOCATION, identity: address(9) },
    ],
    delegate.systemID
  )!;

  expect(offers.map((offer) => offer.identity.address)).toEqual([
    address(8),
    address(8),
    address(9),
    address(9),
  ]);
  expect(offers[0].systemID).toBeUndefined();
  expect(offers[1].systemID!.address).toBe(address(3));
  expect(() => normalizeAppAuthorizationOffers([offers[0], offers[0]])).toThrow(
    /Duplicate/
  );
  expect(() =>
    normalizeAppAuthorizationOffers([{ ...offers[2], systemID: address(3) }])
  ).toThrow();
  expect(() =>
    normalizeAppAuthorizationOffers([
      { role: AppAuthorizationOfferRole.STORAGE, identity: "name@" },
    ])
  ).toThrow();
  expect(() =>
    normalizeAppAuthorizationOffers([
      { role: 99 as AppAuthorizationOfferRole, identity: address(8) },
    ])
  ).toThrow();
});

test("strict authorization admission rejects missing signatures, altered ordering, duplicates, and unrelated operations", () => {
  const unsigned = createAppAuthorizationRequest({
    appID: address(6),
    delegate,
    requestID: address(7),
    createdAt: new BN(CREATED_AT),
    expiryTime: new BN(EXPIRY_TIME),
    encryptResponseToAddress: new SaplingPaymentAddress({
      d: Buffer.alloc(11, 1),
      pkD: Buffer.alloc(32, 2),
    }),
  });
  expect(() => admit(unsigned)).toThrow(/signed envelope/);

  for (const alter of [
    (request: GenericRequest) => request.details.reverse(),
    (request: GenericRequest) => request.details.push(request.details[1]),
    (request: GenericRequest) => request.details.push(new OrdinalVDXFObject()),
    (request: GenericRequest) => {
      request.details[0] = request.details[1];
    },
  ]) {
    const request = makeRequest();
    alter(request);
    expect(() => admit(request)).toThrow(/exactly authentication/);
  }

  const malformed = makeRequest();
  malformed.details[1] = new OrdinalVDXFObject({
    type: APP_AUTHORIZATION_REQUEST_VDXF_ORDINAL,
  });
  expect(hasAppAuthorizationRequest(malformed)).toBe(true);
  expect(() => admit(malformed)).toThrow();
});

test("required correlation, expiry, salt, and supported flags fail closed", () => {
  for (const alter of [
    (request: GenericRequest) => {
      request.salt = Buffer.alloc(APP_AUTHORIZATION_SALT_BYTES - 1);
    },
    (request: GenericRequest) => {
      request.requestID = CompactIAddressObject.fromAddress(address(8));
    },
    (request: GenericRequest) => {
      request.flags = request.flags.or(new BN(1 << 15));
    },
    (request: GenericRequest) => {
      request.flags = request.flags.xor(GenericRequest.FLAG_MULTI_DETAILS);
    },
    (request: GenericRequest) => {
      (
        request.details[1] as AppAuthorizationRequestOrdinalVDXFObject
      ).data.flags = AppAuthorizationRequestDetails.FLAG_CONTAINS_PERMISSIONS;
    },
    (request: GenericRequest) => {
      (
        (request.details[1] as AppAuthorizationRequestOrdinalVDXFObject)
          .data as any
      ).permissions = {};
    },
  ]) {
    const request = makeRequest();
    alter(request);
    expect(() => admit(request)).toThrow();
  }

  expect(() =>
    validateAppAuthorizationRequest(makeRequest(), { now: EXPIRY_TIME })
  ).toThrow(/expired/);
});

test("caller admission limits cover the complete request and nested gift without a protocol size cap", () => {
  const request = makeRequest({
    gift: new SpendableKeyDetails({ data: Buffer.alloc(2048, 1) }),
  });
  expect(() => admit(request)).not.toThrow();
  expect(() =>
    validateAppAuthorizationRequest(request, {
      now: CREATED_AT,
      maxRequestBytes: 100,
    })
  ).toThrow(/request exceeds/);
  expect(() =>
    validateAppAuthorizationRequest(request, {
      now: CREATED_AT,
      maxGiftBytes: 100,
    })
  ).toThrow(/gift exceeds/);
});

test("logical operation ID ignores signature encoding but binds signer/system and signed request data", () => {
  const request = makeRequest();
  const original = getAppAuthorizationOperationID(request);
  request.signature!.signatureAsVch = Buffer.from(
    "different-signature-encoding"
  );
  expect(getAppAuthorizationOperationID(request)).toBe(original);

  request.signature!.identityID = CompactIAddressObject.fromAddress(address(9));
  expect(getAppAuthorizationOperationID(request)).not.toBe(original);
  request.signature!.identityID = CompactIAddressObject.fromAddress(
    delegate.identityID
  );
  request.signature!.systemID = CompactIAddressObject.fromAddress(address(9));
  expect(getAppAuthorizationOperationID(request)).not.toBe(original);
  request.signature!.systemID = CompactIAddressObject.fromAddress(
    delegate.systemID
  );
  request.salt![0] ^= 1;
  expect(getAppAuthorizationOperationID(request)).not.toBe(original);
});

test("success selects a user on the request system and permits a response after expiry", () => {
  const { request, response } = makeResponse();
  expect(() =>
    validateAppAuthorizationResponse(response, request, user)
  ).not.toThrow();
  expect(response.signature!.systemID.address).toBe(
    request.signature!.systemID.address
  );
  expect(response.requestHash).toEqual(request.getRawDataSha256(true));
  expect(() =>
    validateAppAuthorizationRequest(request, { now: EXPIRY_TIME + 1 })
  ).toThrow(/expired/);
});

test("response correlation binds the selected user, delegator and signed request", () => {
  for (const alter of [
    (response: ReturnType<typeof createAppAuthorizationResponse>) => {
      response.signature!.identityID = CompactIAddressObject.fromAddress(
        address(9)
      );
    },
    (response: ReturnType<typeof createAppAuthorizationResponse>) => {
      response.signature!.systemID = CompactIAddressObject.fromAddress(
        address(9)
      );
    },
    (response: ReturnType<typeof createAppAuthorizationResponse>) => {
      response.appOrDelegatorID = CompactIAddressObject.fromAddress(address(9));
    },
    (response: ReturnType<typeof createAppAuthorizationResponse>) => {
      response.requestHash = Buffer.alloc(32);
    },
    (response: ReturnType<typeof createAppAuthorizationResponse>) => {
      response.signature!.signatureAsVch = Buffer.alloc(0);
    },
    (response: ReturnType<typeof createAppAuthorizationResponse>) => {
      response.delegatorSystemID = address(9);
      response.setFlags();
    },
  ]) {
    const { request, response } = makeResponse();
    alter(response);
    expect(() =>
      validateAppAuthorizationResponse(response, request, user)
    ).toThrow();
  }

  const { request, response } = makeResponse();
  request.signature!.signatureAsVch = Buffer.from("other signed request");
  expect(() =>
    validateAppAuthorizationResponse(response, request, user)
  ).toThrow(/outstanding request/);

  response.requestHash = request.getRawDataSha256();
  expect(() =>
    validateAppAuthorizationResponse(response, request, user)
  ).toThrow(/outstanding request/);
});

test("recipient alternatives are ORed within type, with every type required and immediate parent checked", () => {
  const request = makeRequest({
    recipientConstraints: [
      RecipientConstraint.requiredIDFromAddress(address(9)),
      RecipientConstraint.requiredIDFromAddress(user.identityID),
      RecipientConstraint.requiredSystemFromAddress(user.systemID),
      RecipientConstraint.requiredParentFromAddress(user.parentID),
    ],
  });
  const { response } = makeResponse(request);
  expect(() =>
    validateAppAuthorizationResponse(response, request, user)
  ).not.toThrow();
  expect(() =>
    validateAppAuthorizationResponse(response, request, {
      ...user,
      parentID: address(9),
    })
  ).toThrow(/recipient constraints/);
  expect(() =>
    validateAppAuthorizationResponse(response, request, {
      ...user,
      parentID: undefined,
    })
  ).toThrow(/recipient constraints/);

  const authentication = (
    request.details[0] as AuthenticationRequestOrdinalVDXFObject
  ).data;
  authentication.recipientConstraints![0].type = 99;
  expect(() => admit(request)).toThrow(/Unsupported authentication/);
});

test("required storage needs approved storage IDs and unsuccessful outcomes omit them", () => {
  const request = makeRequest({ requiresSharedStorage: true });
  expect(() => makeResponse(request)).toThrow(/requires storage IDs/);

  const response = createAppAuthorizationResponse(request, {
    user,
    outcome: AppAuthorizationOutcome.REJECTED,
  });
  response.signature!.signatureAsVch = Buffer.from("structural-test-signature");
  expect(
    validateAppAuthorizationResponse(response, request, user).storageIDs
  ).toBeUndefined();
  expect(() =>
    createAppAuthorizationResponse(request, {
      user,
      outcome: AppAuthorizationOutcome.REJECTED,
      storageIDs: [
        { storageID: CompactIAddressObject.fromAddress(address(8)) },
      ],
    })
  ).toThrow(/successful response/);
});

test("wire requests and responses preserve remote delegator and storage systems", () => {
  const delegatorSystemID = address(10);
  const storageSystemID = CompactIAddressObject.fromAddress(address(11));
  const storageID = CompactIAddressObject.fromAddress(address(8));
  const original = makeRequest({
    delegatorSystemID,
    gift: new SpendableKeyDetails({ data: Buffer.from("fixture gift seed") }),
    offeredIdentities: [
      { role: AppAuthorizationOfferRole.AUTHORITY, identity: user.identityID },
      {
        role: AppAuthorizationOfferRole.STORAGE,
        identity: storageID,
        systemID: delegate.systemID,
      },
      {
        role: AppAuthorizationOfferRole.STORAGE,
        identity: storageID,
        systemID: storageSystemID,
      },
    ],
    recipientConstraints: [
      RecipientConstraint.requiredSystemFromAddress(user.systemID),
    ],
  });
  const decoded = new GenericRequest();
  expect(decoded.fromBuffer(original.toBuffer())).toBe(
    original.toBuffer().length
  );
  expect(decoded.getDelegatorSystemID()).toBe(delegatorSystemID);
  const offers = admit(decoded).authorization.offeredIdentities!;
  expect(offers[1].systemID).toBeUndefined();
  expect(offers[2].systemID!.address).toBe(storageSystemID.address);
  expect(getAppAuthorizationOperationID(decoded)).toBe(
    getAppAuthorizationOperationID(original)
  );

  const response = createAppAuthorizationResponse(decoded, {
    user,
    outcome: AppAuthorizationOutcome.SUCCESS,
    storageIDs: [
      {
        storageID,
        systemID: CompactIAddressObject.fromAddress(delegate.systemID),
      },
      { storageID, systemID: storageSystemID },
    ],
    appEncryptionResponse: encryptedChannel(decoded),
  });
  response.signature!.signatureAsVch = Buffer.from(
    "structural-test-response-signature"
  );
  const parsed = new GenericResponse();
  expect(parsed.fromBuffer(response.toBuffer())).toBe(
    response.toBuffer().length
  );
  expect(parsed.getDelegatorSystemID(delegate.systemID)).toBe(
    delegatorSystemID
  );
  const details = validateAppAuthorizationResponse(parsed, original, user);
  expect(details.storageIDs!.map((entry) => entry.systemID?.address)).toEqual([
    undefined,
    storageSystemID.address,
  ]);

  // Callers validating a received payload must use the original delegate system.
  details.storageIDs![1].systemID = CompactIAddressObject.fromAddress(
    delegate.systemID
  );
  expect(() =>
    validateAppAuthorizationResponse(parsed, original, user)
  ).toThrow(/default storage system/);
  offers[2].systemID = CompactIAddressObject.fromAddress(delegate.systemID);
  expect(() => admit(decoded)).toThrow(/default storage offer system/);
});

test("request delivery fields must be covered by their signed presence flags", () => {
  const encryptionAddress = SaplingPaymentAddress.fromAddressString(
    "zs1wczplx4kegw32h8g0f7xwl57p5tvnprwdmnzmdnsw50chcl26f7tws92wk2ap03ykaq6jyyztfa"
  );
  const responseURIs = [
    ResponseURI.fromUriString("https://example.com/authorization"),
  ];
  const cases = [
    {
      flag: GenericRequest.FLAG_HAS_RESPONSE_URIS,
      property: "responseURIs",
      value: responseURIs,
    },
    {
      flag: GenericRequest.FLAG_HAS_ENCRYPT_RESPONSE_TO_ADDRESS,
      property: "encryptResponseToAddress",
      value: encryptionAddress,
    },
    {
      flag: GenericRequest.FLAG_HAS_PREFERRED_HANDLER,
      property: "preferredHandler",
      value: 0,
    },
  ];

  for (const { flag, property, value } of cases) {
    const request = makeRequest();
    request.flags = request.flags.and(flag.notn(32));
    const signedHash = request.getRawDataSha256();
    (request as any)[property] = value;
    expect(request.getRawDataSha256()).toEqual(signedHash);
    expect(() => admit(request)).toThrow(/response-delivery flags/);

    delete (request as any)[property];
    request.flags = request.flags.or(flag);
    expect(() => admit(request)).toThrow(/response-delivery flags/);
  }

  const request = makeRequest({
    responseURIs,
    encryptResponseToAddress: encryptionAddress,
    preferredHandler: 0,
  });
  expect(() => admit(request)).not.toThrow();
  const parsed = new GenericRequest();
  parsed.fromBuffer(request.toBuffer());
  expect(() => admit(parsed)).not.toThrow();
});

test("response request IDs, salt, and handler metadata cannot hide outside signed bytes", () => {
  const { request, response } = makeResponse();
  response.flags = response.flags.xor(GenericResponse.FLAG_HAS_REQUEST_ID);
  expect(() =>
    validateAppAuthorizationResponse(response, request, user)
  ).toThrow(/envelope presence/);
  response.flags = response.flags.or(GenericResponse.FLAG_HAS_REQUEST_ID);

  response.salt = Buffer.alloc(APP_AUTHORIZATION_SALT_BYTES);
  expect(() =>
    validateAppAuthorizationResponse(response, request, user)
  ).toThrow(/envelope presence/);
  response.salt = undefined;

  response.handledBy = 0;
  expect(() =>
    validateAppAuthorizationResponse(response, request, user)
  ).toThrow(/response presence/);
  response.flags = response.flags.or(GenericResponse.FLAG_HAS_HANDLED_BY);
  expect(() =>
    validateAppAuthorizationResponse(response, request, user)
  ).not.toThrow();

  delete (response as any).handledBy;
  expect(() =>
    validateAppAuthorizationResponse(response, request, user)
  ).toThrow(/response presence/);
});

function encryptedChannel(request: GenericRequest) {
  return new DataResponseOrdinalVDXFObject({
    data: new DataResponseDetails({
      requestID: request.requestID,
      data: new DataDescriptor({
        flags: DataDescriptor.FLAG_ENCRYPTED_DATA,
        objectdata: Buffer.from("opaque encrypted channel"),
        epk: Buffer.alloc(32, 1),
      }),
    }),
  });
}

test("authorization defaults to a viewing channel and preserves wire round trips", () => {
  expect(admit(makeRequest()).authorization.version.eqn(1)).toBe(true);
  const request = makeRequest();
  const { authorization, appEncryption } = admit(request);
  expect(
    authorization.version.eq(AppAuthorizationRequestDetails.VERSION_CURRENT)
  ).toBe(true);
  expect(appEncryption).toBe(request.details[2].data);
  expect(appEncryption?.derivationNumber.isZero()).toBe(true);
  expect(appEncryption?.returnESK()).toBe(false);
  expect(appEncryption?.encryptResponseToAddress?.toBuffer()).toEqual(
    request.encryptResponseToAddress!.toBuffer()
  );
  expect(() => makeRequest({ encryptResponseToAddress: undefined })).toThrow(
    /encrypted response recipient/
  );
  const restored = new GenericRequest();
  expect(restored.fromBuffer(request.toBuffer())).toBe(
    request.toBuffer().length
  );
  expect(admit(restored).appEncryption!.requestID!.address).toBe(
    request.requestID!.address
  );
  expect(getAppAuthorizationOperationID(restored)).toBe(
    getAppAuthorizationOperationID(request)
  );

  for (const change of [
    (value: GenericRequest) => {
      value.details.splice(1, 1);
    },
    (value: GenericRequest) => {
      value.details.push(value.details[2]);
    },
    (value: GenericRequest) => {
      value.details[2] = new OrdinalVDXFObject();
    },
    (value: GenericRequest) => {
      [value.details[1], value.details[2]] = [
        value.details[2],
        value.details[1],
      ];
    },
    (value: GenericRequest) => {
      (value.details[1].data as AppAuthorizationRequestDetails).version =
        new BN(2);
    },
  ]) {
    const value = makeRequest();
    change(value);
    expect(() => admit(value)).toThrow();
  }
});

test("authorization without a channel round-trips the storage approval in one response detail", () => {
  const request = makeRequest({
    appEncryption: false,
    requiresSharedStorage: true,
  });
  const decoded = new GenericRequest();
  const requestBytes = request.toBuffer();
  expect(decoded.fromBuffer(requestBytes)).toBe(requestBytes.length);
  expect(decoded.details).toHaveLength(2);
  expect(admit(decoded).appEncryption).toBeUndefined();
  expect(decoded.encryptResponseToAddress!.toBuffer()).toEqual(
    request.encryptResponseToAddress!.toBuffer()
  );

  const outcome = AppAuthorizationOutcome.SUCCESS;
  expect(() =>
    createAppAuthorizationResponse(decoded, { user, outcome })
  ).toThrow(/requires storage IDs/);
  const storageID = CompactIAddressObject.fromAddress(address(8));
  const response = createAppAuthorizationResponse(decoded, {
    user,
    outcome,
    storageIDs: [{ storageID }],
  });
  response.signature!.signatureAsVch = Buffer.from("structural-response");
  const parsed = new GenericResponse();
  const responseBytes = response.toBuffer();
  expect(parsed.fromBuffer(responseBytes)).toBe(responseBytes.length);
  expect(parsed.details).toHaveLength(1);
  expect(parsed.hasMultiDetails()).toBe(false);
  const approved = validateAppAuthorizationResponse(parsed, request, user);
  expect(approved.outcome).toBe(outcome);
  expect(approved.storageIDs![0].storageID.address).toBe(storageID.address);

  // An unsolicited channel can be validly framed and still violate the request.
  parsed.details.push(encryptedChannel(request));
  parsed.setFlags();
  expect(() => validateAppAuthorizationResponse(parsed, request, user)).toThrow();
});

test("authorization without a channel still requires the signed response recipient", () => {
  expect(() =>
    makeRequest({ appEncryption: false, encryptResponseToAddress: undefined })
  ).toThrow();

  const request = makeRequest({ appEncryption: false });
  request.encryptResponseToAddress = undefined;
  request.flags = request.flags.xor(
    GenericRequest.FLAG_HAS_ENCRYPT_RESPONSE_TO_ADDRESS
  );
  expect(() => admit(request)).toThrow();

  const malformed = makeRequest({ appEncryption: false });
  malformed.encryptResponseToAddress = new SaplingPaymentAddress({
    d: Buffer.alloc(10),
    pkD: Buffer.alloc(33),
  });
  expect(() => admit(malformed)).toThrow(/encrypted response recipient/);
});

test.each([
  AppAuthorizationOutcome.SUCCESS,
  AppAuthorizationOutcome.REJECTED,
  AppAuthorizationOutcome.FAILED,
])("authorization without a channel rejects channel material for outcome %i", (outcome) => {
  const request = makeRequest({ appEncryption: false });
  expect(
    createAppAuthorizationResponse(request, { user, outcome }).details
  ).toHaveLength(1);
  expect(() =>
    createAppAuthorizationResponse(request, {
      user,
      outcome,
      appEncryptionResponse: encryptedChannel(request),
    })
  ).toThrow();
});

test("explicit channel settings customize the same authorization flow", () => {
  const recipient = new SaplingPaymentAddress({
    d: Buffer.alloc(11, 3),
    pkD: Buffer.alloc(32, 4),
  });
  const channel = new AppEncryptionRequestDetails({
    flags: AppEncryptionRequestDetails.FLAG_RETURN_ESK,
    requestID: CompactIAddressObject.fromAddress(address(7)),
    encryptResponseToAddress: recipient,
    derivationNumber: new BN(7),
    secondaryDerivationID: CompactIAddressObject.fromAddress(address(8)),
    secondaryDerivationNumber: new BN(3),
  });
  const request = makeRequest({
    encryptResponseToAddress: undefined,
    appEncryption: channel,
  });
  expect(admit(request).authorization.version.eqn(1)).toBe(true);
  expect(admit(request).appEncryption).toBe(channel);
  expect(request.encryptResponseToAddress!.toBuffer()).toEqual(recipient.toBuffer());
  expect(() => makeRequest({appEncryption: channel})).toThrow(/same encrypted response recipient/);
});

test("authorization binds encryption correlation, recipient, supported flags and derivation to its signed request", () => {
  const mutations = [
    (details: AppEncryptionRequestDetails) => {
      details.requestID = CompactIAddressObject.fromAddress(address(8));
    },
    (details: AppEncryptionRequestDetails) => {
      details.encryptResponseToAddress = new SaplingPaymentAddress({
        d: Buffer.alloc(11, 2),
        pkD: Buffer.alloc(32, 3),
      });
    },
    (details: AppEncryptionRequestDetails) => {
      details.flags = details.flags.or(new BN(16));
    },
    (details: AppEncryptionRequestDetails) => {
      details.derivationNumber = new BN(2147483648);
    },
    (details: AppEncryptionRequestDetails) => {
      details.secondaryDerivationNumber = new BN(1);
    },
  ];
  for (const mutate of mutations) {
    const request = makeRequest();
    mutate((request.details[2] as AppEncryptionRequestOrdinalVDXFObject).data);
    expect(() => admit(request)).toThrow();
  }
});

test("only success returns the requested encrypted channel with matching correlation", () => {
  const user = {
    systemID: delegate.systemID,
    identityID: address(4),
    parentID: address(5),
  };
  const request = makeRequest();
  const response = createAppAuthorizationResponse(request, {
    user,
    outcome: AppAuthorizationOutcome.SUCCESS,
    appEncryptionResponse: encryptedChannel(request),
    createdAt: new BN(EXPIRY_TIME + 1),
  });
  response.signature!.signatureAsVch = Buffer.from("structural-response");
  expect(
    validateAppAuthorizationResponse(response, request, user).outcome
  ).toBe(AppAuthorizationOutcome.SUCCESS);
  expect(response.details).toHaveLength(2);
  expect(() =>
    createAppAuthorizationResponse(request, {
      user,
      outcome: AppAuthorizationOutcome.SUCCESS,
    })
  ).toThrow();
  expect(() =>
    createAppAuthorizationResponse(makeRequest({ requestID: address(9) }), {
      user,
      outcome: AppAuthorizationOutcome.SUCCESS,
      appEncryptionResponse: encryptedChannel(request),
    })
  ).toThrow();

  for (const outcome of [
    AppAuthorizationOutcome.REJECTED,
    AppAuthorizationOutcome.FAILED,
  ]) {
    expect(
      createAppAuthorizationResponse(request, { user, outcome }).details
    ).toHaveLength(1);
    expect(() =>
      createAppAuthorizationResponse(request, {
        user,
        outcome,
        appEncryptionResponse: encryptedChannel(request),
      })
    ).toThrow();
  }
  for (const mutate of [
    (detail: DataResponseDetails) => {
      detail.requestID = CompactIAddressObject.fromAddress(address(9));
    },
    (detail: DataResponseDetails) => {
      detail.data.flags = new BN(0);
    },
    (detail: DataResponseDetails) => {
      detail.data.ivk = Buffer.alloc(32, 1);
      detail.data.setFlags();
    },
    (detail: DataResponseDetails) => {
      detail.data.ssk = Buffer.alloc(32, 1);
      detail.data.setFlags();
    },
  ]) {
    const channel = encryptedChannel(request);
    mutate(channel.data);
    expect(() =>
      createAppAuthorizationResponse(request, {
        user,
        outcome: AppAuthorizationOutcome.SUCCESS,
        appEncryptionResponse: channel,
      })
    ).toThrow();
  }
});

test("authorization completion requires U on the request-signing system even for rejection", () => {
  const request = makeRequest();
  expect(() =>
    createAppAuthorizationResponse(request, {
      user: { ...user, systemID: address(3) },
      outcome: AppAuthorizationOutcome.SUCCESS,
      appEncryptionResponse: encryptedChannel(request),
    })
  ).toThrow(/request-signing system/);
  expect(() =>
    createAppAuthorizationResponse(request, {
      user: { ...user, systemID: address(3) },
      outcome: AppAuthorizationOutcome.REJECTED,
    })
  ).toThrow(/request-signing system/);
});
