# Payment authorization preview

This local Flutter package implements the [banking example](../../banking_app/)
payment protocol. It uses the existing plugin for key inspection and byte signing.
Run `flutter pub get` and `flutter test` here. The package is unpublished.

## Integration

Decode once, compare against the independently selected transfer, display the
request, then sign that same object from the customer's approval button.

```dart
final request = PaymentRequest.decode(bankBytes);
request.checkIntent(
  fromAccount: selectedAccount,
  payeeId: selectedPayeeId,
  payee: selectedPayeeName,
  payeeAccount: selectedPayeeAccount,
  amountCents: selectedAmount,
  currency: 'LKR',
  initiator: 'customer',
);

// Render the amount, currency, recipient, account, payee ID, initiator,
// source, reference and expiry from request. Continue on explicit approval.
final result = await request.authorize(
  api: BiometricSignature(),
  keyAlias: 'txn_approval',
  allowDeviceCredentials: allowPinForTierB,
  clock: estimatedBankTime,
);
```

Supply a clock that estimates bank time. The example records the difference
between the prepare response's `serverTimeMs` and device time on receipt and
applies it to later readings. Network delay can still make this estimate
late. The server enforces expiry independently. Without a clock callback the
package uses device time.

Set `requireHardwareBacked` or `requireBiometricEnrollmentBinding` on
`authorize` when your policy requires those properties. Unknown validity or
missing evidence for a required property raises `ApprovalKeyPolicyUnknown`.
For display, `maskedFromAccount` and `maskedPayeeAccount` hide short identifiers
and reveal at most the last four Unicode code points of longer ones.

Retry an `ApprovalKeyPolicyUnknown` read before offering re-verification.
For `ApprovalKeyPolicyMismatch`, offer re-verification immediately.
Route `keyInvalidated` and `keyNotFound` results to recovery too.
Handle FormatException by abandoning the request. Handle platform errors,
cancellation and missing keys before submission. Only submit a successful,
nonempty signature with the original request bytes and transaction ID.
Wait for bank confirmation before reporting payment success.

## Wire format

Version 2 uses a flat UTF-8 JSON object up to 4096 bytes with sorted keys,
integer amounts in hundredths of USD or LKR, UTC epoch seconds for iat and
exp, a nonce of at least 16 bytes in canonical standard Base64 with padding
where required, and a lowercase hex SHA-256 device key fingerprint. The
approval window must be positive and defaults to a maximum of 24 hours.
Pass `maxWindow` to `PaymentRequest.decode` to change the limit.
See [the test fixture](test/payment_test.dart) for all fields.
Encode keys in ascending order with no whitespace between tokens. Use
Dart `jsonEncode` escaping and leave non-ASCII characters as UTF-8. Strings
must be nonempty, trimmed, at most 128 UTF-16 code units and displayable.
Bidi controls, lone surrogates and misplaced joiners are rejected. A joiner
may follow a letter and its combining marks before another letter.
Send account references or tokens only. A Luhn check rejects payee names that
contain a common card number pattern but cannot detect all sensitive data.
Account numbers and IDs aren't checked by default, because one in ten numbers
of 13 to 19 digits passes a Luhn check by chance. If your bank never issues
numbers of that length, name those fields in `cardNumberFields` when you call
`PaymentRequest.decode`.

Both sides must upgrade together. Discard pending v1 requests and prepare
them again. No existing plugin API or stored key changes.

Tier A is reserved for customer requests under the bank's silent device
policy and cannot use authorize(). Tier B needs an interactive key. Tier C
also requires an explicit biometric-only key setting. Set
`allowDeviceCredentials: true` for a PIN-capable tier B key. It defaults to
false. A biometric-only key never requests PIN fallback, even if the saved
preference is true. Windows Hello cannot establish biometric-only status,
so the example limits Windows to tier B.

## Trust boundaries

The demo initiator is a simulation label supplied by the client. A real bank
must derive it from an independently authenticated principal and enforce
delegation limits. The server must bind the beneficiary ID to an immutable
destination, verify the registered key and policy against its original bytes,
and atomically consume the request with the ledger posting. Client metadata
alone cannot establish hardware assurance. The ordinary app review screen
does not provide hardware-protected display confirmation. The in-process
demo verifier, storage and simulated enrollment are for testing only.
