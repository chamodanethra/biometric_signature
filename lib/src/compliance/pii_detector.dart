/// Package-internal PII detector for metadata and pseudonymous identifiers.
///
/// Rejects email addresses and Luhn-valid 13–19 digit payment card number
/// (PAN-like) sequences without flagging short or alphanumeric identifiers
/// such as `TX-0A1B2C3D`.
library;

// Look for a local-part suffix rather than retrying an unbounded prefix at
// every offset. Include internationalized names and domains.
final RegExp _emailPattern = RegExp(
  r'[\p{L}\p{M}\p{N}._%+\-]@(?:[\p{L}\p{M}\p{N}\-]+\.)+[\p{L}\p{M}]{2,}',
  unicode: true,
);

bool _digit(int c) => c >= 48 && c <= 57;
bool _alphanumeric(int c) =>
    _digit(c) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);

/// Best-effort detection of email addresses and Luhn-valid 13–19 digit
/// sequences. Metadata must still be kept free of personal data by the app.
bool containsPii(String value) {
  if (_emailPattern.hasMatch(value)) return true;
  // Try every bounded end, including a space before an unrelated quantity.
  // Examine at most 19 digits per candidate and never split a contiguous ID.
  for (var start = 0; start < value.length; start++) {
    if (!_digit(value.codeUnitAt(start)) ||
        (start > 0 && _alphanumeric(value.codeUnitAt(start - 1)))) {
      continue;
    }
    var digits = '';
    for (var i = start; i < value.length && digits.length < 19; i++) {
      final c = value.codeUnitAt(i);
      if (!_digit(c)) break;
      digits += value[i];
      if (i + 1 == value.length || !_alphanumeric(value.codeUnitAt(i + 1))) {
        if (digits.length >= 13 && _isLuhnValid(digits)) return true;
        if (i + 1 == value.length) break;
        final separator = value.codeUnitAt(i + 1);
        if (separator != 32 &&
            separator != 45 &&
            separator != 0xa0 &&
            separator != 0x202f) {
          break;
        }
        i++;
      }
    }
  }
  return false;
}

bool _isLuhnValid(String digits) {
  var sum = 0;
  var alternate = false;
  for (var i = digits.length - 1; i >= 0; i--) {
    var n = digits.codeUnitAt(i) - 0x30;
    if (n < 0 || n > 9) {
      return false;
    }
    if (alternate) {
      n *= 2;
      if (n > 9) {
        n -= 9;
      }
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 == 0;
}
