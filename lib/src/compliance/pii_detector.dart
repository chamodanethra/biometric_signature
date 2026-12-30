/// Package-internal PII detector for metadata and pseudonymous identifiers.
///
/// Rejects email addresses and Luhn-valid 13–19 digit payment card number
/// (PAN-like) sequences without flagging short or alphanumeric identifiers
/// such as `TX-0A1B2C3D`.
library;

final RegExp _emailPattern = RegExp(
  r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}',
);

// Matches contiguous or space/hyphen-separated digit sequences bounded away
// from adjacent ASCII letters/digits so IDs like `TX-0A1B2C3D` never match.
final RegExp _panCandidatePattern = RegExp(
  r'(?<![A-Za-z0-9])(?:\d[ \-]?){12,18}\d(?![A-Za-z0-9])',
);

/// Returns `true` if [value] contains an email address or a Luhn-valid
/// 13–19 digit PAN-like sequence.
bool containsPii(String value) {
  if (value.isEmpty) {
    return false;
  }
  if (_emailPattern.hasMatch(value)) {
    return true;
  }
  for (final match in _panCandidatePattern.allMatches(value)) {
    final candidate = match.group(0);
    if (candidate == null) {
      continue;
    }
    final digits = candidate.replaceAll(RegExp(r'[^0-9]'), '');
    if (digits.length >= 13 && digits.length <= 19 && _isLuhnValid(digits)) {
      return true;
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
