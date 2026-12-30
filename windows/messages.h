#ifndef BIOMETRIC_SIGNATURE_MESSAGES_H_
#define BIOMETRIC_SIGNATURE_MESSAGES_H_

// Keep the new message last in the Pigeon schema so the existing type tags
// stay stable. Pigeon 25 generates the pointer fields before their class.
namespace biometric_signature {
class KeyUseRequirements;
}

#include "messages.g.h"

#endif  // BIOMETRIC_SIGNATURE_MESSAGES_H_
