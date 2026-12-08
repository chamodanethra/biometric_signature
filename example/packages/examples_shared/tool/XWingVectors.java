// Generates X-Wing HPKE test vectors with Bouncy Castle (1.86 or newer), for
// the suite a key created with DecryptionAlgorithm.xWing decrypts: KEM X-Wing
// (0x647a), HKDF-SHA256 (0x0001), AES-256-GCM (0x0002), base mode, payload =
// enc || ciphertext. This is what a Java or Kotlin backend would run.
//
// Usage (JDK 11 or newer, with bcprov-jdk18on on the class path):
//   java -cp bcprov-jdk18on-1.87.jar tool/XWingVectors.java > test/fixtures/xwing/bouncy_castle_vectors.json
//   java -cp bcprov-jdk18on-1.87.jar tool/XWingVectors.java open <seedHex> <infoHex|-> <payloadHex>
// The open mode prints the plaintext as hex (or "-" when it is empty): it
// cross-checks payloads sealed by the Dart code and the other generators.
// The seeds are fixed test data, not secrets.

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.hpke.HPKE;
import org.bouncycastle.crypto.hpke.HPKEContext;
import org.bouncycastle.crypto.hpke.HPKEContextWithEncapsulation;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.util.encoders.Hex;

public class XWingVectors {
    private static final int ENCAPSULATED_KEY_LENGTH = 1120;
    private static final byte[] NO_AAD = new byte[0];

    private static HPKE suite() {
        return new HPKE(HPKE.mode_base, HPKE.kem_X_WING, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM256);
    }

    private static byte[] unhex(String s) {
        return s.equals("-") ? new byte[0] : Hex.decode(s);
    }

    private static byte[] sequence(int length, java.util.function.IntUnaryOperator value) {
        byte[] out = new byte[length];
        for (int i = 0; i < length; i++) out[i] = (byte) value.applyAsInt(i);
        return out;
    }

    private static String quote(String name, byte[] value) {
        return "      \"" + name + "\": \"" + Hex.toHexString(value) + "\"";
    }

    public static void main(String[] args) throws Exception {
        HPKE hpke = suite();

        if (args.length == 4 && args[0].equals("open")) {
            AsymmetricCipherKeyPair key = hpke.deserializePrivateKey(unhex(args[1]), null);
            byte[] payload = unhex(args[3]);
            byte[] enc = Arrays.copyOfRange(payload, 0, ENCAPSULATED_KEY_LENGTH);
            byte[] ciphertext = Arrays.copyOfRange(payload, ENCAPSULATED_KEY_LENGTH, payload.length);
            HPKEContext recipient = hpke.setupBaseR(enc, key, unhex(args[2]));
            byte[] plaintext = recipient.open(NO_AAD, ciphertext);
            System.out.println(plaintext.length == 0 ? "-" : Hex.toHexString(plaintext));
            return;
        }

        byte[] seedA = sequence(32, i -> i);
        byte[] seedB = sequence(32, i -> 255 - i);
        byte[][][] inputs = {
            {seedA, new byte[0], "hello X-Wing".getBytes(StandardCharsets.UTF_8)},
            {seedA, "biometric_signature/test".getBytes(StandardCharsets.UTF_8), {0x00, (byte) 0xff, (byte) 0xfe, (byte) 0x80}},
            {seedB, new byte[0], new byte[0]},
            {seedB, sequence(64, i -> i), sequence(300, i -> i * 7)},
        };

        List<String> cases = new ArrayList<>();
        for (byte[][] input : inputs) {
            byte[] seed = input[0], info = input[1], plaintext = input[2];
            AsymmetricCipherKeyPair key = hpke.deserializePrivateKey(seed, null);
            byte[] publicKey = hpke.serializePublicKey(key.getPublic());
            HPKEContextWithEncapsulation sender = hpke.setupBaseS(key.getPublic(), info);
            byte[] enc = sender.getEncapsulation();
            byte[] ciphertext = sender.seal(NO_AAD, plaintext);
            byte[] payload = new byte[enc.length + ciphertext.length];
            System.arraycopy(enc, 0, payload, 0, enc.length);
            System.arraycopy(ciphertext, 0, payload, enc.length, ciphertext.length);
            // Through the KEM itself rather than HPKE, as a second opinion.
            byte[] sharedSecret = new XWingKEMExtractor(new XWingPrivateKeyParameters(seed)).extractSecret(enc);
            cases.add("    {\n" + String.join(",\n",
                quote("seed", seed),
                quote("publicKey", publicKey),
                quote("info", info),
                quote("plaintext", plaintext),
                quote("payload", payload),
                quote("sharedSecret", sharedSecret)) + "\n    }");
        }
        String provider = new org.bouncycastle.jce.provider.BouncyCastleProvider().getInfo();
        System.out.println("{");
        System.out.println("  \"generator\": \"tool/XWingVectors.java, " + provider + "\",");
        System.out.println("  \"suite\": {\"kem\": 25722, \"kdf\": 1, \"aead\": 2},");
        System.out.println("  \"cases\": [");
        System.out.println(String.join(",\n", cases));
        System.out.println("  ]");
        System.out.println("}");
    }
}
