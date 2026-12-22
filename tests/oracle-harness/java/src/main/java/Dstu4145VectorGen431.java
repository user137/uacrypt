import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Random;

import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.DSTU4145Signer;
import org.bouncycastle.math.ec.ECCurve;
import org.bouncycastle.math.ec.ECFieldElement;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.BigIntegers;

/**
 * Generates unit-level GF(2^431) field-arithmetic, EC point-arithmetic and signature test vectors
 * for DSTU 4145-2002's m=431 curve (T-338). Same output shape as Dstu4145VectorGen257.java.
 *
 * Parameters: the field polynomial x^431 + x^5 + x^3 + x + 1 and A = 1, B, n are DSTU 4145-2002's
 * own (polynomial table No. 46; Table G.1 row 10), and equal Bouncy Castle's
 * DSTU4145NamedCurves.java curves[9]. The standard prints no base point; G is BC's points[9],
 * checked here to be on the curve with n*G = O and 2*G != O, and in the Rust tests against
 * cryptonite's DSTU4145_PARAMS_M431_PB.
 *
 * "kat" is Bouncy Castle's own DSTU4145Test.test431() (its own base point P, key d and fixed
 * random bytes), re-run here through BC's DSTU4145Signer with the same random bytes, so e is the
 * value that signer drew and h the field element its hash2FieldElement made from that test's
 * pre-reversed hash.
 *
 * Build/run (from this directory):
 *   javac -cp lib/bcprov-jdk18on-1.85.jar -d out src/main/java/Dstu4145VectorGen431.java
 *   java -cp "out;lib/bcprov-jdk18on-1.85.jar" Dstu4145VectorGen431 > \
 *       ../../../crates/dstu-core/tests/vectors/dstu4145/gf2m431_arith.json
 */
public final class Dstu4145VectorGen431 {

    private static final BigInteger ONE = BigInteger.ONE;
    private static final BigInteger B = new BigInteger(
        "03CE10490F6A708FC26DFE8C3D27C4F94E690134D5BFF988D8D28AAEAEDE975936C66BAC536B18AE2DC312CA493117DAA469C640CAF3", 16);
    private static final BigInteger N = new BigInteger(
        "3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFBA3175458009A8C0A724F02F81AA8A1FCBAF80D90C7A95110504CF", 16);
    private static final BigInteger GX = new BigInteger(
        "1A62BA79D98133A16BBAE7ED9A8E03C32E0824D57AEF72F88986874E5AAE49C27BED49A2A95058068426C2171E99FD3B43C5947C857D", 16);
    private static final BigInteger GY = new BigInteger(
        "70B5E1E14031C1F70BBEFE96BDDE66F451754B4CA5F48DA241F331AA396B8D1839A855C1769B1EA14BA53308B5E2723724E090E02DB9", 16);

    private static final int FIELD_CASE_COUNT = 20;
    private static final int POINT_CASE_COUNT = 20;
    private static final int SIGNATURE_CASE_COUNT = 20;

    public static void main(String[] args) {
        ECCurve.F2m curve = new ECCurve.F2m(431, 1, 3, 5, ONE, B, N, BigInteger.valueOf(2));
        ECPoint g = curve.createPoint(GX, GY).normalize();
        if (!g.isValid() || !g.multiply(N).isInfinity() || g.twice().isInfinity()) {
            throw new IllegalStateException("base point is not on the curve or not of order n");
        }

        Random rnd = new Random(0x44535455_34313435L /* "DSTU4145" folded into a long, same seed convention as the m=163 generator */);

        StringBuilder out = new StringBuilder();
        out.append("{\n");
        out.append("  \"algorithm\": \"DSTU 4145-2002 GF(2^431) field + EC point arithmetic ")
            .append("(unit-level, generated)\",\n");
        out.append("  \"field_bits\": 431,\n");
        out.append("  \"reduction_polynomial\": \"x^431 + x^5 + x^3 + x + 1\",\n");
        out.append("  \"source\": \"Generated via Bouncy Castle's ECFieldElement.F2m/ECPoint.F2m ")
            .append("(published bcprov-jdk18on 1.85, see docs/ORACLES.md). Polynomial, a, b and n from ")
            .append("DSTU 4145-2002 itself (polynomial No. 46, Table G.1 row 10), equal to BC's ")
            .append("DSTU4145NamedCurves curves[9]; base point from BC's points[9] (the standard prints ")
            .append("none), checked on-curve and of order n. kat: BC's DSTU4145Test.test431(), re-run ")
            .append("through BC's DSTU4145Signer. See docs/DECISIONS.md D-280.\",\n");
        out.append("  \"curve\": { \"a\": \"1\", \"b\": \"").append(hex(B)).append("\" },\n");
        out.append("  \"order_n\": \"").append(hex(N)).append("\",\n");
        out.append("  \"base_point\": { \"x\": \"")
            .append(hex(g.getAffineXCoord().toBigInteger())).append("\", \"y\": \"")
            .append(hex(g.getAffineYCoord().toBigInteger())).append("\" },\n");

        out.append("  \"field_cases\": [\n");
        for (int i = 0; i < FIELD_CASE_COUNT; i++) {
            BigInteger a = randomFieldElement(rnd, curve);
            BigInteger b = randomFieldElement(rnd, curve);
            ECFieldElement fa = curve.fromBigInteger(a);
            ECFieldElement fb = curve.fromBigInteger(b);

            appendFieldCase(out, "add", a, b, fa.add(fb).toBigInteger());
            appendFieldCase(out, "multiply", a, b, fa.multiply(fb).toBigInteger());
            appendFieldCase(out, "square", a, null, fa.square().toBigInteger());
            appendFieldCase(out, "invert", a, null, fa.invert().toBigInteger());
        }
        out.setLength(out.length() - 2); // drop trailing ",\n"
        out.append("\n  ],\n");

        out.append("  \"point_cases\": [\n");
        for (int i = 0; i < POINT_CASE_COUNT; i++) {
            BigInteger k1 = randomScalar(rnd);
            BigInteger k2 = randomScalar(rnd);
            ECPoint p = g.multiply(k1).normalize();
            ECPoint q = g.multiply(k2).normalize();

            appendPointDoubleCase(out, p);
            appendPointAddCase(out, p, q);
            appendScalarMultiplyCase(out, k1, p);
        }
        out.setLength(out.length() - 2);
        out.append("\n  ],\n");

        // "signature_cases": BC's own DSTU4145Signer signs each one (T-342, see signWithBc), so r
        // and s are never this file's own formula. `h` is a random field element, not a message
        // digest: signature431::hash_to_field(h.to_be_bytes()) == h for any valid field element, so
        // it takes the path a real digest does.
        ECDomainParameters domain = new ECDomainParameters(curve, g, N);
        out.append("  \"signature_cases\": [\n");
        for (int i = 0; i < SIGNATURE_CASE_COUNT; i++) {
            BigInteger d = randomScalar(rnd);
            BigInteger e = randomScalar(rnd);
            BigInteger hInt = randomFieldElement(rnd, curve);

            ECPoint q = g.multiply(d).normalize();
            ECFieldElement qxNeg = q.getAffineXCoord();
            ECFieldElement qyNeg = qxNeg.add(q.getAffineYCoord()); // negate: (x, x+y)

            BigInteger[] rs = signWithBc(domain, d, e, hInt);
            BigInteger r = rs[0];
            BigInteger s = rs[1];

            out.append("    { \"d\": \"").append(hex(d))
                .append("\", \"e\": \"").append(hex(e))
                .append("\", \"h\": \"").append(hex(hInt))
                .append("\", \"qx\": \"").append(hex(qxNeg.toBigInteger()))
                .append("\", \"qy\": \"").append(hex(qyNeg.toBigInteger()))
                .append("\", \"r\": \"").append(hex(r))
                .append("\", \"s\": \"").append(hex(s))
                .append("\" },\n");
        }
        out.setLength(out.length() - 2);
        out.append("\n  ],\n");
        appendKat(out);
        out.append("}\n");

        System.out.print(out);
    }

    /** Uniform in [1, 2^431 - 1], i.e. nonzero and within the field's representable range. */
    private static BigInteger randomFieldElement(Random rnd, ECCurve curve) {
        BigInteger v;
        do {
            byte[] bytes = new byte[54]; // 432 bits, masked down to 431
            rnd.nextBytes(bytes);
            bytes[0] &= 0x7F;
            v = new BigInteger(1, bytes);
        } while (v.signum() == 0);
        return v;
    }

    private static BigInteger randomScalar(Random rnd) {
        BigInteger v;
        do {
            byte[] bytes = new byte[56];
            rnd.nextBytes(bytes);
            v = new BigInteger(1, bytes).mod(N);
        } while (v.signum() == 0);
        return v;
    }

    /** BC's DSTU4145Test.test431(), with the e its signer draws and the h its hash maps to. */
    private static void appendKat(StringBuilder out) {
        byte[] randomBytes = hexBytes(
            "0000C4224DBBD800988DBAA39DE838294C345CDA5F5929D1174AA8D9340A5E79D10ACADE6B53CF873E7301A3871C2073AD75AB530457");
        byte[] hash = hexBytes("0137187EA862117EF1484289470ECAC802C5A651FDA8");
        for (int i = 0; i < hash.length / 2; i++) {
            byte tmp = hash[i];
            hash[i] = hash[hash.length - 1 - i];
            hash[hash.length - 1 - i] = tmp;
        }
        ECCurve.F2m curve = new ECCurve.F2m(431, 1, 3, 5, ONE, B, null, null);
        ECPoint p = curve.createPoint(
            new BigInteger("9548BCDF314CEEEAF099C780FFEFBF93F9FE5B5F55547603C9C8FC1A2774170882B3BE35E892C6D4296B8DEA282EC30FB344272791", 16),
            new BigInteger("4C6CBD7C62A8EEEFDE17A8B5E196E49A22CE6DE128ABD9FBD81FA4411AD5A38E2A810BEDE09A7C6226BCDCB4A4A5DA37B4725E00AA74", 16));
        BigInteger d = new BigInteger(
            "D0F97354E314191FD773E2404F478C8AEE0FF5109F39E6F37D1FEEC8B2ED1691D84C9882CC729E716A71CC013F66CAC60E29E22C", 16);
        BigInteger wantR = new BigInteger(
            "1911fefb1f494bebcf8dffdf5276946ff9c9f662192ee18c718db47310a439c784fe07577b16e1edbe16179876e0792a634f1c9c3a2e", 16);
        BigInteger wantS = new BigInteger(
            "3852170ee801c2083c52f1ea77b987a5432acecd9c654f064e87bf179e0a397151edbca430082e43bd38a67b55424b5bbc7f2713f620", 16);

        ECDomainParameters domain = new ECDomainParameters(curve, p, N);
        DSTU4145Signer signer = new DSTU4145Signer();
        signer.init(true, new ParametersWithRandom(new ECPrivateKeyParameters(d, domain), new FixedRandom(randomBytes)));
        BigInteger[] rs = signer.generateSignature(hash);
        if (!rs[0].equals(wantR) || !rs[1].equals(wantS)) {
            throw new IllegalStateException("BC's own test431 signature did not reproduce");
        }
        BigInteger e = BigIntegers.createRandomBigInteger(N.bitLength() - 1, new FixedRandom(randomBytes));
        // hash2FieldElement reverses the (pre-reversed) hash back and keeps it whole: it is far
        // shorter than the field.
        BigInteger h = new BigInteger(1, hexBytes("0137187EA862117EF1484289470ECAC802C5A651FDA8"));
        ECPoint q = p.multiply(d).negate().normalize();
        BigInteger check = q.getAffineXCoord().toBigInteger();
        if (check.signum() == 0) {
            throw new IllegalStateException("unexpected public key");
        }
        out.append("  \"kat\": { \"gx\": \"").append(hex(p.getAffineXCoord().toBigInteger()))
            .append("\", \"gy\": \"").append(hex(p.getAffineYCoord().toBigInteger()))
            .append("\", \"d\": \"").append(hex(d))
            .append("\", \"e\": \"").append(hex(e))
            .append("\", \"h\": \"").append(hex(h))
            .append("\", \"qx\": \"").append(hex(q.getAffineXCoord().toBigInteger()))
            .append("\", \"qy\": \"").append(hex(q.getAffineYCoord().toBigInteger()))
            .append("\", \"r\": \"").append(hex(wantR))
            .append("\", \"s\": \"").append(hex(wantS))
            .append("\" }\n");
    }

    /**
     * (r, s) of the field element h under key d and nonce e, from BC's DSTU4145Signer. The signer
     * draws its nonce below 2^(bitLength(n) - 1), so it cannot be handed a larger e; it signs with
     * (n - d, n - e) then, which gives (r, n - s): -eG has eG's x-coordinate, and
     * r(n - d) + (n - e) = -(rd + e) mod n. BC's verifier checks the result under the real key.
     */
    private static BigInteger[] signWithBc(ECDomainParameters domain, BigInteger d, BigInteger e, BigInteger h) {
        int nonceBits = N.bitLength() - 1;
        boolean negate = e.bitLength() > nonceBits;
        BigInteger signD = negate ? N.subtract(d) : d;
        BigInteger signE = negate ? N.subtract(e) : e;
        // The signer reverses the hash it is given (docs/pseudocode/dstu4145.md).
        byte[] hash = Arrays.reverse(BigIntegers.asUnsignedByteArray(54, h));

        DSTU4145Signer signer = new DSTU4145Signer();
        signer.init(true, new ParametersWithRandom(new ECPrivateKeyParameters(signD, domain),
            new FixedRandom(BigIntegers.asUnsignedByteArray((nonceBits + 7) / 8, signE))));
        BigInteger[] rs = signer.generateSignature(hash);
        if (negate) {
            rs[1] = N.subtract(rs[1]);
        }

        signer.init(false, new ECPublicKeyParameters(domain.getG().multiply(d).negate(), domain));
        if (!signer.verifySignature(hash, rs[0], rs[1])) {
            throw new IllegalStateException("BC does not verify its own signature");
        }
        return rs;
    }

    /** Hands out the given bytes in order, as BC's own test TestRandomData does. */
    private static final class FixedRandom extends SecureRandom {
        private final byte[] data;
        private int pos;

        FixedRandom(byte[] data) {
            this.data = data;
        }

        @Override
        public void nextBytes(byte[] bytes) {
            System.arraycopy(data, pos, bytes, 0, bytes.length);
            pos += bytes.length;
        }
    }

    private static void appendFieldCase(StringBuilder out, String op, BigInteger a, BigInteger b,
                                         BigInteger result) {
        out.append("    { \"op\": \"").append(op).append("\", \"a\": \"").append(hex(a))
            .append("\"");
        if (b != null) {
            out.append(", \"b\": \"").append(hex(b)).append("\"");
        }
        out.append(", \"result\": \"").append(hex(result)).append("\" },\n");
    }

    private static void appendPointDoubleCase(StringBuilder out, ECPoint p) {
        ECPoint r = p.twice().normalize();
        out.append("    { \"op\": \"double\", \"px\": \"")
            .append(hex(p.getAffineXCoord().toBigInteger())).append("\", \"py\": \"")
            .append(hex(p.getAffineYCoord().toBigInteger())).append("\", \"rx\": \"")
            .append(hex(r.getAffineXCoord().toBigInteger())).append("\", \"ry\": \"")
            .append(hex(r.getAffineYCoord().toBigInteger())).append("\" },\n");
    }

    private static void appendPointAddCase(StringBuilder out, ECPoint p, ECPoint q) {
        ECPoint r = p.add(q).normalize();
        out.append("    { \"op\": \"add\", \"px\": \"")
            .append(hex(p.getAffineXCoord().toBigInteger())).append("\", \"py\": \"")
            .append(hex(p.getAffineYCoord().toBigInteger())).append("\", \"qx\": \"")
            .append(hex(q.getAffineXCoord().toBigInteger())).append("\", \"qy\": \"")
            .append(hex(q.getAffineYCoord().toBigInteger())).append("\", \"rx\": \"")
            .append(hex(r.getAffineXCoord().toBigInteger())).append("\", \"ry\": \"")
            .append(hex(r.getAffineYCoord().toBigInteger())).append("\" },\n");
    }

    private static void appendScalarMultiplyCase(StringBuilder out, BigInteger k, ECPoint p) {
        out.append("    { \"op\": \"scalar_multiply\", \"k\": \"").append(hex(k))
            .append("\", \"rx\": \"").append(hex(p.getAffineXCoord().toBigInteger()))
            .append("\", \"ry\": \"").append(hex(p.getAffineYCoord().toBigInteger()))
            .append("\" },\n");
    }

    private static String hex(BigInteger v) {
        String h = v.toString(16).toUpperCase();
        return h.length() % 2 == 0 ? h : "0" + h;
    }

    private static byte[] hexBytes(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return b;
    }
}
