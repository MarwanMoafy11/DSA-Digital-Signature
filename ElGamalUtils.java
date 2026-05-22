import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Random;

public class ElGamalUtils {

    // Square-and-multiply modular exponentiation
    public static BigInteger squareAndMultiply(BigInteger base, BigInteger exp, BigInteger mod) {
        BigInteger result = BigInteger.ONE;
        base = base.mod(mod);
        for (int i = exp.bitLength() - 1; i >= 0; i--) {
            result = result.multiply(result).mod(mod);
            if (exp.testBit(i)) {
                result = result.multiply(base).mod(mod);
            }
        }
        return result;
    }

    // Modular inverse using Fermat's little theorem (only for prime modulus)
    public static BigInteger modInverse(BigInteger a, BigInteger p) {
        return squareAndMultiply(a, p.subtract(BigInteger.TWO), p);
    }

    // Modular inverse using Extended Euclidean Algorithm (works for any coprime pair)
    public static BigInteger modInverseExtended(BigInteger a, BigInteger n) {
        BigInteger old_r = a, r = n;
        BigInteger old_s = BigInteger.ONE, s = BigInteger.ZERO;

        while (!r.equals(BigInteger.ZERO)) {
            BigInteger quotient = old_r.divide(r);
            BigInteger temp;

            temp = r;
            r = old_r.subtract(quotient.multiply(r));
            old_r = temp;

            temp = s;
            s = old_s.subtract(quotient.multiply(s));
            old_s = temp;
        }

        if (old_r.compareTo(BigInteger.ONE) != 0) {
            throw new ArithmeticException("Inverse does not exist: gcd(" + a + ", " + n + ") = " + old_r);
        }

        return old_s.mod(n);
    }

    // GCD using Euclidean algorithm
    public static BigInteger gcd(BigInteger a, BigInteger b) {
        while (!b.equals(BigInteger.ZERO)) {
            BigInteger temp = b;
            b = a.mod(b);
            a = temp;
        }
        return a;
    }

    // Random BigInteger in [min, max]
    public static BigInteger randomInRange(BigInteger min, BigInteger max, Random rnd) {
        BigInteger range = max.subtract(min).add(BigInteger.ONE);
        BigInteger result;
        do {
            result = new BigInteger(range.bitLength(), rnd);
        } while (result.compareTo(range) >= 0);
        return result.add(min);
    }

    // SHA-1 hash of a BigInteger message, returned as BigInteger
    public static BigInteger sha1Hash(BigInteger message) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-1");
            byte[] hashBytes = md.digest(message.toByteArray());
            return new BigInteger(1, hashBytes); // positive BigInteger
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-1 not available", e);
        }
    }
}
