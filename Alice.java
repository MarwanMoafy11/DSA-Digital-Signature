import java.io.*;
import java.math.BigInteger;
import java.net.*;

public class Alice {

    private static final String HOST     = "localhost";
    private static final int    BOB_PORT = 9999;

    public static void main(String[] args) {
        System.out.println("===========================================");
        System.out.println("  ALICE (Verifier) - DSA Signature Client");
        System.out.println("===========================================\n");

        System.out.println("Connecting to Bob at " + HOST + ":" + BOB_PORT + "...\n");

        try (Socket socket = new Socket(HOST, BOB_PORT);
             ObjectOutputStream out = new ObjectOutputStream(socket.getOutputStream());
             ObjectInputStream  in  = new ObjectInputStream(socket.getInputStream())) {

            System.out.println("Connected to Bob!\n");

            // ── Receive public key (p, q, alpha, beta) ──────────────────────────
            System.out.println("[1] Receiving public key from Bob...");
            BigInteger p     = (BigInteger) in.readObject();
            BigInteger q     = (BigInteger) in.readObject();
            BigInteger alpha = (BigInteger) in.readObject();
            BigInteger beta  = (BigInteger) in.readObject();
            System.out.println("    p     = " + p);
            System.out.println("    q     = " + q);
            System.out.println("    alpha = " + alpha);
            System.out.println("    beta  = " + beta + "\n");

            // ── Receive signed message (x, r, s) ────────────────────────────────
            System.out.println("[2] Receiving signed message (x, (r, s)) from Bob...");
            BigInteger x = (BigInteger) in.readObject();
            BigInteger r = (BigInteger) in.readObject();
            BigInteger s = (BigInteger) in.readObject();
            System.out.println("    x = " + x);
            System.out.println("    r = " + r);
            System.out.println("    s = " + s + "\n");

            // ── DSA Signature Verification ───────────────────────────────────────
            System.out.println("--- DSA SIGNATURE VERIFICATION ---\n");

            // Check r and s are in range (0, q)
            System.out.println("[3] Checking r, s in range (0, q):");
            if (r.compareTo(BigInteger.ZERO) <= 0 || r.compareTo(q) >= 0 ||
                s.compareTo(BigInteger.ZERO) <= 0 || s.compareTo(q) >= 0) {
                System.out.println("    INVALID: r or s out of range. Signature REJECTED.");
                return;
            }
            System.out.println("    r and s are in valid range (0, q). [OK]\n");

            // Step 1: w = s^(-1) mod q
            BigInteger w = ElGamalUtils.modInverseExtended(s, q);
            System.out.println("[4] Computing w = s^(-1) mod q:");
            System.out.println("    w = " + w);

            // Step 2: u1 = w * SHA(x) mod q
            BigInteger hashX = ElGamalUtils.sha1Hash(x).mod(q);
            BigInteger u1 = w.multiply(hashX).mod(q);
            System.out.println("\n[5] Computing u1 = w * SHA(x) mod q:");
            System.out.println("    SHA(x) mod q = " + hashX);
            System.out.println("    u1 = " + u1);

            // Step 3: u2 = w * r mod q
            BigInteger u2 = w.multiply(r).mod(q);
            System.out.println("\n[6] Computing u2 = w * r mod q:");
            System.out.println("    u2 = " + u2);

            // Step 4: v = (alpha^u1 * beta^u2 mod p) mod q
            BigInteger alphaU1 = ElGamalUtils.squareAndMultiply(alpha, u1, p);
            BigInteger betaU2  = ElGamalUtils.squareAndMultiply(beta,  u2, p);
            BigInteger v = alphaU1.multiply(betaU2).mod(p).mod(q);
            System.out.println("\n[7] Computing v = (alpha^u1 * beta^u2 mod p) mod q:");
            System.out.println("    alpha^u1 mod p = " + alphaU1);
            System.out.println("    beta^u2  mod p = " + betaU2);
            System.out.println("    v              = " + v);

            // Step 5: Verify v == r
            System.out.println("\n[8] Verification: v == r mod q ?");
            System.out.println("    v = " + v);
            System.out.println("    r = " + r);

            System.out.println("\n==========================================");
            if (v.equals(r)) {
                System.out.println("  SIGNATURE VALID! Message is authentic.");
            } else {
                System.out.println("  SIGNATURE INVALID! Message rejected.");
            }
            System.out.println("==========================================");

        } catch (ConnectException e) {
            System.err.println("Could not connect to Bob. Make sure Bob is running first.");
        } catch (IOException | ClassNotFoundException e) {
            System.err.println("Error: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
