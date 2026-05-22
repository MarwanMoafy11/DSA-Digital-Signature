import java.io.*;
import java.math.BigInteger;
import java.net.*;
import java.util.Random;
import java.util.Scanner;

public class Bob {

    private static final int PORT = 9999;

    public static void main(String[] args) {
        System.out.println("===========================================");
        System.out.println("  BOB (Signer) - DSA Signature Server");
        System.out.println("===========================================\n");

        Scanner scanner = new Scanner(System.in);

        // Input message x (only user input required)
        System.out.print("[INPUT] Enter the message x to sign (integer): ");
        BigInteger x = scanner.nextBigInteger();
        scanner.close();

        Random rnd = new Random();

        // ── Step 1: Generate prime p with 2^1023 < p < 2^1024 ──────────────────
        System.out.println("\n[1] Generating large prime p (1024-bit)...");
        BigInteger p;
        do {
            p = BigInteger.probablePrime(1024, rnd);
        } while (p.bitLength() != 1024);
        System.out.println("    p = " + p);

        // ── Step 2: Find prime divisor q of (p-1) with 2^159 < q < 2^160 ───────
        System.out.println("\n[2] Finding prime divisor q of (p-1) with 2^159 < q < 2^160...");
        BigInteger pMinus1 = p.subtract(BigInteger.ONE);
        BigInteger q = null;

        // We generate q first (160-bit prime), then construct p = k*q + 1
        // Regenerate p and q together to satisfy the divisibility requirement
        BigInteger TWO_159 = BigInteger.TWO.pow(159);
        BigInteger TWO_160 = BigInteger.TWO.pow(160);

        outer:
        while (true) {
            // Pick a 160-bit prime q
            q = BigInteger.probablePrime(160, rnd);
            if (q.compareTo(TWO_159) <= 0 || q.compareTo(TWO_160) >= 0) continue;

            // Find p = k*q + 1 that is prime and 1024-bit
            // k must make p exactly 1024 bits: k ≈ 2^864 / q
            BigInteger TWO_1023 = BigInteger.TWO.pow(1023);
            BigInteger kStart = TWO_1023.divide(q).add(BigInteger.ONE);
            for (BigInteger k = kStart; k.compareTo(kStart.add(BigInteger.valueOf(200000))) < 0;
                 k = k.add(BigInteger.TWO)) {
                p = q.multiply(k).add(BigInteger.ONE);
                if (p.bitLength() == 1024 && p.isProbablePrime(40)) {
                    pMinus1 = p.subtract(BigInteger.ONE);
                    break outer;
                }
            }
        }
        System.out.println("    q = " + q);
        System.out.println("    p = " + p);
        System.out.println("    Verification: (p-1) mod q = " + pMinus1.mod(q) + " [should be 0]");

        // ── Step 3: Find generator alpha with ord(alpha) = q ────────────────────
        System.out.println("\n[3] Finding generator alpha with ord(alpha) = q...");
        BigInteger exponent = pMinus1.divide(q); // (p-1)/q
        BigInteger alpha;
        do {
            BigInteger h = ElGamalUtils.randomInRange(BigInteger.TWO, p.subtract(BigInteger.TWO), rnd);
            alpha = ElGamalUtils.squareAndMultiply(h, exponent, p);
        } while (alpha.equals(BigInteger.ONE));
        System.out.println("    alpha = " + alpha);
        System.out.println("    Verification: alpha^q mod p = "
                + ElGamalUtils.squareAndMultiply(alpha, q, p) + " [should be 1]");

        // ── Step 4: Choose private key d with 0 < d < q ─────────────────────────
        System.out.println("\n[4] Choosing private key d with 0 < d < q...");
        BigInteger d = ElGamalUtils.randomInRange(BigInteger.ONE, q.subtract(BigInteger.ONE), rnd);
        System.out.println("    d (kPr) = " + d);

        // ── Step 5: Compute public key beta = alpha^d mod p ─────────────────────
        BigInteger beta = ElGamalUtils.squareAndMultiply(alpha, d, p);
        System.out.println("\n[5] Computing public key beta = alpha^d mod p:");
        System.out.println("    beta = " + beta);
        System.out.println("    Public key  kPub = (p, q, alpha, beta)");
        System.out.println("    Private key kPr  = (d)");

        // ── DSA Signature Generation ─────────────────────────────────────────────
        System.out.println("\n--- DSA SIGNATURE GENERATION ---");

        // Hash the message
        BigInteger hashX = ElGamalUtils.sha1Hash(x).mod(q);
        System.out.println("\n[6] Computing SHA(x) mod q:");
        System.out.println("    SHA(x) mod q = " + hashX);

        // Choose ephemeral key kE with 0 < kE < q
        BigInteger kE;
        do {
            kE = ElGamalUtils.randomInRange(BigInteger.ONE, q.subtract(BigInteger.ONE), rnd);
        } while (!ElGamalUtils.gcd(kE, q).equals(BigInteger.ONE));

        System.out.println("\n[7] Choosing ephemeral key kE with 0 < kE < q, gcd(kE,q)=1:");
        System.out.println("    kE = " + kE);
        System.out.println("    gcd(kE, q) = " + ElGamalUtils.gcd(kE, q));

        // Compute r = (alpha^kE mod p) mod q
        BigInteger alphaPowKE = ElGamalUtils.squareAndMultiply(alpha, kE, p);
        BigInteger r = alphaPowKE.mod(q);
        System.out.println("\n[8] Computing r = (alpha^kE mod p) mod q:");
        System.out.println("    alpha^kE mod p = " + alphaPowKE);
        System.out.println("    r = " + r);

        // Compute s = (SHA(x) + d*r) * kE^(-1) mod q
        BigInteger kEInverse = ElGamalUtils.modInverseExtended(kE, q);
        BigInteger s = hashX.add(d.multiply(r)).multiply(kEInverse).mod(q);
        System.out.println("\n[9] Computing s = (SHA(x) + d*r) * kE^(-1) mod q:");
        System.out.println("    kE^(-1) mod q = " + kEInverse);
        System.out.println("    s = " + s);

        System.out.println("\n    Signature = (r, s) = (" + r + ", " + s + ")");

        // ── Send to Alice ────────────────────────────────────────────────────────
        System.out.println("\n[10] Starting server on port " + PORT + "...");
        try (ServerSocket serverSocket = new ServerSocket(PORT)) {
            System.out.println("     Waiting for Alice to connect...\n");

            try (Socket socket = serverSocket.accept();
                 ObjectOutputStream out = new ObjectOutputStream(socket.getOutputStream());
                 ObjectInputStream  in  = new ObjectInputStream(socket.getInputStream())) {

                System.out.println("     Alice connected!\n");

                // Send public key (p, q, alpha, beta)
                System.out.println("[10a] Sending public key (p, q, alpha, beta) to Alice...");
                out.writeObject(p);
                out.writeObject(q);
                out.writeObject(alpha);
                out.writeObject(beta);
                out.flush();
                System.out.println("      Public key sent.\n");

                // Send signed message (x, r, s)
                System.out.println("[10b] Sending signed message (x, (r, s)) to Alice...");
                out.writeObject(x);
                out.writeObject(r);
                out.writeObject(s);
                out.flush();
                System.out.println("      x = " + x);
                System.out.println("      r = " + r);
                System.out.println("      s = " + s);

                System.out.println("\n==========================================");
                System.out.println("  Signed message sent to Alice!");
                System.out.println("==========================================");
            }

        } catch (IOException e) {
            System.err.println("Error: " + e.getMessage());
            e.printStackTrace();
        }
    }
}
