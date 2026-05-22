\# DSA Digital Signature Implementation



Java implementation of the Digital Signature Algorithm (DSA) using socket communication between Alice (Verifier) and Bob (Signer).



\## Features



\- DSA key generation

\- Digital signature generation

\- Signature verification

\- SHA-1 hashing

\- Modular arithmetic utilities

\- Square-and-multiply modular exponentiation

\- Extended Euclidean modular inverse

\- Client-server communication using Java sockets



\## Technologies Used



\- Java

\- BigInteger

\- Java Sockets

\- Cryptography



\## Files



\- `Bob.java` → DSA signer/server

\- `Alice.java` → DSA verifier/client

\- `ElGamalUtils.java` → cryptographic utility functions



\## How It Works



1\. Bob generates:

&#x20;  - DSA parameters

&#x20;  - private/public keys



2\. Bob signs a message using DSA.



3\. Bob sends:

&#x20;  - public key

&#x20;  - signed message

&#x20;  to Alice through socket communication.



4\. Alice verifies the signature authenticity.



\## Cryptographic Concepts Used



\- Digital Signature Algorithm (DSA)

\- SHA-1 hashing

\- Prime number generation

\- Modular exponentiation

\- Extended Euclidean Algorithm

\- Public key cryptography



\## How to Run



Compile:



```bash

javac \*.java

```



Run Bob first:



```bash

java Bob

```



Then run Alice:



```bash

java Alice

```



\## Example Workflow



\- Bob acts as the signer/server.

\- Alice acts as the verifier/client.

\- Alice verifies whether the received signature is authentic.



\## Future Improvements



\- GUI implementation

\- Stronger hashing algorithm (SHA-256)

\- Secure network communication

\- Multi-client support



\## Author



\- Marwan Moafy

