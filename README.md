ChaCha20-Poly1305 Cryptography Application

Project Overview

This project is a simple implementation of the ChaCha20-Poly1305 algorithm, an Authenticated Encryption with Associated Data (AEAD) construction. It provides high security and high performance, particularly on software-only implementations. This tool allows users to encrypt and decrypt messages securely while ensuring data integrity and authenticity through a cryptographic tag.



How It Works?

* Key Generation: Generates a secure 32-byte (256-bit) key required for the ChaCha20 cipher.
* Nonce (Number Used Once): Utilizes a unique 12-byte nonce for every encryption process to prevent replay attacks and ensure security.
* Encryption: Converts plaintext into ciphertext and generates a 16-byte authentication tag using the Poly1305 MAC.
* Decryption: Recovers the original message only if the key, nonce, and authentication tag are valid, ensuring that the message has not been tampered with.
* Associated Data (AAD): Supports additional authenticated data that is not encrypted but is authenticated to ensure context integrity.



Technologies Used

Python 3



Cryptography Library: Specifically using the hazmat.primitives.ciphers.aead module for industry-standard security.



How to Run

1. Clone the repository:

Bash

git clone https://github.com/aazaleaf/chacha20-poly1305-app.git



2\. Install dependencies:

This project requires the cryptography package:

Bash

pip install cryptography



3\. Execute the application:

Run the Python script to see the encryption and decryption process in action:

Bash

python chacha20poly1305\_app.py



File Structure

* chacha20poly1305\_app.py: The main Python script containing the logic for key generation, encryption, and decryption.
* README.md: Project documentation.
* requirement.txt



Developed by Siti Nurkhomariah - Data Science Student at Telkom University

