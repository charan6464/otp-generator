
from flask import Flask, render_template, jsonify
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import secrets

app = Flask(__name__)

# AES-256 CTR_DRBG parameters
KEYLEN = 32
BLOCKLEN = 16
SEEDLEN = KEYLEN + BLOCKLEN
OTP_RANGE = 1_000_000
RESEED_INTERVAL = 2**48


def aes_encrypt_block(key, block):
    """AES encryption of one 128-bit block."""
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = cipher.encryptor()
    return encryptor.update(block) + encryptor.finalize()


def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def increment_counter(value):
    number = (int.from_bytes(value, "big") + 1) % (2**128)
    return number.to_bytes(BLOCKLEN, "big")


def bcc(key, data):
    """Block Cipher Chaining function."""
    chaining_value = bytes(BLOCKLEN)

    for offset in range(0, len(data), BLOCKLEN):
        block = data[offset:offset + BLOCKLEN]
        chaining_value = aes_encrypt_block(
            key, xor_bytes(chaining_value, block)
        )

    return chaining_value


def block_cipher_df(input_string, number_of_bytes):
    """NIST SP 800-90A Rev. 1, Section 10.3.2."""
    if number_of_bytes > 64:
        raise ValueError("Derivation output is too long.")

    L = len(input_string).to_bytes(4, "big")
    N = number_of_bytes.to_bytes(4, "big")

    S = L + N + input_string + b"\x80"

    while len(S) % BLOCKLEN != 0:
        S += b"\x00"

    initial_key = bytes(range(KEYLEN))
    temp = b""

    output_blocks_needed = (SEEDLEN + BLOCKLEN - 1) // BLOCKLEN

    for i in range(output_blocks_needed):
        IV = i.to_bytes(4, "big") + bytes(12)
        temp += bcc(initial_key, IV + S)

    K = temp[:KEYLEN]
    X = temp[KEYLEN:KEYLEN + BLOCKLEN]

    output = b""

    while len(output) < number_of_bytes:
        X = aes_encrypt_block(K, X)
        output += X

    return output[:number_of_bytes]


class AES256CTRDRBG:

    def __init__(self):
        self.key = bytes(KEYLEN)
        self.V = bytes(BLOCKLEN)
        self.reseed_counter = 1

    def update(self, provided_data):
        """CTR_DRBG_Update."""
        temp = b""

        while len(temp) < SEEDLEN:
            self.V = increment_counter(self.V)
            temp += aes_encrypt_block(self.key, self.V)

        temp = temp[:SEEDLEN]
        temp = xor_bytes(temp, provided_data)

        self.key = temp[:KEYLEN]
        self.V = temp[KEYLEN:KEYLEN + BLOCKLEN]

    def generate(self, number_of_bytes=16):
        """CTR_DRBG_Generate without additional input."""
        if self.reseed_counter > RESEED_INTERVAL:
            raise RuntimeError("Reseeding is required.")

        output = b""

        while len(output) < number_of_bytes:
            self.V = increment_counter(self.V)
            output += aes_encrypt_block(self.key, self.V)

        output = output[:number_of_bytes]

        # Update internal state after generation.
        self.update(bytes(SEEDLEN))
        self.reseed_counter += 1

        return output


def generate_otp_process():

    steps = []

    # STEP 1: Entropy Input
    entropy_input = secrets.token_bytes(32)

    steps.append({
        "title": "Entropy Input",
        "explanation": (
            "The system obtains random entropy from Python's "
            "OS-backed secrets module. This input is used "
            "to initialize CTR_DRBG."
        ),
        "details": [
            "Entropy input size: 256 bits",
            "Entropy input size: 32 bytes",
            "Entropy source: secrets.token_bytes"
        ]
    })

    # STEP 2: Nonce Generation
    nonce = secrets.token_bytes(16)

    steps.append({
        "title": "Nonce Generation",
        "explanation": (
            "A separate 128-bit nonce is generated and "
            "combined with the entropy input during "
            "CTR_DRBG instantiation."
        ),
        "details": [
            "Nonce size: 128 bits",
            "Nonce size: 16 bytes",
            f"Nonce (hex): {nonce.hex()}"
        ]
    })

    # STEP 3: Block_Cipher_df
    personalization = b""

    seed_material = block_cipher_df(
        entropy_input + nonce + personalization,
        SEEDLEN
    )

    steps.append({
        "title": "Block_Cipher_df",
        "explanation": (
            "The derivation function processes the entropy, "
            "nonce and personalization input to produce "
            "the seed material."
        ),
        "details": [
            "Function: Block_Cipher_df",
            "Output size: 384 bits",
            "Output size: 48 bytes",
            "Purpose: Prepare seed material for AES-256 CTR_DRBG"
        ]
    })

    # STEP 4: CTR_DRBG Instantiation
    drbg = AES256CTRDRBG()

    # Initialize Key and V using the derived seed material.
    drbg.update(seed_material)

    steps.append({
        "title": "CTR_DRBG Instantiation",
        "explanation": (
            "The initial internal state is created. "
            "CTR_DRBG_Update initializes the AES key "
            "and counter value using the seed material."
        ),
        "details": [
            "Algorithm: AES-256 CTR_DRBG",
            "Key length: 256 bits",
            "Counter length: 128 bits",
            "Seed length: 384 bits",
            "State: Initialized"
        ]
    })

    # STEP 5: Generate random output.
    # Repeat if rejection sampling rejects an output.
    limit = ((2**128) // OTP_RANGE) * OTP_RANGE
    attempts = 0

    while True:
        random_output = drbg.generate(16)
        number = int.from_bytes(random_output, byteorder="big")
        attempts += 1

        if number < limit:
            break

    steps.append({
        "title": "CTR_DRBG Generate",
        "explanation": (
            "The AES-256 CTR_DRBG generates a 128-bit "
            "pseudorandom output block. Its internal state "
            "is updated after generation."
        ),
        "details": [
            "Output size: 128 bits",
            "Output size: 16 bytes",
            f"Random output (hex): {random_output.hex()}",
            f"Random output (decimal): {number}",
            f"Generation attempts: {attempts}"
        ]
    })

    # STEP 6: Rejection Sampling
    steps.append({
        "title": "Rejection Sampling",
        "explanation": (
            "The generated integer is checked against the "
            "acceptance limit. Only values below the limit "
            "are accepted, avoiding modulo bias."
        ),
        "details": [
            f"Generated integer: {number}",
            f"Acceptance limit: {limit}",
            "Condition: X < Acceptance limit",
            "Result: ACCEPTED"
        ]
    })

    # STEP 7: Modulo Operation
    otp_number = number % OTP_RANGE

    steps.append({
        "title": "Modulo Operation",
        "explanation": (
            "The accepted integer is divided by 1,000,000. "
            "The remainder gives a number between 0 and 999999."
        ),
        "details": [
            "Formula: OTP = X % 1,000,000",
            f"Calculation: {number} % 1000000",
            f"Result: {otp_number}"
        ]
    })

    # STEP 8: Final OTP
    otp = f"{otp_number:06d}"

    steps.append({
        "title": "Final Six-Digit OTP",
        "explanation": (
            "The decimal result is formatted to contain "
            "exactly six numeric digits. Leading zeros "
            "are added when necessary."
        ),
        "details": [
            f"Generated OTP: {otp}",
            "OTP length: 6 digits",
            "Status: SUCCESS"
        ]
    })

    return {
        "otp": otp,
        "steps": steps
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/generate")
def generate():
    return jsonify(generate_otp_process())


if __name__ == "__main__":
    app.run(debug=True)
