
import secrets
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Project constants
OTP_RANGE = 1_000_000
KEY_BITS = 256
BLOCK_BITS = 128
BLOCK_BYTES = 16


def generate_aes_block():

    print("\nSTEP 1: AES KEY GENERATION")

    # Generate a 256-bit secret key
    key = secrets.token_bytes(32)

    print("AES Algorithm       : AES-256")
    print("Key Length          :", KEY_BITS, "bits")
    print("Key Size            :", len(key), "bytes")
    print("Key generated       : SUCCESS")
    print("Note                : Secret key is not displayed")

    print("\nSTEP 2: COUNTER GENERATION")

    # Generate a 128-bit initial counter
    counter = secrets.token_bytes(16)

    print("Counter Length      :", BLOCK_BITS, "bits")
    print("Counter Size        :", len(counter), "bytes")
    print("Initial Counter     :", counter.hex())

    print("\nSTEP 3: AES-CTR ENCRYPTION")

    # Input is 128 zero bits
    input_data = bytes(16)

    print("Input Length        :", BLOCK_BITS, "bits")
    print("Input (Binary)      :", format(
        int.from_bytes(input_data, "big"), "0128b"
    ))

    cipher = Cipher(
        algorithms.AES(key),
        modes.CTR(counter)
    )

    encryptor = cipher.encryptor()

    # Encrypt zero block to obtain CTR keystream
    output = encryptor.update(input_data) + encryptor.finalize()

    print("Cipher Algorithm    : AES-256")
    print("Cipher Mode         : CTR")
    print("AES Output Length   :", len(output) * 8, "bits")
    print("AES Output (Hex)    :", output.hex())
    print("AES Output (Binary) :", format(
        int.from_bytes(output, "big"), "0128b"
    ))

    return output


def generate_otp():

    print("\nSTEP 4: BINARY TO DECIMAL CONVERSION")

    random_block = generate_aes_block()

    # Convert 128-bit output into integer
    number = int.from_bytes(random_block, byteorder="big")

    print("Binary Length       :", BLOCK_BITS, "bits")
    print("Decimal Integer     :", number)

    print("\nSTEP 5: REJECTION SAMPLING")

    # Largest multiple of 1,000,000 below 2^128
    limit = ((1 << BLOCK_BITS) // OTP_RANGE) * OTP_RANGE

    print("OTP Range            : 000000 to 999999")
    print("Total OTP Values     :", OTP_RANGE)
    print("Calculated Limit     :", limit)
    print("Random Integer       :", number)

    if number >= limit:
        print("Result               : REJECTED")
        print("Reason               : Integer exceeds limit")
        print("Generating new block...")
        return generate_otp()

    print("Result               : ACCEPTED")

    print("\nSTEP 6: MODULO OPERATION")

    otp_number = number % OTP_RANGE

    print("Formula              : Random Integer % 1000000")
    print("Calculation          :", number, "%", OTP_RANGE)
    print("Decimal OTP          :", otp_number)

    print("\nSTEP 7: SIX-DIGIT FORMATTING")

    otp = f"{otp_number:06d}"

    print("Formatted OTP       :", otp)
    print("OTP Length           :", len(otp), "digits")
    print("OTP Type             : Numeric")

    return otp


if __name__ == "__main__":

    print("\n========================================")
    print("       AES SIX-DIGIT OTP GENERATOR")
    print("========================================")

    final_otp = generate_otp()

    print("\n========================================")
    print("             FINAL RESULT")
    print("========================================")
    print("YOUR GENERATED OTP  :", final_otp)
    print("========================================")
