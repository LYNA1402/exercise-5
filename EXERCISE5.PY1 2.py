
import hashlib
import secrets
import hmac
import json
import os
import getpass


PASSWORD_FILE = "password_data.json"
MANIFEST_FILE = "file_manifest.json"

ITERATIONS = 600000


# 1. Register a password
def register_password():

    password = getpass.getpass("Enter password: ")

    if not password:
        print("Password cannot be empty.")
        return

    salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS
    )

    data = {
        "salt": salt.hex(),
        "hash": password_hash.hex(),
        "iterations": ITERATIONS
    }

    with open(PASSWORD_FILE, "w") as file:
        json.dump(data, file, indent=4)

    print("Password registered successfully.")


# 2. Verify a password
def verify_password():

    if not os.path.exists(PASSWORD_FILE):
        print("No registered password found.")
        return

    with open(PASSWORD_FILE, "r") as file:
        data = json.load(file)

    password = getpass.getpass("Enter password to verify: ")

    salt = bytes.fromhex(data["salt"])

    stored_hash = bytes.fromhex(data["hash"])

    iterations = data["iterations"]

    new_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        iterations
    )

    if hmac.compare_digest(new_hash, stored_hash):
        print("Password is correct.")
    else:
        print("Incorrect password.")


# Calculate SHA-256 of a file
def calculate_file_hash(path):

    sha256 = hashlib.sha256()

    with open(path, "rb") as file:

        while True:

            chunk = file.read(4096)

            if not chunk:
                break

            sha256.update(chunk)

    return sha256.hexdigest()


# 3. Calculate file hash
def save_file_hash():

    path = input("Enter file path: ").strip().strip('"')

    try:

        digest = calculate_file_hash(path)

        data = {
            "filename": os.path.basename(path),
            "path": os.path.abspath(path),
            "sha256": digest
        }

        with open(MANIFEST_FILE, "w") as file:
            json.dump(data, file, indent=4)

        print("File hash calculated and saved.")
        print("SHA-256:", digest)

    except FileNotFoundError:
        print("File not found.")

    except OSError as error:
        print("Error:", error)


# 4. Verify file integrity
def verify_file_integrity():

    if not os.path.exists(MANIFEST_FILE):
        print("Manifest not found.")
        return

    with open(MANIFEST_FILE, "r") as file:
        data = json.load(file)

    path = data["path"]

    try:

        current_hash = calculate_file_hash(path)

        original_hash = data["sha256"]

        if hmac.compare_digest(current_hash, original_hash):
            print("File is unchanged. Integrity verified.")
        else:
            print("WARNING: File has been modified!")

    except FileNotFoundError:
        print("File not found.")

    except OSError as error:
        print("Error:", error)


# 5. Avalanche effect
def avalanche_effect():

    message1 = "HELLO"

    message2 = "HELLP"

    hash1 = hashlib.sha256(
        message1.encode()
    ).digest()

    hash2 = hashlib.sha256(
        message2.encode()
    ).digest()

    different_bits = sum(
        (byte1 ^ byte2).bit_count()
        for byte1, byte2 in zip(hash1, hash2)
    )

    print("Message 1:", message1)
    print("Hash 1:", hash1.hex())

    print("\nMessage 2:", message2)
    print("Hash 2:", hash2.hex())

    print("\nDifferent bits:", different_bits)


# Main menu
def main():

    while True:

        print("\n===== SECURE PASSWORD AND FILE INTEGRITY MANAGER =====")

        print("1. Register a password")
        print("2. Verify a password")
        print("3. Calculate file hash")
        print("4. Verify file integrity")
        print("5. Demonstrate avalanche effect")
        print("0. Exit")

        choice = input("Choose an option: ")

        if choice == "1":
            register_password()

        elif choice == "2":
            verify_password()

        elif choice == "3":
            save_file_hash()

        elif choice == "4":
            verify_file_integrity()

        elif choice == "5":
            avalanche_effect()

        elif choice == "0":
            print("Goodbye!")
            break

        else:
            print("Invalid choice. Try again.")


if __name__ == "__main__":
    main()
