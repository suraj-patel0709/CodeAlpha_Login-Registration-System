# Login and Registration System (C++)

A console-based Login and Registration system written in C++. It validates
user input, prevents duplicate usernames, and stores credentials **securely**
using per-user salted SHA-256 password hashing — plain-text passwords are
never written to disk.

## Features

- **Registration**
  - Takes a username and password as input
  - Validates username format and length
  - Validates password strength (length, letters + digits)
  - Rejects duplicate usernames
  - Generates a unique random salt per user
  - Stores `username : salt : SHA-256(salt + password)` in a database file
- **Login**
  - Reads the credentials database file
  - Re-hashes the entered password with the stored salt
  - Compares it against the stored hash to verify identity
- Clear success/error messages for every operation
- Self-contained SHA-256 implementation — no external libraries required

## Why Salted Hashing?

Storing plain-text passwords is a serious security risk — anyone who reads
the database file would immediately see every user's password. Instead,
this project:

1. Generates a random **salt** (a random string) for every new user.
2. Combines the salt with the password and hashes the result with **SHA-256**.
3. Stores only the salt and the resulting hash — never the password itself.

Because the salt is unique per user, even two users with the same password
end up with completely different stored hashes, and precomputed
("rainbow table") attacks become far less effective.

> **Note:** SHA-256 is used here for educational/demo purposes. In a
> production system, prefer a purpose-built password hashing algorithm such
> as **bcrypt**, **scrypt**, or **Argon2**, which are intentionally slow and
> resistant to brute-force attacks.

## Project Structure

```
login-registration-system/
├── main.cpp      # Registration/login logic and console menu
├── sha256.h      # Self-contained, dependency-free SHA-256 implementation
├── users.txt     # Generated automatically at runtime (the "database")
└── README.md     # Project documentation
```

## Database File Format

Each registered user is stored as one line in `users.txt`:

```
username:salt:passwordHash
```

Example:

```
alice:674b5a91cec29acc26ed4e0a7a0ba0bc:a7e3698d2d0cd438e2b4d2380b87889861f50eece1daadaff24e86768faced76
```

## Validation Rules

| Field    | Rule                                                                 |
|----------|-----------------------------------------------------------------------|
| Username | 3–20 characters; letters, digits, and underscores only               |
| Password | At least 6 characters; must contain at least one letter and one digit|

These limits can be adjusted via the constants at the top of `main.cpp`
(`MIN_USERNAME_LEN`, `MAX_USERNAME_LEN`, `MIN_PASSWORD_LEN`).

## Getting Started

### Prerequisites

- A C++ compiler that supports C++17 (e.g. `g++`, `clang++`)

### Build

```bash
g++ -std=c++17 -O2 -o auth_system main.cpp
```

### Run

```bash
./auth_system
```

### Example Session

```
===== Login & Registration System =====
1. Register
2. Login
3. Exit
Choose an option: 1
Enter username: alice
Enter password: pass123
[Success] User 'alice' registered successfully!

===== Login & Registration System =====
1. Register
2. Login
3. Exit
Choose an option: 2
Enter username: alice
Enter password: pass123
[Success] Welcome back, alice! Login successful.
```

## How It Works

1. **Registration** (`registerUser`)
   - Validates the username and password against the rules above.
   - Scans `users.txt` to ensure the username isn't already taken.
   - Generates a random 16-byte salt and hashes `salt + password` with SHA-256.
   - Appends `username:salt:hash` as a new line in `users.txt`.
2. **Login** (`loginUser`)
   - Reads `users.txt` line by line looking for the given username.
   - When found, re-computes `SHA-256(storedSalt + enteredPassword)`.
   - Compares the result to the stored hash; login succeeds only on an exact match.

## Possible Enhancements

- [ ] Switch to a dedicated password hashing library (bcrypt/Argon2)
- [ ] Store users in a proper database (SQLite/MySQL) instead of a flat file
- [ ] Add account lockout after repeated failed login attempts
- [ ] Add password reset / change-password functionality
- [ ] Add a GUI or web frontend for input and feedback
- [ ] Encrypt the database file at rest

## License

This project is open source and available under the [MIT License](LICENSE).
