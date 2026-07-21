/*
    Login and Registration System
    ------------------------------
    - Registration function: takes a username and password, validates them,
      checks for duplicate usernames, and stores credentials securely.
    - Passwords are never stored in plain text. Each password is combined
      with a unique random salt and hashed with SHA-256 before being saved.
    - All users are stored in a single database file (users.txt), one line
      per user: username:salt:passwordHash
    - Login function reads the database file and verifies the entered
      password against the stored salt + hash.
    - Clear success/error messages are shown at every step.

    Compile:
        g++ -std=c++17 -O2 -o auth_system main.cpp
    Run:
        ./auth_system
*/

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <random>
#include <algorithm>
#include <cctype>
#include <limits>
#include "sha256.h"

const std::string DB_FILE = "users.txt";
const int MIN_USERNAME_LEN = 3;
const int MAX_USERNAME_LEN = 20;
const int MIN_PASSWORD_LEN = 6;

// ---------------------------------------------------------
// Generate a random hex salt of the given length (in bytes).
// ---------------------------------------------------------
std::string generateSalt(size_t byteLength = 16) {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<int> dist(0, 255);

    std::ostringstream out;
    for (size_t i = 0; i < byteLength; i++) {
        out << std::hex << std::setfill('0') << std::setw(2) << dist(gen);
    }
    return out.str();
}

// ---------------------------------------------------------
// Hash a password together with its salt using SHA-256.
// ---------------------------------------------------------
std::string hashPassword(const std::string& password, const std::string& salt) {
    return SHA256::hash(salt + password);
}

// ---------------------------------------------------------
// Basic username validation:
//   - length between MIN_USERNAME_LEN and MAX_USERNAME_LEN
//   - only letters, digits, and underscores
// ---------------------------------------------------------
bool isValidUsername(const std::string& username) {
    if (username.length() < MIN_USERNAME_LEN || username.length() > MAX_USERNAME_LEN)
        return false;

    for (char c : username) {
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_')
            return false;
    }
    return true;
}

// ---------------------------------------------------------
// Basic password validation:
//   - at least MIN_PASSWORD_LEN characters
//   - contains at least one digit and one letter
// ---------------------------------------------------------
bool isValidPassword(const std::string& password) {
    if (password.length() < MIN_PASSWORD_LEN)
        return false;

    bool hasDigit = false, hasAlpha = false;
    for (char c : password) {
        if (std::isdigit(static_cast<unsigned char>(c))) hasDigit = true;
        if (std::isalpha(static_cast<unsigned char>(c))) hasAlpha = true;
    }
    return hasDigit && hasAlpha;
}

// ---------------------------------------------------------
// Split a "users.txt" line of the form username:salt:hash
// into its three components. Returns false if malformed.
// ---------------------------------------------------------
bool parseLine(const std::string& line, std::string& username,
                std::string& salt, std::string& hash) {
    std::istringstream iss(line);
    if (!std::getline(iss, username, ':')) return false;
    if (!std::getline(iss, salt, ':')) return false;
    if (!std::getline(iss, hash, ':')) return false;
    return true;
}

// ---------------------------------------------------------
// Check whether a username already exists in the database file.
// ---------------------------------------------------------
bool usernameExists(const std::string& username) {
    std::ifstream file(DB_FILE);
    if (!file.is_open()) return false; // no file yet -> no users yet

    std::string line, storedUser, salt, hash;
    while (std::getline(file, line)) {
        if (line.empty()) continue;
        if (parseLine(line, storedUser, salt, hash) && storedUser == username)
            return true;
    }
    return false;
}

// ---------------------------------------------------------
// Registration function
// ---------------------------------------------------------
bool registerUser(const std::string& username, const std::string& password) {
    if (!isValidUsername(username)) {
        std::cout << "[Error] Username must be " << MIN_USERNAME_LEN << "-"
                  << MAX_USERNAME_LEN
                  << " characters long and contain only letters, digits, or underscores.\n";
        return false;
    }

    if (!isValidPassword(password)) {
        std::cout << "[Error] Password must be at least " << MIN_PASSWORD_LEN
                  << " characters long and contain both letters and digits.\n";
        return false;
    }

    if (usernameExists(username)) {
        std::cout << "[Error] Username '" << username << "' is already taken.\n";
        return false;
    }

    std::string salt = generateSalt();
    std::string hash = hashPassword(password, salt);

    std::ofstream file(DB_FILE, std::ios::app);
    if (!file.is_open()) {
        std::cout << "[Error] Could not open database file for writing.\n";
        return false;
    }

    file << username << ":" << salt << ":" << hash << "\n";
    file.close();

    std::cout << "[Success] User '" << username << "' registered successfully!\n";
    return true;
}

// ---------------------------------------------------------
// Login function
// ---------------------------------------------------------
bool loginUser(const std::string& username, const std::string& password) {
    std::ifstream file(DB_FILE);
    if (!file.is_open()) {
        std::cout << "[Error] No registered users found. Please register first.\n";
        return false;
    }

    std::string line, storedUser, salt, storedHash;
    while (std::getline(file, line)) {
        if (line.empty()) continue;
        if (!parseLine(line, storedUser, salt, storedHash)) continue;

        if (storedUser == username) {
            std::string attemptHash = hashPassword(password, salt);
            if (attemptHash == storedHash) {
                std::cout << "[Success] Welcome back, " << username << "! Login successful.\n";
                return true;
            } else {
                std::cout << "[Error] Incorrect password.\n";
                return false;
            }
        }
    }

    std::cout << "[Error] Username '" << username << "' not found.\n";
    return false;
}

// ---------------------------------------------------------
// Simple console menu
// ---------------------------------------------------------
void printMenu() {
    std::cout << "\n===== Login & Registration System =====\n";
    std::cout << "1. Register\n";
    std::cout << "2. Login\n";
    std::cout << "3. Exit\n";
    std::cout << "Choose an option: ";
}

int main() {
    int choice;

    while (true) {
        printMenu();
        if (!(std::cin >> choice)) {
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
            std::cout << "[Error] Invalid input. Please enter a number.\n";
            continue;
        }

        if (choice == 3) {
            std::cout << "Goodbye!\n";
            break;
        }

        if (choice != 1 && choice != 2) {
            std::cout << "[Error] Invalid option, please choose 1, 2, or 3.\n";
            continue;
        }

        std::string username, password;
        std::cout << "Enter username: ";
        std::cin >> username;
        std::cout << "Enter password: ";
        std::cin >> password;

        if (choice == 1) {
            registerUser(username, password);
        } else {
            loginUser(username, password);
        }
    }

    return 0;
}
