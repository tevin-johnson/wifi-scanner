#include <iostream>
#include <string>
#include <cstddef>

bool tryPassword(const std::string& wifiName, const std::string& password) {
    // Simulated check (replace with real connection attempt if you have one)
    if (wifiName == "MyWifi" && password == "password123") {
        return true;
    }
    return false;
}

// Increment `password` using characters from `charset`. Returns false when we've
// exhausted all combinations for this length (i.e., carry past most-significant digit).
static bool incrementPassword(std::string &password, const std::string &charset) {
    int i = static_cast<int>(password.size()) - 1;
    while (i >= 0) {
        std::size_t pos = charset.find(password[i]);
        if (pos == std::string::npos) {
            // If current char isn't in charset, reset to first and carry on
            password[i] = charset[0];
            --i;
            continue;
        }
        if (pos + 1 < charset.size()) {
            password[i] = charset[pos + 1];
            return true;
        }
        // carry
        password[i] = charset[0];
        --i;
    }
    return false;
}

std::string crackPassword(const std::string& wifiName) {
    const std::string charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    const int maxLength = 8;

    for (int length = 1; length <= maxLength; ++length) {
        std::string password(length, charset[0]);
        while (true) {
            if (tryPassword(wifiName, password)) {
                return password;
            }
            if (!incrementPassword(password, charset)) break;
        }
    }

    return std::string("unknown");
}

int main(int argc, char** argv) {
    std::string wifiName = (argc > 1) ? argv[1] : "MyWifi";
    std::cout << "Cracking WiFi: " << wifiName << std::endl;
    std::string password = crackPassword(wifiName);
    if (password != "unknown") {
        std::cout << "Found password: " << password << std::endl;
    } else {
        std::cout << "Password not found within search limits." << std::endl;
    }
    return 0;
}