// fileencrypt - a small CLI tool for encrypting/decrypting files
//
// Educational project. Uses a custom keystream cipher (password -> seed ->
// deterministic pseudorandom byte stream -> XOR with file contents).
// NOT a substitute for vetted, audited encryption (e.g. AES-GCM via OpenSSL)
// for real-world sensitive data. Built to demonstrate C++ fundamentals:
// file I/O, CLI argument parsing, bitwise operations, and basic
// cryptographic concepts (key derivation, stream ciphers, symmetric XOR).

#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

// ---------------------------------------------------------------------
// Key derivation: turn an arbitrary-length password into a 64-bit seed
// using the FNV-1a hash (simple, well-known, non-cryptographic hash).
// ---------------------------------------------------------------------
uint64_t fnv1aSeed(const std::string& password) {
    uint64_t hash = 1469598103934665603ULL; // FNV offset basis
    const uint64_t prime = 1099511628211ULL; // FNV prime
    for (unsigned char c : password) {
        hash ^= c;
        hash *= prime;
    }
    return hash;
}

// ---------------------------------------------------------------------
// SplitMix64: a small, well-known pseudorandom number generator used to
// expand a single 64-bit seed into a long, well-mixed stream of bits.
// Deterministic: same seed always produces the same output stream, which
// is exactly the property a stream cipher keystream needs.
// ---------------------------------------------------------------------
class SplitMix64 {
public:
    explicit SplitMix64(uint64_t seed) : state(seed) {}

    uint64_t next() {
        uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }

private:
    uint64_t state;
};

// ---------------------------------------------------------------------
// Generates a keystream of `length` bytes from the password, buffering
// 8 bytes at a time from the SplitMix64 generator.
// ---------------------------------------------------------------------
std::vector<uint8_t> generateKeystream(const std::string& password, size_t length) {
    std::vector<uint8_t> keystream;
    keystream.reserve(length);

    SplitMix64 rng(fnv1aSeed(password));

    while (keystream.size() < length) {
        uint64_t block = rng.next();
        for (int i = 0; i < 8 && keystream.size() < length; ++i) {
            keystream.push_back(static_cast<uint8_t>(block >> (8 * i)));
        }
    }
    return keystream;
}

// ---------------------------------------------------------------------
// Reads the entire file into a byte buffer.
// ---------------------------------------------------------------------
bool readFile(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) return false;

    std::streamsize size = file.tellg();
    if (size < 0) return false;
    file.seekg(0, std::ios::beg);

    out.resize(static_cast<size_t>(size));
    if (size > 0 && !file.read(reinterpret_cast<char*>(out.data()), size)) {
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------
// Writes a byte buffer to a file, overwriting any existing content.
// ---------------------------------------------------------------------
bool writeFile(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) return false;
    if (!data.empty()) {
        file.write(reinterpret_cast<const char*>(data.data()), data.size());
    }
    return static_cast<bool>(file);
}

// ---------------------------------------------------------------------
// XORs the buffer in place against a keystream derived from the password.
// Symmetric operation: running it twice with the same password restores
// the original file.
// ---------------------------------------------------------------------
void applyCipher(std::vector<uint8_t>& data, const std::string& password) {
    if (data.empty()) return;
    std::vector<uint8_t> keystream = generateKeystream(password, data.size());
    for (size_t i = 0; i < data.size(); ++i) {
        data[i] ^= keystream[i];
    }
}

void printUsage(const char* progName) {
    std::cerr << "fileencrypt - simple educational file encryption tool\n\n"
              << "Usage:\n"
              << "  " << progName << " -e -i <input> -o <output> -p <password>   Encrypt a file\n"
              << "  " << progName << " -d -i <input> -o <output> -p <password>   Decrypt a file\n\n"
              << "Options:\n"
              << "  -e            Encrypt mode\n"
              << "  -d            Decrypt mode\n"
              << "  -i <file>     Input file path\n"
              << "  -o <file>     Output file path\n"
              << "  -p <password> Password used to derive the keystream\n";
}

int main(int argc, char* argv[]) {
    bool encryptMode = false;
    bool decryptMode = false;
    std::string inputPath, outputPath, password;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-e") {
            encryptMode = true;
        } else if (arg == "-d") {
            decryptMode = true;
        } else if (arg == "-i" && i + 1 < argc) {
            inputPath = argv[++i];
        } else if (arg == "-o" && i + 1 < argc) {
            outputPath = argv[++i];
        } else if (arg == "-p" && i + 1 < argc) {
            password = argv[++i];
        } else {
            std::cerr << "Unrecognized or incomplete argument: " << arg << "\n\n";
            printUsage(argv[0]);
            return 1;
        }
    }

    if (encryptMode == decryptMode) { // neither or both set
        std::cerr << "Error: specify exactly one of -e or -d.\n\n";
        printUsage(argv[0]);
        return 1;
    }
    if (inputPath.empty() || outputPath.empty() || password.empty()) {
        std::cerr << "Error: -i, -o, and -p are all required.\n\n";
        printUsage(argv[0]);
        return 1;
    }

    std::vector<uint8_t> data;
    if (!readFile(inputPath, data)) {
        std::cerr << "Error: could not read input file '" << inputPath << "'.\n";
        return 1;
    }

    applyCipher(data, password);

    if (!writeFile(outputPath, data)) {
        std::cerr << "Error: could not write output file '" << outputPath << "'.\n";
        return 1;
    }

    std::cout << (encryptMode ? "Encrypted " : "Decrypted ") << inputPath
              << " -> " << outputPath << " (" << data.size() << " bytes)\n";
    return 0;
}