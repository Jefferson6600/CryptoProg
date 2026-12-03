#include <iostream>
#include <string>
#include <fstream>
#include <stdexcept>
#include <iterator>      // для istreambuf_iterator
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/files.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/sha.h>

using namespace CryptoPP;
using namespace std;

const int KEY_SIZE    = AES::MAX_KEYLENGTH; // 32 байта (AES-256)
const int SALT_SIZE   = 16;
const int IV_SIZE     = AES::BLOCKSIZE;     // 16 байт
const int ITERATIONS  = 10000;
const int HEADER_SIZE = SALT_SIZE + IV_SIZE; // 32 байта

// Получение ключа из пароля через PBKDF2-HMAC-SHA256
void deriveKey(const string& password, const byte* salt, byte* key) {
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf;
    pbkdf.DeriveKey(key, KEY_SIZE, 0,
        (const byte*)password.data(), password.size(),
        salt, SALT_SIZE, ITERATIONS);
}

void doEncrypt(const string& inputFile, const string& outputFile,
               const string& password) {
    AutoSeededRandomPool rng;

    byte salt[SALT_SIZE];
    byte iv[IV_SIZE];
    byte key[KEY_SIZE];

    
    rng.GenerateBlock(salt, SALT_SIZE);
    rng.GenerateBlock(iv, IV_SIZE);

    
    deriveKey(password, salt, key);

    
    CBC_Mode<AES>::Encryption enc;
    enc.SetKeyWithIV(key, KEY_SIZE, iv);

    string cipherText;
    FileSource(inputFile.c_str(), true,
        new StreamTransformationFilter(enc,
            new StringSink(cipherText)
        )
    );

    
    ofstream out(outputFile.c_str(), ios::binary);
    if (!out) throw runtime_error("Cannot open output file");
    out.write((char*)salt, SALT_SIZE);
    out.write((char*)iv,   IV_SIZE);
    out.write(cipherText.data(), cipherText.size());
    out.close();

    cout << "Encrypted: " << outputFile << endl;
}

void doDecrypt(const string& inputFile, const string& outputFile,
               const string& password) {
    
    ifstream in(inputFile.c_str(), ios::binary);
    if (!in) throw runtime_error("Cannot open input file");

    byte salt[SALT_SIZE];
    byte iv[IV_SIZE];
    byte key[KEY_SIZE];

    
    in.read((char*)salt, SALT_SIZE);
    in.read((char*)iv,   IV_SIZE);
    if (!in) throw runtime_error("File too small / bad header");

    
    string cipherText((istreambuf_iterator<char>(in)),
                       istreambuf_iterator<char>());
    in.close();

    if (cipherText.empty())
        throw runtime_error("Empty ciphertext");

    
    deriveKey(password, salt, key);

    
    CBC_Mode<AES>::Decryption dec;
    dec.SetKeyWithIV(key, KEY_SIZE, iv);

    
    string plainText;
    StringSource ss(cipherText, true,
        new StreamTransformationFilter(dec,
            new StringSink(plainText)
        )
    );

    
    ofstream out(outputFile.c_str(), ios::binary);
    if (!out) throw runtime_error("Cannot open output file");
    out.write(plainText.data(), plainText.size());
    out.close();

    cout << "Decrypted: " << outputFile << endl;
}

int main(int argc, char* argv[]) {
    if (argc != 5) {
        cerr << "Usage: " << argv[0]
             << " <enc|dec> <input> <output> <password>" << endl;
        return 1;
    }

    string mode       = argv[1];
    string inputFile  = argv[2];
    string outputFile = argv[3];
    string password   = argv[4];

    try {
        if (mode == "enc") {
            doEncrypt(inputFile, outputFile, password);
        } else if (mode == "dec") {
            doDecrypt(inputFile, outputFile, password);
        } else {
            cerr << "Invalid mode. Use 'enc' or 'dec'." << endl;
            return 1;
        }
    } catch (const Exception& e) {
        cerr << "Crypto++ error: " << e.what() << endl;
        return 1;
    } catch (const exception& e) {
        cerr << "Error: " << e.what() << endl;
        return 1;
    }

    return 0;
}
