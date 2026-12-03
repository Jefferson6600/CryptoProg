#include <iostream>
#include <string>
#include <cryptopp/sha.h>
#include <cryptopp/files.h>
#include <cryptopp/hex.h>
#include <cryptopp/filters.h>

using namespace CryptoPP;
using namespace std;

int main(int argc, char* argv[]) {
    if (argc != 2) {
        cerr << "Usage: " << argv[0] << " <filename>" << endl;
        return 1;
    }

    string filename = argv[1];
    string result;

    try {
        SHA256 hash;
        // Цепочка: файл -> хэш-фильтр -> hex-кодировщик -> строка
        FileSource file(filename.c_str(), true,
            new HashFilter(hash,
                new HexEncoder(
                    new StringSink(result)
                )
            )
        );
        cout << result << endl;
    } catch (const Exception& e) {
        cerr << "Crypto++ error: " << e.what() << endl;
        return 1;
    }

    return 0;
}
