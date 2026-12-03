"Пример запуска программы hash.cpp"
make

echo "Hello" > test.txt

./hash test.txt

sha256sum test.txt

"Пример запуска программы cipher.cpp"
make

echo "Message" > 123.txt

./cipher enc 123.txt encrypted.bin mypassword123 (Зашифрование)

./cipher dec encrypted.bin decrypted.txt mypassword123 (Расшифрование)

diff 123.txt decrypted.txt && echo "Успех! Файлы совпадают" (Проверка совпадения)
