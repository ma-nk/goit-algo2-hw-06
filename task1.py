import mmh3

class BloomFilter:
    def __init__(self, size, num_hashes):
        self.size = size
        self.num_hashes = num_hashes
        self.bit_array = [0] * size

    def add(self, item):
        for i in range(self.num_hashes):
            index = mmh3.hash(item, i) % self.size
            self.bit_array[index] = 1

    def contains(self, item):
        for i in range(self.num_hashes):
            index = mmh3.hash(item, i) % self.size
            if self.bit_array[index] == 0:
                return False
        return True

USED_STR = "вже використаний"
UNIQUE_STR = "унікальний"
INVALID_STR = "некоректний"

def check_password_uniqueness(bloom, pwd_arr):
    res = {}
    for item in pwd_arr:
        # Обробка порожніх або некоректних значень (не рядків)
        if not isinstance(item, str) or not item:
            res[str(item)] = INVALID_STR
            continue

        if bloom.contains(item):
            res[item] = USED_STR
        else:
            res[item] = UNIQUE_STR
    return res

if __name__ == "__main__":
    # Ініціалізація фільтра Блума
    bloom = BloomFilter(size=1000, num_hashes=3)

    # Додавання існуючих паролів
    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    # Перевірка нових паролів, включаючи порожні та некоректні значення
    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest", "", None]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    # Виведення результатів
    for password, status in results.items():
        print(f"Пароль '{password}' - {status}.")