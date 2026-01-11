import mmh3
import math
import time
import json


class HyperLogLog:
    def __init__(self, p=8):
        """
        Ініціалізація HyperLogLog.
        p: точність, кількість біт для індексу. m = 2^p.
        """
        self.p = p
        self.m = 1 << p
        self.registers = [0] * self.m
        self.alpha = self._get_alpha(self.m)

    def _get_alpha(self, m):
        if m == 16:
            return 0.673
        if m == 32:
            return 0.697
        if m == 64:
            return 0.709
        return 0.7213 / (1 + 1.079 / m)

    def add(self, item):
        """Додає елемент до лічильника."""
        hashed_value = mmh3.hash(item, signed=False)
        bucket_index = hashed_value & (self.m - 1)
        leading_zeros = self._count_leading_zeros(hashed_value >> self.p, 32 - self.p)
        self.registers[bucket_index] = max(self.registers[bucket_index], leading_zeros + 1)

    def _count_leading_zeros(self, n, max_bits):
        if n == 0:
            return max_bits
        count = 0
        while (n & (1 << (max_bits - 1 - count))) == 0:
            count += 1
        return count

    def count(self):
        """Оцінює кількість унікальних елементів."""
        raw_estimate = self.alpha * self.m**2 / sum(2**-reg for reg in self.registers)

        # Корекція для малих значень
        if raw_estimate <= 2.5 * self.m:
            zeros = self.registers.count(0)
            if zeros > 0:
                return self.m * math.log(self.m / zeros)
        # Корекція для великих значень (не показана в базовій реалізації,
        # але важлива для точності)
        if raw_estimate > (1/30) * 2**32:
             return -((2**32) * math.log(1 - (raw_estimate / (2**32))))
        return raw_estimate


def load_ips_from_log(file_path):
    """Завантажує IP-адреси з лог-файлу, ігноруючи некоректні рядки."""
    ips = []
    with open(file_path, 'r') as f:
        for line in f:
            try:
                log_entry = json.loads(line)
                if 'remote_addr' in log_entry:
                    ips.append(log_entry['remote_addr'])
            except json.JSONDecodeError:
                # Ігноруємо рядки, які не є валідним JSON
                continue
    return ips


def exact_unique_count(ips):
    """Точний підрахунок унікальних елементів за допомогою set"""
    return len(set(ips))


if __name__ == "__main__":
    log_file = './lms-stage-access.log'

    # Завантаження даних
    ip_addresses = load_ips_from_log(log_file)
    if not ip_addresses:
        print(f"Не вдалося завантажити IP-адреси з файлу '{log_file}'.")
        exit()

    # Точний підрахунок
    start_time = time.perf_counter()
    exact_count = exact_unique_count(ip_addresses)
    exact_time = time.perf_counter() - start_time

    # Підрахунок за допомогою HyperLogLog
    hll = HyperLogLog(p=14)
    start_time = time.perf_counter()
    for ip in ip_addresses:
        hll.add(ip)
    hll_estimate = hll.count()
    hll_time = time.perf_counter() - start_time
    
    # Виведення результатів
    print("Результати порівняння:")
    print(f"{ '':<20} | { 'Точний підрахунок':<20} | { 'HyperLogLog':<20}")
    print("-" * 40)
    print(f"{ 'Унікальні елементи':<20} | { exact_count:<20.1f} | { hll_estimate:<20.1f}")
    print(f"{ 'Час виконання (сек.)':<20} | { exact_time:<20.4f} | { hll_time:<20.4f}")
    
    error_percentage = abs(exact_count - hll_estimate) / exact_count * 100
    print(f"\nПохибка HyperLogLog: {error_percentage:.2f}%")
